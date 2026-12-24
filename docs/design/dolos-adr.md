# Architecture Decision Record: Dolos - Deception Content Harness

**Status:** Accepted  
**Date:** 2026-12-23  
**Authors:** @csquare-d  
**Related Spec:** [dolos-deception-harness-spec.md](../specifications/dolos-deception-harness-spec.md)  
**Related Roadmap Section:** v0.3.0 (see [ROADMAP.md](../ROADMAP.md))

---

## 1. Problem Statement

CI/CDecoy decoys are convincing at the protocol level (SSH, HTTP) but empty
at the content level. An attacker who lands on a Tier 2 SSH decoy finds a
realistic shell with 300+ commands, pipes, SFTP, and SCP, but an empty home
directory, no credentials, no history, and no code. This is the #1 honeypot
fingerprint.

The existing inference gateway provides runtime LLM responses for "Tier 3"
decoys, but this approach has fundamental problems:

- **Latency fingerprint**: LLM response times are detectable (200ms+ spikes on
  commands that should be instant)
- **Prompt injection surface**: the attacker is talking directly to an LLM and
  can attempt to extract system prompts or cause unexpected behavior
- **Consistency**: runtime generation produces different output for the same
  command across sessions, which is unrealistic for filesystem reads
- **Resource cost**: a GPU or large CPU allocation per active session

The deception research literature and CI/CDecoy's operational experience both
point to the same conclusion: the content should be pre-generated, not
runtime-generated. The LLM should run once at deploy time and never again.

---

## 2. Decision

Introduce **Dolos**, a deploy-time content generation harness that uses
abliterated (uncensored) local language models to produce realistic filesystem
artifacts, credentials, documents, and configuration files.

Dolos replaces the inference gateway's runtime role entirely. The revised
fidelity model is:

| Tier | Runtime | Content | LLM Role |
|------|---------|---------|----------|
| 1 (Beacon) | Port listener | None | None |
| 2 (Scripted) | Scripted shell | Static response DB | None |
| 2+ (Enhanced) | Scripted shell | Dolos-generated | **Deploy-time only** |
| 3 (Deception Environment) | Real software | Dolos-generated + real data | **Deploy-time only** |

The inference gateway may be retained as the LLM backend that Dolos calls,
but it has no session-time role.

---

## 3. Key Engineering Decisions

### 3.1 Abliterated Models vs. Standard Models

**Decision:** Default to abliterated (uncensored) models. Support standard
models as fallback with degraded content quality.

**Alternatives considered:**
- (A) Use standard models with prompt engineering to work around safety filters
- (B) Fine-tune a model specifically for deception content
- (C) Use abliterated models as the primary recommendation

**Why (C):**

Standard models (Llama 3, Mistral, GPT-4) refuse to generate content that is
essential for convincing deception:

- Realistic AWS access keys → "I can't generate real credentials"
- Fake PII for database dumps → "I shouldn't create fake personal data"
- SSH private keys → "Here's a placeholder instead"
- Financial records → Safety disclaimer + generic example

Prompt engineering (A) is fragile. Model updates change refusal boundaries,
and jailbreak prompts are unreliable across model versions. Fine-tuning (B)
is expensive, requires ongoing maintenance as base models evolve, and limits
model choice.

Abliterated models (C) are standard open-weight models with safety alignment
removed via techniques like abliteration (representation engineering to remove
refusal directions) or DPO with uncensored datasets. They are:

- Available from multiple sources (Dolphin, Hermes, NousResearch)
- Multiple sizes (7B, 13B, 34B, 70B) for different resource budgets
- Run locally via Ollama/vLLM with no external API dependency
- Air-gap compatible (bundled in Zarf packages)

The ethical concern is addressed by context: this content exists solely inside
sandboxed deception infrastructure for defensive security purposes. It never
enters production systems or is exposed to real users.

### 3.2 Deploy-Time vs. Runtime Generation

**Decision:** Deploy-time only. No LLM in the session path.

**Alternatives considered:**
- (A) Runtime generation (current inference gateway model)
- (B) Hybrid: deploy-time for filesystem, runtime for novel commands
- (C) Deploy-time only

**Why (C):**

| Concern | Runtime (A) | Hybrid (B) | Deploy-time (C) |
|---------|-------------|------------|-----------------|
| Latency fingerprint | Yes, detectable | Partial, only on fallback | None |
| Prompt injection | Direct exposure | Partial exposure | None |
| Consistency | Different per session | Mixed | Deterministic |
| Resource cost | Per-session GPU | Per-session GPU (less) | One-time cost |
| Testability | Cannot preview | Partially previewable | Fully previewable |
| Reproducibility | Non-deterministic | Mixed | Deterministic with seed |

The hybrid approach (B) was tempting because it could handle commands not in the
scripted database, but it reintroduces the latency fingerprint for exactly
the commands an attacker would notice (unusual/advanced commands that sophisticated
attackers use to fingerprint honeypots). The commands where the decoy falls back
to the LLM are precisely the commands where timing anomalies are most suspicious.

Deploy-time generation (C) means every command responds at scripted speed.
The environment is richer (Dolos filled it), but the response mechanism is
unchanged. This is the same design philosophy as Thinkst Canary's approach:
the deception is in what exists on the system, not in how the system responds.

### 3.3 Init Container vs. Operator Job vs. External Pipeline

**Decision:** Init container as the primary mode, with CLI and library modes
for offline generation and integration.

**Alternatives considered:**
- (A) Kubernetes Job managed by the operator
- (B) Init container on the decoy pod
- (C) External CI/CD pipeline step
- (D) All of the above (multiple execution modes)

**Why (D):**

Different deployment patterns need different execution modes:

- **Kubernetes-native (Helm)**: Init container is natural. Dolos runs before
  the decoy container starts, writes to a shared emptyDir, exits. No extra
  Job resources. The operator adds the init container when `fidelity.tier >= 2+`.

- **Offline preview**: Operators want to inspect content before deploying.
  `dolos generate --profile X --output ./preview/` lets them review, diff,
  and approve before anything enters a live decoy.

- **CI/CD integration**: Teams running GitOps want content generation in their
  pipeline, committed to a branch, reviewed via PR. The library mode supports
  this.

- **Tier 3 environments**: An init container per pod isn't sufficient when
  Dolos needs to generate content for an entire network of services. A Helm
  hook or standalone Job is more appropriate.

### 3.4 Template-Driven vs. Free-Form Generation

**Decision:** Template library with structured prompts per content type.

**Alternatives considered:**
- (A) Single "generate a whole filesystem" prompt
- (B) Per-file templates with structured prompts
- (C) Agent-style generation (LLM decides what to create)

**Why (B):**

A single mega-prompt (A) produces inconsistent quality. The model loses
focus on individual file formats when generating an entire filesystem at
once. It also makes validation and regeneration difficult (you can't
re-generate just one bad file).

Agent-style generation (C) is unpredictable. The model might create too
many or too few files, miss important artifact types, or spend tokens on
low-value content. It's also harder to test and validate.

Per-file templates (B) give the operator control over what gets generated,
produce focused output per artifact, enable targeted regeneration on
validation failure, and are extensible (operators add templates for their
domain-specific content types).

### 3.5 Consistency Checking Strategy

**Decision:** Post-generation reference graph validation with targeted
regeneration.

The consistency problem: if `.ssh/config` references `prod-db-01` but
`.bash_history` references `prod-database-1`, the attacker sees an
inconsistency that reveals the deception. Dolos generates artifacts
independently (each from its own prompt), so cross-references can diverge.

**Approach:**

1. Build a reference graph as artifacts are generated (hostnames, IPs,
   usernames, service names extracted from each artifact)
2. After all artifacts are generated, validate that cross-references match
3. On conflict, regenerate the conflicting artifact with the established
   references included in the prompt as constraints
4. Maximum 3 consistency passes before accepting with warnings

This is simpler and more reliable than attempting to generate all artifacts
in a single context window (which would require 100K+ tokens) or using a
multi-turn conversation (which is slow and stateful).

---

## 4. What Changes

### Existing Components

| Component | Change |
|-----------|--------|
| **Inference gateway** | Retained as model serving backend. No longer called at session time. Dolos calls it at deploy time. May be renamed to reflect its new role. |
| **Operator** | Adds init container to Decoy pods when `fidelity.tier >= "2+"`. Passes profile and model config as env vars. |
| **SSH decoy** | Mounts Dolos-generated filesystem volume. COW filesystem overlay unchanged. |
| **HTTP decoy** | Mounts Dolos-generated content (HTML pages, API response datasets). |
| **HoneyToken CRD** | Dolos creates/updates HoneyToken CRs for generated credentials. |
| **Helm chart** | New `dolos` section in values.yaml. Init container image reference. |

### New Components

| Component | Description |
|-----------|-------------|
| **dolos/** | Python package. Prompt engine, template library, model client, response processor, CLI. |
| **dolos/templates/** | YAML template files for each content type. |
| **dolos/profiles/** | Built-in persona profiles. |
| **Dolos container image** | Init container image with dolos package + dependencies. |

---

## 5. What This Unlocks

- **Tier 2+ decoys**: Scripted shell with a lived-in filesystem. Immediate
  fidelity improvement with zero runtime cost increase.

- **Deception mesh content**: Dolos generates cross-decoy breadcrumbs at
  deploy time based on fleet topology, enabling coherent multi-decoy networks.

- **Tier 3 deception environments**: Dolos populates entire networks of real
  services with persona-appropriate data. Databases get realistic schemas,
  web apps get realistic content, file shares get realistic documents.

- **Extractable tooling**: The Dolos harness is useful to anyone building
  deception infrastructure, not just CI/CDecoy users. It can be extracted as
  a standalone tool for the deception community.

---

## 6. Risks and Mitigations

| Risk | Mitigation |
|------|-----------|
| Model generates functional credentials | Format validation confirms structure, not functionality. AWS keys checked by regex, never by API call. |
| Generated content reveals it's fake | Guardrail filter strips known patterns. Operator review via CLI before deploy. |
| Model quality varies across sizes | Minimum model recommendations per content complexity. Compatibility test before generation. |
| Generation is slow on CPU-only nodes | Content caching per (profile, seed, model). Pre-generate in CI pipeline. |
| Abliterated models produce harmful content | Content is confined to sandboxed deception infrastructure. Guardrail filter provides defense-in-depth. |
| Cross-artifact inconsistencies | Reference graph + consistency checker + targeted regeneration. |
