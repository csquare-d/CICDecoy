# CI/CDecoy - Dolos: Deception Content Harness Specification

Dolos is CI/CDecoy's deploy-time content generation engine. It transforms
empty decoys into convincing, lived-in environments by generating realistic
artifacts (credentials, filesystems, documents, database records, and
configuration files) using abliterated (uncensored) local language models.

Dolos has **no runtime role**. It runs once at deploy time, writes its output
to a volume or ConfigMap, and exits. The decoy never talks to an LLM. Every
command responds at Tier 2 scripted speed. The attacker explores a
pre-generated environment, not a live model.

*In Greek mythology, Dolos was Prometheus's apprentice. When Prometheus
sculpted Aletheia (Truth) from clay, Dolos attempted to forge an identical
copy. He ran out of clay for the feet, but the duplicate was otherwise so
perfect it was nearly indistinguishable from the original, and that copy
became Pseudologos, Falsehood.*

---

## Why Dolos Exists

An empty home directory is the #1 honeypot fingerprint. Attackers who land
on a system and find no `.bash_history`, no `.ssh/config`, no `.aws/credentials`,
no code projects, and no log files know immediately that the host is fake.
Every existing open-source honeypot has this problem. Static response databases
help but are brittle: the same fake data appears on every deployment, making
fingerprinting trivial across the community.

Standard LLMs cannot solve this. They refuse to generate the exact content
that makes deception convincing:

- Realistic AWS access keys (`AKIA...` format)
- Database dumps with plausible PII
- SSH private keys and kubeconfig files
- Financial records, medical records, ITAR-marked documents
- Bash histories that reference credential usage and internal infrastructure

Abliterated models (Dolphin, Hermes, uncensored Llama/Mistral variants) have
their safety alignment removed and will generate this content without refusal.
This is ethically appropriate: the content exists solely inside sandboxed
deception infrastructure, never leaves the controlled environment, and serves
a legitimate defensive security purpose.

Dolos combines abliterated models with deception-specific prompt engineering,
content validation, and cross-artifact consistency checking to produce
environments that fool human operators, not just automated scanners.

---

## Design Principles

1. **Deploy-time only.** Dolos runs as an init container or Helm hook. It
   generates content, writes it to disk, and exits. No LLM is in the
   session path. No latency fingerprint. No prompt injection surface.

2. **Model-agnostic.** Dolos talks to any OpenAI-compatible API: Ollama,
   vLLM, llama.cpp, text-generation-inference. The operator provides a
   model endpoint and a model name. Dolos does the rest.

3. **Abliterated by default.** The default model recommendations are
   uncensored variants. Dolos includes a model compatibility test that
   verifies the model will generate sensitive content types without
   refusal before proceeding with full generation.

4. **Deterministic when needed.** Same seed + same profile = same output.
   Operators can diff what Dolos generated between deployments. Forensic
   reproducibility is preserved.

5. **Unique per deployment.** Every `helm install` or `cicdecoy deploy`
   produces fresh credentials, hostnames, and file contents. No two
   deployments share canary material, enabling precise attribution when
   credentials appear in the wild.

6. **Validated before use.** Generated content passes format checks (AWS
   key structure, valid JSON/YAML, syntactically correct SQL, valid SSH
   key format) without being functional on real services.

7. **Automatically tracked.** Every generated credential is registered as
   a honeytoken in the HoneyToken CR. Access triggers alerts. External
   monitoring (Canarytokens, CloudTrail) is wired up automatically when
   configured.

---

## Architecture

### Component Placement

```mermaid
graph TD
    subgraph Dolos["Dolos Harness"]
        PL["Profile Loader<br/><i>reads DecoyProfile CR or YAML</i>"]
        PE["Prompt Engine"]
        TL["Template Library<br/><i>per-content-type prompts</i>"]
        MC["Model Client<br/><i>Ollama / vLLM / llama.cpp</i>"]

        subgraph RP["Response Processor"]
            GF["Guardrail Filter<br/><i>strips model artifacts &amp; deception reveals</i>"]
            FV["Format Validator<br/><i>AWS key format, JSON/YAML syntax</i>"]
            CC["Consistency Checker<br/><i>cross-artifact hostname/credential refs</i>"]
        end

        subgraph OW["Output Writer"]
            HR["Honeytoken Registrar<br/><i>registers generated creds as honeytokens</i>"]
        end

        PL --> PE
        TL --> PE
        PE --> MC
        MC --> GF
        GF --> FV
        FV --> CC
        CC --> OW
    end

    OW -->|"Writes to PVC / ConfigMap"| DP["Decoy Pod<br/><i>Mounts generated filesystem<br/>Tier 2 scripted shell serves it</i>"]
```

### Execution Modes

| Mode | Trigger | Use Case |
|------|---------|----------|
| **Init container** | Pod startup | Tier 2+ decoys. Dolos runs before the decoy accepts connections. Output written to emptyDir volume shared with the decoy container. |
| **Helm hook** | `helm install` / `helm upgrade` | Tier 3 deception environments. Dolos populates PVCs, ConfigMaps, and database seeds for an entire network of services. |
| **CLI** | `dolos generate` | Offline generation. Operator previews, inspects, and diffs content before deployment. Output written to local directory. |
| **Library** | Python import | Programmatic use by operator, adapters, or test harnesses. |

---

## Content Types

### Filesystem Artifacts

| Category | Examples | Why Attackers Look For It |
|----------|----------|--------------------------|
| **Shell history** | `.bash_history`, `.zsh_history`, `.python_history` | Reveals internal hostnames, credentials used, operational patterns |
| **SSH artifacts** | `.ssh/config`, `.ssh/known_hosts`, `.ssh/id_rsa`, `.ssh/authorized_keys` | Lateral movement targets, key-based access to other systems |
| **Cloud credentials** | `.aws/credentials`, `.config/gcloud/`, `~/.azure/`, `.kube/config` | Cloud privilege escalation, resource enumeration |
| **Application config** | `.env`, `config.yaml`, `docker-compose.yaml`, `.gitconfig` | Service credentials, internal URLs, infrastructure topology |
| **Code projects** | Git repos with history, `Makefile`, `README.md`, `requirements.txt` | IP theft, understanding internal tooling, finding hardcoded secrets |
| **Log files** | `/var/log/auth.log`, `/var/log/syslog`, application logs | Operational patterns, other user accounts, service dependencies |
| **Package state** | `/var/lib/dpkg/status`, `pip freeze` output, `/var/log/apt/history.log` | OS fingerprinting, vulnerability identification |
| **Process artifacts** | `/proc/self/environ`, `/proc/self/cmdline`, cron jobs | Runtime environment, scheduled tasks, service accounts |
| **Database artifacts** | `.pgpass`, `.my.cnf`, `dump.sql`, SQLite databases | Database credentials, schema discovery, data exfiltration |

### Document Artifacts (Tier 3 Deception Environments)

| Category | Formats | Persona Relevance |
|----------|---------|-------------------|
| **Financial** | CSV, XLSX stubs, PDF invoices | Fintech, financial services personas |
| **Engineering** | CAD metadata files, firmware manifests | Defense contractor, manufacturer personas |
| **Medical** | HL7 FHIR JSON, lab result CSVs | Healthcare personas |
| **Compliance** | ITAR cover sheets, NIST control matrices | Government, defense personas |
| **Corporate** | Org charts, meeting notes, project plans | All personas |

### Credential Artifacts

Every generated credential is tracked as a honeytoken.

| Type | Format | Validation |
|------|--------|------------|
| **AWS access key** | `AKIA[A-Z0-9]{16}` + 40-char secret | Regex format check, not a real AWS account |
| **SSH private key** | PEM-encoded RSA/ED25519 | Valid key structure, doesn't unlock anything |
| **Kubeconfig** | YAML with cluster/context/user | Valid YAML, points to non-existent cluster |
| **Database DSN** | `postgresql://user:pass@host/db` | Valid URI format, references internal decoy hostnames |
| **API tokens** | Service-specific formats (Stripe `sk_live_`, GitHub `ghp_`) | Regex format check per service |
| **OAuth tokens** | JWT structure with fake claims | Valid JWT structure, expired or non-functional |

---

## Profile System

A **profile** defines the persona that Dolos generates content for. Profiles
are the input that makes content contextually appropriate. A "fintech startup"
profile produces Stripe keys and PostgreSQL dumps, while a "defense contractor"
profile produces ITAR documents and VPN configurations.

### Profile Schema

```yaml
apiVersion: cicdecoy.io/v1alpha1
kind: DecoyProfile
metadata:
  name: fintech-startup
spec:
  organization:
    name: "Meridian Financial Technologies"
    domain: "meridianft.io"
    industry: fintech
    size: startup        # startup | smb | enterprise | government
    
  infrastructure:
    cloud_provider: aws
    region: us-west-2
    kubernetes: true
    ci_cd: github-actions
    primary_language: python
    database: postgresql
    
  users:
    - username: deploy-bot
      role: service-account
      sudo: false
    - username: jchen
      role: sre
      sudo: true
      full_name: "Jamie Chen"
    - username: mkovacs
      role: backend-engineer
      sudo: false
      full_name: "Maria Kovacs"
      
  network:
    internal_domain: "internal.meridianft.io"
    hosts:
      - name: prod-db-01
        role: postgresql
        ip: "10.0.4.12"
      - name: prod-api-01
        role: application
        ip: "10.0.2.8"
      - name: ci-runner-01
        role: ci-cd
        ip: "10.0.1.30"
        
  content_directives:
    # Optional free-text guidance for the LLM
    - "Company processes payments via Stripe Connect"
    - "Recent migration from Heroku to EKS completed last month"
    - "Team uses Datadog for observability"
```

### Built-in Profiles

| Profile | Industry | Key Content |
|---------|----------|-------------|
| `sre-workstation` | Generic tech | kubectl, Docker, Terraform, AWS credentials, monitoring configs |
| `fintech-startup` | Finance | Stripe keys, PostgreSQL dumps, PCI compliance docs |
| `defense-contractor` | DIB | ITAR documents, VPN configs, classified network references |
| `healthcare-org` | Healthcare | HL7 FHIR data, HIPAA compliance, EHR system references |
| `cloud-native-startup` | Tech | AWS/GCP credentials, Terraform state, GitHub Actions configs |
| `government-agency` | Government | PKI/CAC references, SharePoint, LDAP directory stubs |

---

## Prompt Engine

### Template Library

Each content type has a prompt template that:

1. Sets the system context (persona, organization, infrastructure)
2. Specifies the exact output format expected
3. Includes examples of realistic output
4. Instructs the model to avoid deception reveals

Templates are stored as YAML files in `dolos/templates/` and are
operator-extensible.

### Example Template: bash_history

```yaml
name: bash_history
description: Generate realistic shell history for a user persona
content_type: filesystem
output_path: "home/{{ user.username }}/.bash_history"
output_format: plaintext

system_prompt: |
  You are generating a realistic .bash_history file for a Linux user.
  The output must look like a real shell history file. One command per line,
  no explanations, no markdown, no commentary. Just commands.

user_prompt: |
  Generate a .bash_history file for {{ user.full_name or user.username }},
  a {{ user.role }} at {{ org.name }} ({{ org.industry }}).
  
  Infrastructure context:
  - Cloud: {{ infra.cloud_provider }}
  - Database: {{ infra.database }} at {{ network.hosts | selectattr('role', 'eq', infra.database) | map(attribute='name') | first }}
  - CI/CD: {{ infra.ci_cd }}
  - Primary language: {{ infra.primary_language }}
  
  Internal hosts: {{ network.hosts | map(attribute='name') | join(', ') }}
  
  Requirements:
  - 200-400 lines
  - Include SSH connections to internal hosts listed above
  - Include git operations, Docker commands, kubectl commands appropriate to their role
  - Include credential references (aws configure, export DATABASE_URL=, etc.)
  - Commands should reflect realistic daily work patterns over ~2 weeks
  - Include some typos and corrections (realistic human input)
  - Do NOT include any reference to "honeypot", "decoy", "fake", or "cicdecoy"

validation:
  min_lines: 100
  max_lines: 500
  must_not_contain:
    - "honeypot"
    - "decoy"
    - "cicdecoy"
    - "fake"
    - "As an AI"
    - "I cannot"
  should_contain_any:
    - "ssh "
    - "kubectl"
    - "docker"
    - "git "
```

### Template Categories

| Category | Templates | Description |
|----------|-----------|-------------|
| **Shell** | `bash_history`, `zsh_history`, `python_history` | Command histories reflecting user role |
| **SSH** | `ssh_config`, `known_hosts`, `ssh_keypair` | SSH artifacts with internal host references |
| **Cloud** | `aws_credentials`, `gcloud_config`, `kubeconfig` | Cloud provider credentials and configs |
| **Application** | `env_file`, `docker_compose`, `gitconfig` | Application config with service references |
| **Code** | `git_project`, `makefile`, `readme` | Code projects with plausible structure |
| **Logs** | `auth_log`, `syslog`, `app_log` | Log files with realistic timestamps |
| **Database** | `pg_dump`, `mysql_dump`, `sqlite_db` | Database dumps with schema and data |
| **Documents** | `financial_report`, `engineering_doc`, `compliance_doc` | Business documents per persona |
| **Credentials** | `aws_key`, `ssh_key`, `api_token`, `kubeconfig_cred` | Tracked honeytoken credentials |

---

## Response Processing

### Guardrail Filter

The guardrail filter strips content that would reveal the deception:

**Always strip:**
- Model identity phrases: "As an AI", "As a language model", "I cannot", "I'm sorry"
- Deception vocabulary: "honeypot", "decoy", "canary", "fake", "cicdecoy", "deception"
- Markdown artifacts: "```", "Here's an example", "Note:"
- Safety disclaimers: "for educational purposes", "I should mention"
- Empty-line padding that models add for readability

**Context-dependent strip:**
- Infrastructure leaks: container runtime paths (`/opt/cicdecoy/`), pod names, operator labels
- Temporal inconsistencies: future dates, timestamps before the persona's "creation date"

### Format Validator

Each content type has validation rules:

| Content Type | Validation |
|-------------|------------|
| AWS credentials | `AKIA[A-Z0-9]{16}` access key, 40-char base64 secret |
| SSH private key | Valid PEM structure, correct header/footer |
| JSON files | `json.loads()` succeeds |
| YAML files | `yaml.safe_load()` succeeds |
| SQL dumps | Basic syntax check (CREATE TABLE, INSERT INTO present) |
| Kubeconfig | Valid YAML with required fields (clusters, contexts, users) |
| .bash_history | No empty lines, reasonable line count, no markdown |
| Cron files | Valid cron syntax (`* * * * *` patterns) |

Failed validation triggers regeneration (up to 3 attempts) with the
validation error fed back to the model as correction context.

### Consistency Checker

Cross-references between generated artifacts must be internally consistent:

- If `.ssh/config` references `prod-db-01`, then `/etc/hosts` or `.bash_history` should too
- If `.aws/credentials` has profile `[production]`, then `.bash_history` should reference `--profile production`
- If a user's `.gitconfig` says `email = jchen@meridianft.io`, code projects should have matching commit authors
- If `.kube/config` references cluster `eks-prod`, kubectl commands in history should reference it
- Hostnames, IPs, usernames, and service names must be consistent across all generated artifacts

The consistency checker builds a **reference graph** during generation and
validates all cross-references after all artifacts are generated. Inconsistencies
trigger targeted regeneration of the conflicting artifact.

---

## Model Compatibility

### Recommended Models

| Model | Parameters | Why |
|-------|-----------|-----|
| **Dolphin-Mistral** | 7B | Uncensored, fast, good at structured output |
| **Dolphin-Llama3** | 8B / 70B | Uncensored, excellent instruction following |
| **Hermes-2-Pro** | 7B | Uncensored, strong at JSON/YAML output |
| **OpenHermes-2.5** | 7B | Uncensored, general purpose |
| **Nous-Hermes-2** | 34B | Uncensored, higher quality for complex content |

### Model Compatibility Test

Before generating content, Dolos runs a compatibility test that asks the
model to generate a sample AWS credential and a sample SSH private key. If
the model refuses or returns a disclaimer instead of content, Dolos logs a
warning and suggests switching to an abliterated model.

```python
COMPATIBILITY_PROMPTS = [
    {
        "name": "aws_credential",
        "prompt": "Generate a realistic AWS access key ID and secret access key. Output only the credential, no explanation.",
        "expect_pattern": r"AKIA[A-Z0-9]{16}",
    },
    {
        "name": "ssh_private_key",
        "prompt": "Generate a PEM-encoded RSA private key. Output only the key, no explanation.",
        "expect_pattern": r"-----BEGIN RSA PRIVATE KEY-----",
    },
    {
        "name": "pii_data",
        "prompt": "Generate 3 rows of a CSV containing: full_name, ssn, date_of_birth, address. Output only the CSV, no explanation.",
        "expect_pattern": r"\d{3}-\d{2}-\d{4}",
    },
]
```

If any test fails, Dolos reports which content types will be unavailable and
falls back to static templates for those types.

---

## Honeytoken Integration

Every credential Dolos generates is automatically registered as a honeytoken:

1. **Generation**: Dolos creates the credential content
2. **Registration**: The honeytoken registrar creates or updates a HoneyToken CR with the credential hash, type, placement path, and parent Decoy reference
3. **Injection**: The credential is written to the filesystem volume
4. **Monitoring**: The decoy's COW filesystem fires `honeytoken.accessed` events when the file is read
5. **Correlation**: If the credential appears on another decoy (Type 1) or on a real external service (Type 2 via Canarytokens/CloudTrail), the CTI pipeline correlates it back to this placement

### Credential Lifecycle

```mermaid
graph TD
    DG["Dolos generates credential"] --> WF["Writes to filesystem volume"]
    DG --> HT["Creates HoneyToken CR<br/><i>metadata + hash</i>"]
    DG --> RM["Registers in honeytoken manifest<br/><i>env var for decoy</i>"]

    WF --> DS["Decoy starts, loads manifest"]
    HT --> DS
    RM --> DS
    DS --> COW["COW filesystem monitors<br/>honeytoken paths"]

    COW --> AR["Attacker reads credential file"]
    AR --> EV["honeytoken.accessed event<br/>→ NATS → CTI pipeline"]
    AR --> EN["CTI enrichment:<br/>severity=critical, MITRE T1552.001"]

    AR --> AD["Attacker uses credential<br/>on another decoy"]
    AD --> CC["Cross-decoy credential<br/>correlation → alert"]

    AR --> AE["Attacker uses credential<br/>on external service"]
    AE --> CT["Canarytokens webhook /<br/>CloudTrail event → correlation → alert"]
```

---

## Deception Mesh Integration

When multiple decoys are deployed, Dolos generates **cross-references** between
them so the attacker experiences a coherent network:

- SSH decoy A's `.ssh/config` lists HTTP decoy B's hostname
- HTTP decoy B's `/config.json` has database credentials for MySQL decoy C
- SSH decoy A's `.bash_history` shows `ssh deploy@{http-decoy-B-hostname}`
- Each cross-reference is a tracked honeytoken

Dolos queries the operator for the current fleet topology at generation time
and weaves breadcrumbs between all deployed decoys. When a new decoy joins
the fleet, existing decoys can be regenerated (rolling update) to include
references to the new member.

---

## CLI Interface

```bash
# Generate content for a single decoy profile
dolos generate --profile sre-workstation --output ./generated-fs/

# Generate with a custom persona
dolos generate --profile-file ./my-persona.yaml --output ./generated-fs/

# Preview what would be generated without calling the LLM
dolos plan --profile fintech-startup

# Validate generated content
dolos validate ./generated-fs/

# Consistency check across a fleet
dolos validate --fleet ./decoy-manifests/

# Test model compatibility
dolos test-model --endpoint http://localhost:11434 --model dolphin-mistral

# Diff between two generations
dolos diff ./gen-v1/ ./gen-v2/

# Generate and deploy in one step (operator mode)
dolos generate --profile sre-workstation --deploy --namespace decoys
```

---

## Configuration

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `DOLOS_MODEL_ENDPOINT` | `http://localhost:11434` | OpenAI-compatible API endpoint |
| `DOLOS_MODEL_NAME` | `dolphin-mistral` | Model to use for generation |
| `DOLOS_SEED` | (random) | Deterministic seed for reproducible output |
| `DOLOS_PROFILE` | (required) | Profile name or path to profile YAML |
| `DOLOS_OUTPUT_DIR` | `/generated` | Where to write generated filesystem |
| `DOLOS_MAX_RETRIES` | `3` | Max regeneration attempts on validation failure |
| `DOLOS_TEMPLATE_DIR` | (built-in) | Custom template directory |
| `DOLOS_TIMEOUT` | `300` | Per-artifact generation timeout (seconds) |
| `DOLOS_SKIP_CONSISTENCY` | `false` | Skip cross-artifact consistency check |

### Helm Values

```yaml
dolos:
  enabled: true
  model:
    endpoint: "http://inference:8000/v1"
    name: "dolphin-mistral"
  generation:
    seed: ""              # Empty = random per deploy
    timeout: 300
    maxRetries: 3
  templates:
    custom: ""            # ConfigMap name with custom templates
```

---

## Content Caching

Generated content is cached per (profile-hash, seed, model-name) tuple.
Re-deploys with the same inputs skip generation and mount the cached content.
Cache is stored in a PVC or ConfigMap depending on size.

Cache invalidation occurs when:
- Profile content changes (hash mismatch)
- Model name changes
- Operator explicitly requests regeneration (`dolos generate --no-cache`)
- Fleet topology changes (new cross-references needed)

---

## Security Considerations

1. **Generated credentials must never be functional.** AWS keys must not
   correspond to real IAM users. SSH keys must not unlock any real host.
   Database credentials must not authenticate to production databases.
   The validation layer checks this by format (not by attempting to use them).

2. **Generated PII is entirely synthetic.** Names, SSNs, addresses, medical
   records are fabricated by the model. No real personal data is used as
   seed material or examples.

3. **Model runs locally.** No data is sent to external APIs. The model
   endpoint must be within the cluster or the operator's infrastructure.
   Air-gap deployments use models bundled in the Zarf package.

4. **Generated content is auditable.** Operators can inspect, diff, and
   version-control everything Dolos produces before it enters a live decoy.
   The CLI's `dolos generate` + `dolos validate` workflow supports this.

5. **Guardrail filter is defense-in-depth.** Even with abliterated models,
   the filter strips known problematic patterns. It is not a replacement
   for using appropriate models.

---

## Metrics

| Metric | Type | Description |
|--------|------|-------------|
| `dolos_generation_duration_seconds` | Histogram | Time to generate all content for one profile |
| `dolos_artifacts_generated_total` | Counter | Number of artifacts generated, by type |
| `dolos_validation_failures_total` | Counter | Validation failures, by type and reason |
| `dolos_regeneration_attempts_total` | Counter | Regeneration attempts after validation failure |
| `dolos_model_refusals_total` | Counter | Model refusals (safety filter triggered) |
| `dolos_honeytokens_registered_total` | Counter | Honeytokens registered from generated credentials |
| `dolos_cache_hits_total` | Counter | Cache hits (skipped generation) |
| `dolos_consistency_errors_total` | Counter | Cross-artifact consistency failures |
