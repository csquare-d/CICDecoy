# Multi-Node Cluster Deployment

## Prerequisites

- Kubernetes 1.27+
- Helm 3.12+
- `kubectl` with cluster-admin access
- 2+ nodes: 1 control-plane, 1+ decoy workers

## Architecture

The control-plane node runs the operator, dashboard, NATS, TimescaleDB, CTI pipeline, and inference service. Decoy pods run on dedicated worker nodes tainted to repel production workloads.

## Step 1: Label and Taint Decoy Nodes

Replace `node1` and `node2` with your actual node names:

```bash
kubectl label nodes node1 node2 cicdecoy.io/role=decoy
kubectl taint nodes node1 node2 cicdecoy.io/decoy=true:NoSchedule
kubectl get nodes -l cicdecoy.io/role=decoy
```

## Step 2: Install CICDecoy

Save as `multi-node-values.yaml`:

```yaml
global:
  imageRegistry: ghcr.io/csquare-d

operator:
  replicas: 1

nats:
  enabled: true
  auth:
    enabled: true

timescaledb:
  enabled: true
  persistence:
    size: 10Gi

dashboard:
  enabled: true
  service:
    type: NodePort
    port: 8080
    nodePort: 30080

ctiPipeline:
  enabled: true

inference:
  enabled: true

decoyNamespaces:
  - decoys-production
  - decoys-staging

networkPolicy:
  enabled: true
```

Install:

```bash
helm repo add cicdecoy https://cicdecoy.systems/charts
helm repo update
helm install cicdecoy cicdecoy/cicdecoy \
  --namespace cicdecoy-system --create-namespace \
  -f multi-node-values.yaml
```

Wait for readiness:

```bash
kubectl -n cicdecoy-system rollout status deployment/cicdecoy-operator
kubectl -n cicdecoy-system rollout status deployment/cicdecoy-dashboard
```

## Step 3: Deploy Decoys with Node Placement

Save as `ssh-decoy.yaml`:

```yaml
apiVersion: cicdecoy.io/v1alpha1
kind: Decoy
metadata:
  name: prod-ssh-01
  namespace: decoys-production
  labels:
    cicdecoy.io/zone: dmz
spec:
  service:
    type: ssh
    port: 2222
    banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
  fidelity:
    tier: 2
  identity:
    hostname: web-prod-04
    os:
      family: linux
      distro: ubuntu-22.04
  authentication:
    mode: selective
    allowCredentials:
      - username: deploy
        password: "d3pl0y_2024!"
      - username: admin
        password: "admin123"
    captureAll: true
  telemetry:
    sessionCapture:
      fullTranscript: true
      keystrokeTimings: true
    exporter:
      type: nats
      subject: cicdecoy.decoy.events.ssh
  network:
    expose: nodeport
    nodePort: 30022
    allowEgressCIDRs:
      - 10.0.0.0/8
  filesystem:
    honeytokens:
      - path: /home/deploy/.aws/credentials
        content: |
          [default]
          aws_access_key_id = AKIAIOSFODNN7EXAMPLE
          aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
```

The operator does not inject `nodeSelector` or `tolerations` into generated Deployments. Apply the CR, then patch:

```bash
kubectl apply -f ssh-decoy.yaml

# Wait for the operator to create the Deployment
kubectl -n decoys-production wait --for=condition=Available \
  deployment/decoy-prod-ssh-01 --timeout=60s || true

# Patch node placement
kubectl -n decoys-production patch deployment decoy-prod-ssh-01 \
  --type=strategic -p '{
  "spec": {"template": {"spec": {
    "nodeSelector": {"cicdecoy.io/role": "decoy"},
    "tolerations": [{"key": "cicdecoy.io/decoy", "operator": "Equal",
                      "value": "true", "effect": "NoSchedule"}]
  }}}
}'
```

## Step 4: Verify

```bash
# Check Decoy CR status
kubectl -n decoys-production get decoys

# Confirm pod landed on a decoy node
kubectl -n decoys-production get pods -o wide -l cicdecoy.io/decoy=prod-ssh-01

# Check operator logs
kubectl -n cicdecoy-system logs -l app.kubernetes.io/name=cicdecoy-operator --tail=50

# Test the decoy
NODE_IP=$(kubectl get nodes -l cicdecoy.io/role=decoy \
  -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}')
ssh -p 30022 deploy@${NODE_IP}

# Confirm interaction recorded
kubectl -n decoys-production get decoy prod-ssh-01 -o jsonpath='{.status.interactionCount}'
```

Expected `get decoys` output:

```
NAME           TIER   SERVICE   ZONE   STATUS   INTERACTIONS   AGE
prod-ssh-01    2      ssh       dmz    Active   0              30s
```

## Network Topologies

### DMZ Honeypot

Expose decoys via `LoadBalancer` on a DMZ subnet:

```yaml
apiVersion: cicdecoy.io/v1alpha1
kind: Decoy
metadata:
  name: dmz-http-01
  namespace: decoys-production
  labels:
    cicdecoy.io/zone: dmz
spec:
  service:
    type: http
    port: 8080
  fidelity:
    tier: 2
  identity:
    hostname: portal-ext
    companyName: "Globex Corp"
  http:
    loginPortals: "corporate,aws"
    serverHeader: "nginx/1.24.0"
  network:
    expose: loadbalancer
  telemetry:
    exporter:
      type: nats
      subject: cicdecoy.decoy.events.http
```

Assign a static IP with cloud provider annotations (e.g., `service.beta.kubernetes.io/aws-load-balancer-eip-allocations`).

### Internal Lateral Movement Trap

Use `ClusterIP` for decoys that catch post-breach lateral movement:

```yaml
apiVersion: cicdecoy.io/v1alpha1
kind: Decoy
metadata:
  name: internal-db-01
  namespace: decoys-production
  labels:
    cicdecoy.io/zone: internal
spec:
  service:
    type: postgres
    port: 5432
    banner: "PostgreSQL 15.4"
  fidelity:
    tier: 1
  identity:
    hostname: orders-db-replica
  authentication:
    mode: open
    captureAll: true
  network:
    expose: clusterip
  telemetry:
    exporter:
      type: nats
      subject: cicdecoy.decoy.events.postgres
```

Attackers doing DNS enumeration find `decoy-internal-db-01.decoys-production.svc.cluster.local`.

### Multi-VLAN with Multus CNI

Requires [Multus CNI](https://github.com/k8snetworkplumbingwg/multus-cni). Create a `NetworkAttachmentDefinition`:

```yaml
apiVersion: k8s.cni.cncf.io/v1
kind: NetworkAttachmentDefinition
metadata:
  name: decoy-vlan100
  namespace: decoys-production
spec:
  config: |
    {
      "cniVersion": "0.3.1",
      "type": "macvlan",
      "master": "eth0.100",
      "mode": "bridge",
      "ipam": {
        "type": "host-local",
        "subnet": "10.100.0.0/24",
        "rangeStart": "10.100.0.200",
        "rangeEnd": "10.100.0.250",
        "gateway": "10.100.0.1"
      }
    }
```

Patch the Deployment to attach the second interface:

```bash
kubectl -n decoys-production patch deployment decoy-prod-ssh-01 \
  --type=strategic -p '{
  "spec": {"template": {"metadata": {"annotations": {
    "k8s.v1.cni.cncf.io/networks": "decoy-vlan100"
  }}}}
}'
```

The pod gets an interface on VLAN 100 (10.100.0.200-250) alongside its cluster network.

## Troubleshooting

| Symptom | Diagnosis | Fix |
|---------|-----------|-----|
| Decoy stuck in `Deploying` | `kubectl -n decoys-production describe pod -l cicdecoy.io/decoy=<name>` | Fix image pull errors, check `imagePullSecrets`, or free resource quota |
| Pod not on decoy node | `kubectl get nodes -o custom-columns=NAME:.metadata.name,TAINTS:.spec.taints` | Ensure toleration key/value/effect matches the taint exactly |
| NATS connection refused | `kubectl -n cicdecoy-system logs -l app.kubernetes.io/name=nats --tail=20` | Verify NATS service exists and auth token matches |
| NetworkPolicy blocks traffic | `kubectl -n decoys-production get networkpolicy -o yaml` | Add missing egress CIDRs to `networkPolicy.allowedEgressCIDRs` |
| Resource quota exceeded | `kubectl -n decoys-production describe resourcequota` | Increase `resourceQuota` limits in `values.yaml` (default: 4 CPU, 8Gi, 50 pods) |
