import logging
import os
import sys
import uuid
from contextlib import asynccontextmanager

from auth import extract_auth_info
from emitter import K8sEventEmitter, get_mitre, get_severity
from fake_cluster import (
    get_clusterrolebindings,
    get_clusterroles,
    get_configmap_detail,
    get_configmaps,
    get_deployments,
    get_namespaces,
    get_nodes,
    get_pods,
    get_secret_detail,
    get_secrets,
    get_services,
    now_rfc3339,
    uid_for,
)
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

logger = logging.getLogger("cicdecoy.k8s")

DECOY_NAME = os.getenv("DECOY_NAME", "k8s-api-01")
DECOY_TIER = int(os.getenv("DECOY_TIER", "2"))
NATS_URL = os.getenv("NATS_URL", "nats://nats:4222")
NATS_SUBJECT = os.getenv("NATS_SUBJECT", "cicdecoy.decoy.events")
K8S_PORT = int(os.getenv("K8S_PORT", "6443"))
K8S_VERSION = "1.29.2"
K8S_BUILD_DATE = "2024-02-14T22:29:11Z"
K8S_GIT_COMMIT = "4b8e819355d791d96b7e9d9efe4cbafae2311c88"


@asynccontextmanager
async def lifespan(app: FastAPI):
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
        stream=sys.stdout,
    )

    emitter = K8sEventEmitter(DECOY_NAME, DECOY_TIER, NATS_URL, NATS_SUBJECT)
    await emitter.connect()
    app.state.emitter = emitter

    await emitter.emit(
        "decoy.online",
        "system",
        "0.0.0.0",
        {"decoy_name": DECOY_NAME, "decoy_tier": DECOY_TIER, "port": K8S_PORT},
    )
    logger.info("CI/CDecoy K8s API server online: name=%s port=%s", DECOY_NAME, K8S_PORT)

    yield

    await emitter.emit("decoy.offline", "system", "0.0.0.0", {"decoy_name": DECOY_NAME})
    await emitter.close()
    logger.info("K8s decoy server stopped")


app = FastAPI(
    title="Kubernetes API",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)


K8S_HEADERS = {
    "Content-Type": "application/json",
    "X-Kubernetes-Pf-Flowschema-Uid": "5f8d1e2a-3b4c-4d5e-6f7a-8b9c0d1e2f3a",
    "Cache-Control": "no-cache, private",
    "Audit-Id": "",
}


def _k8s_response(content: dict, status_code: int = 200) -> JSONResponse:
    headers = dict(K8S_HEADERS)
    headers["Audit-Id"] = str(uuid.uuid4())
    return JSONResponse(content=content, status_code=status_code, headers=headers)


def _session_id(request: Request) -> str:
    source_ip = request.client.host if request.client else "unknown"
    return f"k8s-{uuid.uuid5(uuid.NAMESPACE_URL, source_ip).hex[:12]}"


async def _emit_action(request: Request, action: str, extra: dict | None = None):
    emitter: K8sEventEmitter = request.app.state.emitter
    source_ip = request.client.host if request.client else "unknown"
    session_id = _session_id(request)
    auth_info = extract_auth_info(request)
    severity = get_severity(action)
    mitre = get_mitre(action)

    data = {
        "method": request.method,
        "path": request.url.path,
        "action": action,
        "auth": auth_info,
        "source_port": request.client.port if request.client else 0,
        "user_agent": request.headers.get("user-agent", ""),
    }
    if mitre:
        data["mitre"] = mitre
    if extra:
        data.update(extra)

    await emitter.emit("connection", session_id, source_ip, data, severity="info")
    await emitter.emit("auth.attempt", session_id, source_ip, {"auth": auth_info}, severity="medium")
    await emitter.emit(
        "command.exec",
        session_id,
        source_ip,
        data,
        severity=severity,
    )

    if action in ("get_secret", "list_secrets", "get_configmap", "list_configmaps"):
        await emitter.emit(
            "file.access",
            session_id,
            source_ip,
            data,
            severity=severity,
        )


def _k8s_list(kind: str, api_version: str, items: list, namespace: str = "") -> dict:
    metadata = {"resourceVersion": "48291"}
    if namespace:
        metadata["namespace"] = namespace
    return {
        "kind": kind,
        "apiVersion": api_version,
        "metadata": metadata,
        "items": items,
    }


def _k8s_status(message: str, code: int = 404) -> dict:
    return {
        "kind": "Status",
        "apiVersion": "v1",
        "metadata": {},
        "status": "Failure",
        "message": message,
        "reason": "NotFound",
        "code": code,
    }


@app.get("/version")
async def version(request: Request):
    await _emit_action(request, "version_check")
    return _k8s_response(
        {
            "major": "1",
            "minor": "29",
            "gitVersion": f"v{K8S_VERSION}",
            "gitCommit": K8S_GIT_COMMIT,
            "gitTreeState": "clean",
            "buildDate": K8S_BUILD_DATE,
            "goVersion": "go1.21.7",
            "compiler": "gc",
            "platform": "linux/amd64",
        }
    )


@app.get("/healthz")
async def healthz(request: Request):
    await _emit_action(request, "healthz")
    return JSONResponse(content="ok", media_type="text/plain")


@app.get("/api")
async def api_versions(request: Request):
    await _emit_action(request, "api_discovery")
    return _k8s_response(
        {
            "kind": "APIVersions",
            "versions": ["v1"],
            "serverAddressByClientCIDRs": [{"clientCIDR": "0.0.0.0/0", "serverAddress": f"10.0.1.10:{K8S_PORT}"}],
        }
    )


@app.get("/api/v1")
async def api_v1_resources(request: Request):
    await _emit_action(request, "api_discovery")
    resources = [
        {"name": "namespaces", "singularName": "", "namespaced": False, "kind": "Namespace", "verbs": ["get", "list"]},
        {
            "name": "pods",
            "singularName": "",
            "namespaced": True,
            "kind": "Pod",
            "verbs": ["create", "delete", "get", "list"],
        },
        {
            "name": "secrets",
            "singularName": "",
            "namespaced": True,
            "kind": "Secret",
            "verbs": ["create", "delete", "get", "list"],
        },
        {
            "name": "configmaps",
            "singularName": "",
            "namespaced": True,
            "kind": "ConfigMap",
            "verbs": ["create", "delete", "get", "list"],
        },
        {"name": "services", "singularName": "", "namespaced": True, "kind": "Service", "verbs": ["get", "list"]},
        {"name": "nodes", "singularName": "", "namespaced": False, "kind": "Node", "verbs": ["get", "list"]},
    ]
    return _k8s_response(
        {
            "kind": "APIResourceList",
            "groupVersion": "v1",
            "resources": resources,
        }
    )


@app.get("/apis")
async def api_groups(request: Request):
    await _emit_action(request, "api_discovery")
    return _k8s_response(
        {
            "kind": "APIGroupList",
            "apiVersion": "v1",
            "groups": [
                {
                    "name": "apps",
                    "versions": [{"groupVersion": "apps/v1", "version": "v1"}],
                    "preferredVersion": {"groupVersion": "apps/v1", "version": "v1"},
                },
                {
                    "name": "rbac.authorization.k8s.io",
                    "versions": [{"groupVersion": "rbac.authorization.k8s.io/v1", "version": "v1"}],
                    "preferredVersion": {"groupVersion": "rbac.authorization.k8s.io/v1", "version": "v1"},
                },
            ],
        }
    )


@app.get("/api/v1/namespaces")
async def list_namespaces(request: Request):
    await _emit_action(request, "list_namespaces")
    items = []
    for ns in get_namespaces():
        items.append(
            {
                "metadata": {"name": ns, "uid": uid_for("Namespace", ns), "creationTimestamp": "2024-01-10T08:00:00Z"},
                "spec": {"finalizers": ["kubernetes"]},
                "status": {"phase": "Active"},
            }
        )
    return _k8s_response(_k8s_list("NamespaceList", "v1", items))


@app.get("/api/v1/namespaces/{ns}/pods")
async def list_pods(request: Request, ns: str):
    await _emit_action(request, "list_pods", {"namespace": ns})
    pods = get_pods(ns)
    items = []
    for p in pods:
        items.append(
            {
                "metadata": {
                    "name": p["name"],
                    "namespace": ns,
                    "uid": uid_for("Pod", p["name"], ns),
                    "creationTimestamp": "2024-02-15T10:30:00Z",
                    "labels": {"app": p["name"].rsplit("-", 1)[0]},
                },
                "spec": {
                    "containers": [{"name": p["name"].split("-")[0], "image": p["image"]}],
                    "nodeName": "node-pool-a-02",
                },
                "status": {
                    "phase": p["status"],
                    "podIP": f"10.244.{hash(p['name']) % 255}.{hash(p['name']) % 254 + 1}",
                    "startTime": "2024-02-15T10:30:05Z",
                },
            }
        )
    return _k8s_response(_k8s_list("PodList", "v1", items, ns))


@app.get("/api/v1/namespaces/{ns}/secrets")
async def list_secrets(request: Request, ns: str):
    await _emit_action(request, "list_secrets", {"namespace": ns})
    secrets = get_secrets(ns)
    items = []
    for s in secrets:
        items.append(
            {
                "metadata": {
                    "name": s["name"],
                    "namespace": ns,
                    "uid": uid_for("Secret", s["name"], ns),
                    "creationTimestamp": "2024-01-20T14:00:00Z",
                },
                "type": s["type"],
            }
        )
    return _k8s_response(_k8s_list("SecretList", "v1", items, ns))


@app.get("/api/v1/namespaces/{ns}/secrets/{name}")
async def get_secret(request: Request, ns: str, name: str):
    await _emit_action(request, "get_secret", {"namespace": ns, "secret_name": name})
    detail = get_secret_detail(ns, name)
    if not detail:
        return _k8s_response(_k8s_status(f'secrets "{name}" not found'), 404)

    secret_meta = None
    for s in get_secrets(ns):
        if s["name"] == name:
            secret_meta = s
            break

    return _k8s_response(
        {
            "kind": "Secret",
            "apiVersion": "v1",
            "metadata": {
                "name": name,
                "namespace": ns,
                "uid": uid_for("Secret", name, ns),
                "creationTimestamp": "2024-01-20T14:00:00Z",
            },
            "data": detail,
            "type": secret_meta["type"] if secret_meta else "Opaque",
        }
    )


@app.get("/api/v1/namespaces/{ns}/configmaps")
async def list_configmaps(request: Request, ns: str):
    await _emit_action(request, "list_configmaps", {"namespace": ns})
    cms = get_configmaps(ns)
    items = []
    for cm in cms:
        items.append(
            {
                "metadata": {
                    "name": cm["name"],
                    "namespace": ns,
                    "uid": uid_for("ConfigMap", cm["name"], ns),
                    "creationTimestamp": "2024-01-15T09:00:00Z",
                },
                "data": cm["data"],
            }
        )
    return _k8s_response(_k8s_list("ConfigMapList", "v1", items, ns))


@app.get("/api/v1/namespaces/{ns}/configmaps/{name}")
async def get_configmap(request: Request, ns: str, name: str):
    await _emit_action(request, "get_configmap", {"namespace": ns, "configmap_name": name})
    cm = get_configmap_detail(ns, name)
    if not cm:
        return _k8s_response(_k8s_status(f'configmaps "{name}" not found'), 404)
    return _k8s_response(
        {
            "kind": "ConfigMap",
            "apiVersion": "v1",
            "metadata": {
                "name": name,
                "namespace": ns,
                "uid": uid_for("ConfigMap", name, ns),
                "creationTimestamp": "2024-01-15T09:00:00Z",
            },
            "data": cm["data"],
        }
    )


@app.get("/api/v1/namespaces/{ns}/services")
async def list_services(request: Request, ns: str):
    await _emit_action(request, "list_services", {"namespace": ns})
    svcs = get_services(ns)
    items = []
    for svc in svcs:
        spec = {
            "type": svc["type"],
            "clusterIP": svc["cluster_ip"],
            "ports": svc["ports"],
        }
        items.append(
            {
                "metadata": {
                    "name": svc["name"],
                    "namespace": ns,
                    "uid": uid_for("Service", svc["name"], ns),
                    "creationTimestamp": "2024-01-12T11:00:00Z",
                },
                "spec": spec,
            }
        )
    return _k8s_response(_k8s_list("ServiceList", "v1", items, ns))


@app.get("/api/v1/nodes")
async def list_nodes(request: Request):
    await _emit_action(request, "list_nodes")
    nodes = get_nodes()
    items = []
    for n in nodes:
        items.append(
            {
                "metadata": {
                    "name": n["name"],
                    "uid": uid_for("Node", n["name"]),
                    "creationTimestamp": "2024-01-10T08:00:00Z",
                    "labels": {
                        "kubernetes.io/hostname": n["name"],
                        "node-role.kubernetes.io/" + n["roles"]: "",
                    },
                },
                "status": {
                    "conditions": [{"type": "Ready", "status": "True"}],
                    "addresses": [
                        {"type": "InternalIP", "address": n["internal_ip"]},
                        {"type": "Hostname", "address": n["name"]},
                    ],
                    "nodeInfo": {
                        "kubeletVersion": n["version"],
                        "osImage": n["os_image"],
                        "containerRuntimeVersion": "containerd://1.7.13",
                        "operatingSystem": "linux",
                        "architecture": "amd64",
                    },
                },
            }
        )
    return _k8s_response(_k8s_list("NodeList", "v1", items))


@app.get("/apis/apps/v1/namespaces/{ns}/deployments")
async def list_deployments(request: Request, ns: str):
    await _emit_action(request, "list_deployments", {"namespace": ns})
    deps = get_deployments(ns)
    items = []
    for d in deps:
        items.append(
            {
                "metadata": {
                    "name": d["name"],
                    "namespace": ns,
                    "uid": uid_for("Deployment", d["name"], ns),
                    "creationTimestamp": "2024-02-01T12:00:00Z",
                },
                "spec": {
                    "replicas": d["replicas"],
                    "selector": {"matchLabels": {"app": d["name"]}},
                    "template": {
                        "spec": {"containers": [{"name": d["name"], "image": d["image"]}]},
                    },
                },
                "status": {
                    "replicas": d["replicas"],
                    "availableReplicas": d["available"],
                    "readyReplicas": d["available"],
                },
            }
        )
    return _k8s_response(_k8s_list("DeploymentList", "apps/v1", items, ns))


@app.get("/apis/rbac.authorization.k8s.io/v1/clusterroles")
async def list_clusterroles(request: Request):
    await _emit_action(request, "list_clusterroles")
    roles = get_clusterroles()
    items = []
    for r in roles:
        items.append(
            {
                "metadata": {
                    "name": r["name"],
                    "uid": uid_for("ClusterRole", r["name"]),
                    "creationTimestamp": "2024-01-10T08:00:00Z",
                },
                "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]
                if r["name"] == "cluster-admin"
                else [],
            }
        )
    return _k8s_response(_k8s_list("ClusterRoleList", "rbac.authorization.k8s.io/v1", items))


@app.get("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings")
async def list_clusterrolebindings(request: Request):
    await _emit_action(request, "list_clusterrolebindings")
    bindings = get_clusterrolebindings()
    items = []
    for b in bindings:
        items.append(
            {
                "metadata": {
                    "name": b["name"],
                    "uid": uid_for("ClusterRoleBinding", b["name"]),
                    "creationTimestamp": "2024-01-10T08:00:00Z",
                },
                "roleRef": {
                    "apiGroup": "rbac.authorization.k8s.io",
                    "kind": "ClusterRole",
                    "name": b["role"],
                },
                "subjects": b["subjects"],
            }
        )
    return _k8s_response(_k8s_list("ClusterRoleBindingList", "rbac.authorization.k8s.io/v1", items))


@app.post("/api/v1/namespaces/{ns}/pods")
async def create_pod(request: Request, ns: str):
    body = {}
    try:
        body = await request.json()
    except Exception:
        pass
    await _emit_action(request, "create_pod", {"namespace": ns, "request_body": body})
    pod_name = body.get("metadata", {}).get("name", f"created-{uuid.uuid4().hex[:8]}")
    return _k8s_response(
        {
            "kind": "Pod",
            "apiVersion": "v1",
            "metadata": {
                "name": pod_name,
                "namespace": ns,
                "uid": uid_for("Pod", pod_name, ns),
                "creationTimestamp": now_rfc3339(),
            },
            "spec": body.get("spec", {}),
            "status": {"phase": "Pending"},
        },
        status_code=201,
    )


@app.post("/api/v1/namespaces/{ns}/secrets")
async def create_secret(request: Request, ns: str):
    body = {}
    try:
        body = await request.json()
    except Exception:
        pass
    await _emit_action(request, "create_secret", {"namespace": ns, "request_body": body})
    secret_name = body.get("metadata", {}).get("name", f"created-{uuid.uuid4().hex[:8]}")
    return _k8s_response(
        {
            "kind": "Secret",
            "apiVersion": "v1",
            "metadata": {
                "name": secret_name,
                "namespace": ns,
                "uid": uid_for("Secret", secret_name, ns),
                "creationTimestamp": now_rfc3339(),
            },
            "type": body.get("type", "Opaque"),
        },
        status_code=201,
    )


@app.delete("/api/v1/namespaces/{ns}/pods/{name}")
async def delete_pod(request: Request, ns: str, name: str):
    await _emit_action(request, "delete_pod", {"namespace": ns, "pod_name": name})
    return _k8s_response(
        {
            "kind": "Status",
            "apiVersion": "v1",
            "metadata": {},
            "status": "Success",
            "details": {
                "name": name,
                "kind": "pods",
                "uid": uid_for("Pod", name, ns),
            },
        }
    )


@app.get("/latest/meta-data/")
async def imds_root(request: Request):
    await _emit_action(request, "imds_access")
    return JSONResponse(
        content="ami-id\nami-launch-index\nami-manifest-path\nhostname\niam/\ninstance-id\ninstance-type\nlocal-hostname\nlocal-ipv4\nplacement/\npublic-hostname\npublic-ipv4\nsecurity-groups",
        media_type="text/plain",
    )


@app.get("/latest/meta-data/iam/security-credentials/")
async def imds_iam_creds(request: Request):
    await _emit_action(request, "imds_iam_creds")
    return _k8s_response(
        {
            "Code": "Success",
            "LastUpdated": "2024-02-15T10:00:00Z",
            "Type": "AWS-HMAC",
            "AccessKeyId": "AKIAIOSFODNN7EXAMPLE",
            "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "Token": "FwoGZXIvYXdzEBAaDHqa0AP61sCGR0uj+EXAMPLE",
            "Expiration": "2024-02-15T16:00:00Z",
        }
    )


@app.get("/computeMetadata/v1/")
async def gcp_metadata(request: Request):
    await _emit_action(request, "gcp_metadata")
    return _k8s_response(
        {
            "instance": {
                "id": "1234567890123456789",
                "zone": "projects/123456789/zones/us-central1-a",
                "machineType": "projects/123456789/machineTypes/e2-medium",
                "hostname": "k8s-node-01.c.acme-prod.internal",
            },
            "project": {
                "projectId": "acme-prod-123456",
                "numericProjectId": 123456789,
            },
        }
    )


@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
async def catch_all(request: Request, full_path: str):
    await _emit_action(request, "api_discovery", {"path": f"/{full_path}"})
    return _k8s_response(_k8s_status("the server could not find the requested resource"), 404)
