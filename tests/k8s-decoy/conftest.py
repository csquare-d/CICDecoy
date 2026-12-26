import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

_K8S_DECOY_DIR = Path(__file__).resolve().parents[2] / "k8s-decoy"

_k8s_dir_str = str(_K8S_DECOY_DIR)
if _k8s_dir_str in sys.path:
    sys.path.remove(_k8s_dir_str)
sys.path.insert(0, _k8s_dir_str)


@pytest.fixture(autouse=True)
def _ensure_k8s_path():
    if _k8s_dir_str in sys.path:
        sys.path.remove(_k8s_dir_str)
    sys.path.insert(0, _k8s_dir_str)
    for mod_name in ["main", "auth", "emitter", "fake_cluster"]:
        if mod_name in sys.modules:
            mod = sys.modules[mod_name]
            if hasattr(mod, "__file__") and mod.__file__ and "k8s-decoy" not in str(mod.__file__):
                del sys.modules[mod_name]
    yield
    if _k8s_dir_str in sys.path:
        sys.path.remove(_k8s_dir_str)


@pytest.fixture
def mock_nats():
    nc = AsyncMock()
    nc.is_connected = True
    nc.publish = AsyncMock()
    nc.drain = AsyncMock()
    return nc


@pytest.fixture
def app(mock_nats):
    for mod_name in list(sys.modules):
        if mod_name in ("main", "auth", "emitter", "fake_cluster"):
            if mod_name in sys.modules:
                mod = sys.modules[mod_name]
                if hasattr(mod, "__file__") and mod.__file__ and "k8s-decoy" not in str(mod.__file__):
                    del sys.modules[mod_name]

    if _k8s_dir_str in sys.path:
        sys.path.remove(_k8s_dir_str)
    sys.path.insert(0, _k8s_dir_str)

    with patch("nats.connect", new_callable=AsyncMock) as mock_connect:
        mock_connect.return_value = mock_nats
        sys.modules.pop("main", None)
        import main as k8s_main

        k8s_main.app.state.emitter = MagicMock()
        k8s_main.app.state.emitter.emit = AsyncMock()
        k8s_main.app.state.emitter.close = AsyncMock()
        k8s_main.app.state.emitter._connected = True

        yield k8s_main.app


@pytest.fixture
def client(app):
    transport = ASGITransport(app=app)
    return AsyncClient(transport=transport, base_url="https://test")
