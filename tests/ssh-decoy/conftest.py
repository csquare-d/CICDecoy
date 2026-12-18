"""
Local conftest for ssh-decoy tests.

Ensures `import metrics` resolves to `ssh-decoy/metrics.py` (not dashboard/
or cti/ which also have a `metrics` module), and re-exports shared test
helpers from the root conftest.
"""

import sys
from pathlib import Path

_SSHDECOY_DIR = Path(__file__).resolve().parents[2] / "ssh-decoy"

for existing in [p for p in sys.path if p == str(_SSHDECOY_DIR)]:
    sys.path.remove(existing)
sys.path.insert(0, str(_SSHDECOY_DIR))

if "metrics" in sys.modules:
    mod = sys.modules["metrics"]
    if not hasattr(mod, "SESSIONS_TOTAL"):
        del sys.modules["metrics"]

# Drop a cached `server` module if another service (e.g. inference/) already
# imported its own version during collection.
if "server" in sys.modules:
    mod = sys.modules["server"]
    if not hasattr(mod, "DecoySFTPServer"):
        del sys.modules["server"]


_ROOT_CONFTEST = Path(__file__).resolve().parents[1] / "conftest.py"
import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location("_cicdecoy_root_conftest", _ROOT_CONFTEST)
_root = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_root)

MockAsyncpgPool = _root.MockAsyncpgPool
MockAsyncpgConn = _root.MockAsyncpgConn
_AcquireContext = _root._AcquireContext
make_nats_event = _root.make_nats_event
make_session_row = _root.make_session_row
