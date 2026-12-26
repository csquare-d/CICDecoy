import sys
from pathlib import Path

_LIB_DIR = Path(__file__).resolve().parents[2] / "lib"
_CTI_DIR = Path(__file__).resolve().parents[2] / "cti"

for d in [str(_LIB_DIR), str(_CTI_DIR)]:
    if d not in sys.path:
        sys.path.insert(0, d)
