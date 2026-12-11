import importlib.util
from pathlib import Path
import sys

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

_SPEC = importlib.util.spec_from_file_location("employee_portal_server", ROOT_DIR / "app.py")
assert _SPEC and _SPEC.loader
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules["employee_portal_server"] = _MOD
_SPEC.loader.exec_module(_MOD)
app = _MOD.app  # noqa: E402
