import importlib.machinery
import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
# Checkmk's GUI code (cmk.gui) lives outside site-packages; inside a site it is on the path
# already, when running the site's Python from outside we add it.
if (_gui_path := Path(sys.executable).resolve().parents[1] / "lib" / "python3").is_dir():
    sys.path.append(str(_gui_path))


@pytest.fixture(scope="session")
def agent() -> ModuleType:
    """The special agent executable, imported as a module."""
    path = ROOT / "cmk_addons" / "plugins" / "custom_snmp_monitor" / "libexec" / "agent_custom_snmp_monitor"
    loader = importlib.machinery.SourceFileLoader("agent_custom_snmp_monitor", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module
