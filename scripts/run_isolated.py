"""Run a project module under `python -I` (isolated mode) for untrusted input.

-I ignores PYTHON* variables and user site-packages and does not put the
current or script folder on sys.path. This launcher adds only the project
root, so a file planted next to downloaded data can never shadow a module.

    python -I scripts/run_isolated.py src.data.build_korving_table [args...]
"""
import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("usage: python -I scripts/run_isolated.py <module> [args...]")
    module = sys.argv[1]
    sys.argv = [module] + sys.argv[2:]
    runpy.run_module(module, run_name="__main__", alter_sys=True)
