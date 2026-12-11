"""Build a compiled client release: no readable Python for the license logic.

    python scripts/build_release.py               -> dist/client-release/

Steps:
  1. copy client/ and common/ (never office/ or office_data/) into the release folder;
  2. compile every module except package __init__ files to native extensions with Cython;
  3. delete the .py sources and build leftovers;
  4. sign a manifest of the compiled files with the office key;
  5. add small launchers: run_client.py (CLI) and the service at client.service:app.

Needs: pip install cython, and a C compiler (gcc on Linux; "Build Tools for Visual Studio" on
Windows). Build on the same OS and Python version as the customer machine.
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

LAUNCHER = '''"""Client launcher. All license logic is in compiled modules under client/ and common/."""
import sys

from client.cli import main

if __name__ == "__main__":
    sys.exit(main())
'''

SETUP = '''from Cython.Build import cythonize
from setuptools import setup

modules = {modules!r}
setup(ext_modules=cythonize(modules, language_level=3, quiet=True,
                            compiler_directives={{"binding": True}}),
      script_args=["build_ext", "--inplace"])
'''


def main() -> int:
    from office.build_client import sign_manifest
    from office.keystore import DEFAULT_HOME, get_passphrase, load_office

    out = ROOT / "dist" / "client-release"
    if not (ROOT / "client" / "trusted_keys.py").exists():
        raise SystemExit("Run `python -m office.cli init` and `build-client` first.")
    office = load_office(DEFAULT_HOME, get_passphrase())

    if out.exists():
        shutil.rmtree(out)
    for pkg in ("client", "common"):
        shutil.copytree(ROOT / pkg, out / pkg, ignore=shutil.ignore_patterns(
            "__pycache__", "manifest.*", "*.so", "*.pyd", "*.c"))
    modules = sorted(p.relative_to(out).as_posix() for pkg in ("client", "common")
                     for p in (out / pkg).glob("*.py") if p.name != "__init__.py")
    (out / "_setup_build.py").write_text(SETUP.format(modules=modules))
    print(f"Compiling {len(modules)} modules with Cython (this takes a minute)...")
    r = subprocess.run([sys.executable, "_setup_build.py"], cwd=out, capture_output=True, text=True)
    if r.returncode != 0:
        print(r.stdout[-3000:], r.stderr[-3000:], sep="\n")
        raise SystemExit("Compilation failed (is a C compiler installed?)")

    for m in modules:
        (out / m).unlink()                                   # remove readable source
        c_file = (out / m).with_suffix(".c")
        if c_file.exists():
            c_file.unlink()
    shutil.rmtree(out / "build", ignore_errors=True)
    (out / "_setup_build.py").unlink()
    (out / "run_client.py").write_text(LAUNCHER)
    shutil.copy(ROOT / "requirements.txt", out / "requirements.txt")

    sign_manifest(office, root=out)
    compiled = sorted(p.name for pkg in ("client", "common") for p in (out / pkg).iterdir()
                      if p.suffix in (".so", ".pyd"))
    print(f"Release ready in {out}")
    print(f"  {len(compiled)} compiled modules, readable .py left: "
          f"{sorted(p.name for p in (out / 'client').glob('*.py'))} + common/__init__.py")
    r = subprocess.run([sys.executable, "run_client.py", "verify-code"], cwd=out,
                       capture_output=True, text=True, env=dict(os.environ))
    print("  " + (r.stdout + r.stderr).strip())
    return r.returncode


if __name__ == "__main__":
    sys.exit(main())
