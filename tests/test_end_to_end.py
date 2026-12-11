"""Runs the real command lines in a copy of the project, as a user would."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

from client.fileprotect import make_writable

ROOT = Path(__file__).resolve().parent.parent


def copy_project(dst: Path) -> Path:
    proj = dst / "project"
    shutil.copytree(ROOT, proj, ignore=shutil.ignore_patterns(
        "office_data", "__pycache__", ".pytest_cache", ".git", "*.enc", "manifest.*",
        "trusted_keys.py", "*.lic", "activation_request.json", ".venv", "venv", "dist", "outputs",
        "*.so", "*.pyd"))
    return proj


def run(proj: Path, env: dict, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", *args], cwd=proj, env=env,
                          capture_output=True, text=True)


def test_full_flow_and_code_tampering(tmp_path):
    proj = copy_project(tmp_path)
    env = dict(os.environ, INNEFU_OFFICE_PASSPHRASE="demo-passphrase",
               INNEFU_OFFICE_HOME=str(tmp_path / "office"),
               INNEFU_LICENSE_HOME=str(tmp_path / "client_home"),
               INNEFU_LICENSE_BACKUP=str(tmp_path / "client_backup"))
    try:
        assert run(proj, env, "office.cli", "init").returncode == 0
        assert run(proj, env, "office.cli", "build-client").returncode == 0
        assert run(proj, env, "client.cli", "verify-code").returncode == 0
        assert run(proj, env, "client.cli", "request").returncode == 0
        r = run(proj, env, "office.cli", "issue", "--request", "activation_request.json",
                "--customer", "Demo Corp", "--features", "ocr", "export")
        assert r.returncode == 0, r.stderr
        assert run(proj, env, "client.cli", "install", "license.lic").returncode == 0
        assert run(proj, env, "client.cli", "status").returncode == 0
        r = run(proj, env, "client.cli", "run", "ocr", "--out", "result.json")
        assert "service 'ocr' ran" in r.stdout, r.stderr
        r = run(proj, env, "office.cli", "trace", "result.json")      # office traces the output
        assert "VALID" in r.stdout and "Demo Corp" in r.stdout
        r = run(proj, env, "client.cli", "run", "gis")
        assert r.returncode == 1 and "not included" in r.stderr

        # Patch the guard to skip checks: the signed manifest no longer matches.
        guard = proj / "client" / "guard.py"
        guard.write_text(guard.read_text().replace('raise LicenseError(reason)',
                                                    'pass  # patched', 1))
        r = run(proj, env, "client.cli", "run", "gis")
        assert r.returncode == 1 and "client/guard.py was modified" in r.stderr

        # Restore it, then plant an extra module.
        shutil.copy(ROOT / "client" / "guard.py", guard)
        (proj / "client" / "helper.py").write_text("print('injected')\n")
        r = run(proj, env, "client.cli", "status")
        assert r.returncode == 1 and "unexpected code file client/helper.py" in r.stderr
    finally:
        for lic in tmp_path.rglob("license.lic"):
            make_writable(lic)
