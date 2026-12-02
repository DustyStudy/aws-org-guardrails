"""The hash-locked dev requirements must install on every OS contributors use.

pip's --require-hashes mode refuses a lock that leaves out a platform-only
dependency, so a lock compiled for Linux alone (as Dependabot's is) fails on
Windows. Recompile with the uv command in requirements-dev.in.
"""

from pathlib import Path

LOCK = Path(__file__).resolve().parents[1] / "requirements-dev.txt"


def test_dev_lock_includes_pytest_windows_dependency():
    assert "colorama==" in LOCK.read_text(), (
        "requirements-dev.txt lacks colorama (pytest needs it on Windows); "
        "recompile with the uv command in requirements-dev.in"
    )
