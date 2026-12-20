"""The probe image's Dockerfile and its .dockerignore agree (homelabia#649).

.dockerignore is an allowlist: a file the Dockerfile copies but the list leaves out is missing
from the build context, and the build fails only in CI, after the merge (0.44.0).

Run: uv run --with pytest pytest tests/probes/test_dockerfile.py
"""

# pylint: disable=missing-function-docstring
import re
from pathlib import Path

PROBES = Path(__file__).resolve().parents[2] / "probes"


def copied_files() -> list[str]:
    text = re.sub(r"\\\n", " ", (PROBES / "Dockerfile").read_text())
    files: list[str] = []
    for line in text.splitlines():
        words = line.split()
        if not words or words[0] != "COPY" or any(w.startswith("--from") for w in words):
            continue
        sources = [w for w in words[1:-1] if not w.startswith("--")]
        files.extend(sources)
    return files


def allowed_files() -> set[str]:
    lines = (PROBES / ".dockerignore").read_text().splitlines()
    return {line[1:] for line in lines if line.startswith("!")}


def test_the_dockerfile_copies_something():
    assert "alerting_probe.py" in copied_files()


def test_every_copied_file_is_in_the_build_context():
    missing = [f for f in copied_files() if f not in allowed_files()]
    assert not missing, f"add to probes/.dockerignore: {missing}"


def test_every_copied_file_exists():
    assert all((PROBES / f).is_file() for f in copied_files())


def test_every_probe_module_is_copied():
    # A new module beside the probes is imported by them, so the image needs it too.
    modules = {p.name for p in PROBES.glob("*.py")}
    assert modules <= set(copied_files())
