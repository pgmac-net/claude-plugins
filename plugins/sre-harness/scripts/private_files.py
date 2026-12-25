"""Files written whole: a reader sees the old contents or the new, never half, and no link is written through."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from sre_common import SiteError


class LinkRefused(SiteError, OSError):
    """The target is a symbolic link. A script reports it as its own error, the gateway as a failed write."""


def replace(path: Path, data: str | bytes, mode: int = 0o600) -> None:
    """Write path atomically with this mode. Its directory must exist and is left as it is."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    if path.is_symlink():
        raise LinkRefused(f"{path} is a link; not writing through it")
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(handle, "wb") as out:
            os.fchmod(out.fileno(), mode)
            out.write(raw)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def write_private(path: Path, data: str | bytes) -> None:
    """Write a file only its owner can read, in a directory only its owner can enter."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    replace(path, data)
