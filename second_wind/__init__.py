"""Back up Nutanix AHV VMs to an SMB share or Azure Blob Storage."""

import hashlib
from pathlib import Path


def _build() -> str:
    """A fingerprint of this program's files. Shows in logs, and to the installer, which version really runs."""
    folder, digest = Path(__file__).parent, hashlib.sha256()
    for path in sorted([*folder.glob("*.py"), *folder.glob("static/*")], key=lambda p: p.as_posix()):
        digest.update(path.name.encode() + b"\0" + hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()[:8]


BUILD = _build()
