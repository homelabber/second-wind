"""Looks inside backed-up disks: partitions, LVM volumes, and the files on them. Strictly read-only.

Nothing is mounted. The file systems are read by plain Python code (the `dissect` libraries), so a damaged or
hostile disk can't reach this server's kernel. It could keep that code busy forever or fill the memory, so the server
only uses it through reader.py, in a process with limits.
"""

from __future__ import annotations

import io
import itertools
import logging
import threading
import zipfile
from collections import OrderedDict
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import NamedTuple

from .errors import BackupError
from .repository import Repository

log = logging.getLogger(__name__)
CACHED_CHUNKS = 24  # about 100 MB per open backup
PIECE = 1024 * 1024
MAX_ENTRIES = 100_000  # per folder


class DiskReader(io.RawIOBase):
    """A backed-up disk as a seekable file, reading only the blocks that are needed."""

    def __init__(self, repo: Repository, disk: dict):
        self.repo, self.disk, self.size, self.pos = repo, disk, disk["size"], 0
        self._cache: OrderedDict[int, bytes] = OrderedDict()

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self.pos, io.SEEK_END: self.size}[whence]
        self.pos = max(0, base + offset)
        return self.pos

    def _chunk(self, i: int) -> bytes:
        """One block of the disk, from memory if it was used recently."""
        if i in self._cache:
            self._cache.move_to_end(i)
            return self._cache[i]
        cs = self.repo.chunk_size
        data = self.repo.read_chunk(self.disk["chunks"][i], min(cs, self.size - i * cs))
        self._cache[i] = data
        if len(self._cache) > CACHED_CHUNKS:
            self._cache.popitem(last=False)
        return data

    def read(self, n: int = -1) -> bytes:
        end = self.size if n is None or n < 0 else min(self.size, self.pos + n)
        parts, cs = [], self.repo.chunk_size
        while self.pos < end:
            i, at = divmod(self.pos, cs)
            piece = self._chunk(i)[at : at + end - self.pos]
            parts.append(piece)
            self.pos += len(piece)
        return b"".join(parts)

    def readinto(self, buffer) -> int:
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)


class Entry(NamedTuple):
    name: str
    kind: str  # "folder", "file", or "special" for what can't be downloaded
    size: int
    modified: str | None
    node: object


def _time(value) -> str | None:
    """ISO text for a file time, or None if the disk holds nonsense."""
    try:
        if isinstance(value, datetime):
            value = value if value.tzinfo else value.replace(tzinfo=UTC)
            return value.isoformat(timespec="seconds")
    except (ValueError, OverflowError):
        pass
    return None


class _Unix:
    """ext2/3/4 and XFS, which the libraries expose the same way."""

    def __init__(self, root):
        self.root = root

    def list(self, node) -> Iterator[Entry]:
        for e in node.iterdir():
            if e.filename not in (".", ".."):
                yield self._entry(e.filename, e, e.filetype & 0o170000)

    @staticmethod
    def _entry(name: str, node, mode: int) -> Entry:
        kind = {0o040000: "folder", 0o100000: "file"}.get(mode, "special")
        return Entry(name, kind, node.size if kind == "file" else 0, _time(node.mtime), node)

    def open(self, node):
        return node.open()

    def key(self, node):
        """Identifies a folder, to notice one that contains itself."""
        return node.inum


class _Btrfs(_Unix):
    def key(self, node):
        return node.subvolume.objectid, node.inum

    def list(self, node) -> Iterator[Entry]:
        for name, e in node.iterdir():
            if name not in (".", ".."):
                yield self._entry(name, e, e.mode & 0o170000)


class _Ntfs:
    """NTFS, the Windows file system."""

    REPARSE, ENCRYPTED = 0x400, 0x4000

    def __init__(self, fs):
        self.root = fs.mft.root

    def list(self, node) -> Iterator[Entry]:
        for e in node.iterdir(ignore_dos=True):
            a = e.attribute
            name, flags = a.file_name, int(a.file_attributes)
            if name == "." or (node is self.root and name.startswith("$") and name != "$Recycle.Bin"):
                continue
            # Links, cloud placeholders, deduplicated, Windows-compressed and EFS-encrypted files don't hold plain data.
            if flags & (self.REPARSE | self.ENCRYPTED):
                kind, size = "special", 0
            elif a.is_dir():
                kind, size = "folder", 0
            else:
                kind, size = "file", a.file_size
            yield Entry(name, kind, size, _time(a.last_modification_time), e)

    def open(self, node):
        return node.dereference().open()

    def key(self, node):
        return (node.dereference() if hasattr(node, "dereference") else node).segment


class _Fat:
    """FAT, as found on EFI and older Windows partitions."""

    def __init__(self, fs):
        self.root = fs.root

    def list(self, node) -> Iterator[Entry]:
        for e in node.iterdir():
            if e.name not in (".", "..") and not e.is_volume_id():
                folder = e.is_directory()
                yield Entry(e.name, "folder" if folder else "file", 0 if folder else e.size, _time(e.mtime), e)

    def open(self, node):
        return node.open()

    def key(self, node):
        return node.cluster


class Volume:
    """One file system on a disk, or the reason it cannot be read."""

    def __init__(self, label: str, kind: str, size: int, fs=None, problem: str = ""):
        self.label, self.kind, self.size, self.fs, self.problem = label, kind, size, fs, problem

    def folder(self, path: list[str]):
        """Walk down from the root. Names must match an entry exactly, so ".." leads nowhere."""
        node = self.fs.root
        for part in path:
            entry = next((e for e in self.list(node) if e.name == part), None)
            if entry is None or entry.kind != "folder":
                raise BackupError(f"There is no folder named {part} here")
            node = entry.node
        return node

    def list(self, node) -> list[Entry]:
        if isinstance(self.fs, _Ntfs) and node is not self.fs.root and hasattr(node, "dereference"):
            node = node.dereference()
        entries = list(itertools.islice(self.fs.list(node), MAX_ENTRIES + 1))
        if len(entries) > MAX_ENTRIES:
            raise BackupError(f"This folder has more than {MAX_ENTRIES:,} items, too many to show")
        return entries

    def entry(self, path: list[str]) -> Entry:
        found = next((e for e in self.list(self.folder(path[:-1])) if e.name == path[-1]), None)
        if found is None:
            raise BackupError(f"There is no file named {path[-1]} here")
        return found


def _open_volume(open_fh, label: str, size: int) -> Volume | None:
    """Recognise what a partition holds. None means nothing worth showing, such as swap."""
    fh = open_fh()
    fh.seek(0)
    head = fh.read(4096)
    fh.seek(0x10040)
    btrfs = fh.read(8) == b"_BHRfS_M"

    def volume(kind, make):
        try:
            return Volume(label, kind, size, make(open_fh()))
        except Exception as e:
            log.info("Cannot read %s on %s: %s", kind, label, e)
            return Volume(label, kind, size, problem="This file system is damaged or uses a feature that can't be read")

    def ext(f):
        from dissect.extfs import ExtFS

        return _Unix(ExtFS(f).root)

    def xfs(f):
        from dissect.xfs import XFS

        return _Unix(XFS(f).root)

    def btr(f):
        from dissect.btrfs import Btrfs

        return _Btrfs(Btrfs(f).default_subvolume.get("/"))

    def ntfs(f):
        from dissect.ntfs import NTFS

        return _Ntfs(NTFS(f))

    def fat(f):
        from dissect.fat.fat import FATFS

        return _Fat(FATFS(f))

    if head[3:11] == b"-FVE-FS-":
        return Volume(
            label, "BitLocker", size, problem="Encrypted with BitLocker. Restore the whole VM to get at its files"
        )
    if head[:6] == b"LUKS\xba\xbe":
        return Volume(label, "LUKS", size, problem="Encrypted. Restore the whole VM to get at its files")
    if head[3:11] == b"NTFS    ":
        return volume("NTFS", ntfs)
    if head[:4] == b"XFSB":
        return volume("XFS", xfs)
    if head[1080:1082] == b"\x53\xef":
        return volume("ext", ext)
    if btrfs:
        return volume("Btrfs", btr)
    if head[510:512] == b"\x55\xaa" and (head[82:87] == b"FAT32" or head[54:57] == b"FAT"):
        return volume("FAT", fat)
    return None


def open_volumes(repo: Repository, backup: dict) -> list[Volume]:
    """Everything readable in a backup: whole-disk file systems, partitions and LVM volumes."""
    from dissect.volume.disk import Disk
    from dissect.volume.lvm import LVM2, LVM2Device

    volumes: list[Volume] = []
    physical = []  # LVM volumes can span disks, so they are put together at the end

    def add(open_fh, label, size):
        fh = open_fh()
        fh.seek(0)
        if b"LABELONE" in fh.read(2048):
            physical.append(open_fh())
        elif v := _open_volume(open_fh, label, size):
            volumes.append(v)

    for n, disk in enumerate(backup["disks"], 1):
        name = f"Disk {n}"
        try:
            reader = DiskReader(repo, disk)
            if disk["format"] == "qcow2":
                from dissect.hypervisor.disk.qcow2 import QCow2

                reader = QCow2(reader).open()
            before = len(volumes) + len(physical)
            add(lambda r=reader: r, name, disk["disk_size"])
            if len(volumes) + len(physical) > before:
                continue  # a file system directly on the disk
            reader.seek(0)
            for i, part in enumerate(Disk(reader).partitions, 1):
                add(part.open, f"{name}, partition {i}", part.size)
        except BackupError:
            raise
        except Exception as e:
            log.info("Cannot read the partitions of %s: %s", name, e)
            volumes.append(Volume(name, "Unknown", disk["disk_size"], problem="No readable partitions on this disk"))
    volumes += _logical_volumes(physical, LVM2, LVM2Device)
    return volumes


def _logical_volumes(physical: list, LVM2, LVM2Device) -> list[Volume]:
    """Group the LVM parts found on all disks, then open the volumes on them."""
    groups: dict[str, list] = {}
    for fh in physical:
        try:
            device = LVM2Device(fh)
            groups.setdefault(
                next(k for k, v in device.metadata.items() if isinstance(v, dict) and "physical_volumes" in v), []
            ).append(device)
        except Exception as e:
            log.info("Cannot read an LVM volume: %s", e)
    found = []
    for group, devices in groups.items():
        try:
            logical = list(LVM2(devices).vg.lv)
        except Exception as e:
            log.info("Cannot read volume group %s: %s", group, e)
            found.append(
                Volume(f"Volume group {group}", "LVM", 0, problem="Part of this volume group is missing or unreadable")
            )
            continue
        for lv in logical:
            label = f"{group}/{lv.name}"
            try:
                size = lv.open().size or 0
                if v := _open_volume(lv.open, label, size):
                    found.append(v)
            except Exception as e:
                log.info("Cannot read %s: %s", label, e)
    return found


class Browser:
    """An opened backup. The readers share file positions, so one request at a time."""

    def __init__(self, repo: Repository, backup: dict):
        self.lock = threading.RLock()
        self.volumes = open_volumes(repo, backup)

    def describe(self) -> list[dict]:
        return [
            {"index": i, "label": v.label, "kind": v.kind, "size": v.size, "problem": v.problem}
            for i, v in enumerate(self.volumes)
        ]

    def volume(self, index: int) -> Volume:
        if not 0 <= index < len(self.volumes) or self.volumes[index].fs is None:
            raise BackupError("That volume can't be opened")
        return self.volumes[index]

    def _guard(self, action):
        """Run one read. Whatever goes wrong inside a damaged disk becomes a plain message."""
        with self.lock:
            try:
                return action()
            except BackupError:
                raise
            except Exception as e:
                log.info("Reading inside a backup failed: %r", e)
                raise BackupError("This part of the disk can't be read") from e

    def list(self, index: int, path: list[str]) -> list[dict]:
        v = self.volume(index)
        entries = self._guard(lambda: v.list(v.folder(path)))
        entries.sort(key=lambda e: (e.kind != "folder", e.name.lower()))
        return [{"name": e.name, "kind": e.kind, "size": e.size, "modified": e.modified} for e in entries]

    def _read(self, volume: Volume, entry: Entry) -> tuple[int, Iterator[bytes]]:
        """Size and content of a file, in pieces."""
        fh = self._guard(lambda: volume.fs.open(entry.node))
        size = self._guard(lambda: fh.seek(0, io.SEEK_END))
        self._guard(lambda: fh.seek(0))

        def pieces():
            left = size
            while left:
                data = self._guard(lambda n=left: fh.read(min(PIECE, n)))
                if not data:
                    raise BackupError(f"{entry.name} ended early")
                left -= len(data)
                yield data

        return size, pieces()

    def download(self, index: int, path: list[str]) -> tuple[str, int | None, Iterator[bytes]]:
        """Returns (file name, size if known, content). Folders come as a ZIP file."""
        v = self.volume(index)
        if path:
            entry = self._guard(lambda: v.entry(path))
            if entry.kind == "file":
                size, content = self._read(v, entry)
                return entry.name, size, content
            if entry.kind != "folder":
                raise BackupError(f"{entry.name} is a link or special file and can't be downloaded")
        node = self._guard(lambda: v.folder(path))
        return f"{path[-1] if path else 'files'}.zip", None, self._zip(v, node)

    def _zip(self, v: Volume, root) -> Iterator[bytes]:
        """Produce a ZIP while reading, so its size never matters for memory or disk space."""
        sink, skipped = _Sink(), []
        with zipfile.ZipFile(sink, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as z:
            stack, seen = [("", root)], set()
            while stack:
                prefix, node = stack.pop()
                try:
                    # On a damaged or crafted disk a folder can contain itself, which would never end.
                    key = self._guard(lambda n=node: v.fs.key(n))
                    if key in seen:
                        raise BackupError("already included")
                    seen.add(key)
                    entries = self._guard(lambda n=node: v.list(n))
                except BackupError:
                    skipped.append(prefix or "/")
                    continue
                for e in entries:
                    name = prefix + safe_name(e.name)
                    if e.kind == "folder":
                        z.writestr(name + "/", b"")
                        stack.append((name + "/", e.node))
                        continue
                    try:
                        if e.kind == "special":
                            raise BackupError("special")
                        _, content = self._read(v, e)
                    except BackupError:
                        skipped.append(name)
                        continue
                    info = zipfile.ZipInfo(name, _zip_time(e.modified))
                    info.compress_type = zipfile.ZIP_DEFLATED
                    with z.open(info, "w", force_zip64=True) as out:
                        for piece in content:  # an error here ends the download, so it can't pass for complete
                            out.write(piece)
                            yield sink.take()
            if skipped:
                z.writestr(
                    "NOT INCLUDED.txt",
                    "Links, special files or unreadable items that are not in this ZIP:\r\n\r\n" + "\r\n".join(skipped),
                )
        yield sink.take()


class _Sink(io.RawIOBase):
    """Collects what the ZIP writer produces, so it can be sent piece by piece."""

    def __init__(self):
        self.data = bytearray()

    def writable(self) -> bool:
        return True

    def write(self, b) -> int:
        self.data += b
        return len(b)

    def take(self) -> bytes:
        out = bytes(self.data)
        self.data.clear()
        return out


def safe_name(name: str) -> str:
    """A name from inside the backup must not steer where an unzip tool writes."""
    clean = "".join("_" if c in '/\\:*?"<>|' or ord(c) < 32 else c for c in name)
    return clean if clean.strip(". ") else "_" * max(1, len(clean))


def _zip_time(modified: str | None) -> tuple:
    try:
        t = datetime.fromisoformat(modified)
        return (t.year, t.month, t.day, t.hour, t.minute, t.second) if 1980 <= t.year < 2107 else (1980, 1, 1, 0, 0, 0)
    except (TypeError, ValueError):
        return (1980, 1, 1, 0, 0, 0)
