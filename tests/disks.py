"""Builds small real disk images with the usual Linux tools, without needing root."""

import os
import shutil
import struct
import subprocess
from pathlib import Path

MiB = 1024 * 1024
FILES = {
    "hello.txt": b"hello from the backup\n",
    "docs/Grüße 1.txt": "grüß dich".encode(),
    "docs/deep/big.bin": os.urandom(5 * MiB + 77),
}


def have(*tools):
    return all(shutil.which(t) for t in tools)


def run(*args, **kw):
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=60, **kw)
    assert r.returncode == 0, f"{args}: {r.stdout}{r.stderr}"
    return r.stdout


def tree(folder: Path) -> Path:
    root = folder / "tree"
    for name, content in FILES.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(content)
    if not (root / "link").is_symlink():
        (root / "link").symlink_to("hello.txt")
    return root


def sized(path: Path, size: int) -> Path:
    with open(path, "wb") as f:
        f.truncate(size)
    return path


def ext4(folder):
    p = sized(folder / "ext4", 40 * MiB)
    run("mkfs.ext4", "-q", "-L", "data", "-d", tree(folder), p)
    return p


def btrfs(folder):
    p = sized(folder / "btrfs", 200 * MiB)
    run("mkfs.btrfs", "-q", "--rootdir", tree(folder), p)
    return p


def xfs(folder):
    root, p = tree(folder), sized(folder / "xfs", 320 * MiB)
    proto = folder / "proto"
    proto.write_text(
        f"/\n0 0\nd--755 0 0\nhello.txt ---644 0 0 {root}/hello.txt\ndocs d--755 0 0\n"
        f"deep d--755 0 0\nbig.bin ---644 0 0 {root}/docs/deep/big.bin\n$\n$\nlink l--777 0 0 hello.txt\n$\n"
    )
    run("mkfs.xfs", "-q", "-p", proto, p)
    return p


def fat(folder):
    root, p = tree(folder), sized(folder / "fat", 60 * MiB)
    run("mkfs.vfat", "-F", "32", p)
    env = os.environ | {"MTOOLS_SKIP_CHECK": "1", "LC_ALL": "C.UTF-8"}
    run("mcopy", "-s", "-i", p, root / "hello.txt", root / "docs", "::", env=env)
    return p


def ntfs(folder):
    root, p = tree(folder), sized(folder / "ntfs", 40 * MiB)
    run("mkntfs", "-F", "-Q", "-q", "-L", "Windows", p)
    run("ntfscp", "-f", p, root / "hello.txt", "hello.txt")
    run("ntfscp", "-f", p, root / "docs/deep/big.bin", "big.bin")
    return p


def partitioned(folder, *parts: Path, table="gpt") -> Path:
    disk = folder / "disk"
    start, script = 1, [f"label: {table}"]
    for p in parts:
        script.append(f"start={start}MiB, size={p.stat().st_size // MiB}MiB")
        start += p.stat().st_size // MiB
    sized(disk, (start + 1) * MiB)
    run("sfdisk", "-q", disk, input="\n".join(script) + "\n")
    at = 1
    for p in parts:
        run("dd", f"if={p}", f"of={disk}", "bs=1M", f"seek={at}", "conv=notrunc,sparse", "status=none")
        at += p.stat().st_size // MiB
    return disk


def lvm(folder, content: Path) -> Path:
    """An LVM physical volume with one logical volume, laid out by hand because the LVM tools need root."""
    extent, start = 4 * MiB, 1 * MiB
    count = -(-content.stat().st_size // extent)
    pv_id = "abcdefghijklmnopqrstuvwxyz012345"
    dashed = "-".join((pv_id[:6], *(pv_id[i : i + 4] for i in range(6, 26, 4)), pv_id[26:]))
    size = start + count * extent
    text = (
        f"""vg {{
id = "{dashed}"
seqno = 1
format = "lvm2"
status = ["RESIZEABLE", "READ", "WRITE"]
flags = []
extent_size = {extent // 512}
max_lv = 0
max_pv = 0
metadata_copies = 0
physical_volumes {{
pv0 {{
id = "{dashed}"
device = "/dev/sda2"
status = ["ALLOCATABLE"]
flags = []
dev_size = {size // 512}
pe_start = {start // 512}
pe_count = {count}
}}
}}
logical_volumes {{
root {{
id = "{dashed}"
status = ["READ", "WRITE", "VISIBLE"]
flags = []
segment_count = 1
segment1 {{
start_extent = 0
extent_count = {count}
type = "striped"
stripe_count = 1
stripes = [
"pv0", 0
]
}}
}}
}}
}}
contents = "Text Format Volume Group"
version = 1
""".encode()
        + b"\0"
    )
    mda, mda_size = 4096, start - 4096
    label = (
        struct.pack("<8sQII8s", b"LABELONE", 1, 0, 32, b"LVM2 001")
        + pv_id.encode()
        + struct.pack("<Q QQ QQ QQ QQ", size, start, 0, 0, 0, mda, mda_size, 0, 0)
    )
    header = struct.pack("<I16sIQQ QQII", 0, b" LVM2 x[5A%r0N*>", 1, mda, mda_size, 512, len(text), 0, 0)
    pv = sized(folder / "pv", size)
    with open(pv, "r+b") as f:
        for at, data in ((512, label), (mda, header), (mda + 512, text)):
            f.seek(at)
            f.write(data)
    run("dd", f"if={content}", f"of={pv}", "bs=1M", f"seek={start // MiB}", "conv=notrunc,sparse", "status=none")
    return pv


def endless_fat() -> bytes:
    """A FAT32 file system whose root folder goes on in itself."""
    clusters, fat_sectors = 70_000, 550
    b = bytearray((32 + 2 * fat_sectors + clusters) * 512)
    b[0:11] = b"\xeb\x58\x90MSDOS5.0"
    struct.pack_into("<HBHBHHBHHHII", b, 11, 512, 1, 32, 2, 0, 0, 0xF8, 0, 63, 255, 0, len(b) // 512)
    struct.pack_into("<IHHIHH", b, 36, fat_sectors, 0, 0, 2, 1, 6)
    b[64:67], b[71:82], b[82:90] = b"\x80\x00\x29", b"NO NAME    ", b"FAT32   "
    b[510:512] = b"\x55\xaa"
    for n in range(2):
        struct.pack_into("<III", b, (32 + n * fat_sectors) * 512, 0x0FFFFFF8, 0x0FFFFFFF, 2)
    return bytes(b)
