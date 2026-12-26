import io
import time
import zipfile

import disks
import pytest
from conftest import SIGNER, noise

from second_wind import reader
from second_wind.errors import BackupError
from second_wind.files import safe_name
from second_wind.reader import Reader as Browser
from second_wind.repository import Repository, chunk_name
from second_wind.storage import DirectoryStorage

HAVE = disks.have("mkfs.ext4", "mkfs.xfs", "mkfs.btrfs", "mkfs.vfat", "mcopy", "mkntfs", "ntfscp", "sfdisk")
pytestmark = pytest.mark.skipif(not HAVE, reason="needs the file system tools")
BIG = disks.FILES["docs/deep/big.bin"]


def store(tmp_path, *paths, fmt="raw", size=None):
    storage = DirectoryStorage(tmp_path / "repo")
    Repository.init(storage)
    repo = Repository.open(storage, SIGNER)
    entries = []
    for p in paths:
        with open(p, "rb") as f:
            d = repo.store_disk(iter(lambda: f.read(2**20), b""))
        entries.append({"size": d["size"], "disk_size": size or d["size"], "format": fmt, "chunks": d["chunks"]})
    return repo, {"disks": entries}


def content(browser, volume, path):
    name, size, stream = browser.download(volume, path)
    data = b"".join(stream)
    assert size in (None, len(data))
    return data


@pytest.mark.parametrize("make", ["ext4", "xfs", "btrfs"])
def test_linux_file_systems(tmp_path, make):
    repo, backup = store(tmp_path, disks.partitioned(tmp_path, getattr(disks, make)(tmp_path)))
    b = Browser(repo, backup)
    [v] = b.describe()
    assert v["label"] == "Disk 1, partition 1" and not v["problem"]
    names = {e["name"]: e for e in b.list(0, [])}
    assert names["docs"]["kind"] == "folder" and names["link"]["kind"] == "special"
    assert names["hello.txt"]["size"] == len(disks.FILES["hello.txt"])
    assert content(b, 0, ["docs", "deep", "big.bin"]) == BIG
    if make != "xfs":
        assert content(b, 0, ["docs", "Grüße 1.txt"]) == "grüß dich".encode()
    with pytest.raises(BackupError, match="can't be downloaded"):
        b.download(0, ["link"])
    for bad in (["nope"], ["..", "x"], ["hello.txt", "x"]):
        with pytest.raises(BackupError):
            b.download(0, bad)


def test_windows_disk_with_efi_partition(tmp_path):
    repo, backup = store(tmp_path, disks.partitioned(tmp_path, disks.fat(tmp_path), disks.ntfs(tmp_path)))
    b = Browser(repo, backup)
    assert [v["kind"] for v in b.describe()] == ["FAT", "NTFS"]
    assert {e["name"] for e in b.list(1, [])} == {"hello.txt", "big.bin"}  # no $MFT and friends
    assert next(e for e in b.list(1, []) if e["name"] == "big.bin")["size"] == len(BIG)
    assert content(b, 1, ["big.bin"]) == BIG
    folder = next(e["name"] for e in b.list(0, []) if e["kind"] == "folder")
    assert b.list(0, [folder])


def test_lvm_next_to_a_normal_partition(tmp_path):
    (tmp_path / "a").mkdir()
    repo, backup = store(
        tmp_path,
        disks.partitioned(tmp_path, disks.ext4(tmp_path / "a"), disks.lvm(tmp_path, disks.xfs(tmp_path)), table="dos"),
    )
    b = Browser(repo, backup)
    assert [(v["label"], v["kind"]) for v in b.describe()] == [("Disk 1, partition 1", "ext"), ("vg/root", "XFS")]
    assert content(b, 1, ["docs", "deep", "big.bin"]) == BIG


def test_disk_without_partitions_and_qcow2(tmp_path):
    disk = disks.ext4(tmp_path)
    disks.run("qemu-img", "convert", "-O", "qcow2", disk, tmp_path / "q")
    repo, backup = store(tmp_path, tmp_path / "q", fmt="qcow2", size=disk.stat().st_size)
    b = Browser(repo, backup)
    assert b.describe()[0]["label"] == "Disk 1"
    assert content(b, 0, ["docs", "deep", "big.bin"]) == BIG


def test_folder_download_is_a_complete_zip(tmp_path):
    repo, backup = store(tmp_path, disks.ext4(tmp_path))
    z = zipfile.ZipFile(io.BytesIO(content(Browser(repo, backup), 0, [])))
    assert z.testzip() is None
    assert z.read("docs/deep/big.bin") == BIG and z.read("docs/Grüße 1.txt") == "grüß dich".encode()
    assert "link" in z.read("NOT INCLUDED.txt").decode()


def test_unreadable_disks_are_explained(tmp_path):
    (tmp_path / "noise").write_bytes(noise(2**20))
    (tmp_path / "bitlocker").write_bytes(b"\xeb\x58\x90-FVE-FS-" + bytes(2**20))
    (tmp_path / "luks").write_bytes(b"LUKS\xba\xbe" + bytes(2**20))
    (tmp_path / "broken").write_bytes(b"XFSB" + noise(2**20))
    repo, backup = store(tmp_path, *(tmp_path / n for n in ("noise", "bitlocker", "luks", "broken")))
    b = Browser(repo, backup)
    assert all(v["problem"] for v in b.describe()) and len(b.describe()) == 4
    assert "BitLocker" in b.describe()[1]["problem"]
    with pytest.raises(BackupError):
        b.list(0, [])


def test_damaged_block_never_passes_for_a_complete_file(tmp_path):
    repo, backup = store(tmp_path, disks.ext4(tmp_path))
    b = Browser(repo, backup)
    marker = next(
        i
        for i, c in enumerate(backup["disks"][0]["chunks"])
        if c and BIG[3 * 2**20 : 3 * 2**20 + 64] in repo.read_chunk(c, repo.chunk_size)
    )
    assert b.list(0, [])  # readable before the damage
    repo.storage.write(chunk_name(backup["disks"][0]["chunks"][marker]), b"junk")
    b = Browser(repo, backup)
    for path in (["docs", "deep", "big.bin"], []):
        with pytest.raises(BackupError):
            content(b, 0, path)


@pytest.mark.parametrize("name", ["..", ".", "a/b", "..\\x", "C:evil", "a\nb", " "])
def test_names_cannot_escape_when_unzipped(name):
    s = safe_name(name)
    assert s.strip(". ") and not set(s) & set("/\\:\n")


# --- disks made to hurt the reader


def test_a_folder_without_end_stops_the_reader_only(tmp_path):
    (tmp_path / "endless").write_bytes(disks.endless_fat())
    repo, backup = store(tmp_path, tmp_path / "endless")
    b = Browser(repo, backup)
    assert b.describe()[0]["kind"] == "FAT"
    with pytest.raises(BackupError):
        b.list(0, [])


def test_time_runs_out(tmp_path, monkeypatch):
    monkeypatch.setattr(reader, "SECONDS", 1)
    (tmp_path / "endless").write_bytes(disks.endless_fat())
    repo, backup = store(tmp_path, tmp_path / "endless")
    b, began = Browser(repo, backup), time.monotonic()
    b.describe()
    with pytest.raises(BackupError, match="too long"):
        b.list(0, [])
    assert time.monotonic() - began < 15 and b.process.wait(5) and not b.usable


def test_the_person_can_stop_it(tmp_path):
    (tmp_path / "endless").write_bytes(disks.endless_fat())
    b = Browser(*store(tmp_path, tmp_path / "endless"))
    b.describe()

    def stop():
        raise BackupError("cancelled")

    with pytest.raises(BackupError, match="cancelled"):
        b.list(0, [], stop)


def test_the_reader_gets_no_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("SOME_SECRET", "hidden")
    repo, backup = store(tmp_path, disks.ext4(tmp_path))
    b = Browser(repo, backup)
    b.describe()
    with open(f"/proc/{b.process.pid}/environ", "rb") as f:
        assert b"hidden" not in f.read()
    with open(f"/proc/{b.process.pid}/limits") as f:
        assert str(reader.MEMORY) in f.read()
    for bad in ((0, 10**9), (5, 0), (-1, 0), ("0", 0), (0, True)):
        with pytest.raises(ValueError, match="no such block"):
            b._block(*bad)


def test_downloads_side_by_side_and_left_unfinished(tmp_path):
    b = Browser(*store(tmp_path, disks.ext4(tmp_path)))
    path = ["docs", "deep", "big.bin"]
    one, two = b.download(0, path)[2], b.download(0, path)[2]
    got = next(one) + next(two)[:0] + b"".join(one)
    assert got == BIG
    for _ in range(reader.DOWNLOADS * 2):
        part = b.download(0, path)[2]
        next(part)
        part.close()
    assert content(b, 0, path) == BIG
    process = b.process
    del b, one, two, part
    assert process.wait(5) is not None
