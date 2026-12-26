import json
import os
import socket
from datetime import UTC, datetime, timedelta

import pytest
from conftest import SIGNER, MiB, noise

from second_wind.errors import BackupError
from second_wind.repository import Repository, select_expired
from second_wind.storage import DirectoryStorage, SmbStorage


def save(repo, content, bid, vm="vm1"):
    d = repo.store_disk([content])
    repo.commit(
        {
            "id": bid,
            "vm_id": vm,
            "vm_name": vm,
            "created": "2026-01-01T00:00:00+00:00",
            "consistency": "crash",
            "written": 0,
            "warnings": [],
            "vm": {},
            "disks": [
                {
                    "size": d["size"],
                    "disk_size": d["size"],
                    "sha256": d["sha256"],
                    "format": "raw",
                    "address": {"busType": "SCSI"},
                }
            ],
        },
        [d["chunks"]],
    )


def test_garbage_collection_keeps_shared_blocks(repo):
    shared = noise(4 * MiB, 1)
    save(repo, shared + noise(4 * MiB, 2), "a")
    save(repo, shared + noise(4 * MiB, 3), "b", vm="vm2")
    assert len(list(repo.storage.list("chunks"))) == 3
    repo.forget(repo.backups()[0])
    assert repo.collect_garbage() == 1
    assert repo.verify(repo.backups())[2] == []
    assert b"".join(repo.read_disk(repo.find("b")["disks"][0])) == shared + noise(4 * MiB, 3)


def test_garbage_collection_stops_if_a_backup_is_unreadable(repo):
    save(repo, noise(MiB, 1), "a")
    save(repo, noise(MiB, 2), "b")
    repo.storage.write("maps/vm1/a.zst", b"junk")
    with pytest.raises(BackupError):
        repo.collect_garbage()
    assert len(list(repo.storage.list("chunks"))) == 2


@pytest.mark.parametrize("start,end", [(0, None), (5, 9), (4 * MiB - 1, 4 * MiB + 1), (8 * MiB, None), (3, 9 * MiB)])
def test_range_reads(repo, start, end):
    data = noise(8 * MiB + 77)
    save(repo, data, "a")
    assert b"".join(repo.read_disk(repo.find("a")["disks"][0], start, end)) == data[start:end]


def test_lock(repo):
    with repo.lock("one"), pytest.raises(BackupError, match="locked by one"), repo.lock("two"):
        pass
    with repo.lock("three"):
        pass


def test_lock_of_a_dead_process_is_replaced_but_not_of_another_host(repo):
    pid = os.fork()
    if pid == 0:
        os._exit(0)
    os.waitpid(pid, 0)
    repo.storage.create("lock.json", json.dumps({"host": socket.gethostname(), "pid": pid}).encode())
    with repo.lock("mine"):
        pass
    repo.storage.create("lock.json", json.dumps({"host": "elsewhere", "pid": pid}).encode())
    with pytest.raises(BackupError, match="unlock it"), repo.lock("mine"):
        pass


def test_unmounted_share_is_refused(tmp_path):
    with pytest.raises(BackupError, match="no backup repository"):
        Repository.open(DirectoryStorage(tmp_path / "missing"), SIGNER)
    assert not (tmp_path / "missing").exists()


def test_retention():
    start = datetime(2026, 1, 1, 1, tzinfo=UTC)
    backups = [{"id": str(i), "created": (start + timedelta(days=i)).isoformat()} for i in range(100)]

    def kept(**rules):
        gone = {b["id"] for b in select_expired(backups, rules)}
        return [int(b["id"]) for b in backups if b["id"] not in gone]

    assert len(kept()) == 100
    assert kept(last=3) == [97, 98, 99]
    assert kept(daily=2) == [98, 99]
    assert kept(monthly=3) == [58, 89, 99]  # newest of February, March, April
    assert kept(last=2, weekly=2) == [94, 98, 99]


def test_lock_left_by_an_earlier_process_with_our_pid(repo):
    # Happens in containers, where the service always has the same process id.
    repo.storage.create(
        "lock.json", json.dumps({"host": socket.gethostname(), "pid": os.getpid(), "token": "old"}).encode()
    )
    with repo.lock("mine"), pytest.raises(BackupError), repo.lock("second"):
        pass


def test_storage_survives_a_dropped_connection(storage):
    storage.write("a/b", b"1")
    if hasattr(storage, "_cache"):
        for connection in storage._cache.values():
            connection.transport._sock.close()
    storage.write("a/b", b"2")
    assert storage.read("a/b") == b"2"
    assert list(storage.list("a")) == ["a/b"]
    with pytest.raises(FileNotFoundError):
        storage.read("a/c")


def test_smb_login_failure_is_explained():
    if not os.environ.get("SMB_PORT"):
        pytest.skip("needs Samba")
    with pytest.raises(BackupError, match="user name or password"):
        SmbStorage("127.0.0.1", "backup", "", os.environ["USER"], "wrong", int(os.environ["SMB_PORT"])).read("x")


@pytest.mark.parametrize(("times", "works"), [(3, True), (9, False)])
def test_a_file_in_use_on_the_nas_is_tried_again(monkeypatch, times, works):
    from smbprotocol.exceptions import SMBOSError

    from second_wind import storage

    place = storage.SmbStorage("nas", "backup", "x", "u", "p")
    monkeypatch.setattr(place, "_connect", dict)
    monkeypatch.setattr(storage.time, "sleep", lambda s: None)
    calls = []

    def action(kw):
        calls.append(1)
        if len(calls) <= times:
            raise SMBOSError(0xC0000043, "file")
        return "ok"

    if works:
        assert place._run(action) == "ok"
    else:
        with pytest.raises(OSError, match="used by another process"):
            place._run(action)
    assert len(calls) == 4


def test_a_busy_nas_is_not_taken_for_a_lost_connection(monkeypatch):
    """The server limits how much may be under way. Reconnecting then left files locked on the share."""
    from smbprotocol.exceptions import SMBException

    from second_wind import storage

    place = storage.SmbStorage("nas", "backup", "x", "u", "p")
    place._cache = connection = {"nas": 1}
    monkeypatch.setattr(storage.time, "sleep", lambda s: None)
    calls = []

    def action(kw):
        calls.append(kw["connection_cache"] is connection)
        if len(calls) < 12:
            raise SMBException("Request requires 1 credits but only 0 credits are available")
        return "ok"

    assert place._run(action) == "ok" and all(calls) and place._cache is connection


def test_an_unfinished_file_that_stays_locked_stops_nothing(monkeypatch):
    from second_wind import storage

    place = storage.SmbStorage("nas", "backup", "x", "u", "p")
    names = [f"chunks/{storage.TMP_PREFIX}{i}" for i in range(3)] + ["chunks/good"]
    gone = []

    def delete(name):
        if name == names[0]:
            raise PermissionError("in use")
        gone.append(name)

    monkeypatch.setattr(place, "_walk", lambda folder: iter(names))
    monkeypatch.setattr(place, "delete", delete)
    place.delete_leftovers()
    assert gone == names[1:3]
