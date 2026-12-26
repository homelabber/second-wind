"""Attacks that once worked, or that must never work. Each one is an attempt to break in, not a feature test."""

import contextlib
import hashlib
import http.client
import json
import logging
import os
import socket
import ssl
import struct
import threading
import time

import pytest
import requests
import zstandard
from conftest import SIGNER, MiB, noise
from test_repository import save

from second_wind import files
from second_wind.__main__ import OneLine
from second_wind.backup import apply_retention, check_image, run_job, vms_kept
from second_wind.config import Job, SettingsError, check_storage, host_and_port, host_name
from second_wind.errors import BackupError, Unreadable
from second_wind.files import Browser, Entry, Volume
from second_wind.nutanix import Journal, Workspace
from second_wind.repository import CorruptChunk, Repository, chunk_name
from second_wind.restore import DiskServer, looks_like_image, restore_vm, serve_disks
from second_wind.server import CONNECTIONS_PER_ADDRESS, THREADS, build
from second_wind.signing import Signer
from second_wind.storage import DirectoryStorage
from second_wind.web import Service, setup_code

TLS = ssl.create_default_context()
TLS.check_hostname, TLS.verify_mode = False, ssl.CERT_NONE


# --- strangers on the network ---


@pytest.fixture
def live(tmp_path, request):
    """A real HTTPS server. Returns its port. Requests must arrive in 1.5 s unless the test sets another limit."""
    service = Service(tmp_path / "state")
    server = build(service, "127.0.0.1", 0, seconds=getattr(request, "param", 1.5))
    server.prepare()
    threading.Thread(target=server.serve, daemon=True).start()
    yield server.bind_addr[1]
    server.stop()
    service.runner.shutdown()


def get(port, path="/api/session"):
    c = http.client.HTTPSConnection("127.0.0.1", port, context=TLS, timeout=10)
    c.request("GET", path)
    r = c.getresponse()
    r.read()
    c.close()
    return r.status


def is_cut(sock, seconds=6):
    sock.settimeout(seconds)
    try:
        return sock.recv(100) == b"" or b" 4" in sock.recv(100)
    except TimeoutError:
        return False
    except OSError:
        return True


def test_silent_connections_do_not_block_others(live):
    silent = [socket.create_connection(("127.0.0.1", live)) for _ in range(5)]
    begin = time.monotonic()
    assert get(live) == 200 and time.monotonic() - begin < 1
    assert is_cut(silent[0])
    for s in silent:
        s.close()


@pytest.mark.parametrize(
    "start",
    [b"GET / HTTP/1.1\r\nHost: x\r\nX: ", b"POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Length: 5000\r\n\r\n"],
)
def test_trickled_requests_are_cut_off(live, start):
    s = TLS.wrap_socket(socket.create_connection(("127.0.0.1", live)))
    s.sendall(start)
    begin = time.monotonic()
    with pytest.raises(OSError):
        while time.monotonic() - begin < 8:
            s.sendall(b"a")
            time.sleep(0.2)
    assert time.monotonic() - begin < 5


@pytest.mark.parametrize("live", [60], indirect=True)  # so that no place is freed by the deadline
def test_one_address_cannot_take_every_thread(live):
    assert CONNECTIONS_PER_ADDRESS * 2 < THREADS
    held = [socket.create_connection(("127.0.0.1", live)) for _ in range(CONNECTIONS_PER_ADDRESS)]
    time.sleep(0.3)
    with pytest.raises(OSError):
        get(live)
    for s in held:
        s.close()
    for _ in range(50):  # the places are given back, well before the deadline
        try:
            assert get(live) == 200
            return
        except OSError:
            time.sleep(0.1)
    pytest.fail("closed connections still count")


def test_oversized_and_chunked_requests_are_refused(live):
    for start in (
        b"GET / HTTP/1.1\r\nHost: x\r\nX: " + b"a" * (200 * 1024),
        b"POST /api/login HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999\r\n\r\n",
        b"POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Length: -5\r\n\r\n",
    ):
        s = TLS.wrap_socket(socket.create_connection(("127.0.0.1", live)))
        try:
            s.sendall(start)
            s.settimeout(5)
            answer = s.recv(20)
        except OSError:
            answer = b""
        assert not answer or answer[9:10] == b"4", answer
    assert get(live) == 200


def test_setup_code_is_not_created_again(tmp_path):
    from second_wind.web import create_app

    service = Service(tmp_path / "state")
    client = create_app(service, secure=False).test_client()
    client.post("/api/setup", json={"code": setup_code(service.settings), "password": "long enough pw"})
    assert client.post("/api/setup", json={"code": "x", "password": "long enough pw"}).status_code == 400
    assert not (tmp_path / "state" / "setup-code").exists()


def test_security_headers(tmp_path):
    from second_wind.web import create_app

    headers = create_app(Service(tmp_path / "state")).test_client().get("/").headers
    assert "script-src 'self'" in headers["Content-Security-Policy"]
    assert "unsafe" not in headers["Content-Security-Policy"]
    assert headers["Cross-Origin-Resource-Policy"] == "same-origin" and headers["X-Content-Type-Options"] == "nosniff"


# --- whoever can write to the storage ---


@pytest.fixture
def planted(tmp_path):
    """Writes a backup with chosen contents, as someone with access to the NAS could."""
    storage = DirectoryStorage(tmp_path / "repo")
    Repository.init(storage)

    def plant(chunks=(None,), packed=None, file="backups/vm1/b1.json", **changes):
        packed = packed or zstandard.ZstdCompressor().compress(json.dumps([list(chunks)]).encode())
        size = 4 * MiB * len(chunks)
        summary = {
            "id": "b1",
            "vm_id": "vm1",
            "vm_name": "x",
            "created": "2026-01-01T00:00:00+00:00",
            "written": 0,
            "consistency": "crash",
            "warnings": [],
            "vm": {},
            "map_sha256": hashlib.sha256(packed).hexdigest(),
            "disks": [{"size": size, "disk_size": size, "format": "raw", "address": {"busType": "SCSI"}}],
        } | changes
        storage.write("maps/vm1/b1.zst", packed)
        storage.write(file, json.dumps(summary).encode())
        return Repository.open(storage, SIGNER)

    return plant


@pytest.mark.parametrize(
    "changes",
    [
        {"vm_id": "..", "id": "../victim"},
        {"vm_id": "../.."},
        {"id": "/etc/x"},
        {"id": "b2"},
        {"created": "yesterday"},
        {"created": "2026-01-01"},
        {"disks": [{"size": -1}]},
        {"disks": "x"},
        {"warnings": [{}]},
        {"vm": None},
        {"vm_name": 5},
        {"disks": [{"size": 1, "disk_size": 1, "format": 'raw"\r\nX: y', "address": {"busType": "SCSI"}}]},
    ],
)
def test_forged_summaries_are_refused(planted, changes):
    repo = planted(**changes)
    for action in (repo.backups, repo.collect_garbage):
        with pytest.raises(BackupError, match="damaged"):
            action()
    damaged = []
    assert repo.backups(damaged=damaged) == [] and len(damaged) == 1


def test_one_damaged_summary_does_not_hide_the_others(planted):
    planted()
    repo = planted(file="backups/vm1/other.json", id="wrong")
    damaged = []
    assert [b["id"] for b in repo.backups(damaged=damaged)] == ["b1"] and damaged


@pytest.mark.parametrize("digest", ["../victim", "a" * 63, "A" * 64, 5, ""])
def test_block_names_cannot_leave_the_storage(planted, tmp_path, digest):
    victim = tmp_path / "victim"
    victim.write_text("precious")
    repo = planted(chunks=[digest])
    repo.verify(repo.backups(), remove_damaged=True)
    assert victim.exists()
    with pytest.raises(BackupError):
        repo.load(repo.backups()[0])
    with pytest.raises(BackupError):
        chunk_name("../victim")


def test_an_unsigned_backup_is_never_restored(planted):
    """Consistent in every way, and it even claims to be trusted. Only the key is missing."""
    for claim in ({}, {"signature": "0" * 64}, {"signature": "\ud800"}, {"signature": 5}, {"trusted": True}):
        repo = planted(**claim)
        assert [b["trusted"] for b in repo.backups()] == [False]
        with pytest.raises(BackupError, match="not signed"):
            repo.find("b1")
    forged = json.loads(repo.storage.read("backups/vm1/b1.json"))
    forged["signature"] = Signer([b"x" * 16]).sign(forged, repo.chunk_size)
    repo.storage.write("backups/vm1/b1.json", json.dumps(forged).encode())
    with pytest.raises(BackupError, match="not signed"):
        repo.find("b1")


def test_strange_files_only_affect_themselves(genuine, tmp_path):
    """Deep nesting, a huge file, a pipe and a link. None may hide the real backup, hang, or fill the memory."""
    folder = tmp_path / "real" / "backups" / "a"
    folder.mkdir()
    for bad in (b'{"a":' * 100_000 + b"1" + b"}" * 100_000, b"[" * 100_000):
        (folder / "b1.json").write_bytes(bad)
        assert genuine.find("b1")["vm_id"] == "vm1"
    with open(folder / "huge.json", "wb") as f:
        f.truncate(2**40)  # takes no space, but reading it would
    os.mkfifo(folder / "pipe.json")
    (folder / "link.json").symlink_to("/dev/zero")
    damaged = []
    assert [b["id"] for b in genuine.backups(damaged=damaged)] == ["b1"] and len(damaged) == 4
    with pytest.raises(BackupError):  # clean-up must stop instead
        genuine.collect_garbage()


def test_size_limits_on_every_storage(storage):
    storage.write("a/b", b"12345")
    assert storage.read("a/b", 5) == b"12345"
    with pytest.raises(Unreadable, match="larger"):
        storage.read("a/b", 4)


def test_a_huge_block_is_reported_as_damaged(genuine):
    [digest] = [c for c in genuine.find("b1")["disks"][0]["chunks"] if c][:1]
    genuine.storage.write(chunk_name(digest), bytes(6 * MiB))
    with pytest.raises(CorruptChunk, match="larger"):
        genuine.read_chunk(digest, 4 * MiB)


@pytest.mark.parametrize("name", ["chunks", "maps", "backups"])
def test_links_do_not_lead_out_of_the_storage(genuine, tmp_path, name):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "settings.json").write_text("precious")
    (outside / ".tmp-x").write_text("precious")
    (tmp_path / "real" / name).rename(tmp_path / "old")
    (tmp_path / "real" / name).symlink_to(outside)
    for action in (
        genuine.collect_garbage,
        genuine.storage.delete_leftovers,
        lambda: genuine.storage.delete(f"{name}/settings.json"),
        lambda: genuine.storage.write(f"{name}/new/x", b"1"),
        lambda: genuine.storage.create(f"{name}/x", b"1"),
        lambda: genuine.storage.read(f"{name}/settings.json"),
    ):
        with contextlib.suppress(BackupError):
            action()
    assert sorted(f.name for f in outside.iterdir()) == [".tmp-x", "settings.json"]


def test_the_storage_itself_may_be_reached_through_a_link(genuine, tmp_path):
    (tmp_path / "mount").symlink_to(tmp_path / "real")
    assert Repository.open(DirectoryStorage(tmp_path / "mount"), SIGNER).find("b1")


def test_forged_names_cannot_write_log_lines(genuine, caplog):
    real = json.loads(genuine.storage.read("backups/vm1/b1.json"))
    for i in range(5):
        forged = real | {"id": f"f{i}", "vm_name": "x\nERROR fake"}
        genuine.storage.write(f"backups/vm1/f{i}.json", json.dumps(forged).encode())
    apply_retention(genuine, Job("j", ["*"], "r", retention={"last": 1, "daily": 0, "weekly": 0, "monthly": 0}))
    assert len(caplog.records) == 1 and "fake" not in caplog.text and "5 backups" in caplog.text
    record = logging.LogRecord("x", logging.ERROR, "", 0, "%s", ("a\nERROR fake\x1b[2J\u202e\ud800 é",), None)
    line = OneLine("%(levelname)s %(message)s").format(record)
    assert line == "ERROR a\\nERROR fake\\x1b[2J\\u202e\\ud800 é"


@pytest.fixture
def genuine(tmp_path):
    """A repository with one real, signed backup."""
    storage = DirectoryStorage(tmp_path / "real")
    Repository.init(storage)
    repo = Repository.open(storage, SIGNER)
    save(repo, noise(5 * MiB), "b1")
    assert repo.find("b1")["trusted"]
    return repo


def rewrite(repo, name, change):
    s = json.loads(repo.storage.read(name))
    change(s)
    repo.storage.write(name, json.dumps(s).encode())


@pytest.mark.parametrize(
    "change",
    [
        lambda s: s.update(vm_name="other"),
        lambda s: s.update(created="2027-01-01T00:00:00+00:00"),
        lambda s: s.update(vm={"numSockets": 64}),
        lambda s: s.update(map_sha256="0" * 64),
        lambda s: s["disks"][0].update(sha256="0" * 64),
        lambda s: s["disks"].append(s["disks"][0]),
        lambda s: s.pop("signature"),
        lambda s: s.update(extra=1),
    ],
)
def test_any_change_to_a_signed_backup_is_noticed(genuine, change):
    rewrite(genuine, "backups/vm1/b1.json", change)
    assert not genuine.backups()[0]["trusted"]
    with pytest.raises(BackupError, match="not signed"):
        genuine.find("b1")


def test_the_parts_outside_the_summary_are_covered_too(genuine):
    packed = genuine.storage.read("maps/vm1/b1.zst")
    genuine.storage.write("maps/vm1/b1.zst", zstandard.ZstdCompressor().compress(b"[[null,null]]"))
    with pytest.raises(BackupError, match="checksum"):
        genuine.find("b1")
    genuine.storage.write("maps/vm1/b1.zst", packed)
    rewrite(genuine, "repo.json", lambda m: m.update(chunk_size=2**21))
    with pytest.raises(BackupError, match="not signed"):
        Repository.open(genuine.storage, SIGNER).find("b1")


def test_a_forgery_cannot_hide_the_real_backup(genuine):
    """`find` goes by id. The same id in a folder that sorts first must not get in the way."""
    s = json.loads(genuine.storage.read("backups/vm1/b1.json")) | {"vm_id": "a"}
    genuine.storage.write("backups/a/b1.json", json.dumps(s).encode())
    genuine.storage.write("backups/b/b1.json", b"junk")
    assert genuine.find("b1")["vm_id"] == "vm1"


def test_forged_new_backups_cannot_push_out_real_ones(genuine):
    real = json.loads(genuine.storage.read("backups/vm1/b1.json"))
    for i in range(3):
        forged = real | {"id": f"f{i}", "created": f"2030-01-0{i + 1}T00:00:00+00:00"}
        genuine.storage.write(f"backups/vm1/f{i}.json", json.dumps(forged).encode())
        genuine.storage.write(f"maps/vm1/f{i}.zst", genuine.storage.read("maps/vm1/b1.zst"))
    save(genuine, noise(5 * MiB, 1), "b2")
    job = Job("j", ["*"], "r", retention={"last": 2, "daily": 0, "weekly": 0, "monthly": 0})
    assert apply_retention(genuine, job) == 0
    assert genuine.find("b1") and genuine.find("b2")


def test_small_files_cannot_fill_the_memory(planted):
    bomb = zstandard.ZstdCompressor().compress(bytes(64 * MiB))
    repo = planted(packed=bomb)
    with pytest.raises(BackupError, match="damaged"):
        repo.load(repo.backups()[0])
    digest = hashlib.sha256(bytes(64 * MiB)).hexdigest()
    repo.storage.write(chunk_name(digest), bomb)
    with pytest.raises(CorruptChunk, match="too large"):
        repo.read_chunk(digest, 4 * MiB)
    repo.storage.write("repo.json", json.dumps({"format": 1, "chunk_size": 10**15}).encode())
    with pytest.raises(BackupError, match="damaged"):
        Repository.open(repo.storage, SIGNER)


@pytest.mark.parametrize("held", [b"[]", b"5", b'{"host": 1, "pid": "x"}', b"junk"])
def test_strange_lock_files_only_block(planted, held):
    repo = planted()
    repo.storage.write("lock.json", held)
    with pytest.raises(BackupError, match="locked"), repo.lock("test"):
        pass


# --- whoever controls a VM's disk ---


def test_folder_that_contains_itself_ends():
    class Loop:
        root = "top"

        def key(self, node):
            return "same"

        def list(self, node):
            yield Entry("a", "folder", 0, None, "top")
            yield Entry("b", "folder", 0, None, "top")

    browser = Browser.__new__(Browser)
    browser.lock, browser.volumes = threading.RLock(), [Volume("x", "ext", 1, Loop())]
    assert len(b"".join(browser.download(0, [])[2])) < 5000


def test_endless_folder_is_refused(monkeypatch):
    class Endless:
        root = "top"

        def list(self, node):
            while True:
                yield Entry("a", "file", 0, None, None)

    monkeypatch.setattr(files, "MAX_ENTRIES", 100)
    with pytest.raises(BackupError, match="too many"):
        Volume("x", "ext", 1, Endless()).list("top")


def qcow2_header(size, backing=0x200):
    return struct.pack(">4sIQIIQ", b"QFI\xfb", 3, backing, 11, 16, size)


def test_disguised_disk_is_still_raw():
    head = qcow2_header(MiB)
    assert check_image({"head": head, "size": MiB}, MiB) == "raw"
    with pytest.raises(BackupError, match="another file"):
        check_image({"head": head, "size": 5000}, MiB)
    assert looks_like_image(head) and not looks_like_image(bytes(512)) and not looks_like_image(b"\xeb\x63\x90" * 100)


def test_disguised_disk_is_not_sent_to_nutanix(mock, prism, tmp_path, job):
    storage = DirectoryStorage(tmp_path / "repo")
    Repository.init(storage)
    repo = Repository.open(storage, SIGNER)
    mock.add_vm("web1", [qcow2_header(5 * MiB) + noise(5 * MiB)[32:]])
    assert run_job(prism, repo, job, tmp_path / "state")
    backup = repo.find(repo.backups()[0]["id"])
    journal = Journal.new(tmp_path / "state")
    with pytest.raises(BackupError, match="unsafe"):
        restore_vm(prism, Workspace(prism, journal), repo, backup, name="copy", advertise_host="127.0.0.1", port=0)
    journal.close()
    assert not mock.images


def test_renaming_a_vm_to_dodge_backups_is_noticed():
    vms = [{"name": "web1-before-restore-20260101-0000"}, {"name": "db"}]
    assert vms_kept(vms, ["web*"]) == ["web1-before-restore-20260101-0000"]
    assert vms_kept(vms, ["web*", "web1-before-restore-20260101-0000"]) == []


# --- settings ---


@pytest.mark.parametrize("value", ["https", "HTTP", "http"])
def test_azure_must_be_encrypted(value):
    new = {
        "type": "azure",
        "name": "a",
        "container": "c",
        "auth": "connection_string",
        "connection_string": f"DefaultEndpointsProtocol={value};AccountName=a;AccountKey=eA==;EndpointSuffix=core.windows.net",
    }
    if value == "https":
        assert check_storage(new, {})
        return
    with pytest.raises(SettingsError, match="https"):
        check_storage(new, {})


@pytest.mark.parametrize("value", ["a b", "x/../y", "x@evil.example", "x:1", "", None, 5, "x\r\ny"])
def test_addresses_are_checked(value):
    with pytest.raises(SettingsError):
        host_name(value)
    with pytest.raises(SettingsError):
        host_and_port(value if value != "x:1" else "x:0")


def test_strangers_can_not_use_up_the_disk_server(tmp_path):
    storage = DirectoryStorage(tmp_path / "r")
    Repository.init(storage)
    repo = Repository.open(storage, SIGNER)
    disk = repo.store_disk([b"x" * 5000])
    with serve_disks(repo, {"disks": [disk]}, 0) as (port, token, _):
        before = threading.active_count()
        strangers = [socket.create_connection(("127.0.0.1", port), 5) for _ in range(100)]
        time.sleep(0.5)
        assert threading.active_count() - before <= DiskServer.PER_ADDRESS
        for s in strangers:
            s.close()
        for _ in range(50):  # their places are free again
            try:
                assert requests.get(f"http://127.0.0.1:{port}/{token}/0.img", timeout=5).content == b"x" * 5000
                break
            except requests.ConnectionError:
                time.sleep(0.1)
        else:
            pytest.fail("the server stays full")


def test_a_disk_that_names_another_file_is_refused():
    head = bytearray(b"QFI\xfb" + struct.pack(">IQIIQ", 3, 0, 0, 16, 10**6))
    head += bytes(72 - len(head)) + struct.pack(">Q", 4)
    with pytest.raises(BackupError, match="another file"):
        check_image({"head": bytes(head), "size": 5000}, 10**6)
