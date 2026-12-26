"""Reading only what changed. A backup must always equal the disk, whatever Nutanix, the storage or the timing does."""

import json
import logging
import random
import ssl
import threading
import time
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from conftest import MiB, noise
from test_end_to_end import restore
from test_web import ready, service, web  # noqa: F401  (fixtures)

from second_wind import changes
from second_wind.backup import Cancelled, run_job
from second_wind.changes import touched
from second_wind.config import Job, Nutanix
from second_wind.errors import BackupError
from second_wind.nutanix import Door, PrismCentral, UntrustedCertificate, fingerprint_of
from second_wind.repository import Repository
from second_wind.server import certificate
from second_wind.signing import Signer
from second_wind.storage import DirectoryStorage

K = 1024


@pytest.fixture
def lab(mock, prism, tmp_path, caplog):
    """One VM with a 40 MiB disk in 64 KiB blocks, so that a small disk has many."""
    caplog.set_level(logging.INFO, "second_wind")

    class Lab:
        job = Job("nightly", ["web*"], "r", full_read=7, id="j1")
        state = tmp_path / "state"
        storage = DirectoryStorage(tmp_path / "repo")

        def __init__(self):
            Repository.init(self.storage)
            meta = json.loads(self.storage.read("repo.json")) | {"chunk_size": 64 * K}
            self.storage.write("repo.json", json.dumps(meta).encode())
            self.open()
            self.vm = mock.add_vm("web1", [noise(40 * MiB)])
            self.log = ""

        def open(self, key=b"k" * 16):
            self.repo = Repository.open(self.storage, Signer([key]), workers=4)

        @property
        def disk(self):
            return self.vm["disks"][0]["backingInfo"]["diskExtId"]

        def write(self, offset, data):
            content = mock.data[self.disk]
            mock.data[self.disk] = content[:offset] + data + content[offset + len(data) :]

        def backup(self, ok=True, **kw):
            """Run the job. Returns the MiB read, after making sure the backup equals the disk."""
            caplog.clear()
            before = mock.served
            assert run_job(prism, self.repo, self.job, self.state, **kw) is ok
            self.log = "\n".join(r.getMessage() for r in caplog.records)
            assert not mock.images and len(mock.vms) == 1
            if ok:
                last = self.repo.find(self.repo.backups()[-1]["id"])
                for d, content in zip(last["disks"], mock.disk_bytes(self.vm["extId"]), strict=True):
                    assert b"".join(self.repo.read_disk(d)) == content
            return (mock.served - before) / MiB

        def record(self):
            return next(iter(json.loads((self.state / "changes.json").read_text()).values()))

    return Lab()


def test_only_changes_are_read_and_the_restore_is_identical(lab, mock, prism, tmp_path):
    assert lab.backup() > 40
    first = lab.record()["recovery_point"]
    assert list(mock.rps) == [first]
    lab.write(5 * MiB + 3, b"new")
    lab.write(20 * MiB, bytes(MiB))
    assert lab.backup() < 2  # the changed block, and the sample
    assert "read only what changed" in lab.log
    assert list(mock.rps) == [lab.record()["recovery_point"]] != [first]  # one per VM, never more
    assert lab.repo.backups()[-1]["read"] == 64 * K
    new = restore(prism, lab.repo, tmp_path)  # the simulator checks the SHA-256, as Nutanix does
    assert mock.disk_bytes(new) == mock.disk_bytes(lab.vm["extId"])
    del mock.vms[new]
    assert lab.repo.verify(lab.repo.backups())[1:] == ({}, [])
    assert lab.backup() < 2  # nothing changed at all


@pytest.mark.parametrize("seed", range(12))
def test_long_chains_of_random_edits_stay_exact(lab, mock, seed):
    r = random.Random(seed)
    lab.vm["disks"] = [mock._disk(0, noise(12 * MiB, seed))]
    lab.backup()
    for _ in range(8):
        for _ in range(r.randint(0, 9)):
            size = r.choice([1, 700, 32 * K, 64 * K, 200 * K, 500 * K])
            offset = r.randrange(12 * MiB - size)
            if r.random() < 0.5:
                offset -= offset % (64 * K)
            lab.write(offset, r.choice([bytes(size), r.randbytes(size)]))
        mock.page, mock.hints, mock.pass_uses = r.choice([1, 2, 7, 100]), r.random() < 0.5, r.choice([1, 2, 100])
        assert lab.backup() < 7
        assert "read only what changed" in lab.log


def test_sizes_that_do_not_fit_the_blocks(lab, mock):
    lab.vm["disks"] = [mock._disk(0, noise(5 * MiB + 512)), mock._disk(1, noise(3 * MiB + 40 * K, 2))]
    lab.backup()
    lab.write(5 * MiB, bytes(512))  # the short last block, to zeros
    assert lab.backup() < 3 and lab.log.count("read only what changed") == 2
    lab.write(5 * MiB + 100, b"x")
    assert lab.backup() < 3 and lab.log.count("read only what changed") == 2


def test_a_change_nutanix_hides_is_noticed(lab, mock, monkeypatch):
    monkeypatch.setattr(changes, "SAMPLE", 640)
    lab.backup()
    lab.write(10 * MiB, b"unnoticed")
    mock.hide = {10 * MiB // (32 * K)}
    assert lab.backup() > 40
    assert "although Nutanix reported it as unchanged" in lab.log
    assert "read only" not in lab.log


def _age(lab, mock, monkeypatch):
    path = lab.state / "changes.json"
    records = json.loads(path.read_text())
    for r in records.values():
        for d in r["disks"].values():
            d["full_at"] = (datetime.now(UTC) - timedelta(days=6, hours=13)).isoformat()
    path.write_text(json.dumps(records))


def _resize(lab, mock, monkeypatch):
    mock.data[lab.disk] += bytes(MiB)
    lab.vm["disks"][0]["backingInfo"]["diskSizeBytes"] += MiB


def _swap_disk(lab, mock, monkeypatch):
    lab.vm["disks"] = [mock._disk(0, noise(40 * MiB, 5))]


def _lose_block(lab, mock, monkeypatch):
    lab.storage.delete(next(iter(lab.storage.list("chunks"))))
    lab.open()


def _forge_base(lab, mock, monkeypatch):
    lab.open(b"z" * 16)  # to this server, the last backup now looks like one somebody else signed


def _answer(**change):
    def cause(lab, mock, monkeypatch):
        mock.edit_regions = lambda a: a | change

    return cause


@pytest.mark.parametrize(
    "cause",
    [
        _age,
        _resize,
        _swap_disk,
        _lose_block,
        _forge_base,
        lambda lab, mock, mp: mock.rps.clear(),  # someone removed the recovery point
        lambda lab, mock, mp: lab.repo.forget(lab.repo.backups()[-1]),
        lambda lab, mock, mp: (lab.state / "changes.json").write_text("{broken"),
        lambda lab, mock, mp: setattr(mock, "fail_on", ("POST", "discover-cluster")),
        lambda lab, mock, mp: setattr(mock, "pass_uses", 0),
        lambda lab, mock, mp: lab.write(0, noise(21 * MiB, 7)),
        _answer(data={"error": [{"message": "no"}]}),
        _answer(data=[{"offset": -5, "length": 1, "regionType": "REGULAR"}]),
        _answer(data=[{"offset": 0, "length": "9", "regionType": "REGULAR"}]),
        _answer(data=[{"offset": 0}]),
        _answer(metadata={"flags": [{"name": "hasError", "value": True}]}),
        _answer(metadata={"extraInfo": [{"name": "fileSize", "value": "1"}]}),
        _answer(metadata={"extraInfo": [{"name": "nextOffset", "value": "soon"}]}),
    ],
)
def test_any_doubt_means_reading_everything(lab, mock, monkeypatch, cause):
    lab.backup()
    lab.write(7 * MiB, b"changed")
    cause(lab, mock, monkeypatch)
    assert lab.backup() > 40
    assert "read only what changed" not in lab.log
    mock.fail_on = mock.edit_regions = None
    mock.pass_uses = 10**9
    lab.write(9 * MiB, b"changed")
    assert lab.backup() < 2  # and the next one can build on it


@pytest.mark.parametrize(
    ("scope", "way"),
    [
        ("/api/dataprotection/v4.1/content", ("v4.1", "Cookie")),  # the pass is for another version than we use
        ("/api/dataprotection/v4.0/content", ("v4.0", "Authorization")),
        ("/api/dataprotection/v4.0.b1/content", ("v4.0.b1", "Authorization")),
        ("nothing we know", ("v4.0", "Cookie")),
    ],
)
def test_the_way_a_cluster_accepts_the_pass_is_found_and_remembered(lab, mock, prism, scope, way):
    mock.claims, mock.door_way = {"scope": [scope]}, way
    lab.backup()
    lab.write(5 * MiB, b"changed")
    assert lab.backup() < 2 and "read only what changed" in lab.log
    assert prism._regions_way == way
    mock.calls.clear()
    lab.write(6 * MiB, b"changed")
    assert lab.backup() < 2
    asked = [p for _, p in mock.calls if p.endswith("compute-changed-regions")]
    assert asked and all(f"/{way[0]}/" in p for p in asked)  # no more guessing
    mock.door_way = ("v4.0", "Cookie")  # after an update of the cluster, say
    lab.write(7 * MiB, b"changed")
    assert lab.backup() < 2


def test_a_cluster_whose_clock_is_a_little_behind_is_waited_for(lab, mock):
    lab.backup()
    lab.write(5 * MiB, b"changed")
    mock.clock_behind, mock.claims = 30, {"nbf": int(time.time()) - 28}
    assert lab.backup() < 2 and "read only what changed" in lab.log


def test_the_log_explains_a_refused_pass_but_never_shows_it(lab, mock):
    lab.backup()
    now = int(time.time())
    scope = {"scope": ["/api/dataprotection/v4.0/content"]}
    for claims, behind, text in (
        ({"nbf": now}, 900, "seconds behind Prism Central's"),
        ({"iat": now - 1000, "exp": now - 100}, 0, "seconds ago by the cluster's clock"),
        ({"iat": now - 10, "exp": now + 900}, 0, "the clocks agree"),
        ({"iat": "soon", "exp": None}, 0, "tried v4.0 Cookie, v4.0 Authorization"),
    ):
        mock.claims, mock.clock_behind, mock.pass_uses = claims | scope, behind, 0
        assert lab.backup() > 40
        assert "Invalid cookies" in lab.log and text in lab.log and "/v4.0/content" in lab.log
        assert "signature" not in lab.log and "pass-" not in lab.log


@pytest.mark.parametrize("token", ["x", "a.b", "a.!!.c", "a.W10.c", "a..c", "a.bnVsbA.c", "a._w.c"])
def test_a_pass_that_says_nothing_readable_is_still_tried(prism, monkeypatch, token):
    info = {"clusterIp": {"ipv4": {"value": "10.0.0.1"}}, "jwtToken": token}
    monkeypatch.setattr(prism, "_call", lambda *a, **k: type("R", (), {"json": lambda self: {"data": info}})())
    door = prism._regions_door({"recoveryPointExtId": "x"}, {})
    assert door.claims == {} and door.ways[0] == ("v4.0", "Cookie")


def test_long_lists_of_changes_are_checked_more(lab, mock, monkeypatch):
    monkeypatch.setattr(changes, "MANY", 3)
    lab.backup()
    lab.write(3 * MiB, b"x")
    assert lab.backup() < 2  # the usual sample
    for i in range(1, 6):
        lab.write(i * 5 * MiB, b"y")
    assert 15 < lab.backup() < 18  # 256 blocks of 64 KiB
    assert "read only what changed" in lab.log


def test_a_cluster_that_only_hands_out_whole_images(lab, mock):
    mock.parts = False
    lab.backup()
    assert "Later backups have to read whole disks" in lab.log
    assert not mock.rps and not (lab.state / "changes.json").exists()  # nothing is kept for nothing
    mock.parts = True
    lab.backup()
    mock.parts = False  # it stops working later on
    lab.write(0, b"changed")
    assert lab.backup() > 40
    assert not mock.rps


def test_every_full_read_says_why(lab, mock, prism, monkeypatch):
    lab.backup()
    assert "no earlier backup to compare with" in lab.log and "The next backup can be a fast one" in lab.log
    _resize(lab, mock, monkeypatch)
    lab.backup()
    assert "it was replaced or resized" in lab.log

    original = prism.recovery_point

    def renamed(rp):
        data = original(rp)
        for d in data["vmRecoveryPoints"][0]["diskRecoveryPoints"]:
            d["diskExtId"] = "another-id"
        return data

    prism.recovery_point = renamed
    lab.backup()
    assert "Changes of disk SCSI.0 can't be tracked" in lab.log and "lists another-id" in lab.log
    prism.recovery_point = lambda rp: original(rp) | {"vmRecoveryPoints": []}
    lab.backup()
    assert "lists 0 VMs" in lab.log
    prism.recovery_point = original

    # An image in the qcow2 format: the same disk, but not at the same places in the file.
    content = mock.data[lab.disk]
    head = b"QFI\xfb" + bytes(20) + len(content).to_bytes(8, "big")
    mock.data[lab.disk] = head + noise(2 * MiB)
    lab.backup()
    assert "Nutanix delivers it as a qcow2 file" in lab.log


def test_a_wrong_part_is_never_stored(lab, mock, prism):
    lab.backup()
    lab.write(0, b"changed")
    original = prism.open_image

    def shifted(image, part="", start=None):
        r, place = original(image, part, start)
        if part:
            r.headers["Content-Range"] = r.headers["Content-Range"].replace("bytes ", "bytes 1")
        return r, place

    prism.open_image = shifted
    assert lab.backup() > 40 and "read only what changed" not in lab.log


def test_a_failed_or_cancelled_run_keeps_the_last_good_point(lab, mock, prism):
    lab.backup()
    record = lab.record()
    lab.write(MiB, b"changed")
    mock.fail_restore = True
    lab.backup(ok=False)
    mock.fail_restore = False

    def progress(**update):
        if update.get("done"):
            raise Cancelled("cancelled")

    with pytest.raises(Cancelled):
        run_job(prism, lab.repo, lab.job, lab.state, progress)
    assert lab.record() == record and list(mock.rps) == [record["recovery_point"]]
    assert lab.backup() < 2


def test_a_point_that_cannot_be_removed_yet_is_removed_later(lab, mock):
    lab.backup()
    first = lab.record()["recovery_point"]
    mock.fail_on = ("DELETE", first)
    lab.backup()
    assert lab.record()["stale"] == [first] and len(mock.rps) == 2
    mock.fail_on = None
    lab.backup()
    assert lab.record()["stale"] == [] and len(mock.rps) == 1


def test_turning_it_off_removes_the_point(lab, mock):
    lab.backup()
    lab.job.full_read = 0
    assert lab.backup() == 40
    assert not mock.rps and not (lab.state / "changes.json").exists()


def test_disks_changed_around_during_the_snapshot_are_not_tracked(lab, mock, prism):
    lab.vm["disks"].append(mock._disk(1, noise(MiB, 3)))
    original = prism.recovery_point

    def swap(rp):
        a, b = lab.vm["disks"]
        a["diskAddress"], b["diskAddress"] = b["diskAddress"], a["diskAddress"]
        return original(rp)

    prism.recovery_point = swap
    run_job(prism, lab.repo, lab.job, lab.state)
    assert not mock.rps and not (lab.state / "changes.json").exists()


def test_blocks_to_read():
    b = 100
    assert touched([], 1000, b) == ([], [])
    assert touched([(0, 1, False)], 1000, b) == ([0], [])
    assert touched([(99, 2, False)], 1000, b) == ([0, 1], [])
    assert touched([(0, 100, True)], 1000, b) == ([], [0])
    assert touched([(0, 50, True), (50, 50, True)], 1000, b) == ([], [0])  # neighbours count together
    assert touched([(0, 50, True), (51, 49, True)], 1000, b) == ([0], [])
    assert touched([(0, 200, True), (150, 1, False)], 1000, b) == ([1], [0])
    assert touched([(900, 50, True)], 950, b) == ([], [9])  # the short last block
    assert touched([(900, 5000, False), (2000, 5, False)], 950, b) == ([9], [])


def test_deleting_a_job_removes_its_recovery_points(ready, mock):  # noqa: F811
    a = ready.finish(ready("POST", f"jobs/{ready.job}/run", status=202))
    assert a["status"] == "success" and len(mock.rps) == 1
    ready("PUT", f"jobs/{ready.job}", {"name": "N", "vms": ["web1"], "repository": ready.repo, "full_read": 5}, 400)
    assert ready.finish(ready("POST", "cleanup", status=202))["status"] == "success"
    assert len(mock.rps) == 1  # still needed
    ready("DELETE", f"jobs/{ready.job}")
    assert ready.service._unused_points()
    assert ready.finish(ready("POST", "cleanup", status=202))["status"] == "success"
    assert not mock.rps and not ready.service._unused_points()


def test_strange_answers_end(prism, monkeypatch):
    """A list that never ends, or repeats itself, must not keep a backup running forever."""

    def answers(make):
        monkeypatch.setattr(prism, "_regions_from", lambda new, old, offset, door: (make(offset), door))
        return prism.changed_regions({}, {}, 1000)

    same = {"data": [{"offset": 0, "length": 10, "regionType": "REGULAR"}]}
    assert answers(lambda o: same)[-1] == (0, 10, False)
    assert answers(lambda o: {}) == []
    hint = {"metadata": {"extraInfo": [{"name": "nextOffset", "value": "500"}]}}
    late = {"data": [{"offset": 600, "length": 1, "regionType": "REGULAR"}]}
    assert answers(lambda o: hint if o < 500 else late if o < 600 else {}) == [(600, 1, False)]
    with pytest.raises(BackupError):
        answers(lambda o: [])


def test_the_pass_only_goes_to_a_trusted_cluster_member(tmp_path, monkeypatch):
    seen = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append((self.headers.get("Cookie"), self.headers.get("Authorization")))
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"data": []}')

        def log_message(self, *a):
            pass

    server = HTTPServer(("127.0.0.1", 0), H)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*certificate(tmp_path / "tls"))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.handle_error = lambda *a: None
    threading.Thread(target=server.serve_forever, daemon=True).start()
    address = f"127.0.0.1:{server.server_address[1]}"
    monkeypatch.setattr("second_wind.nutanix.refused", refused := set())
    ids = dict.fromkeys(("recoveryPointExtId", "vmRecoveryPointExtId", "diskRecoveryPointExtId"), "x")

    def ask(trusted):
        p = PrismCentral(Nutanix("pc", 9440, "u", "p", trusted_certificates=trusted))
        p._regions_door = lambda new, old: Door(address, "secret-pass", [("v4.0", "Cookie")], {})
        return p.changed_regions(ids, ids, 1000)

    for trusted in ({}, {address: "0" * 64}):
        with pytest.raises(UntrustedCertificate):
            ask(trusted)
    assert seen == [] and refused == {address}  # and the page offers it for review
    assert ask({address: fingerprint_of(address)}) == []
    assert seen == [("NTNX_IGW_SESSION=secret-pass", None)]  # never our own sign-in
    server.shutdown()


@pytest.mark.parametrize("info", [{}, {"jwtToken": "a"}, {"clusterIp": {"ipv4": {"value": "x/y"}}, "jwtToken": "a"}])
def test_a_pass_that_makes_no_sense_is_refused(prism, monkeypatch, info):
    for change in ({}, {"jwtToken": "a; b=c"}, {"jwtToken": "a\r\nX: y"}):
        answer = type("R", (), {"json": lambda self, d=info | change: {"data": d}})
        monkeypatch.setattr(prism, "_call", lambda *a, r=answer, **k: r())
        with pytest.raises(BackupError):
            prism._regions_door({"recoveryPointExtId": "x"}, {})
