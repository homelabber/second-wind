"""Encryption, second copies, deletion protection and copies of the server's own settings."""

import base64
import itertools
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import SIGNER, MiB, noise
from test_end_to_end import restore
from test_web import PASSWORD, Client, ready, service, web  # noqa: F401 - fixtures

from second_wind import copies, storage
from second_wind.backup import run_job
from second_wind.config import Job
from second_wind.copies import copy_job
from second_wind.errors import BackupError
from second_wind.repository import Repository, chunk_name
from second_wind.sealing import SealedStorage, lock_key, new_data_key, open_key, seal, unseal
from second_wind.signing import Signer
from second_wind.storage import AzureStorage, DirectoryStorage, SmbStorage
from second_wind.web import Service, setup_code

KEY = SIGNER.keys[0]


def encrypted(place):
    Repository.init(place, KEY)
    return Repository.open(place, SIGNER, workers=4)


def everything(place):
    names = [n for top in ("chunks", "maps", "backups") for n in place.list(top)]
    return {n: place.read(n) for n in names}


# --- encryption ------------------------------------------------------------


def test_an_encrypted_storage_works_like_any_other_and_shows_nothing(mock, prism, storage, job, tmp_path):
    repo = encrypted(storage)
    disks = [noise(9 * MiB + 512), b"very secret text " * 100_000]
    mock.add_vm("web1", disks)
    job = replace(job, full_read=7)
    assert run_job(prism, repo, job, tmp_path / "state") and run_job(prism, repo, job, tmp_path / "state")
    assert mock.disk_bytes(restore(prism, repo, tmp_path)) == disks
    assert repo.verify(repo.backups())[1:] == ({}, [])
    files = everything(storage)
    assert len(files) > 5
    for name, data in files.items():
        assert data.startswith(b"SWE1") and b"web1" not in data and b"secret" not in data, name
    import hashlib

    assert not any(hashlib.sha256(noise(9 * MiB + 512)[: 4 * MiB]).hexdigest() in n for n in files)
    again = Repository.open(storage, SIGNER)  # the recovery key alone is enough
    assert b"".join(again.read_disk(again.find(again.backups()[-1]["id"])["disks"][0])) == disks[0]
    with pytest.raises(BackupError, match="encrypted"):
        Repository.open(storage, Signer([b"x" * 16]))


def test_nobody_can_make_us_store_backups_in_the_clear(tmp_path):
    place = DirectoryStorage(tmp_path / "r")
    repo = encrypted(place)
    meta = json.loads(place.read("repo.json"))
    place.write("repo.json", json.dumps(meta | {"format": 1}).encode())
    with pytest.raises(BackupError, match="replaced"):
        Repository.open(place, SIGNER, data_key=repo.data_key)
    # A key of the attacker's own is not used either: ours decides.
    place.write("repo.json", json.dumps(meta | {"key": lock_key(b"e" * 32, KEY)}).encode())
    again = Repository.open(place, SIGNER, data_key=repo.data_key)
    assert again.data_key == repo.data_key and again.relock()
    assert open_key(json.loads(place.read("repo.json"))["key"], [KEY]) == repo.data_key and not again.relock()


def test_changed_swapped_or_plain_files_are_refused(tmp_path):
    raw = DirectoryStorage(tmp_path / "r")
    sealed = SealedStorage(raw, new_data_key())
    sealed.write("a/one", b"1" * 100)
    sealed.write("a/two", b"2" * 100)
    one, two = raw.read("a/one"), raw.read("a/two")
    assert one != two and sealed.read("a/one", 100) == b"1" * 100
    with pytest.raises(BackupError, match="larger"):
        sealed.read("a/one", 99)
    for bad in (two, one[:-1], one[:40] + bytes([one[40] ^ 1]) + one[41:], b"", b"SWE1", b"plain", one + b"x"):
        raw.write("a/one", bad)
        with pytest.raises(BackupError):
            sealed.read("a/one")
    assert unseal(b"k" * 32, "n", seal(b"k" * 32, "n", b"x")) == b"x"
    for bad in (None, 5, "", "!!", "é", base64.b64encode(b"SWE1short").decode()):
        assert open_key(bad, [KEY]) is None


@pytest.mark.parametrize(
    "bad", [b"[]", b"{", b'{"format": 9}', b'{"format": 1}', b'{"format": 1, "chunk_size": 5}', b"1"]
)
def test_a_broken_repo_file_gives_a_message(tmp_path, bad):
    place = DirectoryStorage(tmp_path / "r")
    place.write("repo.json", bad)
    with pytest.raises(BackupError):
        Repository.open(place, SIGNER)


def test_encrypted_storage_in_the_pages(ready, service, tmp_path):  # noqa: F811
    form = {"name": "Safe", "type": "directory", "path": str(tmp_path / "safe")}
    assert ready("POST", "repositories", form, 409)["empty"]
    form |= {"create": True, "encrypt": True}
    assert "Save your recovery key first" in ready("POST", "repositories", form, 400)["error"]
    ready("POST", "signing/saved")
    safe = ready("POST", "repositories", form)["id"]
    shown = next(r for r in ready("GET", "overview")["repositories"] if r["id"] == safe)
    assert shown["has_data_key"] is True and "data_key" not in shown
    job = ready("POST", "jobs", {"name": "S", "vms": ["web1"], "repository": safe})["id"]
    assert ready.finish(ready("POST", f"jobs/{job}/run", status=202))["status"] == "success"

    # Changing the key: the old one opens nothing any more, the new one does.
    [old] = ready("POST", "signing/keys", {"current": PASSWORD})["keys"]
    keep = [b["fingerprint"] for b in ready("GET", "backups")["backups"]]
    done = ready.finish(ready("POST", "signing/replace", {"current": PASSWORD, "keep": keep}, 202))
    assert done["status"] == "success", done
    [new] = ready("POST", "signing/keys", {"current": PASSWORD})["keys"]
    assert ready.finish(ready("POST", f"jobs/{job}/run", status=202))["status"] == "success"

    s = Service(tmp_path / "second", service.prism_factory)
    other = Client(s)
    other("POST", "setup", {"code": setup_code(s.settings), "password": PASSWORD})
    form = {"name": "Safe", "type": "directory", "path": str(tmp_path / "safe")}
    assert other("POST", "repositories", form, 409)["sealed"]
    assert other("POST", "repositories", form | {"recovery_key": old}, 409)["sealed"]
    assert "typing" in other("POST", "repositories", form | {"recovery_key": "abc"}, 400)["error"]
    assert other("POST", "repositories", form | {"recovery_key": new})["id"]
    assert len(other("GET", "backups")["backups"]) == 2
    s.runner.shutdown(10)

    # Editing works without typing the key again, but not to put something unencrypted in its place.
    ready("PUT", f"repositories/{safe}", form | {"name": "Safer"})
    plain = form | {"path": str(tmp_path / "nas")}
    assert "not" in ready("PUT", f"repositories/{safe}", plain, 400)["error"]


def test_two_vms_writing_the_same_block_share_its_fate(repo, monkeypatch):
    """If the write fails, the backup that only waited for it must not believe it was stored."""
    import threading
    from concurrent.futures import ThreadPoolExecutor

    entered, go, real = threading.Event(), threading.Event(), repo.storage.write
    data = noise(repo.chunk_size)
    repo._known_chunks()

    def write(name, content):
        entered.set()
        go.wait(5)
        raise OSError("disk full")

    monkeypatch.setattr(repo.storage, "write", write)
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(repo.store_chunk, data)
        assert entered.wait(5)
        second = pool.submit(repo.store_chunk, data)
        go.set()
        for f in (first, second):
            with pytest.raises(OSError):
                f.result(5)
    monkeypatch.setattr(repo.storage, "write", real)
    digest, written = repo.store_chunk(data)
    assert written and repo.store_chunk(data) == (digest, 0) and repo.read_chunk(digest, len(data)) == data


# --- second copies ---------------------------------------------------------


@pytest.fixture
def pair(mock, prism, storage, tmp_path):
    """A job that stores on a local folder and copies to an encrypted storage of each kind."""
    first = DirectoryStorage(tmp_path / "first")
    Repository.init(first)
    source = Repository.open(first, SIGNER, workers=4)
    target = encrypted(storage)
    job = Job("nightly", ["web*"], "r", full_read=7, copy={"repository": "c", "retention": {}}, id="j")
    vm = mock.add_vm("web1", [noise(40 * MiB), bytes(5 * MiB)])

    def write(text, offset=9 * MiB):
        disk = vm["disks"][0]["backingInfo"]["diskExtId"]
        mock.data[disk] = mock.data[disk][:offset] + text + mock.data[disk][offset + len(text) :]

    return SimpleNamespace(
        source=source,
        target=target,
        job=job,
        vm=vm,
        write=write,
        backup=lambda: run_job(prism, source, job, tmp_path / "state"),
        reopen=lambda: Repository.open(storage, SIGNER, workers=4),
    )


def test_a_copy_is_complete_and_the_next_one_only_adds_changes(pair, mock, prism, tmp_path, monkeypatch):
    assert pair.backup() and copy_job(pair.source, pair.target, pair.job) == (1, 0)
    reads = []
    real = Repository.read_chunk
    monkeypatch.setattr(Repository, "read_chunk", lambda self, *a: reads.append(a) or real(self, *a))
    pair.write(b"changed")
    assert pair.backup()
    reads.clear()
    paused = []
    target = pair.reopen()
    assert copy_job(pair.source, target, pair.job, pause=paused.append) == (1, 0)
    assert len(reads) == 1 and sum(paused) > 0  # not even read again
    assert copy_job(pair.source, target, pair.job) == (0, 0)
    a, b = pair.source.backups(), target.backups()
    assert [x["id"] for x in a] == [x["id"] for x in b] and all(x["trusted"] for x in b)
    assert mock.disk_bytes(restore(prism, target, tmp_path)) == mock.disk_bytes(pair.vm["extId"])
    assert target.verify(b)[1:] == ({}, [])


def test_copies_have_their_own_retention(pair):
    job = replace(pair.job, retention={"last": 1}, copy=pair.job.copy | {"retention": {"last": 3}})
    for i in range(5):
        pair.write(b"%d" % i)
        assert pair.backup()
        if i == 2:
            assert copy_job(pair.source, pair.target, job) == (3, 0)
    ids = [b["id"] for b in pair.source.backups()]
    assert copy_job(pair.source, pair.target, job) == (2, 0)
    assert [b["id"] for b in pair.target.backups()] == ids[2:]
    assert copy_job(pair.source, pair.target, job) == (0, 0)  # what expired there is not copied again
    assert pair.target.verify(pair.target.backups())[1:] == ({}, [])


def test_damage_is_not_copied(pair):
    pair.backup()
    pair.write(b"changed")
    pair.backup()
    first, last = (pair.source.load(b) for b in pair.source.backups())
    only_new = next(c for c, d in zip(last["disks"][0]["chunks"], first["disks"][0]["chunks"], strict=True) if c != d)
    pair.source.storage.write(chunk_name(only_new), b"rubbish")
    assert copy_job(pair.source, pair.target, pair.job) == (1, 1)
    assert [b["id"] for b in pair.target.backups()] == [first["id"]]


def test_a_backup_that_expires_while_it_is_copied_is_no_error(pair, monkeypatch):
    pair.backup()
    pair.write(b"changed")
    pair.backup()
    newest = pair.source.backups()[-1]
    real = copies.copy_backup

    def copy(source, target, b, *rest):
        if b["id"] == newest["id"]:
            source.forget(b)
        return real(source, target, b, *rest)

    monkeypatch.setattr(copies, "copy_backup", copy)
    assert copy_job(pair.source, pair.target, pair.job) == (1, 0)


def test_untrusted_backups_and_other_vms_are_not_copied(pair, mock):
    mock.add_vm("db1", [noise(MiB, 3)])
    pair.backup()
    pair.source.signer = Signer([b"z" * 16])
    assert copy_job(pair.source, pair.target, pair.job) == (0, 0)


def test_giving_up_when_the_storage_is_gone(pair, monkeypatch):
    for i in range(5):
        pair.write(b"%d" % i)
        pair.backup()

    def broken(*a):
        raise OSError("gone")

    monkeypatch.setattr(pair.target, "commit", broken)
    with pytest.raises(BackupError, match="3 backups in a row"):
        copy_job(pair.source, pair.target, pair.job)


def test_a_job_makes_its_second_copy_by_itself(ready, mock, tmp_path):  # noqa: F811
    second = ready(
        "POST", "repositories", {"name": "Two", "type": "directory", "path": str(tmp_path / "two"), "create": True}
    )["id"]
    job = {"name": "Nightly", "vms": ["web1"], "repository": ready.repo, "copy": {"repository": second}}
    ready("PUT", f"jobs/{ready.job}", job | {"copy": {"repository": ready.repo}}, 400)
    ready("PUT", f"jobs/{ready.job}", job | {"copy": {"repository": "nope"}}, 400)
    ready("PUT", f"jobs/{ready.job}", job)
    assert "Nightly" in ready("DELETE", f"repositories/{second}", status=400)["error"]
    assert ready.finish(ready("POST", f"jobs/{ready.job}/run", status=202))["status"] == "success"
    copy = next(a for a in ready("GET", "activities") if a["kind"] == "copy")
    assert ready.finish(copy)["message"] == "1 backup copied"
    assert {b["repository"] for b in ready("GET", "backups")["backups"]} == {ready.repo, second}
    assert ready.finish(ready("POST", f"jobs/{ready.job}/copy", status=202))["message"] == "Already up to date"
    row = ready("GET", "report")["vms"][0]
    assert (row["name"], row["backups"], row["places"], row["jobs"]) == ("web1", 1, 2, ["Nightly"])


# --- locks in Azure --------------------------------------------------------


class LockingContainer:
    """Azure's rules for a container with version-level immutability, which the emulator doesn't have."""

    container_name = "c"

    def __init__(self, supported=True):
        self.files, self.count, self.now, self.supported = {}, itertools.count(), datetime.now(UTC), supported

    def get_container_properties(self):
        return SimpleNamespace(immutable_storage_with_versioning_enabled=self.supported)

    def _current(self, name):
        from azure.core.exceptions import ResourceNotFoundError

        for v in self.files.get(name, []):
            if v.is_current_version:
                return v
        raise ResourceNotFoundError(name)

    def upload_blob(self, name, data, overwrite=False, standard_blob_tier=None, immutability_policy=None):
        versions = self.files.setdefault(name, [])
        for v in versions:
            v.is_current_version = None
        versions.append(
            SimpleNamespace(
                name=name,
                data=data,
                version_id=f"{next(self.count):06}",
                is_current_version=True,
                immutability_policy=immutability_policy or SimpleNamespace(expiry_time=None, policy_mode=None),
            )
        )

    def download_blob(self, name, version_id=None):
        from azure.core.exceptions import ResourceNotFoundError

        found = [v for v in self.files.get(name, []) if v.version_id == version_id] if version_id else []
        if version_id and not found:
            raise ResourceNotFoundError(name)
        v = found[0] if version_id else self._current(name)
        return SimpleNamespace(size=len(v.data), readall=lambda: v.data)

    def list_blob_names(self, name_starts_with):
        return [n for n in sorted(self.files) if n.startswith(name_starts_with) and self._has(n)]

    def _has(self, name):
        return any(v.is_current_version for v in self.files[name])

    def list_blobs(self, name_starts_with, include):
        for name in sorted(self.files):
            if name.startswith(name_starts_with):
                yield from [v for v in list(self.files[name]) if "versions" in include or v.is_current_version]

    def delete_blob(self, name):
        self._current(name).is_current_version = None  # it stays, as a previous version

    def get_blob_client(self, name, version_id=None):
        def delete_blob():
            if not version_id:
                return self.delete_blob(name)
            v = next(v for v in self.files[name] if v.version_id == version_id)
            until = v.immutability_policy.expiry_time
            assert not (until and until > self.now and v.immutability_policy.policy_mode == "Locked"), "still locked"
            self.files[name].remove(v)

        def set_immutability_policy(policy):
            v = self._current(name)
            before = v.immutability_policy
            assert before.policy_mode != "Locked" or policy.expiry_time >= before.expiry_time
            v.immutability_policy = policy

        return SimpleNamespace(
            delete_blob=delete_blob,
            set_immutability_policy=set_immutability_policy,
            delete_immutability_policy=lambda: None,
            upload_blob=lambda data, **kw: self.upload_blob(name, data, **kw),
        )


@pytest.fixture
def clock(monkeypatch):
    """Lets days pass, for the storage and for Azure."""
    shift = SimpleNamespace(days=0)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) + timedelta(days=shift.days)

    monkeypatch.setattr(storage, "datetime", Clock)
    return shift


@pytest.fixture
def locked(mock, prism, tmp_path, clock):
    container = LockingContainer()
    place = AzureStorage(container, prefix="p", lock_days=10)
    repo = encrypted(place)
    vm = mock.add_vm("web1", [noise(20 * MiB)])

    def later(days):
        clock.days += days
        container.now = datetime.now(UTC) + timedelta(days=clock.days)

    def backup(**job):
        return run_job(prism, repo, Job("n", ["web1"], "r", full_read=0) if not job else job["job"], tmp_path / "state")

    return SimpleNamespace(container=container, place=place, repo=repo, vm=vm, later=later, backup=backup)


def locks(container, top="p/chunks/"):
    return [v.immutability_policy for v in container.list_blobs(top, []) if v.is_current_version]


def test_every_file_of_a_backup_is_locked_and_old_blocks_are_renewed(locked):
    assert locked.backup()
    for top in ("p/chunks/", "p/maps/", "p/backups/"):
        assert locks(locked.container, top)
        for p in locks(locked.container, top):
            assert p.policy_mode == "Locked" and p.expiry_time > locked.container.now + timedelta(days=16)
    assert not locked.container.files["p/repo.json"][0].immutability_policy.expiry_time
    before = locks(locked.container)
    locked.later(3)
    assert locked.backup() and locks(locked.container) == before  # still enough: no need to touch them
    locked.later(6)
    assert locked.backup()
    assert all(p.expiry_time > locked.container.now + timedelta(days=10) for p in locks(locked.container))


def test_deleted_and_overwritten_backups_come_back(locked):
    locked.backup()
    good = everything(locked.repo.storage)  # as it reads, because encrypting again gives other bytes
    summary = next(n for n in good if n.startswith("backups/"))
    for i, name in enumerate(good):  # an attacker with the key to the storage account
        if i % 2:
            locked.place.write(name, b"ransom")
        else:
            locked.place.delete(name)
    locked.place.write(summary, b"ransom")
    with pytest.raises(BackupError):
        locked.repo.backups()
    assert locked.repo.recover() == (len(good), 0)
    assert everything(locked.repo.storage) == good
    assert locked.repo.verify(locked.repo.backups())[1:] == ({}, [])
    assert locked.repo.recover() == (0, 0)


def test_recovery_in_an_unencrypted_storage_ignores_forgeries(mock, prism, tmp_path):
    place = AzureStorage(LockingContainer(), lock_days=5)
    Repository.init(place)
    repo = Repository.open(place, SIGNER)
    mock.add_vm("web1", [noise(9 * MiB)])
    assert run_job(prism, repo, Job("n", ["web1"], "r", full_read=0), tmp_path / "state")
    good = everything(place)
    evil = Repository.open(place, Signer([b"evil" * 4]))
    summary = {k: v for k, v in repo.backups()[0].items() if k not in copies.OURS}
    evil.commit(summary, [[None] * 3])  # the same id, but signed by someone else
    evil.commit(summary, [[None] * 3])
    assert repo.recover() == (2, 0) and everything(place) == good


def test_old_versions_go_away_once_their_lock_has_run_out(locked):
    locked.backup()
    locked.repo.forget(locked.repo.backups()[0])
    locked.repo.collect_garbage()
    kept = sum(map(len, locked.container.files.values()))
    assert not list(locked.place.list("chunks")) and kept > 5  # deleted for us, still there for a recovery
    locked.later(20)
    locked.repo.collect_garbage()
    assert [n for n, v in locked.container.files.items() if v] == ["p/repo.json"]


def test_retention_goes_on_when_azure_refuses_to_delete(locked, monkeypatch):
    from azure.core.exceptions import ResourceExistsError

    def refuse(name):
        e = ResourceExistsError("no")
        e.error_code = refuse.code
        raise e

    monkeypatch.setattr(locked.container, "delete_blob", refuse)
    refuse.code = "BlobImmutableDueToPolicy"
    locked.place.delete("chunks/x")
    refuse.code = "LeaseIdMissing"
    with pytest.raises(ResourceExistsError):
        locked.place.delete("chunks/x")


def test_a_container_that_can_not_lock_is_refused():
    AzureStorage(LockingContainer(), lock_days=5).check_locks()
    with pytest.raises(BackupError, match="version-level"):
        AzureStorage(LockingContainer(supported=False), lock_days=5).check_locks()


# --- snapshots of a Synology ------------------------------------------------


def test_snapshots_of_the_nas_are_watched(monkeypatch):
    place = SmbStorage("nas", "backup", "nutanix", "u", "p", snapshot_days=2)
    now = datetime.now(UTC)
    names = ["GMT+01-2020.01.02-03.04.05", "@eaDir", "GMT-05-2020.99.99-00.00.00"]
    monkeypatch.setattr(place, "_run", lambda action: [*names])
    assert place.snapshots() == [datetime(2020, 1, 2, 2, 4, 5, tzinfo=UTC)]
    assert "2020-01-02" in place.protection_problem()
    names.append(f"GMT-05-{now - timedelta(hours=6):%Y.%m.%d-%H.%M.%S}")
    assert place.protection_problem() == ""
    names.clear()
    assert "there are none" in place.protection_problem()

    def fail(action):
        raise FileNotFoundError

    monkeypatch.setattr(place, "_run", fail)
    assert "Make snapshot visible" in place.protection_problem()
    place.snapshot_days = 0
    assert place.protection_problem() == ""


def test_real_snapshot_folder_and_space(storage):
    if isinstance(storage, SmbStorage):
        storage.snapshot_days = 1
        assert "can't be seen" in storage.protection_problem()
    if isinstance(storage, AzureStorage):
        assert storage.space() is None
        return
    storage.write("x/y", b"1")
    free, total = storage.space()
    assert 0 < free <= total


# --- the server's own settings ----------------------------------------------


def test_a_lost_server_is_back_with_its_recovery_key(ready, service, mock, tmp_path):  # noqa: F811
    assert ready.finish(ready("POST", f"jobs/{ready.job}/run", status=202))["status"] == "success"
    folder = Path(tmp_path / "nas" / "server")
    [file] = folder.rglob("*.bin")
    data = file.read_bytes()
    assert data.startswith(b"SWE1") and b"Nightly" not in data and b"password" not in data
    ready.finish(ready("POST", f"jobs/{ready.job}/run", status=202))
    assert list(folder.rglob("*.bin")) == [file]  # nothing changed, so no new copy
    [key] = ready("POST", "signing/keys", {"current": PASSWORD})["keys"]

    s = Service(tmp_path / "second", service.prism_factory)
    new = Client(s)
    new("POST", "setup", {"code": setup_code(s.settings), "password": "another long password"})
    repo = new("POST", "repositories", {"name": "Old", "type": "directory", "path": str(tmp_path / "nas")})["id"]
    ask = {"key": key, "current": "another long password"}
    assert "password" in new("POST", f"repositories/{repo}/server", ask | {"current": PASSWORD}, 400)["error"]
    other = new("POST", "signing/keys", {"current": "another long password"})["keys"][0]
    assert "no copy" in new("POST", f"repositories/{repo}/server", ask | {"key": other}, 400)["error"]
    found = new("POST", f"repositories/{repo}/server", ask)
    assert found["jobs"] == ["Nightly"] and found["storages"] == ["NAS"] and "password" not in json.dumps(found)
    assert datetime.fromisoformat(found["saved"]) > datetime.now(UTC) - timedelta(minutes=5)
    assert not new("GET", "overview")["jobs"]
    new("POST", f"repositories/{repo}/server", ask | {"apply": True})
    o = new("GET", "overview")
    assert [j["name"] for j in o["jobs"]] == ["Nightly"] and o["nutanix"]["has_password"]
    assert all(b["trusted"] for b in new("GET", "backups")["backups"])
    assert new.finish(new("POST", f"jobs/{o['jobs'][0]['id']}/run", status=202))["status"] == "success"
    new("POST", "logout")
    new("POST", "login", {"password": "another long password"})  # still the one chosen here
    s.runner.shutdown(10)


def test_only_the_last_copies_of_the_settings_are_kept(ready, tmp_path):  # noqa: F811
    for i in range(14):
        ready("PUT", "limits", {"mbps": i + 1})
        ready.service.save_own_settings()
    files = sorted((tmp_path / "nas" / "server").rglob("*.bin"))
    assert len(files) == 10
    files[-1].write_bytes(b"damaged")
    [key] = ready("POST", "signing/keys", {"current": PASSWORD})["keys"]
    assert ready("POST", f"repositories/{ready.repo}/server", {"key": key, "current": PASSWORD})["jobs"] == ["Nightly"]
