"""Recovery keys: writing them down, losing the server, losing the key."""

import json
from pathlib import Path

import pytest
from conftest import MiB, noise
from test_web import PASSWORD, Client, ready, service, web  # noqa: F401 - fixtures

from second_wind.errors import BackupError
from second_wind.signing import Signer, key_text, new_key, parse_key
from second_wind.storage import DirectoryStorage
from second_wind.web import Service, setup_code


def test_a_key_survives_being_written_down():
    for _ in range(200):
        key = new_key()
        text = key_text(key)
        assert len(text) == 39 and parse_key(text) == key
        sloppy = text.lower().replace("-", " ").replace("o", "0").replace("i", "1").replace("b", "8")
        assert parse_key(sloppy) == key


@pytest.mark.parametrize("change", [lambda t: "", lambda t: t[:-1], lambda t: t + "A", lambda t: "é" + t[1:]])
def test_a_mistyped_key_is_refused(change):
    with pytest.raises(BackupError, match="recovery key"):
        parse_key(change(key_text(new_key())))


def test_one_wrong_letter_is_noticed():
    text = key_text(new_key())
    for i, c in enumerate(text):
        if c != "-":
            with pytest.raises(BackupError):
                parse_key(text[:i] + ("A" if c != "A" else "C") + text[i + 1 :])


@pytest.fixture
def replacement(ready, service, tmp_path):  # noqa: F811
    """A backup made by the first server, and a second server connected to the same storage."""
    assert ready.finish(ready("POST", f"jobs/{ready.job}/run", status=202))["status"] == "success"
    s = Service(tmp_path / "second", service.prism_factory)
    new = Client(s)
    new("POST", "setup", {"code": setup_code(s.settings), "password": PASSWORD})
    new.repo = new("POST", "repositories", {"name": "NAS", "type": "directory", "path": str(tmp_path / "nas")})["id"]
    new.first = ready
    yield new
    s.runner.shutdown(10)


def keys(client):
    return client("POST", "signing/keys", {"current": PASSWORD})["keys"]


def test_a_new_server_needs_the_recovery_key(replacement):
    new = replacement
    [b] = new("GET", "backups")["backups"]
    assert not b["trusted"]
    path = f"repositories/{new.repo}/backups/{b['id']}/disks/0"
    assert "not signed" in new("GET", path, status=400)["error"]
    checked = new.finish(new("POST", f"repositories/{new.repo}/verify", status=202))
    assert checked["status"] == "failed" and "Left out 1" in checked["message"]

    [key] = keys(new.first)
    assert "password" in new("POST", "signing/adopt", {"key": key, "current": "wrong"}, 400)["error"]
    new("POST", "signing/adopt", {"key": key, "current": PASSWORD})
    assert new("GET", "backups")["backups"][0]["trusted"]
    assert new.http.get("/api/" + path).data == noise(9 * MiB)
    # The new server's own key had signed nothing, so there is still just one key, and the person has it.
    assert keys(new) == [key] and new("GET", "overview")["key_saved"]


def test_a_key_already_in_use_is_kept(replacement):
    new, own = replacement, keys(replacement)
    new.service.settings.change(lambda d: d["signing"].update(used=True))
    [key] = keys(new.first)
    new("POST", "signing/adopt", {"key": key, "current": PASSWORD})
    assert keys(new) == [key, *own] and not new("GET", "overview")["key_saved"]
    new("POST", "signing/saved")
    assert new("GET", "overview")["key_saved"]


def test_a_key_that_fits_no_backup_is_refused(replacement):
    before = keys(replacement)
    r = replacement("POST", "signing/adopt", {"key": key_text(new_key()), "current": PASSWORD}, 400)
    assert "No backup" in r["error"] and keys(replacement) == before


def test_without_the_key_a_person_can_vouch_for_one_backup(replacement, tmp_path):
    new = replacement
    [b] = new("GET", "backups")["backups"]
    for wrong in ([], ["0" * 64], [{}], "x"):
        new("POST", "signing/accept", {"fingerprints": wrong, "current": PASSWORD}, 400)
    new("POST", "signing/accept", {"fingerprints": [b["fingerprint"]], "current": "wrong"}, 400)
    new("POST", "signing/accept", {"fingerprints": [b["fingerprint"]], "current": PASSWORD})
    assert new("GET", "backups")["backups"][0]["trusted"]
    # That trust is for this exact content, not for whatever takes its place later.
    [file] = Path(tmp_path / "nas" / "backups").glob("*/*.json")
    file.write_text(json.dumps(json.loads(file.read_text()) | {"written": 1}))
    path = f"repositories/{new.repo}/backups/{b['id']}/disks/0"
    assert "not signed" in new("GET", path, status=400)["error"]


def test_keys_stay_on_the_server(ready, service, tmp_path):  # noqa: F811
    ready.finish(ready("POST", f"jobs/{ready.job}/run", status=202))
    [key] = keys(ready)
    raw = parse_key(key)
    for f in Path(tmp_path / "nas").rglob("*"):
        if f.is_file():
            data = f.read_bytes()
            assert key.encode() not in data and raw not in data and raw.hex().encode() not in data
    for path in ("overview", "backups", "activities"):
        assert key not in json.dumps(ready("GET", path))
    assert "password" in ready("POST", "signing/keys", {"current": "wrong"}, 400)["error"]
    ready("POST", "logout")
    ready("POST", "signing/keys", {"current": PASSWORD}, 401)


def backup(client):
    assert client.finish(client("POST", f"jobs/{client.job}/run", status=202))["status"] == "success"


def replace(client, keep, status=202):
    r = client("POST", "signing/replace", {"keep": keep, "current": PASSWORD}, status)
    return client.finish(r) if status == 202 else r


def trust(client):
    return {b["id"]: b["trusted"] for b in client("GET", "backups")["backups"]}


def forge(folder, key, name="forged"):
    """What someone with a leaked key and access to the storage can do."""
    [file, *_] = sorted((folder / "backups").glob("*/*.json"))
    s = json.loads(file.read_text()) | {"id": name, "vm_name": "evil"}
    s["signature"] = Signer([parse_key(key)]).sign(s, json.loads((folder / "repo.json").read_text())["chunk_size"])
    file.with_name(f"{name}.json").write_text(json.dumps(s))
    maps = folder / "maps" / file.parent.name
    (maps / f"{name}.zst").write_bytes((maps / f"{file.stem}.zst").read_bytes())


def test_replacing_a_leaked_key(ready, service, tmp_path):  # noqa: F811
    backup(ready)
    [old] = keys(ready)
    ready("POST", "signing/saved")
    forge(tmp_path / "nas", old)
    shown = ready("GET", "backups")["backups"]
    assert len(shown) == 2 and all(b["trusted"] for b in shown)  # the leak at work
    [mine] = [b for b in shown if b["id"] != "forged"]
    path = f"repositories/{ready.repo}/backups/{mine['id']}/disks/0"

    ready("POST", "signing/replace", {"keep": [mine["fingerprint"]], "current": "wrong"}, 400)
    for wrong in (None, "x", [{}], [5]):
        replace(ready, wrong, 400)
    assert keys(ready) == [old]

    done = replace(ready, [mine["fingerprint"]])
    assert done["status"] == "warning" and "1 backup signed" in done["message"]
    [new] = keys(ready)
    assert new != old and not ready("GET", "overview")["key_saved"]
    assert trust(ready) == {mine["id"]: True, "forged": False}
    assert ready.http.get("/api/" + path).data == noise(9 * MiB)
    # Signed for real, not just trusted here, so a replacement server would accept it with the new key.
    assert service.settings.get("signing")["accepted"] == []
    assert service.repo(ready.repo, Signer([parse_key(new)])).find(mine["id"])
    # The old key is worthless now, also when someone gets the person to enter it again.
    forge(tmp_path / "nas", old, "later")
    assert trust(ready)["later"] is False
    assert "replaced" in ready("POST", "signing/adopt", {"key": old, "current": PASSWORD}, 400)["error"]
    for text in (json.dumps(done), json.dumps(ready("GET", f"activities/{done['id']}"))):
        assert old not in text and new not in text
    backup(ready)
    assert sum(trust(ready).values()) == 2


def test_storage_that_forbids_changes(ready, service, monkeypatch):  # noqa: F811
    backup(ready)
    [b] = ready("GET", "backups")["backups"]
    write = DirectoryStorage.write

    def refuse(self, name, data):
        if name.startswith("backups/"):
            raise PermissionError(1, "immutable")
        write(self, name, data)

    monkeypatch.setattr(DirectoryStorage, "write", refuse)
    done = replace(ready, [b["fingerprint"]])
    assert done["status"] == "failed" and "this server only" in done["message"]
    assert trust(ready) == {b["id"]: True}
    monkeypatch.undo()
    # The next replacement picks it up.
    assert replace(ready, [b["fingerprint"]])["status"] == "success"
    assert service.settings.get("signing")["accepted"] == [] and trust(ready) == {b["id"]: True}


def test_nothing_changes_if_a_storage_cannot_be_read(ready, tmp_path):  # noqa: F811
    backup(ready)
    [b], before = ready("GET", "backups")["backups"], keys(ready)
    (tmp_path / "nas").rename(tmp_path / "away")
    done = replace(ready, [b["fingerprint"]])
    assert done["status"] == "failed" and "Nothing was changed" in done["message"] and keys(ready) == before
    (tmp_path / "away").rename(tmp_path / "nas")
    (tmp_path / "nas" / "backups" / "junk.json").write_text("junk")  # but a planted file must not prevent it
    assert replace(ready, [b["fingerprint"]])["status"] == "success" and trust(ready) == {b["id"]: True}


def test_a_backup_swapped_during_the_change_is_not_signed(ready, service, tmp_path):  # noqa: F811
    backup(ready)
    repo = service.repo(ready.repo)
    [b] = repo.backups()
    [file] = (tmp_path / "nas" / "backups").glob("*/*.json")
    file.write_text(json.dumps(json.loads(file.read_text()) | {"vm_name": "evil"}))
    with pytest.raises(BackupError, match="changed"):
        repo.sign_again(b)
    assert not repo.backups()[0]["trusted"]


def test_no_replacement_during_a_backup(ready, service, mock):  # noqa: F811
    mock.slow = 0.05
    a = ready("POST", f"jobs/{ready.job}/run", status=202)
    assert "Wait" in replace(ready, [], 400)["error"]
    mock.slow = 0
    ready.finish(a)
