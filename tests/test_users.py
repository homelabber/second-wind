"""Users, roles, two-factor sign-in and the audit log, including attempts to get around them."""

import csv
import io
import json
import re
import stat
import threading
import time

import pytest
from test_web import PASSWORD, Client, ready, service, web  # noqa: F401 - fixtures

from second_wind import audit, users
from second_wind.__main__ import main
from second_wind.audit import WORDS, Audit
from second_wind.users import OPERATOR, VIEWER, needed_for, setup_code, step_of, totp
from second_wind.web import OPEN_PATHS, SECTIONS, Service

THEIRS = "their own password"


def add(web, name, role):
    """Another user, signed in on another computer."""
    user_id = web("POST", "users", {"name": name, "role": role, "password": THEIRS, "current": PASSWORD})["id"]
    c = Client(web.service)
    c("POST", "login", {"name": name, "password": THEIRS})
    c.id = user_id
    return c


def entries(web):
    return [(e["user"], e["text"], e["ok"]) for e in web("GET", "audit")]


@pytest.fixture
def clock(monkeypatch):
    """Time that only moves when told to, as codes depend on it."""

    class Clock:
        now = time.time()

    monkeypatch.setattr(users.time, "time", lambda: Clock.now)
    return Clock


def turn_on(c, password=PASSWORD):
    secret = c("POST", "two-factor/start", {"current": password})["secret"]
    codes = c("POST", "two-factor/confirm", {"code": now_code(secret)})["codes"]
    return secret, codes


def now_code(secret):
    return totp(secret, int(users.time.time()) // 30)


# --- roles


def urls(app):
    for rule in app.url_map.iter_rules():
        if rule.rule.startswith("/api/") and rule.rule not in OPEN_PATHS:
            path = re.sub("<[^>]+>", "x", rule.rule.replace("<int:index>", "0"))
            for method in rule.methods - {"HEAD", "OPTIONS"}:
                yield rule.endpoint, method, path


def test_every_address_is_closed_to_lower_roles(web):
    viewer, operator = add(web, "vic", "viewer"), add(web, "olga", "operator")
    refused = {"viewer": 0, "operator": 0}
    for endpoint, method, path in urls(web.http.application):
        for role, c in (("viewer", viewer), ("operator", operator)):
            if not users.may(role, needed_for(endpoint)):
                assert c.http.open(path, method=method, json={}).status_code == 403, (role, method, path)
                refused[role] += 1
    assert refused["viewer"] > refused["operator"] > 25
    names = {e for e, _, _ in urls(web.http.application)}
    assert names >= VIEWER | OPERATOR and not VIEWER & OPERATOR  # no misspelled ones


def test_what_lower_roles_may_do_is_a_short_list():
    """Widening this must be a decision, not an accident."""
    assert {"overview", "vms", "backups", "report", "activities", "one_activity"} | {
        "logout", "password", "start_two_factor", "confirm_two_factor", "stop_two_factor", "new_codes",
    } == VIEWER  # fmt: skip
    assert not {"replace", "prune", "remove_storage", "show_keys", "users", "audit", "unlock"} & OPERATOR
    assert needed_for("something new") == "admin" and not users.may("nonsense", "viewer")


def test_an_operator_can_do_the_daily_work(ready):
    o, v = add(ready, "olga", "operator"), add(ready, "vic", "viewer")
    done = o.finish(o("POST", f"jobs/{ready.job}/run", status=202))
    assert done["status"] == "success" and done["user"] == "olga"
    backup = o("GET", "backups")["backups"][0]
    at = f"repositories/{ready.repo}/backups/{backup['id']}"
    a = o("POST", at + "/restore", {"name": "again"}, 202)
    assert o.finish(a)["status"] == "success"
    assert o.http.get(f"/api/{at}/disks/0").status_code == 200
    assert v.http.get(f"/api/{at}/disks/0").status_code == 403 and v("GET", "backups")["backups"]
    v("POST", at + "/restore", {"name": "third"}, 403)
    o("POST", at + "/replace", {}, 403)
    o.finish(o("POST", f"repositories/{ready.repo}/verify", {}, 202))
    o("POST", f"repositories/{ready.repo}/verify", {"repair": True}, 403)  # would remove blocks
    assert ("olga", "Started a check of storage NAS", False) in entries(ready)
    assert not any(a["kind"] == "replace" for a in ready("GET", "activities"))


def test_others_are_not_told_how_this_server_signs_in(ready):
    seen = add(ready, "vic", "viewer")("GET", "overview")
    assert seen["nutanix"] == {"host": "127.0.0.1"} and set(seen["alerts"]) == {"when", "problem"}
    assert seen["me"]["role"] == "viewer" and "username" not in json.dumps(seen)
    assert "password_hash" not in json.dumps([seen, ready("GET", "overview"), ready("GET", "users")])


def test_changes_to_a_user_count_at_once(web):
    c = add(web, "olga", "operator")
    c("GET", "clusters", status=400)  # allowed, though Nutanix isn't connected
    change = {"name": "Olga B", "role": "viewer", "current": PASSWORD}
    web("PUT", "users/" + c.id, change)
    c("GET", "clusters", status=403)
    assert c("GET", "overview")["me"]["name"] == "Olga B"
    web("PUT", "users/" + c.id, change | {"password": "a new one for her"})
    c("GET", "overview", status=401)
    c("POST", "login", {"name": "olga b", "password": THEIRS}, 400)
    c("POST", "login", {"name": "olga b", "password": "a new one for her"})
    web("POST", f"users/{c.id}/remove", {"current": PASSWORD})
    c("GET", "overview", status=401)
    c("POST", "login", {"name": "olga b", "password": "a new one for her"}, 400)


def test_a_borrowed_browser_can_not_add_users(web):
    c = add(web, "olga", "operator")
    new = {"name": "eve", "role": "admin", "password": "long enough pw"}
    web("POST", "users", new, 400)
    web("PUT", "users/" + c.id, new | {"current": "wrong"}, 400)
    web("POST", f"users/{c.id}/remove", {}, 400)
    assert [u["role"] for u in web("GET", "users")] == ["admin", "operator"]
    assert ("admin", "Entered a wrong password to confirm: Added user eve", False) in entries(web)


@pytest.mark.parametrize(
    "bad",
    [
        {"role": "root"},
        {"role": None},
        {"role": ["admin"]},
        {"name": ""},
        {"name": "a\nb"},
        {"name": 5},
        {"name": "x" * 61},
        {"name": "ADMIN"},
        {"password": "short"},
        {"password": ["long enough pw"]},
        {"password": ""},
    ],
)
def test_strange_users_are_refused(web, bad):
    web("POST", "users", {"name": "new", "role": "viewer", "password": THEIRS, "current": PASSWORD} | bad, 400)
    assert len(web("GET", "users")) == 1


def test_there_is_always_an_administrator(web):
    me = web("GET", "overview")["me"]["id"]
    web("POST", f"users/{me}/remove", {"current": PASSWORD}, 400)
    web("PUT", f"users/{me}", {"name": "admin", "role": "viewer", "current": PASSWORD}, 400)
    web("PUT", f"users/{me}", {"name": "boss", "role": "admin", "current": PASSWORD})
    other = add(web, "second", "admin")
    # Both at the same moment: only one may succeed.
    auth, results = web.service.auth, []

    def go(user_id):
        try:
            auth.remove(user_id)
            results.append("gone")
        except Exception as e:
            results.append(str(e))

    threads = [threading.Thread(target=go, args=(i,)) for i in (me, other.id)]
    [t.start() for t in threads], [t.join() for t in threads]
    assert sorted(results) == ["There must be at least one administrator with a password", "gone"]


# --- signing in


def test_the_name_is_only_needed_with_several_users(web):
    c = Client(web.service)
    c("POST", "login", {"password": PASSWORD})
    add(web, "olga", "operator")
    assert c("GET", "session")["ask_name"] is True
    c("POST", "login", {"password": PASSWORD}, 400)
    c("POST", "login", {"name": " Admin ", "password": PASSWORD})
    one = c("POST", "login", {"name": "admin", "password": "wrong"}, 400)
    assert one == c("POST", "login", {"name": "nobody", "password": "wrong"}, 400)  # names can't be found out


def test_unknown_names_take_as_long(web, monkeypatch):
    slow = []
    real = users.password_matches
    monkeypatch.setattr(users, "password_matches", lambda p, s: slow.append(1) or real(p, s))
    for name in ("admin", "nobody"):
        web.service.auth.sign_in(name, name, "wrong", "")
    assert len(slow) == 2 and not real("", users.NOBODY)


def test_the_old_password_becomes_a_user(service, tmp_path):
    hashed = users.hash_password(PASSWORD)
    old = tmp_path / "old"
    old.mkdir()
    (old / "settings.json").write_text(json.dumps({"admin": {"password_hash": hashed}}))
    for _ in range(2):  # and only once
        s = Service(old, service.prism_factory)
        assert [(u["name"], u["role"]) for u in s.auth.users()] == [("admin", "admin")]
        c = Client(s)
        c("POST", "login", {"password": PASSWORD})
        c("GET", "users")
        s.runner.shutdown(5)
    assert "password_hash" not in json.loads((old / "settings.json").read_text())["admin"]


def test_reset_on_the_server(web, service):
    c = add(web, "olga", "operator")
    turn_on(web)
    assert main(["--state-dir", str(service.state_dir), "--reset-password"]) == 0
    s = Service(service.state_dir, service.prism_factory)
    new = Client(s)
    assert new("GET", "session")["setup"] is True
    new("POST", "setup", {"code": "wrong", "name": "admin", "password": "brand new password"}, 400)
    code = setup_code(s.settings)
    new("POST", "setup", {"code": code, "name": "Admin", "password": "brand new password"})
    assert [(u["name"], u["role"], u["two_factor"]) for u in new("GET", "users")] == [
        ("Admin", "admin", False),
        ("olga", "operator", False),
    ]
    new("POST", "setup", {"code": code, "name": "Admin", "password": "brand new password"}, 400)  # once
    texts = [t for _, t, _ in entries(new)]
    assert "Asked for a new administrator password" in texts and "Entered a wrong setup code" in texts
    assert c.id in s.settings.get("users")
    s.runner.shutdown(5)


# --- two-factor sign-in


def test_codes_match_the_standard():
    """The examples in RFC 6238, cut to six digits."""
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    for at, code in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (20000000000, "353130")):
        assert totp(secret, at // 30) == code


def test_two_factor_sign_in(web, clock):
    c, stale = Client(web.service), Client(web.service)
    stale("POST", "login", {"password": PASSWORD})
    web("POST", "two-factor/start", {"current": "wrong"}, 400)
    web("POST", "two-factor/confirm", {"code": "123456"}, 400)  # not started
    started = web("POST", "two-factor/start", {"current": PASSWORD})
    assert len(started["rows"]) == len(started["rows"][0]) and set("".join(started["rows"])) == {"0", "1"}
    web("POST", "two-factor/confirm", {"code": "x"}, 400)
    assert web("GET", "overview")["me"]["two_factor"] is False
    code = now_code(started["secret"])
    codes = web("POST", "two-factor/confirm", {"code": code[:3] + " " + code[3:]})["codes"]
    stale("GET", "overview", status=401)  # signed in without a code
    web("GET", "overview")
    assert len(set(codes)) == 10

    clock.now += 60
    assert c("POST", "login", {"password": PASSWORD}) == {"code_needed": True}
    c("GET", "overview", status=401)
    c("POST", "login", {"password": "wrong", "code": now_code(started["secret"])}, 400)
    c("POST", "login", {"password": PASSWORD, "code": now_code(started["secret"])})
    # Someone who looked over the shoulder can't use the same code again, nor an earlier one.
    thief = Client(web.service)
    thief("POST", "login", {"password": PASSWORD, "code": now_code(started["secret"])}, 400)
    thief("POST", "login", {"password": PASSWORD, "code": totp(started["secret"], int(clock.now) // 30 - 1)}, 400)
    clock.now += 100
    c("POST", "login", {"password": PASSWORD, "code": codes[0].upper()})
    thief("POST", "login", {"password": PASSWORD, "code": codes[0]}, 400)  # used up
    assert c("GET", "overview")["me"]["codes"] == 9
    new = c("POST", "two-factor/codes", {"current": PASSWORD})["codes"]
    clock.now += 1000
    thief("POST", "login", {"password": PASSWORD, "code": codes[1]}, 400)
    c("POST", "two-factor/stop", {"current": "wrong"}, 400)
    c("POST", "two-factor/stop", {"current": PASSWORD})
    thief("POST", "login", {"password": PASSWORD})
    c("POST", "two-factor/codes", {"current": PASSWORD}, 400)
    saved = json.dumps(web.service.settings.get("users"))
    assert not any(x in saved for x in (codes[1], new[0], "totp"))


def test_codes_can_not_be_guessed(web, clock):
    """Someone who knows the password: neither right passwords in between nor other addresses give more guesses."""
    secret, _ = turn_on(web)
    clock.now += 60
    auth, wrong = web.service.auth, f"{(int(now_code(secret)) + 1) % 10**6:06d}"
    guesses = 0
    for n in range(40):
        address = f"10.0.0.{n}"
        assert auth.sign_in(address, "", PASSWORD, "") == ("", "code needed")
        try:
            assert auth.sign_in(address, "", PASSWORD, wrong) == ("", "code")
            guesses += 1
        except Exception as e:
            assert "15 minutes" in str(e)
    assert guesses == 5
    clock.now += 901
    assert auth.sign_in("10.0.1.2", "", PASSWORD, now_code(secret))[1] == ""


def test_a_code_counts_once_even_at_the_same_moment(web, clock):
    secret, codes = turn_on(web)
    clock.now += 60
    for code in (now_code(secret), codes[0]):
        worked = []
        web.service.auth.CODE_TRIES = 50
        me = next(iter(web.service.settings.get("users")))

        def go(code=code, worked=worked, me=me):
            worked.append(web.service.auth.code_fits(me, code))

        threads = [threading.Thread(target=go) for _ in range(8)]
        [t.start() for t in threads], [t.join() for t in threads]
        assert worked.count(True) == 1


@pytest.mark.parametrize("code", ["", " ", "٣٣٣٣٣٣", "12345", "-1", None, ["1"], {"a": 1}, "0" * 5000, 0, True])
def test_strange_codes(web, clock, code):
    turn_on(web)
    r = Client(web.service).http.post("/api/login", json={"password": PASSWORD, "code": code})
    assert r.status_code == 400 or r.get_json() == {"code_needed": True}


def test_clocks_may_differ_a_little(clock):
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    at = int(clock.now) // 30
    assert [bool(step_of(secret, totp(secret, at + n))) for n in (-2, -1, 0, 1, 2)] == [False, True, True, True, False]


def test_an_administrator_helps_with_a_lost_phone(web, clock):
    c = add(web, "olga", "operator")
    turn_on(c, THEIRS)
    web("PUT", "users/" + c.id, {"name": "olga", "role": "operator", "two_factor": False, "current": PASSWORD})
    c("POST", "login", {"name": "olga", "password": THEIRS})
    assert ("admin", "Changed user olga (two-factor sign-in)", True) in entries(web)
    assert "users" not in __import__("second_wind.selfcopy").selfcopy.SECTIONS  # not in the copies on the storage


# --- the audit log


def test_nothing_that_matters_goes_unlogged(web):
    quiet = {"start_sso"}  # has done nothing yet
    for endpoint, method, _ in urls(web.http.application):
        assert method == "GET" or endpoint in WORDS or endpoint in quiet, f"{endpoint} is missing in audit.WORDS"
    names = {e for e, _, _ in urls(web.http.application)}
    assert set(WORDS) <= names and set(SECTIONS) <= names


def test_who_did_what(ready):
    o = add(ready, "olga", "operator")
    ready.finish(o("POST", f"jobs/{ready.job}/run", status=202))
    job = {"name": "Nightly", "vms": ["web1", "web2"], "repository": ready.repo}
    o("PUT", f"jobs/{ready.job}", job, 403)
    ready("PUT", f"jobs/{ready.job}", job)
    ready("PUT", "nutanix", {"host": "", "username": "u", "password": "hunter2hunter2"}, 400)  # failed: nothing changed
    ready("DELETE", f"jobs/{ready.job}")
    ready("POST", "signing/keys", {"current": PASSWORD})
    log = entries(ready)
    assert log[:5] == [
        ("admin", "Looked at the recovery key", True),
        ("admin", "Deleted job Nightly", True),
        ("admin", "Changed job Nightly (vms)", True),
        ("olga", "Changed job Nightly", False),
        ("olga", "Started a backup with job Nightly", True),
    ]
    assert ("olga", "Signed in", True) in log and ("admin", "Added user olga", True) in log
    text = (ready.service.state_dir / "audit.jsonl").read_text()
    assert not any(secret in text for secret in ("hunter2", PASSWORD, THEIRS))
    assert ready("GET", "audit?find=olga+refused") == [] and len(ready("GET", "audit?find=olga+backup")) == 1
    assert len(ready("GET", "audit?count=2")) == 2 and len(ready("GET", "audit?count=-5")) == 1


def test_failed_sign_ins_are_logged_but_not_what_was_typed(web):
    c = Client(web.service)
    c("POST", "login", {"name": "my secret password", "password": "x"}, 400)
    c("POST", "login", {"name": "ADMIN", "password": "x"}, 400)
    log = web("GET", "audit")
    assert [(e["user"], e["text"], e["ok"], e["address"]) for e in log[:2]] == [
        ("admin", "Sign-in with a wrong password", False, "127.0.0.1"),
        ("", "Sign-in with a wrong password", False, "127.0.0.1"),
    ]
    assert "my secret" not in json.dumps(log)


def test_names_can_not_fake_entries_or_formulas(web, tmp_path):
    log = Audit(tmp_path)
    log.add('=cmd|"/c calc"!A1', "1.2.3.4", 'x\n{"user": "admin"}')
    log.add("", "", "+1", ok=False)
    assert len(list(log.entries())) == 2
    rows = list(csv.reader(io.StringIO("".join(log.csv()))))
    assert rows[1][3] == "'+1" and rows[2][1].startswith("'=cmd") and len(rows) == 3
    web("POST", "users", {"name": "{job.__class__}", "role": "viewer", "password": THEIRS, "current": PASSWORD})
    assert ("admin", "Added user {job.__class__}", True) in entries(web)
    r = web.http.get("/api/audit/file")
    assert r.mimetype == "text/csv" and "attachment" in r.headers["Content-Disposition"] and b"Added user" in r.data


def test_the_log_keeps_its_size_and_survives_damage(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "FILE_BYTES", 1000)
    monkeypatch.setattr(audit, "FILES", 3)
    log = Audit(tmp_path)
    for n in range(100):
        log.add("a", "b", f"entry {n}")
    found = [e["text"] for e in log.entries()]
    assert found == [f"entry {n}" for n in range(99, 99 - len(found), -1)] and 20 < len(found) < 100
    assert len(list(tmp_path.iterdir())) == 4
    assert stat.S_IMODE(log.path.stat().st_mode) == 0o600
    with log.path.open("ab") as f:
        f.write(b'{"time": "cut of')
    assert [e["text"] for e in log.entries()] == found
    monkeypatch.setattr(audit, "FILE_BYTES", 10**6)
    log.add("a", "b", "after the crash")
    assert [e["text"] for e in log.entries()] == ["after the crash", *found]


def test_a_full_disk_locks_nobody_out(web, monkeypatch):
    def full(*a, **k):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(audit.os, "open", full)
    web.service.audit.add("a", "b", "c")


def test_work_shows_who_started_it(ready):
    a = ready("POST", f"jobs/{ready.job}/run", status=202)
    ready.finish(a)
    assert a["user"] == "admin"
    ready.http.get("/api/session")  # the next request on this thread is nobody's
    b = ready.service.start_backup(ready.job, "schedule")
    ready.finish({"id": b.id})
    assert b.user == "" and b.by == "schedule"


# --- found by attacking it


def test_an_account_of_ones_own_gives_no_more_guesses(web):
    add(web, "vic", "viewer")
    web.service.auth.failures.clear()
    thief, guesses = Client(web.service), 0
    for _ in range(6):
        for _ in range(3):
            r = thief.http.post("/api/login", json={"name": "admin", "password": "a guess"})
            guesses += "Too many" not in r.get_json()["error"]
        thief.http.post("/api/login", json={"name": "vic", "password": THEIRS})
    assert guesses <= web.service.auth.TRIES


def test_signing_in_often_is_no_guessing(web):
    for _ in range(12):
        Client(web.service)("POST", "login", {"password": PASSWORD})


@pytest.mark.parametrize("change", ["password", "two-factor"])
def test_a_sign_in_under_way_while_the_password_changes(web, monkeypatch, change):
    real, reached, go = users.password_matches, threading.Event(), threading.Event()

    def slow(password, hashed):
        fits = real(password, hashed)
        if threading.current_thread().name == "thief":
            reached.set()
            go.wait(10)
        return fits

    monkeypatch.setattr(users, "password_matches", slow)
    thief = Client(web.service)
    t = threading.Thread(target=thief, args=("POST", "login", {"password": PASSWORD}, 400), name="thief")
    t.start()
    assert reached.wait(10)
    if change == "password":
        web("POST", "password", {"current": PASSWORD, "new": "a new long password"})
    else:
        turn_on(web)
    go.set()
    t.join()
    thief("GET", "overview", status=401)
    web("GET", "overview")


def test_nobody_can_flush_the_audit_log(web):
    vic = add(web, "vic", "viewer")
    before = len(entries(web))
    codes = [vic.http.post("/api/jobs/x/run", json={}).status_code for _ in range(300)]
    assert 403 in codes and codes[-1] == 400
    new = entries(web)
    assert len(new) - before <= web.service.auth.LOGGED + 1
    assert ("vic", "Was slowed down, after more requests in a minute than a person makes", False) in new
    vic("GET", "overview")  # looking on still works
    web("GET", "users")
