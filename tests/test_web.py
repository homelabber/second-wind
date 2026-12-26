import json
import socket
import ssl
import stat
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from conftest import MiB, noise

from second_wind.activities import latest_due, next_due
from second_wind.config import Nutanix
from second_wind.nutanix import PrismCentral, UntrustedCertificate, fingerprint_of
from second_wind.server import certificate
from second_wind.web import Service, create_app, setup_code

PASSWORD = "correct horse battery"


class Client:
    def __init__(self, service):
        self.http = create_app(service, secure=False).test_client()
        self.service = service

    def __call__(self, method, path, body=None, status=200):
        r = self.http.open("/api/" + path, method=method, json=None if method == "GET" else body or {})
        assert r.status_code == status, r.get_data(as_text=True)
        return r.get_json()

    def finish(self, activity):
        for _ in range(1000):
            a = self("GET", f"activities/{activity['id']}")
            if a["status"] not in ("queued", "running"):
                return a
            time.sleep(0.01)
        raise AssertionError("activity did not finish")


@pytest.fixture
def service(mock, tmp_path):
    def factory(cfg):
        p = PrismCentral(cfg, scheme="http")
        p.poll_seconds = p.retry_seconds = 0.01
        p.member_port = mock.port
        return p

    s = Service(tmp_path / "state", factory)
    yield s
    s.runner.shutdown(10)


@pytest.fixture
def web(service):
    with socket.socket() as probe:  # tests run side by side, so each needs its own port for restores
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    service.settings.change(lambda d: d["restore"].update(port=port))
    c = Client(service)
    c("POST", "setup", {"code": setup_code(service.settings), "password": PASSWORD})
    return c


def test_the_theme_can_be_turned_off(web):
    page = web.http.get("/").get_data(as_text=True)
    assert 'class="cthulhu"' in page and "icon-cthulhu.svg" in page and web("GET", "overview")["cthulhu"] is True
    web("PUT", "appearance", {"cthulhu": "no"}, 400)
    web("PUT", "appearance", {"cthulhu": False})
    page = web.http.get("/").get_data(as_text=True)
    assert 'class="cthulhu"' not in page and "/static/icon.svg" in page
    assert Service(web.service.state_dir).settings.get("appearance") == {"cthulhu": False}  # survives a restart
    for name in (
        "cthulhu.css",
        "cthulhu.svg",
        "cthulhu-still.svg",
        "tentacles.svg",
        "tentacles-still.svg",
        "icon-cthulhu.svg",
    ):
        assert web.http.get("/static/" + name).status_code == 200
        # The page's security policy would silently drop inline styles in the drawings.
        assert name.endswith(".css") or b"style" not in web.http.get("/static/" + name).data


@pytest.fixture
def ready(web, mock, tmp_path):
    """Connected, with storage and one job for web1."""
    mock.add_vm("web1", [noise(9 * MiB)])
    web("PUT", "nutanix", {"host": "127.0.0.1", "port": mock.port, "username": "u", "password": "p"})
    web.repo = web(
        "POST", "repositories", {"name": "NAS", "type": "directory", "path": str(tmp_path / "nas"), "create": True}
    )["id"]
    web.job = web("POST", "jobs", {"name": "Nightly", "vms": ["web1"], "repository": web.repo})["id"]
    return web


def test_everything_needs_sign_in(service):
    app = create_app(service, secure=False)
    c = app.test_client()
    checked = 0
    for rule in app.url_map.iter_rules():
        if not rule.rule.startswith("/api/") or rule.rule in ("/api/session", "/api/setup", "/api/login"):
            continue
        path = rule.rule.replace("<int:index>", "0")
        path = "".join("x" if part.startswith("<") else part for part in __import__("re").split(r"(<[^>]+>)", path))
        for method in rule.methods - {"HEAD", "OPTIONS"}:
            assert c.open(path, method=method, json={}).status_code == 401, (method, path)
            checked += 1
    assert checked > 25


def test_setup_login_and_password_change(service):
    c = Client(service)
    assert c("GET", "session") == {"setup": True, "signed_in": False, "ask_name": False, "sso": []}
    c("POST", "login", {"password": ""}, 400)
    assert "setup code" in c("POST", "setup", {"code": "nope", "password": PASSWORD}, 400)["error"]
    code = setup_code(service.settings)
    assert "10 characters" in c("POST", "setup", {"code": code, "password": "short"}, 400)["error"]
    c("POST", "setup", {"code": code, "password": PASSWORD})
    c("GET", "overview")
    c("POST", "setup", {"code": setup_code(service.settings), "password": "another password"}, 400)

    other = Client(service)
    other("POST", "login", {"password": "wrong"}, 400)
    other("POST", "login", {"password": PASSWORD})
    c("POST", "password", {"current": PASSWORD, "new": "a different one"})
    other("GET", "overview", status=401)  # changing the password signs everyone else out
    c("GET", "overview")
    c("POST", "logout")
    c("GET", "overview", status=401)


def test_guessing_is_slowed_down(web):
    c = Client(web.service)
    for _ in range(5):
        c("POST", "login", {"password": "guess"}, 400)
    assert "Too many" in c("POST", "login", {"password": PASSWORD}, 400)["error"]


def test_cross_site_form_posts_are_refused(web):
    assert web.http.post("/api/logout", data={"a": "b"}).status_code == 415
    assert web.http.post("/api/logout", data='{"a":1}', content_type="text/plain").status_code == 415


def test_secrets_stay_on_the_server(ready, tmp_path):
    assert "has_password" in json.dumps(ready("GET", "overview"))
    assert '"password"' not in json.dumps(ready("GET", "overview"))
    path = tmp_path / "state" / "settings.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert PASSWORD not in path.read_text()


def test_saved_password_is_kept_but_not_sent_elsewhere(ready, mock):
    ready("PUT", "nutanix", {"host": "127.0.0.1", "port": mock.port, "username": "u", "password": ""})
    assert "password" in ready("PUT", "nutanix", {"host": "evil.example", "port": 9440, "username": "u"}, 400)["error"]


def test_backup_restore_and_download_through_the_api(ready, mock):
    a = ready.finish(ready("POST", f"jobs/{ready.job}/run", status=202))
    assert a["status"] == "success" and any("done, backup" in line["text"] for line in a["log"])
    [vm] = ready("GET", "vms")
    assert vm["jobs"] == [ready.job]
    [b] = ready("GET", "backups")["backups"]
    assert b["vm_name"] == "web1"

    base = f"repositories/{ready.repo}/backups/{b['id']}"
    r = ready.http.get(f"/api/{base}/disks/0")
    assert r.data == noise(9 * MiB) and "web1-" in r.headers["Content-Disposition"]
    assert "exists" in ready("POST", f"{base}/restore", {"name": "web1"}, 400)["error"]
    done = ready.finish(ready("POST", f"{base}/restore", {"name": "back"}, 202))
    assert done["status"] == "success", done
    new = next(v for v in mock.vms.values() if v["name"] == "back")
    assert mock.disk_bytes(new["extId"]) == [noise(9 * MiB)]
    assert ready.finish(ready("POST", f"repositories/{ready.repo}/verify", {}, 202))["status"] == "success"
    assert ready("GET", "clusters") == [{"id": mock.cluster, "name": "lab"}]


def test_cancelling_a_backup_cleans_up(ready, mock):
    mock.slow = 0.1
    a = ready("POST", f"jobs/{ready.job}/run", status=202)
    ready("POST", f"jobs/{ready.job}/run", status=400)  # already running
    while not ready("GET", f"activities/{a['id']}").get("progress", {}).get("done"):
        time.sleep(0.01)
    ready("POST", f"activities/{a['id']}/cancel")
    assert ready.finish(a)["status"] == "cancelled"
    assert len(mock.vms) == 1 and not mock.images and not mock.rps
    assert ready("GET", "backups")["backups"] == []
    mock.slow = 0
    assert ready.finish(ready("POST", f"jobs/{ready.job}/run", status=202))["status"] == "success"


def test_cancelling_a_restore(ready, mock):
    ready.finish(ready("POST", f"jobs/{ready.job}/run", status=202))
    [b] = ready("GET", "backups")["backups"]
    holder = {}
    mock.on_image = lambda: next(
        iter(
            ready.service.runner.active("restore", b["id"])
            and [holder.setdefault("a", ready.service.runner.active("restore", b["id"]))]
            or [None]
        )
    ).cancel.set()
    a = ready.finish(ready("POST", f"repositories/{ready.repo}/backups/{b['id']}/restore", {"name": "back"}, 202))
    assert a["status"] == "cancelled"
    assert [v["name"] for v in mock.vms.values()] == ["web1"] and not mock.images


def test_new_storage_must_be_confirmed(web, tmp_path):
    body = {"name": "NAS", "type": "directory", "path": str(tmp_path / "x")}
    assert web("POST", "repositories", body, 409)["empty"]
    assert not (tmp_path / "x").exists()
    repo = web("POST", "repositories", body | {"create": True})["id"]
    web("DELETE", f"repositories/{repo}")
    web("POST", "repositories", body)  # reconnecting finds the existing backups


def test_storage_in_use_cannot_be_removed(ready):
    assert "Nightly" in ready("DELETE", f"repositories/{ready.repo}", status=400)["error"]


@pytest.mark.parametrize(
    "change,message",
    [
        ({"vms": []}, "at least one VM"),
        ({"name": " "}, "Name"),
        ({"repository": "zz"}, "where"),
        ({"retention": {"daily": -1}}, "Retention"),
        ({"retention": {"dayly": 1}}, "retention"),
        ({"schedule": {"time": "25:00", "days": [1]}}, "time"),
        ({"schedule": {"time": "01:00", "days": []}}, "day"),
        ({"name": "Nightly"}, "already"),
    ],
)
def test_bad_jobs_are_explained(ready, change, message):
    body = {"name": "Other", "vms": ["web1"], "repository": ready.repo} | change
    assert message in ready("POST", "jobs", body, 400)["error"]


def test_interrupted_activity_is_shown_after_a_restart(ready, mock, tmp_path):
    folder = tmp_path / "state" / "activities"
    a = ready.finish(ready("POST", f"jobs/{ready.job}/run", status=202))
    ready.service.runner.lanes["backup"].join()  # it saves its result just after showing it
    saved = json.loads((folder / f"{a['id']}.json").read_text()) | {"status": "running"}
    (folder / f"{a['id']}.json").write_text(json.dumps(saved))
    again = Service(tmp_path / "state")
    assert again.runner.recent()[0].status == "failed"
    again.runner.shutdown(1)


def test_schedule_times():
    s = {"time": "01:00", "days": [0, 2]}  # Monday and Wednesday
    tuesday = datetime(2026, 12, 22, 12)
    assert latest_due(s, tuesday) == datetime(2026, 12, 21, 1)
    assert next_due(s, tuesday) == datetime(2026, 12, 23, 1)
    assert next_due(s, datetime(2026, 12, 23, 1)) == datetime(2026, 12, 28, 1)


def test_scheduler_runs_each_due_time_once(ready, monkeypatch):
    started = []
    s = ready.service.scheduler
    s.start_job = lambda job, by: started.append(job)
    schedule = {"time": "01:00", "days": list(range(7))}
    ready(
        "PUT", f"jobs/{ready.job}", {"name": "Nightly", "vms": ["web1"], "repository": ready.repo, "schedule": schedule}
    )
    s.tick(datetime(2026, 12, 22, 12))
    assert started == []  # a new schedule doesn't fire for a time that has already passed
    s.tick(datetime(2026, 12, 23, 0, 59))
    s.tick(datetime(2026, 12, 23, 1, 0))
    s.tick(datetime(2026, 12, 23, 1, 1))
    assert started == [ready.job]
    s.tick(datetime(2026, 12, 26, 9))  # down for days: one catch-up run
    assert started == [ready.job] * 2


def test_certificates_of_all_members_are_approved_together(ready, monkeypatch):
    shown = {f"10.0.0.{n}:9440": "a" * 64 for n in (30, 31, 32)} | {"pe.example:443": "c" * 64}

    def look(address):
        if address not in shown:
            raise OSError("no route to host")
        return shown[address]

    monkeypatch.setattr("second_wind.web.fingerprint_of", look)
    monkeypatch.setattr("second_wind.nutanix.refused", {"pe.example:443"})  # met during a backup, but not listed
    assert ready("GET", "overview")["refused"] == ["pe.example:443"]

    def states():
        return {c["address"]: c["state"] for c in ready("POST", "certificates/members")}

    new = dict.fromkeys(shown, "new") | {"10.0.0.33:9440": "unreachable"}
    assert states() == new
    assert states() == new  # looking alone approves nothing
    good = [{"address": a, "fingerprint": f} for a, f in shown.items()]
    for wrong in (
        good + [{"address": "x:1", "fingerprint": "zz"}],
        [5],
        [{"address": "a/b:1", "fingerprint": "a" * 64}],
    ):
        ready("POST", "certificates", {"certificates": wrong}, 400)
    assert states() == new  # all or nothing
    ready("POST", "certificates", {"certificates": good})
    assert states() == dict.fromkeys(shown, "trusted") | {"10.0.0.33:9440": "unreachable"}
    assert ready("GET", "overview")["refused"] == []
    shown["10.0.0.31:9440"] = "b" * 64  # an impostor, or a renewed certificate
    assert states()["10.0.0.31:9440"] == "changed"
    p = PrismCentral(Nutanix("pc", 9440, "u", "p", trusted_certificates={"pe.example:443": "c" * 64}))
    for url in ("https://pe.example/x", "https://pe.example:443/x"):
        assert getattr(p.session.get_adapter(url), "fingerprint", "") == "c" * 64
    for url in ("https://pe.example.evil/x", "https://pe.example:9440/x"):
        assert not hasattr(p.session.get_adapter(url), "fingerprint")


def test_only_the_trusted_certificate_is_accepted(tmp_path):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.headers.get("Authorization"))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"data": []}')

        def log_message(self, *a):
            pass

    seen = []
    server = HTTPServer(("127.0.0.1", 0), H)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*certificate(tmp_path / "tls"))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.handle_error = lambda *a: None
    threading.Thread(target=server.serve_forever, daemon=True).start()
    address = f"127.0.0.1:{server.server_address[1]}"

    def connect(trusted):
        return PrismCentral(
            Nutanix("127.0.0.1", server.server_address[1], "u", "p", trusted_certificates=trusted)
        ).vms()

    with pytest.raises(UntrustedCertificate):
        connect({})
    with pytest.raises(UntrustedCertificate):
        connect({address: "0" * 64})
    assert seen == []  # the password never left before the certificate was accepted
    assert connect({address: fingerprint_of(address)}) == []
    assert len(seen) == 1
    server.shutdown()


def test_replace_files_and_networks_through_the_api(web, mock, tmp_path):
    import disks

    if not disks.have("mkfs.ext4"):
        pytest.skip("needs mkfs.ext4")
    vm = mock.add_vm("web1", [disks.ext4(tmp_path).read_bytes()])
    web("PUT", "nutanix", {"host": "127.0.0.1", "port": mock.port, "username": "u", "password": "p"})
    repo = web(
        "POST", "repositories", {"name": "NAS", "type": "directory", "path": str(tmp_path / "nas"), "create": True}
    )["id"]
    job = web("POST", "jobs", {"name": "J", "vms": ["web1"], "repository": repo})["id"]
    web.finish(web("POST", f"jobs/{job}/run", status=202))
    base = f"repositories/{repo}/backups/{web('GET', 'backups')['backups'][0]['id']}"

    assert web("GET", f"{base}/volumes")[0]["kind"] == "ext"
    assert "docs" in [e["name"] for e in web("GET", f"{base}/files?volume=0&path=")]
    r = web.http.get(f"/api/{base}/file?volume=0&path=docs/Gr%C3%BC%C3%9Fe%201.txt")
    assert r.data.decode() == "grüß dich" and "filename*=UTF-8''Gr%C3%BC" in r.headers["Content-Disposition"]
    assert web.http.get(f"/api/{base}/file?volume=0&path=docs").data[:2] == b"PK"
    web("GET", f"{base}/files?volume=7&path=", status=400)
    web("GET", f"{base}/files?volume=0&path=../../etc", status=400)

    assert [n["name"] for n in web("GET", "networks")] == ["Lab", "Servers"]
    web("POST", f"{base}/restore", {"name": "x", "network": "nope"}, 400)
    assert (
        "same MAC"
        in web(
            "POST", f"{base}/restore", {"name": "x", "network": "original", "keep_mac": True, "power_on": True}, 400
        )["error"]
    )
    done = web.finish(web("POST", f"{base}/replace", {}, 202))
    assert done["status"] == "success" and "before-restore" in done["message"], done
    assert mock.vms[vm["extId"]]["powerState"] == "OFF"
    assert "no longer exists" not in done["message"]
