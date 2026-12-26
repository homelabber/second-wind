"""Alerts, against a small mail server and webhook of our own that really speak TLS."""

import json
import socketserver
import ssl
import threading
import time
from datetime import UTC, datetime, timedelta
from email import message_from_bytes, policy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
import requests
from test_web import ready, service, web  # noqa: F401  (fixtures)

from second_wind import alerts
from second_wind.activities import Activity
from second_wind.alerts import chat_message, clean, compose, send_chat, send_email
from second_wind.errors import BackupError
from second_wind.web import Service


@pytest.fixture
def tls(tmp_path, monkeypatch):
    """A certificate for localhost that this process trusts."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key, name = ec.generate_private_key(ec.SECP256R1()), x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "t")])
    start = datetime.now(UTC) - timedelta(days=1)
    cert = (
        x509.CertificateBuilder(name, name, key.public_key(), x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=9))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
        .add_extension(x509.BasicConstraints(True, None), True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
        .sign(key, hashes.SHA256())
    )
    pem = tmp_path / "ca.pem"
    private = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + private)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem)

    def trust():
        monkeypatch.setenv("SSL_CERT_FILE", str(pem))
        original = requests.Session.post
        monkeypatch.setattr(requests.Session, "post", lambda s, url, **k: original(s, url, verify=str(pem), **k))

    return SimpleNamespace(context=context, trust=trust)


@pytest.fixture
def mail(tls):
    """Speaks just enough SMTP. `seen` holds the commands with whether they came encrypted, `got` the messages."""
    state = SimpleNamespace(seen=[], got=[], starttls=True, refuse="", down=False)

    class H(socketserver.StreamRequestHandler):
        def handle(self):
            if state.down:
                return
            secure = False
            self.say("220 test")
            while line := self.rfile.readline().decode().strip():
                state.seen.append((line, secure))
                word = line.split()[0].upper()
                if word == "EHLO":
                    self.say("250-test\r\n" + ("250-STARTTLS\r\n" * (state.starttls and not secure)) + "250 AUTH PLAIN")
                elif word == "STARTTLS":
                    self.say("220 go")
                    try:
                        self.connection = tls.context.wrap_socket(self.connection, server_side=True)
                    except (ssl.SSLError, OSError):
                        return
                    self.rfile, secure = self.connection.makefile("rb"), True
                elif word == "AUTH":
                    self.say("535 no" if state.refuse == "login" else "235 ok")
                elif word == "RCPT" and state.refuse and state.refuse in line:
                    self.say("550 nobody here")
                elif word == "DATA":
                    self.say("354 go")
                    data = b""
                    while (part := self.rfile.readline()) != b".\r\n":
                        data += part
                    state.got.append(message_from_bytes(data, policy=policy.default))
                    self.say("250 ok")
                else:
                    self.say("250 ok")
                if word == "QUIT":
                    return

        def say(self, text):
            self.connection.sendall(text.encode() + b"\r\n")

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), H)
    server.daemon_threads = True
    server.handle_error = lambda *a: None
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state.port = server.server_address[1]
    yield state
    server.shutdown()
    server.server_close()


@pytest.fixture
def hook(tls):
    state = SimpleNamespace(got=[], status=200)

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            state.got.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            self.send_response(state.status)
            self.send_header("Location", "/elsewhere")
            self.end_headers()

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), H)
    server.socket = tls.context.wrap_socket(server.socket, server_side=True)
    server.handle_error = lambda *a: None
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state.url = f"https://localhost:{server.server_address[1]}/hook/SECRET"
    yield state
    server.shutdown()
    server.server_close()


def email(mail, **change):
    return {
        "server": "localhost",
        "port": mail.port,
        "security": "starttls",
        "sender": "backup@example.com",
        "to": "a@example.com, b@example.com",
        "username": "",
        "password": "",
    } | change


def wait(condition):
    for _ in range(500):
        if condition():
            return
        time.sleep(0.01)
    raise AssertionError("did not happen in time")


def start(service):  # noqa: F811
    threading.Thread(target=service.alerts.run, daemon=True).start()


def test_a_failed_backup_is_reported_by_email_and_chat(ready, mock, mail, hook, tls):  # noqa: F811
    tls.trust()
    start(ready.service)
    body = {
        "when": "failed",
        "email": email(mail, username="u", password="pw"),
        "chat": {"kind": "teams", "url": hook.url},
    }
    ready("PUT", "alerts", body)
    assert mail.got.pop()["Subject"] == "Second Wind: Test message" and "Test message" in str(hook.got.pop())
    assert not [line for line, secure in mail.seen if "AUTH" in line and not secure]

    good = ready.finish(ready("POST", f"jobs/{ready.job}/run", status=202))
    assert good["status"] == "success"
    ready("PUT", f"jobs/{ready.job}", {"name": "Nightly", "vms": ["gone"], "repository": ready.repo})
    bad = ready.finish(ready("POST", f"jobs/{ready.job}/run", status=202))
    assert bad["status"] == "failed"
    wait(lambda: mail.got and hook.got)
    wait(lambda: ready.service.runner.activities[bad["id"]].told)
    assert len(mail.got) == len(hook.got) == 1  # nothing about the good one
    assert mail.got[0]["Subject"] == "Second Wind: Backup failed: Nightly"
    assert mail.got[0]["To"] == "a@example.com, b@example.com" and bad["message"][:30] in mail.got[0].get_content()

    shown = ready("GET", "overview")["alerts"]
    assert "pw" not in json.dumps(shown) and "SECRET" not in json.dumps(shown) and shown["email"]["has_password"]
    assert shown["problem"] == ""


def test_what_is_worth_a_message(service, monkeypatch):  # noqa: F811
    sent = []
    monkeypatch.setattr(service.alerts, "_add", lambda title, lines, a=None: sent.append(title))

    def finish(when, kind, status, by="you"):
        service.settings.change(lambda d: d["alerts"].update(when=when))
        a = Activity(kind, "X", by=by)
        a.status, a.message = status, "disk full"
        sent.clear()
        service.alerts.finished(a)
        return len(sent)

    assert [finish("failed", "backup", s) for s in ("failed", "warning", "success", "cancelled")] == [1, 0, 0, 0]
    assert [finish("warning", "restore", s) for s in ("failed", "warning", "success")] == [1, 1, 0]
    assert [finish("all", k, "success") for k in ("backup", "restore", "cleanup")] == [1, 0, 0]
    assert [finish(w, "backup", "failed") for w in ("", "off")] == [0, 0]
    assert [finish("failed", "cleanup", "failed", "schedule") for _ in range(3)] == [1, 0, 0]  # it runs every hour


def test_an_unsent_alert_is_shown_and_tried_again(ready, mail, monkeypatch, tls):  # noqa: F811
    tls.trust()
    monkeypatch.setattr(alerts, "RETRY_AFTER", (0.5,) * 5)
    ready("PUT", "alerts", {"when": "failed", "email": email(mail)})
    mail.got.clear()
    mail.down = True
    start(ready.service)
    ready.service.alerts.tell("Backup skipped: Nightly", "still running")
    wait(lambda: ready("GET", "overview")["alerts"]["problem"])
    mail.down = False
    wait(lambda: mail.got)
    wait(lambda: not ready("GET", "overview")["alerts"]["problem"])
    assert len(mail.got) == 1
    mail.refuse = "b@example.com"  # one recipient left; the other must not get it again and again
    ready.service.alerts.tell("Backup skipped: Nightly", "still running")
    wait(lambda: "b@example.com" in ready("GET", "overview")["alerts"]["problem"])
    time.sleep(1.2)
    assert len(mail.got) == 2


def test_alerts_survive_a_restart(ready, mail, tls, tmp_path):  # noqa: F811
    """Stopped while sending, stopped during a backup, or crashed: each is reported once by the next start."""
    tls.trust()
    ready("PUT", "alerts", {"when": "failed", "email": email(mail)})
    mail.got.clear()
    runner = ready.service.runner
    unsent = Activity("backup", "Unsent")
    runner.submit(unsent, lambda a: (False, "disk full"))
    going = threading.Event()

    def work(a):
        going.set()
        a.cancel.wait(5)
        a.report()

    running, waiting = Activity("backup", "Running"), Activity("backup", "Waiting")
    runner.submit(running, work)
    runner.submit(waiting, work)
    going.wait(5)
    by_hand = Activity("backup", "By hand")
    runner.submit(by_hand, work)
    by_hand.cancel.set()
    runner.shutdown(5)
    assert [running.status, waiting.status, by_hand.status] == ["failed", "failed", "cancelled"]

    for _ in range(2):  # the second start has nothing left to say
        again = Service(tmp_path / "state")
        again.background()
        wait(lambda: not again.runner.untold())  # noqa: B023
        again.runner.shutdown(1)
    # Created within the same second, so their order is open.
    assert sorted(m["Subject"].split(": ")[-1] for m in mail.got) == ["Running", "Unsent", "Waiting"]


def test_problems_are_explained_and_nothing_wrong_is_saved(ready, mail, hook, tls):  # noqa: F811
    def refused(body):
        text = ready("PUT", "alerts", {"when": "failed"} | body, 400)["error"]
        assert "SECRET" not in text and "hunter2" not in text
        return text

    signed_in = email(mail, username="u", password="hunter2")
    assert "certificate" in refused({"email": signed_in})  # not trusted yet
    assert "certificate" in refused({"chat": {"kind": "slack", "url": hook.url}})
    assert not hook.got and not [x for x in mail.seen if "AUTH" in x[0]]
    tls.trust()
    mail.refuse = "login"
    assert "rejected the user name" in refused({"email": signed_in})
    mail.refuse = "b@example.com"
    assert "b@example.com" in refused({"email": signed_in})
    mail.refuse, mail.starttls = "", False  # someone in between strips the encryption
    mail.seen.clear()
    assert "STARTTLS" in refused({"email": signed_in})
    assert not [x for x in mail.seen if "AUTH" in x[0]]
    for hook.status in (302, 404, 500):
        assert f"HTTP {hook.status}" in refused({"chat": {"kind": "slack", "url": hook.url}})
    assert {path for path, _ in hook.got} == {"/hook/SECRET"}  # redirects are not followed
    assert ready("GET", "overview")["alerts"]["when"] == ""

    for change in (
        {"server": "a/b"},
        {"port": 0},
        {"port": "25"},
        {"security": "maybe"},
        {"security": "none", "username": "u", "password": "p"},
        {"sender": "Me <a@example.com>"},
        {"sender": "a@example.com\nBcc: x@example.com"},
        {"to": ""},
        {"to": "a@example.com\r\nBcc"},
        {"to": ",".join(["a@example.com"] * 21)},
        {"to": ["a@example.com"]},
        {"username": "u"},
    ):
        refused({"email": email(mail, **change)})
    for url in ("http://localhost/x", "https://user:p@localhost/x", "https://localhost", "file:///etc/passwd", "", 5):
        refused({"chat": {"kind": "teams", "url": url}})
    for body in ({}, {"when": "sometimes"}, {"email": 5}, {"chat": {"kind": "irc", "url": hook.url}}):
        refused(body)


def test_saved_secrets_stay_with_their_server(ready, mail, hook, tls):  # noqa: F811
    tls.trust()
    ready(
        "PUT",
        "alerts",
        {
            "when": "all",
            "email": email(mail, username="u", password="hunter2"),
            "chat": {"kind": "slack", "url": hook.url},
        },
    )
    kept = {"when": "failed", "email": email(mail, username="u"), "chat": {"kind": "slack", "url": ""}}
    ready("PUT", "alerts", kept)
    cfg = ready.service.settings.get("alerts")
    assert cfg["email"]["password"] == "hunter2" and cfg["chat"]["url"] == hook.url
    for change in ({"server": "127.0.0.1"}, {"port": 1}, {"username": "v"}):
        body = kept | {"email": email(mail, username="u") | change}
        assert "password" in ready("PUT", "alerts", body, 400)["error"]
    ready("PUT", "alerts", kept | {"chat": {"kind": "teams", "url": ""}}, 400)
    ready("PUT", "alerts", {"when": "off"})
    assert ready.service.settings.get("alerts") == {"when": "off", "email": None, "chat": None, "report": False}


def test_hostile_names_stay_plain_text(mail, tls):
    tls.trust()
    a = Activity("backup", "evil\r\nBcc: x@example.com\u202e <!channel> [click](https://evil.example) *b*")
    a.status, a.message = "failed", "x" * 5000
    a.log = [{"level": "error", "text": f"disk {i} sig=abc%2B&password=hunter2"} for i in range(50)]
    title, lines = compose(a)
    assert len(lines) == 11
    send_email(email(mail) | {"to": ["a@example.com"]}, title, lines)
    message = mail.got[0]
    assert message["Bcc"] is None and [x for x, _ in mail.seen if x.startswith("rcpt")] == ["rcpt to:<a@example.com>"]
    assert "hunter2" not in message.get_content() and "abc" not in message.get_content()
    slack = chat_message("slack", title, lines)
    assert "<" not in slack["text"] and slack["mrkdwn"] is False and len(slack["text"]) < 4000
    card = chat_message("teams", title, lines)["attachments"][0]["content"]
    assert {b["type"] for b in card["body"]} == {"RichTextBlock"}
    assert "\n" not in clean(title) and "\u202e" not in clean(title)


def test_unreachable_servers():
    with pytest.raises(BackupError, match="Can't send"):
        send_email(email(SimpleNamespace(port=1)) | {"to": ["a@example.com"]}, "t", [])
    with pytest.raises(BackupError, match="Can't reach localhost") as e:
        send_chat({"kind": "slack", "url": "https://localhost:1/SECRET"}, "t", [])
    assert "SECRET" not in str(e.value)
