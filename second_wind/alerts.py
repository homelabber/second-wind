"""Tells people by email, Teams or Slack when something failed.

Sending happens in its own thread, so a slow mail server never holds up a backup. An alert that can't be sent is
tried again for some hours, also after a restart, and the pages show that alerts don't get through.
"""

from __future__ import annotations

import logging
import re
import smtplib
import socket
import ssl
import threading
import time
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from urllib.parse import urlsplit

import requests

from .activities import Activity
from .errors import BackupError

log = logging.getLogger(__name__)
TIMEOUT = 20
RETRY_AFTER = (60, 300, 1800, 7200, 14400)  # seconds; then give up
QUIET_HOURS = 24  # the hourly clean-up repeats itself; one alert a day about the same problem is enough
NAMES = {
    "backup": "Backup",
    "verify": "Damage check",
    "restore": "Restore",
    "replace": "Replacing a VM",
    "prune": "Retention",
    "cleanup": "Clean-up",
    "rekey": "Change of recovery key",
    "copy": "Second copy",
    "test": "Restore test",
    "recover": "Recovery of deleted backups",
}
OUTCOMES = {"failed": "failed", "warning": "finished with warnings", "success": "done"}


class PartlySent(BackupError):
    """Some recipients got it. Sending it again would only repeat it to them."""


def clean(text: str, limit: int = 300) -> str:
    """One short printable line. Names of VMs end up here, and errors might quote an address with a secret in it."""
    text = "".join(c if c.isprintable() else " " for c in str(text))
    text = re.sub(r"(?i)\b(sig|signature|token|password|accountkey|api[_-]?key)=[^&;\s]+", r"\1=(hidden)", text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def when(moment: datetime) -> str:
    """Goes into every message, because one may arrive hours late."""
    return f"{moment.astimezone():%Y-%m-%d %H:%M}, server time"


def compose(activity: Activity) -> tuple[str, list[str]]:
    """Title and lines for a finished activity, with the first problems from its log."""
    title = f"{NAMES.get(activity.kind, activity.kind)} {OUTCOMES[activity.status]}: {activity.title}"
    lines = [activity.message] if activity.message else []
    problems = [
        x["text"] for x in activity.log if x["level"] not in ("info", "debug") and x["text"] != activity.message
    ]
    lines += problems[:8]
    if len(problems) > 8:
        lines.append(f"and {len(problems) - 8} more, see the Activity page")
    lines.append(when(datetime.fromisoformat(activity.finished) if activity.finished else datetime.now(UTC)))
    return title, lines


def send_email(cfg: dict, title: str, lines: list[str]) -> None:
    """Raises BackupError with a reason fit to show."""
    message = EmailMessage()
    message["Subject"] = clean(f"Second Wind: {title}", 200)
    message["From"], message["To"] = cfg["sender"], ", ".join(cfg["to"])
    message["Date"], message["Message-ID"] = formatdate(), make_msgid(domain=cfg["sender"].rpartition("@")[2])
    message["Auto-Submitted"] = "auto-generated"  # keeps out-of-office replies away
    message.set_content("\n".join([clean(title), "", *map(clean, lines), "", f"Sent by {socket.gethostname()}"]))
    where = f"{cfg['server']}:{cfg['port']}"
    try:
        if cfg["security"] == "tls":
            smtp = smtplib.SMTP_SSL(cfg["server"], cfg["port"], timeout=TIMEOUT, context=ssl.create_default_context())
        else:
            smtp = smtplib.SMTP(cfg["server"], cfg["port"], timeout=TIMEOUT)
        try:
            if cfg["security"] == "starttls":
                smtp.starttls(context=ssl.create_default_context())  # raises if the server doesn't offer it
            if cfg.get("username"):
                smtp.login(cfg["username"], cfg["password"])
            refused = smtp.send_message(message, cfg["sender"], cfg["to"])
            with suppress(smtplib.SMTPException, OSError):  # it is sent; a rude goodbye must not send it again
                smtp.quit()
        finally:
            smtp.close()
        if refused:
            raise PartlySent(f"{where} refused these recipients: {', '.join(refused)}")
    except smtplib.SMTPAuthenticationError as e:
        raise BackupError(f"{where} rejected the user name or password") from e
    except ssl.SSLCertVerificationError as e:
        raise BackupError(f"The certificate of {where} is not valid: {e.verify_message}") from e
    except smtplib.SMTPResponseException as e:
        reason = e.smtp_error.decode(errors="replace") if isinstance(e.smtp_error, bytes) else e.smtp_error
        raise BackupError(clean(f"{where} refused the message: {e.smtp_code} {reason}")) from e
    except (smtplib.SMTPException, OSError, ValueError) as e:
        raise BackupError(clean(f"Can't send email through {where}: {e}")) from e


def chat_message(kind: str, title: str, lines: list[str]) -> dict:
    """The names in it come from VMs, so nothing may be read as formatting, links or a mention of everyone."""
    title, lines = clean(title), [clean(x) for x in lines]
    if kind == "slack":
        text = "\n".join([f"Second Wind: {title}", *lines])
        return {"text": text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"), "mrkdwn": False}

    def run(text: str, **style) -> dict:  # unlike a TextBlock, a TextRun knows no Markdown
        return {"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": text or " ", **style}]}

    card = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "body": [run(f"Second Wind: {title}", weight="Bolder"), *map(run, lines)],
    }
    return {
        "type": "message",
        "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}],
    }


def send_chat(cfg: dict, title: str, lines: list[str]) -> None:
    """Raises BackupError. Its text names only the host: the rest of the address works like a password."""
    host = urlsplit(cfg["url"]).hostname
    try:
        with requests.Session() as session:
            session.trust_env = False
            body = chat_message(cfg["kind"], title, lines)
            with session.post(cfg["url"], json=body, timeout=TIMEOUT, allow_redirects=False, stream=True) as r:
                status = r.status_code
    except requests.exceptions.SSLError:
        raise BackupError(f"The certificate of {host} is not valid") from None
    except (requests.RequestException, ValueError):
        raise BackupError(f"Can't reach {host}") from None
    if not 200 <= status < 300:
        raise BackupError(f"{host} refused the message (HTTP {status}). Check the webhook address")


CHANNELS = {"email": send_email, "chat": send_chat}


def send_test(cfg: dict) -> None:
    for name, send in CHANNELS.items():
        if cfg.get(name):
            send(cfg[name], "Test message", ["Alerts work. You will get messages like this one when something fails."])


class Alerts:
    """Decides what is worth a message, and keeps trying until it is sent."""

    def __init__(self, settings, save):
        self.settings, self.save = settings, save
        self.problems: dict[str, str] = {}  # by channel, for the pages
        self._waiting: list[dict] = []
        self._quiet: dict[tuple, datetime] = {}
        self._wake = threading.Condition()

    def config(self) -> dict:
        return self.settings.get("alerts")

    def finished(self, activity: Activity) -> None:
        """Called when an activity has ended, or at the start for one whose alert never went out."""
        if self._wanted(activity):
            self._add(*compose(activity), activity)
        else:
            activity.told = True
            self.save(activity)

    def _wanted(self, a: Activity) -> bool:
        when = self.config()["when"]
        levels = {"failed": ("failed",), "warning": ("failed", "warning"), "all": ("failed", "warning", "success")}
        if a.status not in levels.get(when, ()) or (a.status == "success" and a.kind != "backup"):
            return False
        if a.kind == "cleanup" and a.by != "you":
            now, key = datetime.now(UTC), (a.kind, a.message)
            if self._quiet.get(key, now - timedelta(days=9)) > now - timedelta(hours=QUIET_HOURS):
                return False
            self._quiet = {key: now}
        return True

    def tell(self, title: str, *lines: str) -> None:
        """An alert that isn't about an activity."""
        if self.config()["when"] in ("failed", "warning", "all"):
            self._add(title, [*lines, when(datetime.now(UTC))])

    def _add(self, title: str, lines: list[str], activity: Activity | None = None) -> None:
        channels = [c for c in CHANNELS if self.config().get(c)]
        with self._wake:
            self._waiting.append(
                {"title": title, "lines": lines, "activity": activity, "channels": channels, "tries": 0, "due": 0.0}
            )
            self._wake.notify()

    def run(self) -> None:
        """Send what is due, forever."""
        while True:
            with self._wake:
                due = min((m["due"] for m in self._waiting), default=None)
                wait = None if due is None else due - time.monotonic()
                if wait is None or wait > 0:
                    self._wake.wait(wait)
                    continue
                message = next(m for m in self._waiting if m["due"] == due)
            try:
                self._deliver(message)
            except Exception:
                log.exception("Alert problem")
                message["channels"] = []
            if not message["channels"] or message["tries"] > len(RETRY_AFTER):
                with self._wake:
                    self._waiting.remove(message)
                if message["activity"]:
                    message["activity"].told = True
                    self.save(message["activity"])

    def _deliver(self, message: dict) -> None:
        """One attempt on every channel that hasn't got it yet, with the settings of this moment."""
        cfg = self.config()
        for name in list(message["channels"]):
            if cfg.get(name) and cfg["when"] != "off":
                try:
                    CHANNELS[name](cfg[name], message["title"], message["lines"])
                except BackupError as e:
                    if self.problems.get(name) != str(e):
                        log.error("Alert not sent: %s", e)
                    self.problems[name] = str(e)
                    if isinstance(e, PartlySent):
                        message["channels"].remove(name)
                    continue
            self.problems.pop(name, None)
            message["channels"].remove(name)
        if message["channels"]:
            message["due"] = time.monotonic() + RETRY_AFTER[min(message["tries"], len(RETRY_AFTER) - 1)]
            message["tries"] += 1
