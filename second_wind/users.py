"""The people who may sign in: passwords, two-factor codes, sessions, and what each role may do."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import threading
import time
from datetime import UTC, datetime
from urllib.parse import quote

from .config import Settings, SettingsError, text

SESSION_HOURS = 12
ROLES = ("viewer", "operator", "admin")  # each may do what the ones before it may
CODES = 10  # one-time codes for a lost phone
STEP = 30  # seconds a two-factor code is shown

# What each page address needs. One that isn't listed needs an administrator, so none is left open by mistake.
VIEWER = {
    "overview",
    "vms",
    "backups",
    "report",
    "activities",
    "one_activity",
    "logout",
    "password",
    "start_two_factor",
    "confirm_two_factor",
    "stop_two_factor",
    "new_codes",
}
OPERATOR = {
    "cancel",
    "run",
    "copy",
    "run_test",
    "verify",
    "restore",
    "volumes",
    "list_files",
    "download_file",
    "download",
    "networks",
    "clusters",
}


def may(role: str, needed: str) -> bool:
    """Whether a role includes another. An unknown one includes nothing."""
    return role in ROLES and ROLES.index(role) >= ROLES.index(needed)


def needed_for(endpoint: str) -> str:
    return "viewer" if endpoint in VIEWER else "operator" if endpoint in OPERATOR else "admin"


# --- passwords ---------------------------------------------------------------


def hash_password(password: str, salt: bytes | None = None) -> str:
    """Slow on purpose, so a stolen settings file does not give away the password quickly."""
    salt = salt or secrets.token_bytes(16)
    return f"{salt.hex()}${hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=2**26).hex()}"


def password_matches(password: str, saved: str) -> bool:
    """Compares in constant time."""
    return hmac.compare_digest(hash_password(password, bytes.fromhex(saved.split("$")[0])), saved)


NOBODY = "00" * 16 + "$" + "00" * 64  # matches no password, and takes as long to find out


def check_new_password(password) -> str:
    if not isinstance(password, str) or not 10 <= len(password) <= 500:
        raise SettingsError("Use at least 10 characters for the password")
    return password


def setup_code(settings: Settings) -> str:
    """Proves that whoever sets the first password has access to this server."""
    path = settings.state_dir / "setup-code"
    if not path.exists():
        code = "-".join(secrets.token_hex(2) for _ in range(3))
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(code)
    return path.read_text().strip()


# --- two-factor codes (RFC 6238, as authenticator apps make them) -------------


def totp(secret: str, step: int) -> str:
    """The six digits for one 30-second step."""
    digest = hmac.digest(base64.b32decode(secret), struct.pack(">Q", step), "sha1")
    at = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[at : at + 4])[0] & 0x7FFFFFFF) % 10**6:06d}"


def step_of(secret: str, code: str, after: int = 0) -> int | None:
    """The step a code belongs to: now, or one before or after, as clocks differ. Never one up to `after`."""
    now = int(time.time()) // STEP
    found = [s for s in (now - 1, now, now + 1) if hmac.compare_digest(totp(secret, s).encode(), code.encode())]
    return next((s for s in found if s > after), None)


def _code_hash(code: str) -> str:
    # They are random and long, so a fast hash is enough.
    return hashlib.sha256(code.replace("-", "").encode()).hexdigest()


def _tidy(code) -> str:
    return "".join(str(code or "")[:40].lower().split())


# --- the people --------------------------------------------------------------


class Auth:
    """Users, their sessions, and the brake on guessing. Only hashes of session tokens are kept."""

    TRIES, WAIT = 5, 60  # per address
    LOGGED = 60  # entries in the audit log a user may cause per minute, so that nobody can flush out older ones
    CODE_TRIES, CODE_WAIT = 5, 900  # per user: whoever gets this far knows the password, and a code has six digits

    def __init__(self, settings: Settings):
        self.settings = settings
        self.sessions: dict[str, tuple[str, float]] = {}
        self.confirmed: dict[str, float] = {}  # sessions whose user signed in again at authentik or Entra, until when
        self.pending: dict[str, str] = {}  # secrets shown to a user but not confirmed with a code yet
        self.failures: dict[str, list[float]] = {}
        self._mutex = threading.Lock()
        if settings.get("admin").get("password_hash"):
            settings.change(self._take_over)

    @staticmethod
    def _take_over(d: dict) -> None:
        """From when there was one password and no users."""
        if hashed := d["admin"].pop("password_hash", None):
            d["users"].setdefault(secrets.token_hex(4), _new("admin", "admin", hashed))

    def configured(self) -> bool:
        """False on a new server, and after someone on the server asked to reset the password."""
        return bool(self.settings.get("users")) and not self.settings.get("admin").get("reset")

    def users(self) -> list[dict]:
        """Everyone, without secrets."""
        return sorted(map(_public, *_split(self.settings.get("users"))), key=lambda u: u["name"].lower())

    # --- sessions

    def user(self, token: str | None) -> dict | None:
        """Who a cookie belongs to. Looked up each time, so a changed role or removed user counts at once."""
        with self._mutex:
            self.sessions = {t: s for t, s in self.sessions.items() if s[1] > time.time()}
            user_id = self.sessions.get(token_hash(token), ("",))[0] if token else ""
        saved = self.settings.get("users").get(user_id)
        return _public(user_id, saved) if saved else None

    def proofs(self) -> dict[str, tuple]:
        """What each user signs in with, to notice if that changes while someone is signing in."""
        return {i: (u.get("password_hash"), u.get("totp")) for i, u in self.settings.get("users").items()}

    def start(self, user_id: str, proof: tuple | None = None) -> str:
        """A new session. With `proof`, only if the user still signs in with the same.

        A change of password ends all sessions after it is saved. So a session that exists before this check is either
        ended by that, or the check sees the change.
        """
        token = secrets.token_urlsafe(32)
        with self._mutex:
            self.sessions[token_hash(token)] = (user_id, time.time() + SESSION_HOURS * 3600)
        if proof is not None and self.proofs().get(user_id) != proof:
            self.end(token)
            raise SettingsError("This account was changed in the meantime. Sign in again")
        return token

    def end(self, token: str) -> None:
        with self._mutex:
            self.sessions.pop(token_hash(token), None)
            self.confirmed.pop(token_hash(token), None)

    def end_all(self, user_id: str) -> None:
        """Sign a user out everywhere."""
        with self._mutex:
            self.sessions = {t: s for t, s in self.sessions.items() if s[0] != user_id}
            self.confirmed = {t: until for t, until in self.confirmed.items() if t in self.sessions}
            self.pending.pop(user_id, None)

    # --- people from authentik or Entra ID

    def from_sso(self, kind: str, label: str, cfg: dict, sub: str, name: str, role: str) -> str:
        """The user for someone the provider vouches for, added at their first sign-in. Returns their id.

        They are only ever matched by the provider's own id for them. A local user with the same name is someone else.
        """
        who = {"kind": kind, "issuer": cfg["issuer"], "sub": sub}

        def action(d) -> str:
            if d["sso"].get(kind) != cfg:  # turned off or changed while they were signing in
                raise SettingsError("The settings changed in the meantime")
            user_id = next((i for i, u in d["users"].items() if u.get("sso") == who), None) or secrets.token_hex(4)
            taken = {u["name"].casefold() for i, u in d["users"].items() if i != user_id}
            shown, n = name, 1
            while shown.casefold() in taken:
                shown, n = f"{name} ({label}{f' {n}' if n > 1 else ''})", n + 1
            old = d["users"].get(user_id, {"created": _now()})
            d["users"][user_id] = old | {"name": shown, "role": role, "sso": who, "seen": _now()}
            return user_id

        return self.settings.change(action)

    def forget_sso(self, kind: str, issuer: str = "") -> None:
        """Sign out everyone from this provider, and remove those not from `issuer`. They come back by signing in."""
        theirs = {
            i: u["sso"] for i, u in self.settings.get("users").items() if (u.get("sso") or {}).get("kind") == kind
        }
        gone = [i for i, who in theirs.items() if who["issuer"] != issuer]
        self.settings.change(lambda d: [d["users"].pop(i, None) for i in gone])
        for user_id in theirs:
            self.end_all(user_id)

    def confirm(self, session: str, seconds: float) -> None:
        with self._mutex:
            if session in self.sessions:
                self.confirmed[session] = time.time() + seconds

    def is_confirmed(self, token: str) -> bool:
        with self._mutex:
            return self.confirmed.get(token_hash(token), 0) > time.time()

    # --- guessing

    def attempt(self, who: str, check, tries: int = TRIES, wait: int = WAIT):
        """Run check() and return its answer, allowing a few failures in a while.

        A true answer isn't counted, but earlier failures stay. Otherwise anyone with an account of their own could
        sign in to it between guesses of someone else's password, and go on guessing forever.
        """
        with self._mutex:
            now = time.time()
            self.failures = {w: t for w, t in self.failures.items() if t[-1] > now - self.CODE_WAIT}
            recent = [t for t in self.failures.get(who, []) if t > now - wait]
            if len(recent) >= tries:
                raise SettingsError(
                    f"Too many tries. Wait {'a minute' if wait == self.WAIT else '15 minutes'}, then try again."
                )
            self.failures[who] = recent + [now]  # counted first, so parallel guesses don't slip by
        ok = check()
        if ok:
            with self._mutex:
                self._uncount(who, now)
        return ok

    def _uncount(self, who: str, moment: float) -> None:
        """Take back one failure. The caller holds the mutex."""
        times = list(self.failures.get(who, []))
        if moment in times:
            times.remove(moment)
        self.failures = {w: t for w, t in self.failures.items() if w != who} | ({who: times} if times else {})

    def busy(self, user_id: str) -> bool:
        """Whether a user did more in the last minute than a person would. Each call counts."""
        try:
            self.attempt(f"busy {user_id}", lambda: False, self.LOGGED)
        except SettingsError:
            return True
        return False

    def first_time(self, what: str) -> bool:
        """Whether this didn't happen in the last minute."""
        try:
            self.attempt(what, lambda: False, 1)
        except SettingsError:
            return False
        return True

    def sign_in(self, address: str, name: str, password: str, code) -> tuple[str, str]:
        """Returns (user id, ""), or ("", what is wrong): "password", "code needed" or "code".

        The name may be left out while only one user has a password.
        """
        users = {i: u for i, u in self.settings.get("users").items() if u.get("password_hash")}
        wanted = " ".join(name.split()).casefold()
        user_id = next(
            (i for i, u in users.items() if u["name"].casefold() == wanted or (not wanted and len(users) == 1)), ""
        )
        problem = "password"

        def check() -> bool:
            nonlocal problem
            user = users.get(user_id)
            # Takes equally long for a name that doesn't exist, so that doesn't show.
            if not password_matches(password, user["password_hash"] if user else NOBODY) or not user:
                return False
            if user.get("totp"):
                problem = "code" if _tidy(code) else "code needed"
                return not _tidy(code) or self.code_fits(user_id, code)  # no code yet: that was no wrong guess
            problem = ""
            return True

        if not self.attempt(address, check) or problem == "code needed":
            return "", problem
        self.settings.change(lambda d: d["users"].get(user_id, {}).update(seen=_now()))
        return user_id, ""

    def code_fits(self, user_id: str, code) -> bool:
        """Check a code from the app, or use up a one-time code. Each counts once."""
        return self.attempt(f"code {user_id}", lambda: self._use(user_id, _tidy(code)), self.CODE_TRIES, self.CODE_WAIT)

    def _use(self, user_id: str, code: str) -> bool:
        def action(d) -> bool:
            user = d["users"].get(user_id) or {}
            if not user.get("totp"):
                return False
            if len(code) == 6 and code.isascii() and code.isdigit():
                if step := step_of(user["totp"], code, user.get("totp_step", 0)):
                    user["totp_step"] = step
                return bool(step)
            if (hashed := _code_hash(code)) in user.get("codes", []):
                user["codes"].remove(hashed)
                return True
            return False

        return self.settings.change(action)

    # --- a user's own account

    def password_fits(self, user_id: str, address: str, password) -> bool:
        """Asked again before something that a borrowed, signed-in browser must not be enough for."""
        saved = (self.settings.get("users").get(user_id) or {}).get("password_hash", NOBODY)
        return self.attempt(address, lambda: password_matches(str(password or "")[:500], saved))

    def set_password(self, user_id: str, password) -> None:
        hashed = hash_password(check_new_password(password))
        self.settings.change(lambda d: _of(d, user_id).update(password_hash=hashed))
        self.end_all(user_id)

    def begin_two_factor(self, user_id: str, name: str) -> dict:
        """A new secret for the authenticator app, as text and as a QR code's pixels. Not in use until confirmed."""
        import segno

        secret = base64.b32encode(secrets.token_bytes(20)).decode()
        with self._mutex:
            self.pending[user_id] = secret
        address = f"otpauth://totp/Second%20Wind:{quote(name, safe='')}?secret={secret}&issuer=Second%20Wind"
        rows = segno.make(address, error="m", micro=False).matrix
        return {"secret": secret, "rows": ["".join("1" if dark else "0" for dark in row) for row in rows]}

    def confirm_two_factor(self, user_id: str, code) -> list[str]:
        """Turn it on once the app shows the right code. Returns the one-time codes."""
        with self._mutex:
            secret = self.pending.get(user_id)
        if not secret:
            raise SettingsError("Start again, because this took too long")
        step = step_of(secret, _tidy(code))
        if not step:
            raise SettingsError("That code is not right. Check that the clocks of your phone and this server are right")
        codes, hashes = _one_time_codes()
        self.settings.change(lambda d: _of(d, user_id).update(totp=secret, totp_step=step, codes=hashes))
        self.end_all(user_id)  # sessions from before didn't need a code
        return codes

    def new_codes(self, user_id: str) -> list[str]:
        codes, hashes = _one_time_codes()

        def action(d):
            if not _of(d, user_id).get("totp"):
                raise SettingsError("Two-factor sign-in is off")
            d["users"][user_id]["codes"] = hashes

        self.settings.change(action)
        return codes

    def stop_two_factor(self, user_id: str) -> None:
        self.settings.change(lambda d: _forget_two_factor(_of(d, user_id)))

    # --- managing users

    def first(self, name, password) -> str:
        """The first administrator, or a new password for one after a reset, which also turns off two-factor sign-in."""
        name, hashed = _name(name or "admin"), hash_password(check_new_password(password))

        def action(d) -> str:
            if d["users"] and not d["admin"].get("reset"):
                raise SettingsError("A password has already been set")
            d["admin"] = {}
            same = next((i for i, u in d["users"].items() if u["name"].casefold() == name.casefold()), None)
            if same and d["users"][same].get("sso"):
                raise SettingsError("That name belongs to someone without a password here. Choose another one")
            user_id = same or secrets.token_hex(4)
            d["users"][user_id] = _new(name, "admin", hashed) | {"seen": _now()}  # this signs them in as well
            return user_id

        user_id = self.settings.change(action)
        self.end_all(user_id)
        return user_id

    def save(self, user_id: str | None, data: dict) -> str:
        """Add a user, or change one: name, role, and optionally a new password or no more two-factor sign-in."""
        name, role = _name(data.get("name")), data.get("role")
        if role not in ROLES:
            raise SettingsError("Choose a role")
        hashed = (
            hash_password(check_new_password(data.get("password"))) if data.get("password") or not user_id else None
        )

        def action(d) -> str:
            user = _of(d, user_id) if user_id else _new(name, role, hashed)
            if user.get("sso"):
                raise SettingsError("Their name and role come from where they sign in, so change them there")
            key = user_id or secrets.token_hex(4)
            if any(u["name"].casefold() == name.casefold() for i, u in d["users"].items() if i != key):
                raise SettingsError("Another user already has that name")
            user.update(name=name, role=role)
            if hashed:
                user["password_hash"] = hashed
            if data.get("two_factor") is False:
                _forget_two_factor(user)
            d["users"][key] = user
            _keep_an_admin(d)
            return key

        key = self.settings.change(action)
        if hashed:
            self.end_all(key)
        return key

    def remove(self, user_id: str) -> None:
        def action(d):
            _of(d, user_id)
            del d["users"][user_id]
            _keep_an_admin(d)

        self.settings.change(action)
        self.end_all(user_id)


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _split(users: dict) -> tuple:
    return list(users), list(users.values())


def _new(name: str, role: str, hashed: str) -> dict:
    return {"name": name, "role": role, "password_hash": hashed, "created": _now()}


def _of(d: dict, user_id: str) -> dict:
    if user_id not in d["users"]:
        raise SettingsError("That user no longer exists")
    return d["users"][user_id]


def _name(name) -> str:
    return " ".join(text(name, "User name", 60).split())


def _public(user_id: str, u: dict) -> dict:
    """A user without secrets."""
    return {
        "id": user_id,
        "name": u["name"],
        "role": u["role"],
        "two_factor": bool(u.get("totp")),
        "codes": len(u.get("codes", [])),
        "seen": u.get("seen"),
        "sso": (u.get("sso") or {}).get("kind", ""),
    }


def _one_time_codes() -> tuple[list[str], list[str]]:
    codes = [f"{secrets.token_hex(3)}-{secrets.token_hex(3)}" for _ in range(CODES)]
    return codes, [_code_hash(c) for c in codes]


def _forget_two_factor(user: dict) -> None:
    for key in ("totp", "totp_step", "codes"):
        user.pop(key, None)


def _keep_an_admin(d: dict) -> None:
    # One with a password, so that someone can still get in when authentik or Entra can't be reached.
    if not any(u["role"] == "admin" and u.get("password_hash") for u in d["users"].values()):
        raise SettingsError("There must be at least one administrator with a password")
