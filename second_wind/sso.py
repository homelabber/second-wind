"""Sign-in through authentik or Microsoft Entra ID, with OpenID Connect (authorization code flow with PKCE).

The browser goes to the provider and comes back with a code. This server trades the code for a signed ID token, directly
with the provider, and checks that. The person's role comes from their groups there, looked up at every sign-in.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from urllib.parse import urlencode, urlsplit

import jwt
import requests

from .config import SettingsError, text
from .errors import BackupError
from .nutanix import PinnedAdapter, UntrustedCertificate

LABELS = {"authentik": "authentik", "entra": "Microsoft Entra ID"}
# Where each one lists what a person belongs to. Entra sends app roles by name, and groups by their object id.
CLAIMS = {"authentik": ("groups",), "entra": ("roles", "groups")}
LOOPBACK = ("127.0.0.1", "localhost", "::1")
ENTRA = "https://login.microsoftonline.com/{}/v2.0"
PERSONAL = "9188040d-6c67-4c5b-b112-36a304b66dad"  # the tenant of all private Microsoft accounts
SECONDS = 600  # to finish signing in at the provider
WAITING = 1000  # sign-ins under way
CONFIRM_SECONDS = 300  # how fresh a sign-in must be to confirm something
MAX_ANSWER = 2**20


class SignInProblem(BackupError):
    """`reason` picks the message on the sign-in page; the text itself goes to the audit log."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason


def web_address(value, label: str) -> str:
    """An https address without anything secret or odd in it. Plain http only for this very machine."""
    value = text(value, label, 500)
    try:
        url = urlsplit(value)
        port = url.port
    except ValueError:
        raise SettingsError(f"{label} is not valid") from None
    if url.scheme != "https" and not (url.scheme == "http" and url.hostname in LOOPBACK):
        raise SettingsError(f"{label} must start with https://")
    if not re.fullmatch(r"[A-Za-z0-9.:\-]+", url.hostname or "") or url.username is not None or port == 0:
        raise SettingsError(f"{label} is not valid")
    if url.query or url.fragment or re.search(r"[\s\\]", value):
        raise SettingsError(f"{label} is not valid")
    return value


def check_sso(kind: str, new: dict, old: dict) -> dict:
    """Validate the form for a provider. `old` supplies the saved secret if it stays with the same provider and app."""
    if kind not in LABELS:
        raise SettingsError("Choose authentik or Entra ID")
    if kind == "entra":
        tenant = text(new.get("tenant"), "Directory (tenant) ID", 60).lower()
        if not re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", tenant) or tenant == PERSONAL:
            # "common" and the like would let in people from any company.
            raise SettingsError("Enter the directory (tenant) ID of your organization, such as 1a2b3c4d-…")
        issuer = ENTRA.format(tenant)
    else:
        issuer = web_address(new.get("issuer"), "Issuer").removesuffix(".well-known/openid-configuration")
    parts = urlsplit(web_address(new.get("address"), "Address of these pages"))
    if parts.path not in ("", "/"):
        raise SettingsError("Enter the address of these pages without anything after the port")
    result = {
        "issuer": issuer,
        "client_id": text(new.get("client_id"), "Client ID", 300),
        "address": f"{parts.scheme}://{parts.netloc}",
    }
    same = all(result[k] == old.get(k) for k in ("issuer", "client_id"))
    secret = new.get("client_secret") or (old.get("client_secret") if same else "")
    result["client_secret"] = text(secret, "Client secret", 1000)
    roles = new.get("roles") if isinstance(new.get("roles"), dict) else {}
    result["roles"] = {r: text(roles[r], "Group", 300) for r in ("viewer", "operator", "admin") if roles.get(r)}
    if not result["roles"]:
        raise SettingsError("Enter at least one group or role. Without one, nobody could sign in")
    return result


def callback(kind: str, cfg: dict) -> str:
    """Where the provider sends people back to. One for each, so an answer can't be passed off as the other's."""
    return f"{cfg['address']}/api/sso/{kind}/callback"


class Provider:
    """Talks to one provider. Nothing it says is believed before it is checked."""

    def __init__(self, kind: str, cfg: dict, certificates: dict[str, str]):
        self.kind, self.cfg = kind, cfg
        self.session = requests.Session()
        self.session.trust_env = False
        if kind != "entra":  # Microsoft's certificates never need approval by hand
            for address, fingerprint in certificates.items():
                self.session.mount(f"https://{address}", PinnedAdapter(fingerprint))
                if address.endswith(":443"):
                    self.session.mount(f"https://{address.removesuffix(':443')}/", PinnedAdapter(fingerprint))

    def _ask(self, method: str, url: str, **kw) -> tuple[int, dict]:
        """One request. Doesn't follow redirects, which could take the secret elsewhere."""
        where = urlsplit(url)
        try:
            with self.session.request(
                method, url, timeout=(5, 10), allow_redirects=False, stream=True, headers=kw.pop("headers", {}), **kw
            ) as r:
                data = r.raw.read(MAX_ANSWER + 1, decode_content=True)
                status = r.status_code
        except requests.exceptions.SSLError as e:
            if self.kind == "entra":
                raise SignInProblem("failed", f"{where.netloc} has no valid certificate") from e
            raise UntrustedCertificate(f"{where.hostname}:{where.port or 443}") from e
        except (requests.RequestException, OSError) as e:
            raise SignInProblem("failed", f"{where.netloc} can't be reached: {type(e).__name__}") from e
        try:
            answer = json.loads(data) if len(data) <= MAX_ANSWER else None
        except ValueError:
            answer = None
        if not isinstance(answer, dict):
            raise SignInProblem("failed", f"{where.netloc} gave no usable answer (HTTP {status})")
        return status, answer

    def discover(self) -> dict:
        """The provider's own description of its addresses."""
        issuer = self.cfg["issuer"]
        status, doc = self._ask("GET", issuer.rstrip("/") + "/.well-known/openid-configuration")
        if status != 200:
            raise SignInProblem("failed", f"{LABELS[self.kind]} doesn't know {issuer} (HTTP {status})")
        if str(doc.get("issuer", "")).rstrip("/") != issuer.rstrip("/"):
            raise SignInProblem("failed", f"{issuer} calls itself {str(doc.get('issuer'))[:200]}. Enter that as issuer")
        for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            try:
                web_address(doc.get(key), key)
            except SettingsError as e:
                raise SignInProblem("failed", f"{issuer} gave an unusable {key}") from e
        return doc

    def login_address(self, doc: dict, flow: dict) -> str:
        """Where to send the browser."""
        query = {
            "response_type": "code",
            "client_id": self.cfg["client_id"],
            "redirect_uri": callback(self.kind, self.cfg),
            "scope": "openid profile",
            "state": flow["state"],
            "nonce": flow["nonce"],
            "code_challenge": _challenge(flow["verifier"]),
            "code_challenge_method": "S256",
        }
        if flow["confirm"]:  # a new sign-in, even if they are still signed in there
            query |= {"prompt": "login", "max_age": "0"}
        return f"{doc['authorization_endpoint']}?{urlencode(query)}"

    def claims(self, doc: dict, flow: dict, code: str) -> dict:
        """Trade the code for an ID token and return what that says about the person, once everything fits."""
        status, answer = self._ask(
            "POST",
            doc["token_endpoint"],
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": callback(self.kind, self.cfg),
                "client_id": self.cfg["client_id"],
                "client_secret": self.cfg["client_secret"],
                "code_verifier": flow["verifier"],
            },
        )
        if status != 200 or not isinstance(answer.get("id_token"), str):
            why = f"{answer.get('error', f'HTTP {status}')}: {answer.get('error_description', '')}"
            secret = answer.get("error") in ("invalid_client", "unauthorized_client")
            raise SignInProblem("secret" if secret else "failed", _clean(why))
        claims = self._verified(doc, answer["id_token"])
        if not hmac.compare_digest(str(claims.get("nonce", "")).encode(), flow["nonce"].encode()):
            raise SignInProblem("failed", "The ID token belongs to another sign-in")
        if self.kind == "authentik" and "groups" not in claims and doc.get("userinfo_endpoint"):
            claims |= self._more(doc, answer.get("access_token"), claims["sub"])
        return claims

    def _verified(self, doc: dict, token: str) -> dict:
        """Check signature, issuer, recipient and time of an ID token."""
        allowed = {"RS256", "ES256", "ES384", "ES512"} | ({"HS256"} if self.kind == "authentik" else set())
        offered = doc.get("id_token_signing_alg_values_supported")
        try:
            header = jwt.get_unverified_header(token)
            alg = header.get("alg")
            if alg not in allowed or not isinstance(offered, list) or alg not in offered:
                raise SignInProblem("failed", f"The ID token is signed in a way that isn't accepted ({_clean(alg)})")
            # authentik without a signing key signs with the client secret. A public key is never used that way.
            key = self.cfg["client_secret"] if alg == "HS256" else self._key(doc, header.get("kid"), alg)
            claims = jwt.decode(
                token,
                key,
                algorithms=[alg],
                audience=self.cfg["client_id"],
                issuer=doc["issuer"],
                leeway=60,
                options={"require": ["iss", "sub", "aud", "exp", "iat"]},
            )
        except jwt.PyJWTError as e:
            raise SignInProblem("failed", f"The ID token is not valid: {_clean(e)}") from e
        if isinstance(claims["aud"], list) and len(claims["aud"]) > 1 and claims.get("azp") != self.cfg["client_id"]:
            raise SignInProblem("failed", "The ID token was made for another application")
        if not isinstance(claims["sub"], str) or not 0 < len(claims["sub"]) <= 255:
            raise SignInProblem("failed", "The ID token names nobody")
        return claims

    def _key(self, doc: dict, kid, alg: str):
        _, answer = self._ask("GET", doc["jwks_uri"])
        keys = [k for k in answer.get("keys") or [] if isinstance(k, dict) and k.get("use", "sig") == "sig"]
        found = [k for k in keys if k.get("kid") == kid] if kid else keys
        if len(found) != 1:
            raise SignInProblem("failed", "The key that signed the ID token is unknown")
        return jwt.PyJWK(found[0], algorithm=alg).key

    def _more(self, doc: dict, access_token, sub: str) -> dict:
        """Groups, if the provider was told to leave them out of the ID token."""
        web_address(doc["userinfo_endpoint"], "userinfo_endpoint")
        status, found = self._ask(
            "GET", doc["userinfo_endpoint"], headers={"Authorization": f"Bearer {str(access_token)}"}
        )
        if status != 200 or found.get("sub") != sub:  # it isn't signed, so it must be about the same person
            return {}
        return {k: found[k] for k in ("groups", "preferred_username") if k in found}

    def role(self, claims: dict) -> str:
        """The highest role any of their groups gives. Raises SignInProblem if there is none."""
        lists = [claims.get(c) for c in CLAIMS[self.kind]]
        mine = [g for found in lists if isinstance(found, list) for g in found if isinstance(g, str)]
        for role in ("admin", "operator", "viewer"):
            if self.cfg["roles"].get(role) in mine:
                return role
        has = "They have: " + ", ".join(mine[:10]) if mine else f"{LABELS[self.kind]} sent no groups or roles for them"
        raise SignInProblem("no-role", _clean(f"{name_in(claims)} is in no group that may sign in. {has}"))


def name_in(claims: dict) -> str:
    """What to call the person. Only for showing: people are recognised by `sub`, as names can change hands."""
    return _clean(claims.get("preferred_username") or claims.get("name") or claims["sub"])[:60]


def _clean(value) -> str:
    """Text from elsewhere, safe to show and log."""
    return " ".join("".join(c if c.isprintable() else " " for c in str(value)[:1000]).split())[:300]


def _challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


class Flows:
    """Sign-ins under way at a provider. Each belongs to the browser that began it, through a cookie."""

    def __init__(self, settings):
        self.settings = settings
        self.waiting: dict[str, dict] = {}
        self._docs: dict[str, tuple[float, dict]] = {}
        self._mutex = threading.Lock()

    def clear(self) -> None:
        """After the settings changed."""
        with self._mutex:
            self.waiting.clear()
            self._docs.clear()

    def provider(self, kind: str) -> Provider:
        cfg = self.settings.get("sso").get(kind)
        if not cfg:
            raise SettingsError("That way to sign in is not set up")
        return Provider(kind, cfg, self.settings.get("nutanix").get("trusted_certificates", {}))

    def _doc(self, provider: Provider) -> dict:
        """Read at most every ten minutes, so that strangers can't make this server ask all the time."""
        issuer = provider.cfg["issuer"]
        with self._mutex:
            at, doc = self._docs.get(issuer, (0, None))
        if not doc or time.time() - at > 600:
            doc = provider.discover()
            with self._mutex:
                self._docs = {issuer: (time.time(), doc)} | {k: v for k, v in self._docs.items() if k != issuer}
        return doc

    def begin(self, kind: str, confirm: tuple[str, str] | None = None) -> tuple[str, str]:
        """Returns (cookie, where to go). `confirm` is the user and session of someone who must sign in once more."""
        provider = self.provider(kind)
        doc = self._doc(provider)
        cookie = secrets.token_urlsafe(32)
        flow = {k: secrets.token_urlsafe(32) for k in ("state", "nonce")}
        flow |= {"kind": kind, "confirm": confirm, "began": time.time(), "cfg": provider.cfg}
        flow["verifier"] = secrets.token_urlsafe(48)
        with self._mutex:
            self.waiting = {k: f for k, f in self.waiting.items() if f["began"] > time.time() - SECONDS}
            while len(self.waiting) >= WAITING:
                del self.waiting[next(iter(self.waiting))]
            self.waiting[_hash(cookie)] = flow
        return cookie, provider.login_address(doc, flow)

    def finish(self, kind: str, cookie: str, answer: dict) -> tuple[Provider, dict, dict]:
        """Check what the browser brought back. Returns the provider, the flow, and what it says about the person."""
        with self._mutex:
            flow = self.waiting.pop(_hash(cookie or ""), None)  # each counts once
        if not flow or flow["began"] < time.time() - SECONDS or flow["kind"] != kind:
            raise SignInProblem("expired", "It took too long, or began in another browser or at another address")
        if not hmac.compare_digest(str(answer.get("state", "")).encode(), flow["state"].encode()):
            raise SignInProblem("expired", "The answer belongs to another sign-in")
        provider = self.provider(kind)
        if provider.cfg != flow["cfg"]:
            raise SignInProblem("expired", "The settings changed in the meantime")
        doc = self._doc(provider)
        if answer.get("iss") and answer["iss"] != doc["issuer"]:
            raise SignInProblem("failed", "The answer came from another provider")
        if not answer.get("code"):
            error = str(answer.get("error", ""))
            raise SignInProblem("denied", error if re.fullmatch(r"[a-z_]{1,40}", error) else "refused")
        claims = provider.claims(doc, flow, str(answer["code"])[:5000])
        if flow["confirm"]:
            at = claims.get("auth_time")
            if type(at) is not int:
                raise SignInProblem("no-time", f"{LABELS[kind]} didn't say when they signed in (auth_time)")
            if at < flow["began"] - 60:  # clocks differ a little
                raise SignInProblem("failed", "They were not asked to sign in again")
        return provider, flow, claims


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()
