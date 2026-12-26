"""Sign-in through authentik and Entra ID, against a stand-in for both, including forged and stolen answers."""

import json
import ssl
import threading
import time
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from mock_oidc import TENANT, MockProvider, rsa_key
from test_users import THEIRS, add, entries, turn_on
from test_web import PASSWORD, Client, ready, service, web  # noqa: F401 - fixtures

from second_wind import sso
from second_wind.config import SettingsError
from second_wind.selfcopy import SECTIONS
from second_wind.server import certificate

ROLES = {"admin": "sw-admins", "operator": "sw-operators", "viewer": "sw-viewers"}


@pytest.fixture(params=["authentik", "entra"])
def idp(request, monkeypatch):
    p = MockProvider(request.param)
    monkeypatch.setattr(sso, "ENTRA", p.base + "/{}/v2.0")
    list_name = "groups" if p.kind == "authentik" else "roles"
    for name, groups in (
        ("ann", ["sw-admins", "staff"]),
        ("otto", ["sw-operators", "sw-viewers"]),
        ("nina", ["staff"]),
    ):
        p.people["id-" + name] = {"preferred_username": name, list_name: groups}
    yield p
    p.server.shutdown()


@pytest.fixture
def authentik(idp):
    if idp.kind != "authentik":
        pytest.skip("the same for both")
    return idp


def form(p, **changes):
    return {
        "address": "http://localhost",
        "issuer": p.issuer,
        "tenant": TENANT,
        "client_id": p.client_id,
        "client_secret": p.client_secret,
        "roles": ROLES,
        "current": PASSWORD,
    } | changes


@pytest.fixture
def on(web, idp):
    web("PUT", "sso/" + idp.kind, form(idp))
    return web


def begin(c, p, **body):
    """Press the button. Returns what the provider is asked."""
    address = c("POST", f"sso/{p.kind}/start", body)["address"]
    assert address.startswith(p.base + "/authorize?")
    return {k: v[0] for k, v in parse_qs(urlsplit(address).query).items()}


def come_back(c, address):
    """Follow the provider's answer. Returns the reason shown, or "" if signed in."""
    url = urlsplit(address)
    r = c.http.get(f"{url.path}?{url.query}")
    assert r.status_code == 303 and r.headers["Location"].startswith("/")
    return r.headers["Location"].removeprefix("/").removeprefix("#/sign-in/")


def sign_in(web, p, name):
    c = Client(web.service)
    return c, come_back(c, p.answer(begin(c, p), "id-" + name))


# --- working as it should


def test_roles_come_from_groups(on, idp):
    ann, why = sign_in(on, idp, "ann")
    me = ann("GET", "overview")["me"]
    assert why == "" and (me["name"], me["role"], me["sso"]) == ("ann", "admin", idp.kind)
    otto, _ = sign_in(on, idp, "otto")
    assert otto("GET", "overview")["me"]["role"] == "operator"  # the highest of the two
    otto("GET", "users", status=403)
    assert "sso" not in otto("GET", "overview") and idp.client_secret not in json.dumps(ann("GET", "overview"))
    nina, why = sign_in(on, idp, "nina")
    assert why == "no-role"
    nina("GET", "overview", status=401)
    log = entries(on)
    label = sso.LABELS[idp.kind]
    assert ("ann", f"Signed in with {label}", True) in log
    assert (
        "",
        f"Sign-in with {label} as nina failed: nina is in no group that may sign in. They have: staff",
        False,
    ) in log
    assert on("GET", "session") == {
        "setup": False, "signed_in": True, "ask_name": False, "sso": [{"kind": idp.kind, "label": label}],
    }  # fmt: skip


def test_the_request_is_the_safe_kind(on, idp):
    asked = begin(Client(on.service), idp)
    assert asked["response_type"] == "code" and asked["code_challenge_method"] == "S256"
    assert asked["redirect_uri"] == f"http://localhost/api/sso/{idp.kind}/callback"
    assert "prompt" not in asked and len(asked["state"]) > 40 and len(asked["nonce"]) > 40


def test_a_changed_group_or_name_counts_at_the_next_sign_in(on, idp):
    c, _ = sign_in(on, idp, "otto")
    first = c("GET", "overview")["me"]["id"]
    key = "groups" if idp.kind == "authentik" else "roles"
    idp.people["id-otto"] = {"preferred_username": "otto.new", key: ["sw-viewers"]}
    c, _ = sign_in(on, idp, "otto")
    me = c("GET", "overview")["me"]
    assert (me["id"], me["name"], me["role"]) == (first, "otto.new", "viewer")
    idp.people["id-otto"][key] = []
    assert sign_in(on, idp, "otto")[1] == "no-role"


def test_entra_groups_by_object_id(web, idp):
    if idp.kind != "entra":
        pytest.skip("only Entra")
    group = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    web("PUT", "sso/entra", form(idp, roles={"viewer": group}))
    idp.people["id-nina"] = {"preferred_username": "nina@example.com", "groups": [group]}
    c, why = sign_in(web, idp, "nina")
    assert why == "" and c("GET", "overview")["me"]["role"] == "viewer"
    idp.people["id-nina"] = {"preferred_username": "nina", "_claim_names": {"groups": "src1"}}  # in too many groups
    assert sign_in(web, idp, "nina")[1] == "no-role"


def test_authentik_with_the_client_secret_as_key(web, authentik):
    authentik.alg = "HS256"
    web("PUT", "sso/authentik", form(authentik))
    assert sign_in(web, authentik, "ann")[1] == ""
    authentik.client_secret = "a wrong one, of enough length for this algorithm"
    assert sign_in(web, authentik, "ann")[1] == "secret"


def test_elliptic_keys(web, authentik):
    authentik.alg, authentik.key = "ES256", ec.generate_private_key(ec.SECP256R1())
    web("PUT", "sso/authentik", form(authentik))
    assert sign_in(web, authentik, "ann")[1] == ""


def test_groups_left_out_of_the_token_are_asked_for(on, authentik):
    authentik.in_token = False
    authentik.userinfo = {"sub": "id-ann", "groups": ["sw-admins"], "preferred_username": "ann"}
    c, why = sign_in(on, authentik, "ann")
    assert why == "" and c("GET", "overview")["me"]["name"] == "ann"
    authentik.userinfo["sub"] = "id-someone-else"
    assert sign_in(on, authentik, "ann")[1] == "no-role"


def test_both_at_once(on, idp, monkeypatch):
    other = MockProvider("entra" if idp.kind == "authentik" else "authentik")
    if other.kind == "entra":
        monkeypatch.setattr(sso, "ENTRA", other.base + "/{}/v2.0")
    other.people["id-ann"] = {"preferred_username": "ann", "groups": ["sw-viewers"]}  # the same id, someone else
    on("PUT", "sso/" + other.kind, form(other))
    first, _ = sign_in(on, idp, "ann")
    second, _ = sign_in(on, other, "ann")
    a, b = first("GET", "overview")["me"], second("GET", "overview")["me"]
    assert a["id"] != b["id"] and (a["role"], b["role"]) == ("admin", "viewer")
    # An answer for one can't be handed to the other.
    c = Client(on.service)
    address = idp.answer(begin(c, idp), "id-ann")
    assert come_back(c, address.replace(f"/{idp.kind}/", f"/{other.kind}/")) == "expired"
    other.server.shutdown()


# --- who is who


def test_a_name_never_takes_over_a_user(on, idp):
    key = "groups" if idp.kind == "authentik" else "roles"
    label = sso.LABELS[idp.kind]
    for n, sub in enumerate(("id-x", "id-y")):
        idp.people[sub] = {"preferred_username": "Admin", key: ["sw-viewers"]}
        c = Client(on.service)
        assert come_back(c, idp.answer(begin(c, idp), sub)) == ""
        me = c("GET", "overview")["me"]
        assert me["role"] == "viewer" and me["name"] == ("Admin " + (f"({label})", f"({label} 2)")[n])
    assert Client(on.service)("POST", "login", {"password": PASSWORD})  # still the only one with a password
    Client(on.service)("POST", "login", {"name": f"Admin ({label})", "password": ""}, 400)
    assert on("GET", "overview")["me"]["role"] == "admin"


@pytest.mark.parametrize("name", ["a\r\nb", "\u202eevil", "x" * 500, "", None, ["a"], "<img src=x>"])
def test_strange_names(on, authentik, name):
    authentik.people["id-x"] = {"preferred_username": name, "groups": ["sw-viewers"]}
    c = Client(on.service)
    assert come_back(c, authentik.answer(begin(c, authentik), "id-x")) == ""
    shown = c("GET", "overview")["me"]["name"]
    assert shown.isprintable() and 0 < len(shown) <= 60


def test_they_are_managed_where_they_come_from(on, authentik):
    c, _ = sign_in(on, authentik, "ann")
    me = c("GET", "overview")["me"]["id"]
    for path in ("password", "two-factor/start", "two-factor/confirm", "two-factor/stop", "two-factor/codes"):
        assert "authentik" in c("POST", path, {"current": "", "new": "long enough pw"}, 400)["error"]
    on("PUT", f"users/{me}", {"name": "ann", "role": "viewer", "password": "long enough pw", "current": PASSWORD}, 400)
    on("POST", f"users/{me}/remove", {"current": PASSWORD})
    c("GET", "overview", status=401)


def test_someone_with_a_password_must_remain(on, authentik):
    c, _ = sign_in(on, authentik, "ann")
    local = next(u["id"] for u in on("GET", "users") if not u["sso"])
    with pytest.raises(SettingsError, match="administrator with a password"):
        on.service.auth.remove(local)
    # Also after a reset on the server, someone from authentik isn't turned into the administrator.
    on.service.settings.change(lambda d: d["admin"].update(reset=True))
    with pytest.raises(SettingsError, match="belongs to someone"):
        on.service.auth.first("ANN", "long enough pw")


# --- confirming


def test_confirming_by_signing_in_again(on, idp):
    c, _ = sign_in(on, idp, "ann")
    assert "First confirm" in c("POST", "signing/keys", {}, 400)["error"]
    c("POST", "signing/keys", {"current": ""}, 400)
    asked = begin(c, idp, confirm=True)
    assert asked["prompt"] == "login" and asked["max_age"] == "0"
    # Someone at a borrowed browser drops the "sign in again" from the address: the old sign-in shows.
    assert come_back(c, idp.answer(asked, "id-ann", int(time.time()) - 3600)) == "failed"
    c("POST", "signing/keys", {}, 400)
    # Or signs in as themselves.
    assert come_back(c, idp.answer(begin(c, idp, confirm=True), "id-otto")) == "other-person"
    c("POST", "signing/keys", {}, 400)
    assert come_back(c, idp.answer(begin(c, idp, confirm=True), "id-ann")) == "confirmed"
    assert c("POST", "signing/keys")["keys"] and c("GET", "overview")["me"]["confirmed"] is True
    other, _ = sign_in(on, idp, "ann")  # another browser of theirs isn't confirmed
    other("POST", "signing/keys", {}, 400)
    on.service.auth.confirmed = {k: time.time() - 1 for k in on.service.auth.confirmed}
    c("POST", "signing/keys", {}, 400)


def test_confirming_needs_to_know_when(on, idp):
    c, _ = sign_in(on, idp, "ann")
    idp.edit = lambda claims: {k: v for k, v in claims.items() if k != "auth_time"}
    assert come_back(c, idp.answer(begin(c, idp, confirm=True), "id-ann")) == "no-time"
    c("POST", "signing/keys", {}, 400)


def test_only_those_who_came_that_way_can_confirm(on, idp):
    on("POST", f"sso/{idp.kind}/start", {"confirm": True}, 400)  # has a password
    Client(on.service)("POST", f"sso/{idp.kind}/start", {"confirm": True}, 400)


# --- attacks on the way back


def test_stolen_and_forged_answers(on, authentik):
    victim, thief = Client(on.service), Client(on.service)
    asked = begin(victim, authentik)
    address = authentik.answer(asked, "id-ann")
    assert come_back(thief, address) == "expired"  # another browser
    begin(thief, authentik)
    assert come_back(thief, address) == "expired"  # with a sign-in of its own under way
    # The thief can't make a victim sign in as the thief, either.
    assert come_back(victim, authentik.answer(begin(thief, authentik), "id-otto")) == "expired"
    assert come_back(victim, address) == "expired"  # that used up the victim's try
    address = authentik.answer(begin(victim, authentik), "id-ann")
    assert come_back(victim, address) == ""
    assert come_back(victim, address) == "expired"  # and only once
    c = Client(on.service)
    q = begin(c, authentik)
    assert come_back(c, f"/api/sso/authentik/callback?error=access_denied&state={q['state']}") == "denied"
    q = begin(c, authentik)
    fake = f"/api/sso/authentik/callback?error=Call+0900+now&error_description=evil&state={q['state']}"
    assert come_back(c, fake) == "denied" and not any("0900" in t or "evil" in t for _, t, _ in entries(on))
    q = begin(c, authentik)
    assert come_back(c, f"/api/sso/authentik/callback?code=made-up&state={q['state']}") == "failed"
    q = begin(c, authentik)
    other = f"/api/sso/authentik/callback?code=x&iss=https://evil.example&state={q['state']}"
    assert come_back(c, other) == "failed"
    c("GET", "overview", status=401)


def test_cookies_and_pages(on, authentik):
    c = Client(on.service)
    r = c.http.post("/api/sso/authentik/start", json={})
    assert "SameSite=Lax" in r.headers["Set-Cookie"] and "HttpOnly" in r.headers["Set-Cookie"]
    q = {k: v[0] for k, v in parse_qs(urlsplit(r.get_json()["address"]).query).items()}
    url = urlsplit(authentik.answer(q, "id-ann"))
    r = c.http.get(f"{url.path}?{url.query}")
    cookies = r.headers.getlist("Set-Cookie")
    assert any(x.startswith("session=") and "SameSite=Strict" in x for x in cookies) and r.headers["Location"] == "/"
    assert c.http.post("/api/sso/authentik/start", data="{}").status_code == 415
    assert c.http.post("/api/sso/other/start", json={}).status_code == 400
    assert Client(on.service).http.get("/api/sso/other/callback").status_code == 401


def unsigned(claims):
    return jwt.encode(claims, None, "none")


BAD_TOKENS = {
    "another recipient": {"edit": lambda c: c | {"aud": "another-app"}},
    "several recipients": {"edit": lambda c: c | {"aud": [c["aud"], "another-app"], "azp": "another-app"}},
    "another issuer": {"edit": lambda c: c | {"iss": "https://evil.example/"}},
    "expired": {"edit": lambda c: c | {"exp": int(time.time()) - 120}},
    "never expires": {"edit": lambda c: {k: v for k, v in c.items() if k != "exp"}},
    "from the future": {"edit": lambda c: c | {"iat": int(time.time()) + 3600}},
    "another sign-in": {"edit": lambda c: c | {"nonce": "x"}},
    "no nonce": {"edit": lambda c: {k: v for k, v in c.items() if k != "nonce"}},
    "nobody": {"edit": lambda c: c | {"sub": ""}},
    "nobody at all": {"edit": lambda c: {k: v for k, v in c.items() if k != "sub"}},
    "long sub": {"edit": lambda c: c | {"sub": "x" * 300}},
    "unsigned": {"sign": unsigned},
    "garbage": {"sign": lambda c: "a.b.c"},
    "no keys": {"keys": []},
    "odd keys": {"keys": ["x", None, {"kid": "key-1", "kty": "RSA"}]},
    "redirect": {"token_answer": (302, {"id_token": "x"})},
    "not a token": {"token_answer": (200, {"id_token": 5})},
    "a list": {"token_answer": (200, [1])},
    "huge": {"token_answer": (200, b'{"id_token": "' + b"x" * 2**21 + b'"}')},
    "not JSON": {"token_answer": (200, b"<html>")},
}


@pytest.mark.parametrize("bad", BAD_TOKENS)
def test_bad_tokens(on, idp, bad):
    for k, v in BAD_TOKENS[bad].items():
        setattr(idp, k, v)
    c, why = sign_in(on, idp, "ann")
    assert why == "failed", bad
    c("GET", "overview", status=401)
    assert len(on("GET", "users")) == 1


def test_signatures_by_someone_else(on, idp):
    public = idp.key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    evil = rsa_key()

    def confused(claims):
        """The known trick: use the public key as if it were a shared secret."""
        import base64
        import hashlib
        import hmac

        def part(b):
            return base64.urlsafe_b64encode(b).rstrip(b"=")

        head = part(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()) + b"." + part(json.dumps(claims).encode())
        return (head + b"." + part(hmac.digest(public, head, hashlib.sha256))).decode()

    own_key = {"kid": "key-1", "jwk": idp.public(evil)}
    for sign in (
        confused,
        lambda c: jwt.encode(c, evil, "RS256", {"kid": "key-1"}),
        lambda c: jwt.encode(c, evil, "RS256", own_key),
        lambda c: jwt.encode(c, idp.key, "RS256", {"kid": "unknown"}),
        lambda c: jwt.encode(c, idp.client_secret, "HS256"),  # not how this provider says it signs
        lambda c: jwt.encode(c, idp.key, "RS512", {"kid": "key-1"}),
    ):
        idp.sign = sign
        assert sign_in(on, idp, "ann")[1] == "failed"


def test_an_expired_secret_is_explained(on, idp):
    idp.client_secret = "renewed"
    assert sign_in(on, idp, "ann")[1] == "secret"
    assert any("AADSTS7000222" in text for _, text, _ in entries(on))


def test_floods_are_slowed_down(on, authentik, monkeypatch):
    monkeypatch.setattr(sso, "WAITING", 5)
    for _ in range(12):
        on.service.flows.begin("authentik")
    assert len(on.service.flows.waiting) == 5
    c = Client(on.service)
    for _ in range(20):
        c("POST", "sso/authentik/start")
    assert "Too many" in c("POST", "sso/authentik/start", status=400)["error"]
    assert sum(path.endswith("openid-configuration") for _, path, _ in authentik.seen) == 2  # once saving, once here
    for _ in range(20):
        come_back(c, "/api/sso/authentik/callback?code=x&state=y")
    assert come_back(c, "/api/sso/authentik/callback?code=x&state=y") == "too-many"
    assert Client(on.service)("POST", "login", {"password": PASSWORD})  # passwords have their own count


# --- settings


@pytest.mark.parametrize(
    "change",
    [
        {"address": "http://second-wind.example"},
        {"address": "https://a.example/path"},
        {"address": "https://user@a.example"},
        {"address": "javascript:alert(1)"},
        {"address": ""},
        {"issuer": "http://auth.example/application/o/x/"},
        {"issuer": "https://auth.example/?a=b"},
        {"issuer": "file:///etc/passwd"},
        {"client_id": ""},
        {"client_secret": ""},
        {"roles": {}},
        {"roles": {"admin": ""}},
        {"roles": {"root": "x"}},
        {"roles": "sw-admins"},
        {"current": "wrong"},
    ],
)
def test_bad_settings(web, authentik, change):
    web("PUT", "sso/authentik", form(authentik, **change), 400)
    assert web("GET", "overview")["sso"] == {}


@pytest.mark.parametrize("tenant", ["common", "organizations", "example.com", "", TENANT + "/x", sso.PERSONAL])
def test_entra_is_only_ever_one_organization(web, tenant):
    web("PUT", "sso/entra", {"tenant": tenant, "address": "https://a.example", "client_id": "x", "client_secret": "y",
                             "roles": ROLES, "current": PASSWORD}, 400)  # fmt: skip


def test_the_provider_must_be_who_it_should_be(web, authentik):
    authentik.doc = {"issuer": "https://other.example/"}
    assert "calls itself https://other.example/" in web("PUT", "sso/authentik", form(authentik), 400)["error"]
    authentik.doc = {"token_endpoint": "http://evil.example/token"}
    assert "token_endpoint" in web("PUT", "sso/authentik", form(authentik), 400)["error"]
    authentik.doc = {}
    web("PUT", "sso/authentik", form(authentik, issuer=authentik.issuer + ".well-known/openid-configuration"))
    web("PUT", "sso/authentik", form(authentik, issuer=authentik.base + "/nowhere/", client_secret="x"), 400)


def test_the_secret_stays_with_its_provider(on, idp):
    on("PUT", "sso/" + idp.kind, form(idp, client_secret=""))  # kept
    assert sign_in(on, idp, "ann")[1] == ""
    evil = MockProvider("authentik")
    changed = form(evil, client_secret="")
    if idp.kind == "authentik":
        assert "secret" in on("PUT", "sso/authentik", changed, 400)["error"]
        assert evil.seen == []
    assert "secret" in on("PUT", "sso/" + idp.kind, form(idp, client_secret="", client_id="x"), 400)["error"]
    shown = on("GET", "overview")["sso"][idp.kind]
    assert shown["has_client_secret"] and "client_secret" not in shown
    evil.server.shutdown()


def test_changes_sign_everyone_out_who_came_that_way(on, idp):
    ann, _ = sign_in(on, idp, "ann")
    olga = add(on, "olga", "operator")
    waiting = Client(on.service)
    address = idp.answer(begin(waiting, idp), "id-ann")
    on("PUT", "sso/" + idp.kind, form(idp, roles={"viewer": "sw-admins"}))
    ann("GET", "overview", status=401)
    olga("GET", "overview")
    assert come_back(waiting, address) == "expired"
    ann, _ = sign_in(on, idp, "ann")
    assert ann("GET", "overview")["me"]["role"] == "viewer"
    assert ("admin", f"Changed the sign-in through {sso.LABELS[idp.kind]} (roles)", True) in entries(on)
    on("POST", f"sso/{idp.kind}/remove", {"current": PASSWORD})
    ann("GET", "overview", status=401)
    assert [u["name"] for u in on("GET", "users")] == ["admin", "olga"]
    assert on("GET", "session")["sso"] == [] and on("GET", "overview")["sso"] == {}
    Client(on.service)("POST", f"sso/{idp.kind}/start", status=400)


def test_an_administrator_can_not_cut_themselves_off(on, idp):
    ann, _ = sign_in(on, idp, "ann")
    come_back(ann, idp.answer(begin(ann, idp, confirm=True), "id-ann"))
    assert "yourself" in ann("POST", f"sso/{idp.kind}/remove", status=400)["error"]


def test_a_certificate_of_its_own_must_be_approved(web, tmp_path):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*map(str, certificate(tmp_path / "tls")))
    p = MockProvider("authentik", context)
    p.people["id-ann"] = {"preferred_username": "ann", "groups": ["sw-admins"]}
    asked = web("PUT", "sso/authentik", form(p), 409)
    assert asked["untrusted"] == f"127.0.0.1:{p.port}" and not any(m == "POST" for m, _, _ in p.seen)
    web("POST", "certificates", web("POST", "certificates/inspect", {"address": asked["untrusted"]}))
    web("PUT", "sso/authentik", form(p))
    assert sign_in(web, p, "ann")[1] == ""
    # Someone in between with another certificate gets nothing, above all not the secret.
    web.service.settings.change(lambda d: d["nutanix"]["trusted_certificates"].update({asked["untrusted"]: "0" * 64}))
    before = len(p.seen)
    web.service.flows.clear()
    c = Client(web.service)
    assert "certificate" in c("POST", "sso/authentik/start", status=409)["error"] and len(p.seen) == before
    p.server.shutdown()


def test_an_unreachable_provider_leaves_passwords_working(on, idp):
    turn_on(on)
    idp.server.shutdown()
    idp.server.server_close()
    on.service.flows.clear()
    assert "can't be reached" in Client(on.service)("POST", f"sso/{idp.kind}/start", status=400)["error"]
    assert Client(on.service)("POST", "login", {"password": PASSWORD}) == {"code_needed": True}


def test_it_comes_back_with_the_other_settings():
    assert "sso" in SECTIONS and "users" not in SECTIONS and THEIRS


@pytest.mark.parametrize("change", ["removed", "lowered"])
def test_a_sign_in_under_way_while_the_settings_change(on, authentik, change):
    reached, go, real = threading.Event(), threading.Event(), authentik.edit

    def slow(claims):
        reached.set()
        go.wait(10)
        return real(claims) if real else claims

    authentik.edit = slow
    late, why = Client(on.service), []
    address = authentik.answer(begin(late, authentik), "id-ann")
    t = threading.Thread(target=lambda: why.append(come_back(late, address)))
    t.start()
    assert reached.wait(10)
    if change == "removed":
        on("POST", "sso/authentik/remove", {"current": PASSWORD})
    else:
        on("PUT", "sso/authentik", form(authentik, roles={"viewer": "sw-admins"}))
    go.set()
    t.join()
    late("GET", "overview", status=401)
    assert why and not any(u["sso"] for u in on("GET", "users"))


def test_a_stranger_is_not_logged_as_one_of_our_users(on, idp):
    idp.people["id-fake"] = {"preferred_username": "admin", "groups": [], "roles": []}
    sign_in(on, idp, "fake")
    user, text, ok = entries(on)[0]
    assert user == "" and "as admin failed" in text and not ok
