"""A stand-in for authentik and Entra ID: OpenID Connect discovery, sign-in page, token endpoint and keys.

What it sends follows authentik's source (providers/oauth2) and Microsoft's documentation of ID tokens. Tests change
`edit`, `header` and so on to send what a broken or hostile provider would.
"""

import base64
import hashlib
import json
import secrets
import threading
import time
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa

TENANT = "11112222-3333-4444-5555-666677778888"


def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


class MockProvider:
    def __init__(self, kind="authentik", context=None):
        self.kind = kind
        self.alg, self.key, self.kid = "RS256", rsa_key(), "key-1"
        self.client_id, self.client_secret = "second-wind-client", "s" * 128
        self.people = {}  # sub: claims
        self.codes = {}
        self.edit = lambda claims: claims  # changes the ID token before it is signed
        self.sign = None  # replaces signing
        self.doc = {}  # changes to the discovery document
        self.keys = None
        self.userinfo = None
        self.in_token = True  # whether groups are in the ID token
        self.token_answer = None
        self.seen = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def send(self, status, body, kind="application/json", **headers):
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(status)
                for k, v in {"Content-Type": kind, "Content-Length": str(len(data)), **headers}.items():
                    self.send_header(k.replace("_", "-"), v)
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                url = urlsplit(self.path)
                outer.seen.append(("GET", url.path, dict(self.headers)))
                if url.path.endswith("/.well-known/openid-configuration") and self.path.startswith(outer.path):
                    self.send(200, outer.document())
                elif url.path == "/authorize":
                    query = {k: v[0] for k, v in parse_qs(url.query).items()}
                    if "sub" in query:  # a person was picked on the page below
                        self.send(302, b"", Location=outer.answer(query, query.pop("sub")))
                    else:
                        links = "".join(
                            f'<p><a href="/authorize?{escape(urlencode(query | {"sub": s}))}">{escape(p["preferred_username"])}</a></p>'
                            for s, p in outer.people.items()
                        )
                        self.send(200, f"<h1>Test sign-in ({outer.kind})</h1>{links}".encode(), "text/html")
                elif url.path == "/keys":
                    self.send(200, {"keys": outer.keys if outer.keys is not None else [outer.public()]})
                elif url.path == "/userinfo":
                    self.send(200, outer.userinfo)
                else:
                    self.send(404, {"error": "not found"})

            def do_POST(self):
                form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
                form = {k: v[0] for k, v in form.items()}
                outer.seen.append(("POST", self.path, form))
                self.send(*(outer.token_answer or outer.trade(form)))

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if context:
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_port
        self.base = f"http{'s' if context else ''}://127.0.0.1:{self.port}"
        self.path = "/application/o/second-wind/" if kind == "authentik" else f"/{TENANT}/v2.0"
        self.issuer = self.base + self.path
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def document(self):
        return {
            "issuer": self.issuer,
            "authorization_endpoint": self.base + "/authorize",
            "token_endpoint": self.base + "/token",
            "jwks_uri": self.base + "/keys",
            "userinfo_endpoint": self.base + "/userinfo",
            "id_token_signing_alg_values_supported": [self.alg],
        } | self.doc

    def public(self, key=None, kid=None):
        kind = (
            jwt.algorithms.ECAlgorithm
            if isinstance(self.key, ec.EllipticCurvePrivateKey)
            else jwt.algorithms.RSAAlgorithm
        )
        return kind.to_jwk((key or self.key).public_key(), as_dict=True) | {"kid": kid or self.kid, "use": "sig"}

    def answer(self, query, sub, auth_time=None):
        """What the browser is sent back with after `sub` signed in."""
        code = secrets.token_urlsafe(16)
        self.codes[code] = query | {"sub": sub, "auth_time": auth_time or int(time.time())}
        return f"{query['redirect_uri']}?{urlencode({'code': code, 'state': query['state']})}"

    def trade(self, form):
        if form.get("client_secret") != self.client_secret or form.get("client_id") != self.client_id:
            return 401, {"error": "invalid_client", "error_description": "AADSTS7000222: The secret has expired."}
        q = self.codes.pop(form.get("code"), None)
        proof = base64.urlsafe_b64encode(hashlib.sha256(form.get("code_verifier", "").encode()).digest()).rstrip(b"=")
        if not q or q["redirect_uri"] != form.get("redirect_uri") or q["code_challenge"].encode() != proof:
            return 400, {"error": "invalid_grant", "error_description": "no such code"}
        now = int(time.time())
        claims = {
            "iss": self.issuer,
            "sub": q["sub"],
            "aud": self.client_id,
            "exp": now + 300,
            "iat": now,
            "auth_time": q["auth_time"],
            "nonce": q["nonce"],
        } | self.people[q["sub"]]
        if not self.in_token:
            claims = {k: v for k, v in claims.items() if k not in ("groups", "preferred_username")}
        claims = self.edit(claims)
        key = self.client_secret if self.alg == "HS256" else self.key
        token = self.sign(claims) if self.sign else jwt.encode(claims, key, self.alg, {"kid": self.kid})
        return 200, {"id_token": token, "access_token": "access", "token_type": "Bearer"}
