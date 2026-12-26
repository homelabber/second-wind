"""Serves the web application over HTTPS and keeps strangers from tying it up.

Everything here applies before anyone has signed in, so it assumes the other side may be hostile.
"""

from __future__ import annotations

import io
import logging
import os
import signal
import socket
import ssl
import threading
import time
from collections import defaultdict
from contextlib import contextmanager, suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from weakref import WeakSet

from cheroot.errors import FatalSSLAlert
from cheroot.server import HTTPConnection, HTTPRequest
from cheroot.ssl.builtin import BuiltinSSLAdapter
from cheroot.wsgi import Server

from .web import MAX_BODY, Service, create_app, setup_code

log = logging.getLogger(__name__)
THREADS = 48
CONNECTIONS_PER_ADDRESS = 16  # browsers open about 6; must stay well below THREADS
REQUEST_SECONDS = 20  # to receive a whole request, however slowly it trickles in
MAX_HEADER = 64 * 1024


class Deadlines:
    """Cuts connections that take too long to send a request.

    The server's own timeout restarts with every byte received, so a client sending one byte
    now and then could otherwise hold a thread forever.
    """

    def __init__(self, seconds: float = REQUEST_SECONDS):
        self.seconds = seconds
        self._waiting: dict[object, tuple[float, socket.socket]] = {}
        self._mutex = threading.Lock()
        threading.Thread(target=self._watch, daemon=True).start()

    @contextmanager
    def limit(self, sock: socket.socket):
        """The block must finish in time, or the socket is cut and the read in it fails."""
        key = object()
        with self._mutex:
            self._waiting[key] = (time.monotonic() + self.seconds, sock)
        try:
            yield
        finally:
            with self._mutex:
                self._waiting.pop(key, None)

    def _watch(self) -> None:
        while True:
            time.sleep(min(1.0, self.seconds / 4))
            with self._mutex:
                late = [sock for end, sock in self._waiting.values() if end < time.monotonic()]
            for sock in late:
                # Not sock.shutdown(): on a TLS socket that would change state another thread is using.
                with suppress(OSError):  # it may be gone already
                    socket.socket.shutdown(sock, socket.SHUT_RDWR)


class TlsAdapter(BuiltinSSLAdapter):
    """TLS whose handshake happens in a worker thread, with a limit on connections per address.

    The stock adapter does the handshake in the only thread that accepts connections, so one
    silent client would keep everybody else out.
    """

    def __init__(self, cert: str, key: str):
        super().__init__(cert, key)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self._open: dict[str, WeakSet] = defaultdict(WeakSet)

    def wrap(self, sock):
        """Called for each new connection, always from the accepting thread."""
        try:
            address = sock.getpeername()[0]
            mine = self._open[address]
            if sum(s.fileno() != -1 for s in mine) >= CONNECTIONS_PER_ADDRESS:
                raise FatalSSLAlert(f"too many connections from {address}")
            wrapped = self.context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
        except OSError as e:
            sock.close()
            raise FatalSSLAlert(str(e)) from e
        except FatalSSLAlert:
            sock.close()
            raise
        mine.add(wrapped)
        for gone in [a for a, socks in self._open.items() if not len(socks)]:
            del self._open[gone]
        # The handshake, and with it any failure, now happens on the first read in a worker thread.
        return wrapped, {"wsgi.url_scheme": "https", "HTTPS": "on"}


def _log_problem(message: str = "", level: int = logging.INFO, traceback: bool = False) -> None:
    """Connections that break off are normal, and strangers can cause any number of them: no traceback for those."""
    broken = message.startswith("socket.error")
    log.log(logging.DEBUG if broken else level, "%s", message, exc_info=traceback and not broken)


def _bounded_requests(deadlines: Deadlines):
    """Connection class whose requests must arrive, headers and body, before the deadline."""

    class Request(HTTPRequest):
        def parse_request(self):
            with deadlines.limit(self.conn.socket):
                super().parse_request()

        def respond(self):
            # Read the body here, while the deadline can still be enforced, and hand over a finished copy.
            length = self.inheaders.get(b"Content-Length", b"0")
            if self.chunked_read or not length.isdigit():
                self.simple_response("411 Length Required")
                self.close_connection = True
                return
            if 0 < int(length) <= MAX_BODY:
                with deadlines.limit(self.conn.socket):
                    body = self.conn.rfile.read(int(length))
                if len(body) != int(length):
                    self.close_connection = True
                    return
                stream, self.conn.rfile = self.conn.rfile, io.BytesIO(body)
                try:
                    super().respond()
                finally:
                    self.conn.rfile = stream
                return
            super().respond()

    class Connection(HTTPConnection):
        RequestHandlerClass = Request

    return Connection


def certificate(folder: Path) -> tuple[Path, Path]:
    """The server's certificate. Self-signed unless you replace tls/cert.pem and tls/key.pem."""
    cert, key = folder / "cert.pem", folder / "key.pem"
    if cert.exists() and key.exists():
        return cert, key

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    folder.mkdir(mode=0o700, exist_ok=True)
    private = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Second Wind")])
    start = datetime.now(UTC) - timedelta(days=1)
    signed = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=3650))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(socket.gethostname())]), False)
        .add_extension(x509.BasicConstraints(False, None), True)
        .sign(private, hashes.SHA256())
    )
    pem = private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    with os.fdopen(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
        f.write(pem)
    cert.write_bytes(signed.public_bytes(serialization.Encoding.PEM))
    return cert, key


def build(service: Service, host: str, port: int, secure: bool = True, seconds: float = REQUEST_SECONDS) -> Server:
    """The configured server, not yet started."""
    server = Server((host, port), create_app(service, secure), numthreads=THREADS, server_name="second-wind")
    server.error_log = _log_problem
    server.max_request_header_size = MAX_HEADER
    server.max_request_body_size = MAX_BODY
    server.ConnectionClass = _bounded_requests(Deadlines(seconds))
    if secure:
        cert, key = certificate(service.state_dir / "tls")
        server.ssl_adapter = TlsAdapter(str(cert), str(key))
    return server


def serve(service: Service, host: str, port: int, secure: bool = True) -> None:
    """Run until SIGTERM or Ctrl+C, then let running work clean up after itself."""
    server = build(service, host, port, secure)
    if not service.auth.configured():
        log.warning("First visit: open the page and enter setup code %s", setup_code(service.settings))
    service.background()
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=server.stop, daemon=True).start())
    log.info("Listening on http%s://%s:%d", "s" * secure, host, port)
    try:
        server.start()
    except KeyboardInterrupt:
        server.stop()
    finally:
        log.info("Stopping; cancelling running work")
        service.runner.shutdown()
