"""Start local TLS servers with different certificates so cert-watch has something to look at.

    python examples/demo_servers.py

It prints a hosts file, keeps the servers running, and shows the cert-watch command to try.
Everything is synthetic: a throwaway CA, certificates for localhost, nothing leaves this machine.
"""

import os
import socket
import ssl
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pki  # noqa: E402


class TLSServer:
    """Accepts connections, finishes the TLS handshake, and hangs up. Enough for a certificate check."""

    def __init__(self, certfile: str, keyfile: str, allow_legacy: bool = False):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile, keyfile)
        if allow_legacy:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
            ctx.minimum_version = ssl.TLSVersion.TLSv1
        self.ctx = ctx
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            try:
                conn.settimeout(3)
                with self.ctx.wrap_socket(conn, server_side=True):
                    pass
            except (ssl.SSLError, OSError):
                conn.close()

    def close(self) -> None:
        self.sock.close()


def build(directory: str):
    ca = pki.make_ca(directory)
    servers = {
        "good": TLSServer(pki.make_leaf(directory, "good", days=200), os.path.join(directory, "good.key")),
        "soon": TLSServer(pki.make_leaf(directory, "soon", days=19), os.path.join(directory, "soon.key")),
        "urgent": TLSServer(pki.make_leaf(directory, "urgent", days=3), os.path.join(directory, "urgent.key")),
        "expired": TLSServer(pki.make_leaf(directory, "expired", expired_days_ago=12), os.path.join(directory, "expired.key")),
        "legacy": TLSServer(pki.make_leaf(directory, "legacy", days=200), os.path.join(directory, "legacy.key"),
                            allow_legacy=True),
        "wrongname": TLSServer(pki.make_leaf(directory, "wrongname", cn="shop.example.test", san="DNS:shop.example.test"),
                               os.path.join(directory, "wrongname.key")),
    }
    return ca, servers


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        ca, servers = build(d)
        hosts = os.path.join(d, "hosts.txt")
        with open(hosts, "w") as fh:
            for name, s in servers.items():
                fh.write(f"127.0.0.1:{s.port}  # {name}\n")
        print(f"CA bundle: {ca}\nhosts file: {hosts}\n")
        print(f"python -m cert_watch --ca-file {ca} -f {hosts}\n")
        print("Servers are running, press Ctrl+C to stop.")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
