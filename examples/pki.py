"""Make a throwaway CA and leaf certificates with the openssl CLI, for the demo and the tests.

Everything here is synthetic: certificates are for 127.0.0.1 / localhost and signed by a CA that
only exists in a temporary directory.
"""

import datetime
import os
import subprocess
from typing import Optional


def _run(*args: str, cwd: str) -> None:
    subprocess.run(args, cwd=cwd, check=True, capture_output=True)


def _stamp(d: datetime.datetime) -> str:
    return d.strftime("%Y%m%d%H%M%SZ")


def make_ca(directory: str) -> str:
    """Create ca.pem / ca.key plus the bookkeeping files `openssl ca` needs. Returns the CA cert path."""
    _run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem",
         "-days", "3650", "-subj", "/CN=cert-watch demo CA",
         "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=directory)
    with open(os.path.join(directory, "index.txt"), "w"):
        pass
    with open(os.path.join(directory, "serial"), "w") as fh:
        fh.write("01\n")
    with open(os.path.join(directory, "ca.cnf"), "w") as fh:
        fh.write(
            "[ca]\ndefault_ca = c\n[c]\ndatabase = index.txt\nserial = serial\nnew_certs_dir = .\n"
            "certificate = ca.pem\nprivate_key = ca.key\ndefault_md = sha256\npolicy = p\nunique_subject = no\n"
            "[p]\ncommonName = supplied\n"
        )
    return os.path.join(directory, "ca.pem")


def make_leaf(directory: str, name: str, cn: str = "localhost", days: int = 90,
              expired_days_ago: Optional[int] = None, san: str = "DNS:localhost,IP:127.0.0.1") -> str:
    """Sign a leaf for `cn`. Valid for `days` from now, or already expired `expired_days_ago` days ago."""
    now = datetime.datetime.now(datetime.timezone.utc)
    if expired_days_ago is not None:
        start, end = now - datetime.timedelta(days=expired_days_ago + 60), now - datetime.timedelta(days=expired_days_ago)
    else:
        start, end = now - datetime.timedelta(days=1), now + datetime.timedelta(days=days)
    key, csr, crt, ext = f"{name}.key", f"{name}.csr", f"{name}.pem", f"{name}.ext"
    _run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", csr, "-subj", f"/CN={cn}", cwd=directory)
    with open(os.path.join(directory, ext), "w") as fh:
        fh.write(f"subjectAltName={san}\n")
    _run("openssl", "ca", "-batch", "-config", "ca.cnf", "-in", csr, "-out", crt, "-notext",
         "-startdate", _stamp(start), "-enddate", _stamp(end), "-extfile", ext, cwd=directory)
    return os.path.join(directory, crt)
