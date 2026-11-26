"""Open TLS connections and record what the server presents. Standard library only."""

import socket
import ssl
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class Probe:
    host: str
    port: int
    error: Optional[str] = None  # the connection could not be made at all
    verify_error: Optional[str] = None  # the certificate was refused (expired, self-signed, wrong name...)
    not_after: Optional[float] = None  # POSIX seconds, only known when the certificate verified
    subject: str = ""
    issuer: str = ""
    protocol: str = ""
    cipher: str = ""
    legacy_protocols: List[str] = field(default_factory=list)  # TLS 1.0 / 1.1 the server still accepts
    legacy_untested: List[str] = field(default_factory=list)  # versions this machine's OpenSSL cannot try


def _name(rdns) -> str:
    """Pick the most readable value out of a getpeercert() subject or issuer."""
    flat = {k: v for rdn in rdns for (k, v) in rdn}
    return flat.get("commonName") or flat.get("organizationName") or ""


def _context(cafile: Optional[str]) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _legacy_context(version: "ssl.TLSVersion") -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        # Recent OpenSSL builds refuse TLS 1.0/1.1 at the default security level
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    ctx.minimum_version = version
    ctx.maximum_version = version
    return ctx


LEGACY = (("TLSv1", "TLSv1_0"), ("TLSv1.1", "TLSv1_1"))


def _accepts(host: str, port: int, timeout: float, version_name: str, sni: str) -> Optional[bool]:
    """True/False if the server takes (refuses) this old version; None if we cannot try it here."""
    try:
        ctx = _legacy_context(getattr(ssl.TLSVersion, version_name))
    except (ValueError, AttributeError, ssl.SSLError):
        return None
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni):
                return True
    except (ssl.SSLError, OSError):
        return False


def probe(host: str, port: int = 443, timeout: float = 5.0, cafile: Optional[str] = None,
          sni: Optional[str] = None, check_legacy: bool = True) -> Probe:
    result = Probe(host=host, port=port)
    name = sni or host
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            raw.settimeout(timeout)
            with _context(cafile).wrap_socket(raw, server_hostname=name) as tls:
                cert = tls.getpeercert() or {}
                result.protocol = tls.version() or ""
                cipher = tls.cipher()
                result.cipher = cipher[0] if cipher else ""
                result.subject = _name(cert.get("subject", ()))
                result.issuer = _name(cert.get("issuer", ()))
                if "notAfter" in cert:
                    result.not_after = float(ssl.cert_time_to_seconds(cert["notAfter"]))
    except ssl.SSLCertVerificationError as e:
        result.verify_error = (e.verify_message or str(e)).strip()
        _fill_unverified(result, timeout, name)
    except (ssl.SSLError, OSError) as e:
        result.error = _short(e)
        return result
    if check_legacy:
        for label, attr in LEGACY:
            accepted = _accepts(host, port, timeout, attr, name)
            if accepted is None:
                result.legacy_untested.append(label)
            elif accepted:
                result.legacy_protocols.append(label)
    return result


def _fill_unverified(result: Probe, timeout: float, name: str) -> None:
    """After a refused certificate, still record the protocol and cipher the server negotiates."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        with socket.create_connection((result.host, result.port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=name) as tls:
                result.protocol = tls.version() or ""
                cipher = tls.cipher()
                result.cipher = cipher[0] if cipher else ""
    except (ssl.SSLError, OSError):
        pass


def _short(e: Exception) -> str:
    if isinstance(e, socket.timeout):
        return "timed out"
    if isinstance(e, socket.gaierror):
        return "name not found"
    if isinstance(e, ConnectionRefusedError):
        return "connection refused"
    text = getattr(e, "reason", None) or getattr(e, "strerror", None) or str(e)
    return str(text).strip() or e.__class__.__name__
