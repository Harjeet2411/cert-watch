"""Turn a Probe into findings. Pure logic, no network, so it can be tested with a fixed clock."""

from dataclasses import dataclass, field
from typing import List, Optional

from .probe import Probe

OK, WARN, FAIL = "ok", "warn", "fail"
SECONDS_PER_DAY = 86400

# Cipher names (OpenSSL spelling) that should not be negotiated in new deployments
WEAK_CIPHER_MARKERS = ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "MD5", "ANON", "ADH-", "AECDH-")


@dataclass
class Result:
    host: str
    port: int
    status: str
    days_left: Optional[int]
    protocol: str
    cipher: str
    subject: str
    issuer: str
    problems: List[str] = field(default_factory=list)  # each one is "fail: ..." or "warn: ..."


def weak_cipher(name: str) -> bool:
    upper = name.upper()
    return any(marker.upper() in upper for marker in WEAK_CIPHER_MARKERS)


def evaluate(p: Probe, now: float, warn_days: int = 30, fail_days: int = 7) -> Result:
    problems: List[str] = []

    def add(level: str, text: str) -> None:
        problems.append(f"{level}: {text}")

    days_left: Optional[int] = None
    if p.error:
        add(FAIL, f"cannot connect ({p.error})")
    if p.verify_error:
        add(FAIL, f"certificate refused ({p.verify_error})")
    if p.not_after is not None:
        # floor, so "expires in 6.9 days" reads as 6 and never rounds up past a threshold
        days_left = int((p.not_after - now) // SECONDS_PER_DAY)
        if days_left < 0:
            add(FAIL, f"certificate expired {-days_left} day(s) ago")
        elif days_left < fail_days:
            add(FAIL, f"certificate expires in {days_left} day(s)")
        elif days_left < warn_days:
            add(WARN, f"certificate expires in {days_left} day(s)")
    for version in p.legacy_protocols:
        add(FAIL, f"server still accepts {version}")
    if p.cipher and weak_cipher(p.cipher):
        add(FAIL, f"weak cipher negotiated ({p.cipher})")
    if p.protocol in ("TLSv1", "TLSv1.1"):
        add(FAIL, f"negotiated {p.protocol}")

    if any(x.startswith(FAIL) for x in problems):
        status = FAIL
    elif problems:
        status = WARN
    else:
        status = OK
    return Result(p.host, p.port, status, days_left, p.protocol, p.cipher, p.subject, p.issuer, problems)
