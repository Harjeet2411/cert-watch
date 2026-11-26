import argparse
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from typing import List, Optional, Tuple

from . import __version__, render
from .check import FAIL, WARN, Result, evaluate
from .probe import probe


def parse_target(text: str) -> Tuple[str, int]:
    """'host', 'host:port' or '[v6]:port' to (host, port). Raises ValueError for a bad port."""
    text = text.strip()
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        port = rest.lstrip(":")
    elif text.count(":") == 1:
        host, _, port = text.partition(":")
    else:
        host, port = text, ""
    if not host:
        raise ValueError(f"no host in {text!r}")
    if not port:
        return host, 443
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError(f"bad port in {text!r}")
    return host, int(port)


def read_targets(items: List[str], file: Optional[str]) -> List[Tuple[str, int]]:
    lines = list(items)
    if file:
        with open(file, encoding="utf-8") as fh:
            lines.extend(fh.read().splitlines())
    targets: List[Tuple[str, int]] = []
    for line in lines:
        line = line.split("#", 1)[0].strip()  # allow comments in the hosts file
        if line:
            targets.append(parse_target(line))
    return targets


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cert-watch", description="Check TLS expiry and weak TLS settings for a list of hosts.")
    p.add_argument("hosts", nargs="*", help="host or host:port (port defaults to 443)")
    p.add_argument("-f", "--file", help="file with one host[:port] per line, # starts a comment")
    p.add_argument("--warn-days", type=int, default=30, help="warn when a certificate expires in fewer days (default 30)")
    p.add_argument("--fail-days", type=int, default=7, help="fail when a certificate expires in fewer days (default 7)")
    p.add_argument("--timeout", type=float, default=5.0, help="seconds to wait per connection (default 5)")
    p.add_argument("--ca-file", help="trust this CA bundle instead of the system one (private CAs)")
    p.add_argument("--no-legacy-check", action="store_true", help="skip the TLS 1.0 / 1.1 acceptance probe")
    p.add_argument("--strict", action="store_true", help="exit 2 on warnings too, not only on failures")
    p.add_argument("--format", choices=("text", "markdown", "json"), default="text")
    p.add_argument("--version", action="version", version=f"cert-watch {__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        targets = read_targets(args.hosts, args.file)
    except (ValueError, OSError) as e:
        print(f"cert-watch: {e}", file=sys.stderr)
        return 64
    if not targets:
        print("cert-watch: give at least one host, or --file", file=sys.stderr)
        return 64
    if args.fail_days > args.warn_days:
        print("cert-watch: --fail-days cannot be larger than --warn-days", file=sys.stderr)
        return 64

    def one(t: Tuple[str, int]) -> Result:
        pr = probe(t[0], t[1], timeout=args.timeout, cafile=args.ca_file, check_legacy=not args.no_legacy_check)
        return evaluate(pr, time.time(), args.warn_days, args.fail_days)

    with ThreadPoolExecutor(max_workers=min(16, len(targets))) as pool:
        results = list(pool.map(one, targets))  # pool.map keeps the input order

    out = {"text": render.to_text, "markdown": render.to_markdown, "json": render.to_json}[args.format](results)
    print(out)
    if any(r.status == FAIL for r in results):
        return 2
    if args.strict and any(r.status == WARN for r in results):
        return 2
    return 0
