import json
from typing import List

from .check import FAIL, OK, WARN, Result

MARK = {OK: "ok", WARN: "WARN", FAIL: "FAIL"}


def _days(r: Result) -> str:
    return "-" if r.days_left is None else str(r.days_left)


def to_text(results: List[Result]) -> str:
    rows = [("STATUS", "HOST", "DAYS", "TLS", "CIPHER")]
    for r in results:
        rows.append((MARK[r.status], f"{r.host}:{r.port}", _days(r), r.protocol or "-", r.cipher or "-"))
    widths = [max(len(row[i]) for row in rows) for i in range(5)]
    lines = ["  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip() for row in rows]
    for r in results:
        for problem in r.problems:
            lines.append(f"  {r.host}:{r.port}  {problem}")
    counts = {s: sum(1 for r in results if r.status == s) for s in (OK, WARN, FAIL)}
    lines.append("")
    lines.append(f"{len(results)} host(s): {counts[OK]} ok, {counts[WARN]} warn, {counts[FAIL]} fail")
    return "\n".join(lines)


def to_markdown(results: List[Result]) -> str:
    lines = ["| Status | Host | Days left | TLS | Findings |", "|---|---|---|---|---|"]
    for r in results:
        findings = "<br>".join(p.split(": ", 1)[1] for p in r.problems) or "-"
        lines.append(f"| {MARK[r.status]} | `{r.host}:{r.port}` | {_days(r)} | {r.protocol or '-'} | {findings} |")
    return "\n".join(lines)


def to_json(results: List[Result]) -> str:
    return json.dumps(
        [{"host": r.host, "port": r.port, "status": r.status, "days_left": r.days_left,
          "protocol": r.protocol, "cipher": r.cipher, "subject": r.subject, "issuer": r.issuer,
          "problems": r.problems} for r in results],
        indent=2,
    )
