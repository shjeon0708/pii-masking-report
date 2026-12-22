#!/usr/bin/env python3
"""PII detection & masking for logs / CSV / JSON files.

Zero-dependency. Detects personal-data patterns, writes a masked copy,
and produces a summary report that never contains the original values.

Checksum validation (Luhn, Korean RRN, Korean business number) and
context rules suppress false positives. Detection only: this tool never
generates resident registration numbers or other identifiers.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

RULE_VERSION = "1.0.0"

# ---------------------------------------------------------------- validators

def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def rrn_checksum_ok(digits: str) -> bool:
    """Korean resident registration number checksum (detection only)."""
    if len(digits) != 13 or not digits.isdigit():
        return False
    weights = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5]
    check = (11 - (sum(int(d) * w for d, w in zip(digits[:12], weights)) % 11)) % 10
    return check == int(digits[12])


def business_checksum_ok(digits: str) -> bool:
    """Korean business registration number checksum."""
    if len(digits) != 10 or not digits.isdigit():
        return False
    weights = [1, 3, 7, 1, 3, 7, 1, 3, 5]
    total = sum(int(d) * w for d, w in zip(digits[:9], weights))
    total += (int(digits[8]) * 5) // 10
    return (10 - (total % 10)) % 10 == int(digits[9])


def ipv4_ok(text: str) -> bool:
    parts = text.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255
                                    and (p == "0" or not p.startswith("0"))
                                    for p in parts)


# ------------------------------------------------------------------- rules
# Each rule: (type, compiled regex, validator or None).
# Order matters: earlier rules win on overlap.

def _rules():
    return [
        ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), None),
        ("API_KEY", re.compile(
            r"\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{20,}"
            r"|AKIA[0-9A-Z]{16}"
            r"|ghp_[A-Za-z0-9]{30,}"
            r"|github_pat_[A-Za-z0-9_]{20,}"
            r"|xox[baprs]-[A-Za-z0-9-]{10,}"
            r"|AIza[A-Za-z0-9_-]{30,}"
            r"|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"), None),
        ("BEARER_TOKEN", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}"), None),
        ("RRN_KR", re.compile(r"\b\d{6}-[1-4]\d{6}\b"),
         lambda m: rrn_checksum_ok(m.replace("-", ""))),
        ("BUSINESS_NO_KR", re.compile(r"\b\d{3}-\d{2}-\d{5}\b"),
         lambda m: business_checksum_ok(m.replace("-", ""))),
        ("CREDIT_CARD", re.compile(r"\b(?:\d{4}[- ]){3}\d{4}\b|\b\d{13,19}\b"),
         lambda m: luhn_ok(re.sub(r"\D", "", m))),
        ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), None),
        # Korean mobile / landline, then international E.164-ish.
        ("PHONE_KR", re.compile(r"(?:\+82[- ]?)?\b0?1[016789][- ]?\d{3,4}[- ]?\d{4}\b"
                                r"|\b0(?:2|[3-6][1-5])[- ]?\d{3,4}[- ]?\d{4}\b"), None),
        ("PHONE_INTL", re.compile(r"\+\d{1,3}[- ]\(?\d{2,4}\)?[- ]\d{3,4}[- ]\d{4}\b"), None),
        ("IPV4", re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"), ipv4_ok),
        ("IPV6", re.compile(r"\b(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}\b"), None),
        # Passport numbers only with a nearby keyword, to suppress false hits.
        ("PASSPORT", re.compile(r"(?i)(?:passport|여권)(?:\s*(?:no\.?|number|번호))?\s*[:#]?\s*([A-Z]{1,2}\d{7,9})\b"), None),
    ]


RULES = _rules()


@dataclass
class Finding:
    type: str
    line: int
    start: int
    end: int


@dataclass
class ScanResult:
    counts: Counter = field(default_factory=Counter)
    findings: list = field(default_factory=list)
    lines: int = 0
    chars_masked: int = 0


def mask_value(kind: str, value: str) -> str:
    return f"[REDACTED:{kind}]"


def scan_line(line: str, line_no: int, extra_rules=None) -> tuple[str, list[Finding]]:
    """Return (masked line, findings). Overlapping matches: first rule wins."""
    rules = RULES + (extra_rules or [])
    spans: list[tuple[int, int, str]] = []
    for kind, pattern, validator in rules:
        for m in pattern.finditer(line):
            start, end = (m.span(1) if m.groups() and m.group(1) else m.span())
            value = line[start:end]
            if validator is not None and not validator(value):
                continue
            if any(start < e and end > s for s, e, _ in spans):
                continue
            spans.append((start, end, kind))
    spans.sort()
    out, pos, findings = [], 0, []
    for start, end, kind in spans:
        out.append(line[pos:start])
        out.append(mask_value(kind, line[start:end]))
        findings.append(Finding(kind, line_no, start, end))
        pos = end
    out.append(line[pos:])
    return "".join(out), findings


def scan_text(text: str, extra_rules=None) -> tuple[str, ScanResult]:
    result = ScanResult()
    masked_lines = []
    for i, line in enumerate(text.splitlines(keepends=True), 1):
        body = line.rstrip("\r\n")
        ending = line[len(body):]
        masked, findings = scan_line(body, i, extra_rules)
        masked_lines.append(masked + ending)
        result.lines += 1
        for f in findings:
            result.counts[f.type] += 1
            result.chars_masked += f.end - f.start
            result.findings.append(f)
    return "".join(masked_lines), result


def scan_file(in_path: Path, out_path: Path | None, extra_rules=None) -> ScanResult:
    """Stream line by line so large files do not need to fit in memory."""
    result = ScanResult()
    out = out_path.open("w", encoding="utf-8", newline="") if out_path else None
    try:
        with in_path.open("r", encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                body = line.rstrip("\r\n")
                ending = line[len(body):] or "\n"
                masked, findings = scan_line(body, i, extra_rules)
                if out:
                    out.write(masked + ending)
                result.lines += 1
                for f in findings:
                    result.counts[f.type] += 1
                    result.chars_masked += f.end - f.start
                    result.findings.append(f)
    finally:
        if out:
            out.close()
    return result


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def render_report(results: dict[str, ScanResult], hashes: dict[str, str] | None = None) -> str:
    total = Counter()
    for r in results.values():
        total.update(r.counts)
    lines = ["# PII Scan Report", "",
             f"Rule version: {RULE_VERSION}",
             "Original values are never included in this report.", "",
             "## Summary", "",
             "| Type | Count |", "|---|---:|"]
    for kind, count in sorted(total.items()):
        lines.append(f"| {kind} | {count} |")
    lines.append(f"| **Total** | **{sum(total.values())}** |")
    lines += ["", "## By file", ""]
    for name, r in results.items():
        lines.append(f"### {name}")
        if hashes and name in hashes:
            lines.append(f"- SHA-256: `{hashes[name]}`")
        lines.append(f"- Lines scanned: {r.lines}")
        lines.append(f"- Findings: {sum(r.counts.values())} "
                     f"({', '.join(f'{k} {v}' for k, v in sorted(r.counts.items())) or 'none'})")
        hit_lines = sorted({f.line for f in r.findings})
        if hit_lines:
            shown = ", ".join(str(n) for n in hit_lines[:50])
            suffix = f" … (+{len(hit_lines) - 50} more)" if len(hit_lines) > 50 else ""
            lines.append(f"- Lines with findings: {shown}{suffix}")
        lines.append("")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Detect and mask PII in log/CSV/JSON files.")
    ap.add_argument("files", nargs="+", help="input files")
    ap.add_argument("--out-dir", help="directory for masked copies (default: alongside input, .masked suffix)")
    ap.add_argument("--report", help="write Markdown summary report to this path")
    ap.add_argument("--json", action="store_true", help="print JSON summary to stdout")
    ap.add_argument("--no-mask", action="store_true", help="scan only, do not write masked copies")
    ap.add_argument("--fail-on-findings", action="store_true",
                    help="exit 1 if any PII is found (CI gate)")
    args = ap.parse_args(argv)

    results, hashes = {}, {}
    for name in args.files:
        path = Path(name)
        if not path.is_file():
            print(f"error: not a file: {name}", file=sys.stderr)
            return 2
        out_path = None
        if not args.no_mask:
            out_dir = Path(args.out_dir) if args.out_dir else path.parent
            out_dir.mkdir(parents=True, exist_ok=True)
            out_path = out_dir / (path.stem + ".masked" + path.suffix)
        results[str(path)] = scan_file(path, out_path)
        hashes[str(path)] = sha256_file(path)

    total = sum(sum(r.counts.values()) for r in results.values())
    if args.report:
        Path(args.report).write_text(render_report(results, hashes), encoding="utf-8")
    if args.json:
        print(json.dumps({
            "rule_version": RULE_VERSION,
            "total_findings": total,
            "files": {name: {"sha256": hashes[name], "lines": r.lines,
                             "counts": dict(r.counts)}
                      for name, r in results.items()},
        }, ensure_ascii=False, indent=2))
    else:
        for name, r in results.items():
            print(f"{name}: {sum(r.counts.values())} findings "
                  f"({', '.join(f'{k}={v}' for k, v in sorted(r.counts.items())) or 'clean'})")
    return 1 if (args.fail_on_findings and total) else 0


if __name__ == "__main__":
    raise SystemExit(main())
