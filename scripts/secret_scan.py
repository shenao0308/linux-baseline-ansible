"""Offline scanner blocking secrets and non-RFC-5737 IPv4 addresses."""

from __future__ import annotations

import ipaddress
import re
import sys
from pathlib import Path

SKIP_DIRS = {".git", "artifacts", "reports", "backups", "__pycache__", ".pytest_cache", ".venv"}
ALLOWED_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("255.255.255.255/32"),
)

IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(password|passwd|api[_-]?key|client[_-]?secret|access[_-]?token)\b"
    r"\s*[:=]\s*(['\"]?)([^\s'\"#]+)\2"
)
SAFE_VALUES = {"", "none", "null", "true", "false", "yes", "no", "redacted", "<redacted>", "changeme"}


def _is_allowed_ipv4(raw: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(raw)
    except ValueError:
        return True
    return any(addr in net for net in ALLOWED_NETS)


def scan_text(text: str, rel_path: str) -> list[str]:
    findings: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if PRIVATE_KEY_RE.search(line):
            findings.append(f"{rel_path}:{lineno}: private key header detected")

        for match in IPV4_RE.finditer(line):
            candidate = match.group(1)
            if not _is_allowed_ipv4(candidate):
                findings.append(f"{rel_path}:{lineno}: non-RFC5737 IPv4 address {candidate}")

        for match in SECRET_ASSIGN_RE.finditer(line):
            key, _, val = match.group(1), match.group(2), match.group(3)
            if val.startswith("{{") or val.startswith("$") or val.startswith("<"):
                continue
            if val.lower() in SAFE_VALUES:
                continue
            findings.append(f"{rel_path}:{lineno}: possible plaintext {key} literal")

    return findings


def scan_repo(root: Path) -> list[str]:
    findings: list[str] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in data:
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        findings.extend(scan_text(text, path.relative_to(root).as_posix()))
    return findings


def main(argv: list[str] | None = None) -> int:
    target = Path(argv[0]) if argv else Path(".")
    findings = scan_repo(target.resolve())
    if findings:
        for item in findings:
            print(item, file=sys.stderr)
        print(f"FAIL: {len(findings)} finding(s)", file=sys.stderr)
        return 1
    print("OK: no secrets or non-RFC5737 IPv4 found")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
