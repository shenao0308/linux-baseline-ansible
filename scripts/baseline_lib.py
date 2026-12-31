"""Effective-state parsers, 20-check evaluator, and weighted compliance scorer."""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

WEIGHTS: dict[str, int] = {
    "CRITICAL": 10,
    "HIGH": 5,
    "MEDIUM": 3,
    "LOW": 1,
}

STATUSES = ("PASS", "FAIL", "WARN", "MANUAL", "EXCEPTION")

SYSCTL_NET_EXPECTED: dict[str, str] = {
    "net.ipv4.conf.all.rp_filter": "2",
    "net.ipv4.conf.default.rp_filter": "2",
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.conf.all.accept_redirects": "0",
    "net.ipv4.conf.default.accept_redirects": "0",
    "net.ipv4.conf.all.send_redirects": "0",
    "net.ipv4.conf.default.send_redirects": "0",
    "net.ipv4.conf.all.accept_source_route": "0",
    "net.ipv4.conf.default.accept_source_route": "0",
}

SYSCTL_KERNEL_EXPECTED: dict[str, str] = {
    "kernel.kptr_restrict": "1",
    "kernel.dmesg_restrict": "1",
    "kernel.randomize_va_space": "2",
    "fs.suid_dumpable": "0",
}


def parse_sshd_t(raw: str) -> dict[str, str]:
    """Parse `sshd -T` output using OpenSSH first-match-wins semantics."""
    result: dict[str, str] = {}
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2:
            continue
        key, val = parts[0].lower(), parts[1].strip().lower()
        if key not in result:
            result[key] = val
    return result


def parse_shadow_empty(raw: str) -> list[str]:
    """Return usernames whose /etc/shadow password hash field is literally empty."""
    empty_users: list[str] = []
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(":")
        if len(parts) >= 2 and parts[1] == "":
            empty_users.append(parts[0])
    return empty_users


def parse_passwd_uid0(raw: str) -> list[str]:
    """Return all usernames with UID 0 from /etc/passwd."""
    uid0: list[str] = []
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(":")
        if len(parts) >= 3 and parts[2] == "0":
            uid0.append(parts[0])
    return uid0


def parse_stat_line(raw: str) -> dict[str, str]:
    """Parse `stat -c '%a %U:%G'` output."""
    match = re.match(r"^\s*([0-7]{3,4})\s+([^:\s]+):([^\s]+)\s*$", raw)
    if not match:
        return {}
    return {
        "mode": match.group(1),
        "owner": match.group(2),
        "group": match.group(3),
    }


def parse_ufw_status(raw: str) -> dict[str, Any]:
    """Parse `ufw status verbose` output."""
    active = False
    default_in = ""
    default_out = ""
    for line in raw.splitlines():
        stripped = line.strip()
        lower = stripped.lower()
        if lower.startswith("status:"):
            active = "active" in lower and "inactive" not in lower
        elif lower.startswith("default:"):
            in_match = re.search(r"(\w+)\s*\(incoming\)", lower)
            out_match = re.search(r"(\w+)\s*\(outgoing\)", lower)
            if in_match:
                default_in = in_match.group(1)
            if out_match:
                default_out = out_match.group(1)
    return {
        "active": active,
        "default_incoming": default_in,
        "default_outgoing": default_out,
    }


def parse_listening_ports(raw: str) -> list[int]:
    """Extract unique sorted externally-bound listening TCP/UDP ports from `ss -tulnp`."""
    ports: set[int] = set()
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("Netid") or stripped.startswith("State"):
            continue
        tokens = stripped.split()
        local_addr = ""
        for tok in tokens:
            if ":" in tok and not tok.startswith("users:"):
                local_addr = tok
                break
        if not local_addr or local_addr == "*:*":
            continue
        host_part, _, port_part = local_addr.rpartition(":")
        if not port_part.isdigit():
            continue
        # Skip loopback-only sockets (e.g., systemd-resolved 127.0.0.53:53, ::ffff:127.0.0.1).
        if (
            host_part.startswith("127.")
            or host_part.startswith("::ffff:127.")
            or host_part.startswith("[::ffff:127.")
            or host_part in {"[::1]", "::1"}
        ):
            continue
        ports.add(int(port_part))
    return sorted(ports)


def parse_sysctl_map(raw: str) -> dict[str, str]:
    """Parse `key = value` sysctl output into a normalized dictionary."""
    result: dict[str, str] = {}
    for line in raw.splitlines():
        if "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        val = " ".join(val.strip().split())
        if key:
            result[key] = val
    return result


def _make_check(
    check_id: str,
    domain: str,
    title: str,
    severity: str,
    mode: str,
    status: str,
    expected: str,
    actual: str,
    evidence: str,
    reason: str = "",
) -> dict[str, Any]:
    return {
        "id": check_id,
        "domain": domain,
        "title": title,
        "severity": severity,
        "weight": WEIGHTS[severity],
        "mode": mode,
        "status": status,
        "expected": expected,
        "actual": actual,
        "evidence": evidence,
        "reason": reason,
    }


def _safe_int(val: str | None) -> int | None:
    if val is None:
        return None
    try:
        return int(val)
    except ValueError:
        return None


def _check_mode_exact(raw: str, expected_mode: str, expected_owner: str, expected_group: str) -> bool:
    info = parse_stat_line(raw)
    if not info:
        return False
    return (
        info["mode"] == expected_mode
        and info["owner"] == expected_owner
        and info["group"] == expected_group
    )


def _check_shadow_dac(raw: str) -> bool:
    info = parse_stat_line(raw)
    if not info:
        return False
    try:
        mode_val = int(info["mode"], 8)
    except ValueError:
        return False
    # Bitmask check ensures no forbidden bits (e.g. world-readable 0444 or setuid/setgid).
    return (mode_val & ~0o640) == 0 and info["owner"] == "root" and info["group"] in {"shadow", "root"}


def _check_sysctl_group(sysctl: dict[str, str], expected_map: dict[str, str]) -> tuple[str, str]:
    mismatches = []
    for key, exp in expected_map.items():
        got = sysctl.get(key, "<missing>")
        if got != exp:
            mismatches.append(f"{key}={got} (exp {exp})")
    if not mismatches:
        return "PASS", "all matched"
    return "FAIL", "; ".join(mismatches)


def compute_summary(checks: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute weighted score excluding MANUAL and EXCEPTION checks from the denominator."""
    counts = {s: 0 for s in STATUSES}
    passed_weight = 0
    applicable_weight = 0
    for chk in checks:
        status = chk["status"]
        weight = int(chk["weight"])
        counts[status] = counts.get(status, 0) + 1
        if status in {"PASS", "FAIL", "WARN"}:
            applicable_weight += weight
            if status == "PASS":
                passed_weight += weight
    score = round(100.0 * passed_weight / applicable_weight, 1) if applicable_weight > 0 else 0.0
    return {
        "score": score,
        "passed_weight": passed_weight,
        "applicable_weight": applicable_weight,
        "counts": counts,
    }


def evaluate_host(
    raw: dict[str, Any],
    policy: dict[str, Any],
    run_id: str,
    phase: str,
    timestamp: str,
) -> dict[str, Any]:
    """Evaluate all 20 baseline checks against collected raw host evidence."""
    group = raw.get("group", "proxy_nodes")
    sshd = parse_sshd_t(raw.get("sshd_t") or "")
    ufw = parse_ufw_status(raw.get("ufw_status_raw") or "")
    ports = parse_listening_ports(raw.get("listening_ports_raw") or "")
    sysctl = parse_sysctl_map(raw.get("sysctl_raw") or "")
    dac_files: dict[str, str] = raw.get("dac_files", {})
    allowed_ports = sorted(int(p) for p in policy.get("allowed_tcp_ports", [22]))
    review_date = str(policy.get("proxy_exception_review_date", "2027-03-31"))

    checks: list[dict[str, Any]] = []

    # SSH (BL-SSH-01..05)
    pw_auth = sshd.get("passwordauthentication", "<missing>")
    checks.append(_make_check(
        "BL-SSH-01", "SSH", "Disable SSH password authentication", "CRITICAL", "AUTO",
        "PASS" if pw_auth == "no" else "FAIL",
        "passwordauthentication no", f"passwordauthentication {pw_auth}", "sshd -T",
    ))

    root_login = sshd.get("permitrootlogin", "<missing>")
    checks.append(_make_check(
        "BL-SSH-02", "SSH", "Restrict SSH root login to key-only", "HIGH", "AUTO",
        "PASS" if root_login in {"prohibit-password", "without-password", "no"} else "FAIL",
        "permitrootlogin prohibit-password (or without-password)", f"permitrootlogin {root_login}", "sshd -T",
    ))

    empty_pw = sshd.get("permitemptypasswords", "<missing>")
    x11 = sshd.get("x11forwarding", "<missing>")
    ssh03_ok = empty_pw == "no" and x11 == "no"
    checks.append(_make_check(
        "BL-SSH-03", "SSH", "Disable empty passwords and X11 forwarding", "HIGH", "AUTO",
        "PASS" if ssh03_ok else "FAIL",
        "permitemptypasswords no; x11forwarding no",
        f"permitemptypasswords {empty_pw}; x11forwarding {x11}",
        "sshd -T",
    ))

    max_tries = _safe_int(sshd.get("maxauthtries"))
    alive_int = _safe_int(sshd.get("clientaliveinterval"))
    alive_cnt = _safe_int(sshd.get("clientalivecountmax"))
    grace = _safe_int(sshd.get("logingracetime"))
    ssh04_ok = (
        max_tries is not None and max_tries <= 4
        and alive_int is not None and 0 < alive_int <= 300
        and alive_cnt is not None and alive_cnt <= 2
        and grace is not None and 0 < grace <= 30
    )
    checks.append(_make_check(
        "BL-SSH-04", "SSH", "Bound SSH auth tries, grace time, and idle timeout", "MEDIUM", "AUTO",
        "PASS" if ssh04_ok else "FAIL",
        "maxauthtries<=4; 0<clientaliveinterval<=300; clientalivecountmax<=2; 0<logingracetime<=30",
        f"maxauthtries={sshd.get('maxauthtries', '<missing>')}; clientaliveinterval={sshd.get('clientaliveinterval', '<missing>')}; "
        f"clientalivecountmax={sshd.get('clientalivecountmax', '<missing>')}; logingracetime={sshd.get('logingracetime', '<missing>')}",
        "sshd -T",
    ))

    kbd = sshd.get("kbdinteractiveauthentication", "<missing>")
    agent = sshd.get("allowagentforwarding", "<missing>")
    ssh05_ok = kbd == "no" and agent == "no"
    checks.append(_make_check(
        "BL-SSH-05", "SSH", "Disable keyboard-interactive auth and agent forwarding", "MEDIUM", "AUTO",
        "PASS" if ssh05_ok else "FAIL",
        "kbdinteractiveauthentication no; allowagentforwarding no",
        f"kbdinteractiveauthentication {kbd}; allowagentforwarding {agent}",
        "sshd -T",
    ))

    # Accounts (BL-ACC-01..03)
    shadow_empty = raw.get("shadow_empty_accounts")
    if shadow_empty is None:
        shadow_empty = parse_shadow_empty(raw.get("shadow_raw") or "")
    checks.append(_make_check(
        "BL-ACC-01", "ACC", "No empty-password accounts in /etc/shadow", "CRITICAL", "MANUAL",
        "FAIL" if shadow_empty else "MANUAL", "0 empty-password accounts",
        f"{len(shadow_empty)} empty: {', '.join(shadow_empty) if shadow_empty else 'none'}",
        "/etc/shadow (counts only)",
        "Manual review to avoid locking system accounts automatically",
    ))

    uid0 = raw.get("passwd_uid0_accounts")
    if uid0 is None:
        uid0 = parse_passwd_uid0(raw.get("passwd_raw") or "")
    extra_uid0 = [u for u in uid0 if u != "root"]
    checks.append(_make_check(
        "BL-ACC-02", "ACC", "No non-root UID 0 accounts", "CRITICAL", "MANUAL",
        "FAIL" if extra_uid0 else "MANUAL", "root only",
        f"uid0={','.join(uid0) if uid0 else 'none'} (extra={len(extra_uid0)})",
        "/etc/passwd",
        "Manual governance for privileged accounts",
    ))

    ops_ok = bool(raw.get("ops_user_exists")) and bool(raw.get("ops_sudoers_valid"))
    checks.append(_make_check(
        "BL-ACC-03", "ACC", "Dedicated ansible ops user with valid sudoers drop-in", "HIGH", "AUTO",
        "PASS" if ops_ok else "FAIL",
        "ops_user_exists=true; ops_sudoers_valid=true",
        f"ops_user_exists={raw.get('ops_user_exists', False)}; ops_sudoers_valid={raw.get('ops_sudoers_valid', False)}",
        "id ansible; visudo -cf",
    ))

    # DAC & Special Bits (BL-DAC-01..04)
    passwd_ok = _check_mode_exact(dac_files.get("/etc/passwd", ""), "644", "root", "root")
    group_ok = _check_mode_exact(dac_files.get("/etc/group", ""), "644", "root", "root")
    checks.append(_make_check(
        "BL-DAC-01", "DAC", "/etc/passwd and /etc/group set to 0644 root:root", "MEDIUM", "AUTO",
        "PASS" if (passwd_ok and group_ok) else "FAIL",
        "644 root:root",
        f"passwd_stat={dac_files.get('/etc/passwd', '<missing>')}; group_stat={dac_files.get('/etc/group', '<missing>')}",
        "stat -c '%a %U:%G'",
    ))

    shadow_ok = _check_shadow_dac(dac_files.get("/etc/shadow", ""))
    gshadow_ok = _check_shadow_dac(dac_files.get("/etc/gshadow", ""))
    checks.append(_make_check(
        "BL-DAC-02", "DAC", "/etc/shadow and /etc/gshadow <= 0640 root:shadow", "HIGH", "AUTO",
        "PASS" if (shadow_ok and gshadow_ok) else "FAIL",
        "<=640 root:shadow",
        f"shadow={dac_files.get('/etc/shadow', '<missing>')}; gshadow={dac_files.get('/etc/gshadow', '<missing>')}",
        "stat -c '%a %U:%G'",
    ))

    ssh_issues = list(raw.get("ssh_dac_issues", []))
    checks.append(_make_check(
        "BL-DAC-03", "DAC", "Strict SSH directory and authorized_keys permissions", "HIGH", "AUTO",
        "PASS" if not ssh_issues else "FAIL",
        "~/.ssh <= 0700; authorized_keys <= 0600",
        "clean" if not ssh_issues else "; ".join(ssh_issues),
        "stat ~/.ssh",
    ))

    tmp_stat = dac_files.get("/tmp", "<missing>")
    tmp_ok = _check_mode_exact(tmp_stat, "1777", "root", "root")
    suid_count = raw.get("suid_count", "unknown")
    checks.append(_make_check(
        "BL-DAC-04", "DAC", "/tmp sticky bit and SUID/SGID inventory", "LOW", "MANUAL",
        "MANUAL" if tmp_ok else "WARN", "/tmp 1777 root:root + tracked SUID count",
        f"tmp={tmp_stat}; suid_count={suid_count}",
        "stat /tmp; find / -perm -4000",
        "Baseline inventory tracked manually for drift review",
    ))

    # Network & Firewall (BL-NET-01..04)
    ufw_ok = ufw["active"] and ufw["default_incoming"] == "deny" and ufw["default_outgoing"] == "allow"
    checks.append(_make_check(
        "BL-NET-01", "NET", "UFW active with deny incoming / allow outgoing", "CRITICAL", "AUTO",
        "PASS" if ufw_ok else "FAIL",
        "active; deny incoming; allow outgoing",
        f"active={ufw['active']}; in={ufw['default_incoming'] or 'none'}; out={ufw['default_outgoing'] or 'none'}",
        "ufw status verbose",
    ))

    unexpected_ports = [p for p in ports if p not in allowed_ports]
    checks.append(_make_check(
        "BL-NET-02", "NET", "Only declared listening ports exposed externally", "HIGH", "MANUAL",
        "WARN" if unexpected_ports else "MANUAL", f"allowed={allowed_ports}",
        f"listening={ports}; unexpected={unexpected_ports}",
        "ss -tulnp",
        "Manual review of externally bound sockets",
    ))

    f2b_ok = bool(raw.get("fail2ban_active")) and bool(raw.get("fail2ban_sshd_jail"))
    checks.append(_make_check(
        "BL-NET-03", "NET", "fail2ban active with sshd jail (systemd backend)", "MEDIUM", "AUTO",
        "PASS" if f2b_ok else "FAIL",
        "fail2ban_active=true; fail2ban_sshd_jail=true",
        f"active={raw.get('fail2ban_active', False)}; sshd_jail={raw.get('fail2ban_sshd_jail', False)}",
        "systemctl is-active fail2ban; fail2ban-client status sshd",
    ))

    if group == "control_nodes":
        tls_actual = "not applicable (no proxy service)"
        tls_reason = "Not applicable to control node (no proxy service)"
    else:
        tls_actual = "BasicAuth HTTP without TLS"
        tls_reason = f"Business risk acceptance (Tinyproxy BasicAuth without TLS); review by {review_date}"
    checks.append(_make_check(
        "BL-NET-04", "NET", "Proxy transport encryption (TLS on proxy port)", "MEDIUM", "EXCEPTION",
        "EXCEPTION", "TLS enabled on proxy service", tls_actual, "policy", tls_reason,
    ))

    # Kernel sysctl (BL-SYS-01..02)
    sys01_status, sys01_actual = _check_sysctl_group(sysctl, SYSCTL_NET_EXPECTED)
    checks.append(_make_check(
        "BL-SYS-01", "SYS", "Network sysctl hardening (rp_filter=2, redirects off)", "MEDIUM", "AUTO",
        sys01_status, "rp_filter=2; syncookies=1; redirects/source_route=0", sys01_actual, "sysctl -n",
    ))

    sys02_status, sys02_actual = _check_sysctl_group(sysctl, SYSCTL_KERNEL_EXPECTED)
    checks.append(_make_check(
        "BL-SYS-02", "SYS", "Kernel/process sysctl hardening (kptr/dmesg/ASLR/suid_dumpable)", "MEDIUM", "AUTO",
        sys02_status, "kptr=1; dmesg=1; aslr=2; suid_dumpable=0", sys02_actual, "sysctl -n",
    ))

    # Ops & Guardrails (BL-OPS-01..02)
    reboot_req = bool(raw.get("reboot_required", False))
    pending_upg = raw.get("pending_upgrades", "unknown")
    checks.append(_make_check(
        "BL-OPS-01", "OPS", "Reboot-required flag and pending security/package updates", "MEDIUM", "MANUAL",
        "MANUAL", "reboot_required=false; low update lag",
        f"reboot_required={reboot_req}; pending_upgrades={pending_upg}",
        "/var/run/reboot-required; apt-get -s upgrade",
        "Scheduled maintenance window only; never auto-reboot",
    ))

    proxy_code = str(raw.get("proxy_probe_code", "") or "n/a")
    brx_present = bool(raw.get("backup_rx_present", False))
    brx_ok = raw.get("backup_rx_pubkey_allowed")
    checks.append(_make_check(
        "BL-OPS-02", "OPS", "Business guardrails (proxy 407 and backup-rx SSH access)", "CRITICAL", "MANUAL",
        "MANUAL", "proxy=407 (if proxy_nodes); backup-rx pubkey=true (if present)",
        f"proxy_code={proxy_code}; backup_rx_present={brx_present}; backup_rx_pubkey={brx_ok}",
        "HTTP proxy probe; sshd -T -C user=backup-rx",
        "Excluded from compliance score; enforced as hard gate in verify.yml",
    ))

    return {
        "schema_version": "1.0",
        "run_id": run_id,
        "phase": phase,
        "timestamp": timestamp,
        "host": raw["host"],
        "group": group,
        "os": raw.get("os", "unknown"),
        "summary": compute_summary(checks),
        "checks": checks,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate raw host evidence JSON into baseline report JSON.")
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--phase", required=True)
    parser.add_argument("--allowed-ports", default="22")
    parser.add_argument("--review-date", default="2027-03-31")
    args = parser.parse_args(argv)

    raw = json.loads(args.input.read_text(encoding="utf-8"))
    ports = [int(p.strip()) for p in args.allowed_ports.split(",") if p.strip()]
    policy = {
        "allowed_tcp_ports": ports,
        "proxy_exception_review_date": args.review_date,
    }
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    result = evaluate_host(raw, policy, args.run_id, args.phase, ts)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
