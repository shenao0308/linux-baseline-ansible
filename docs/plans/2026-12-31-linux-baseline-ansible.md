# Linux Baseline Ansible Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build, test, CI-verify, publish (sanitized), and deploy a balanced, idempotent, rollback-capable Linux security baseline audit and Ansible hardening toolchain across 4 Linux nodes (1 control node + 3 proxy nodes).

**Architecture:** Pure-Python stdlib/Jinja2 core (`scripts/baseline_lib.py`) evaluates 20 effective-state checks from raw collector JSON, computes weighted compliance scores, and renders Markdown, single-file offline HTML, and Prometheus textfile metrics (`scripts/render_report.py`). Four focused Ansible roles (`baseline_audit`, `baseline_harden`, `baseline_verify`, `baseline_rollback`) orchestrate read-only collection, backup-first remediation with `serial: 1`, business regression assertions, and manifest-verified rollback. Real inventory lives strictly outside the repo; the public repo uses RFC 5737 examples and passes `secret_scan.py`, `pytest`, `yamllint`, `ansible-lint`, and `--syntax-check` in GitHub Actions.

**Tech Stack:** Python 3.12 (control node via `uv` venv; Ubuntu 22.04 system Python 3.10 untouched), `ansible-core`, `Jinja2`, `PyYAML`, `pytest`, `yamllint`, `ansible-lint`, GitHub Actions, OpenSSH `sshd_config.d`, UFW, `fail2ban` + `python3-systemd`, `sysctl`.

**Spec:** [2026-12-31-linux-baseline-ansible-design.md](../specs/2026-12-31-linux-baseline-ansible-design.md)

## Global Constraints

- Public repo path: `F:\AI\自动化开发\linux-baseline-ansible`; GitHub target: `https://github.com/shenao0308/linux-baseline-ansible` (MIT license, LF line endings via `.gitattributes`).
- Strict sanitization: RFC 5737 IPs only (`192.0.2.10`, `198.51.100.11`, `198.51.100.12`, `203.0.113.21`) inside the repository; never commit real public IPs, passwords, private keys, host fingerprints, tokens, UUIDs, or personal emails (use GitHub noreply email for commits).
- Control node key isolation: generate `~/.ssh/id_ed25519_ansible` solely on `ctrl-01`; never copy the local workstation master key to cloud hosts.
- `ansible.cfg`: enforce `host_key_checking = True`, `pipelining = True`, `retry_files_enabled = False`, `roles_path = roles`.
- OpenSSH precedence: write `/etc/ssh/sshd_config.d/10-baseline.conf` (First-Match Wins, ahead of `50-cloud-init.conf`), validate with `sshd -t -f %s`, audit effective config via `sshd -T`.
- Balanced hardening tier: retain `root` key login (`permitrootlogin prohibit-password`), disable password auth only after confirming authorized keys exist, keep kernel reboot (`BL-OPS-01`) as `MANUAL`, keep Tinyproxy no-TLS (`BL-NET-04`) as `EXCEPTION` (`review_date: 2027-03-31`) on `proxy_nodes` and `EXCEPTION` (not applicable) on `control_nodes`.
- `fail2ban` compatibility: install both `fail2ban` and `python3-systemd` with `backend = systemd` (required on Debian 13 without `rsyslog`).
- `sysctl` safety: `net.ipv4.conf.all.rp_filter = 2` and `net.ipv4.conf.default.rp_filter = 2` (loose mode to avoid breaking asymmetric cloud routing).
- `backup-rx` guardrail: never add blind `AllowUsers`; snapshot SHA256 of `/home/backup-rx/.ssh/authorized_keys` before hardening and assert unchanged SHA256 plus `sshd -T -C user=backup-rx` keeping `pubkeyauthentication yes`.
- Scoring formula: `round(100 * sum(W for PASS) / sum(W for PASS + FAIL + WARN), 1)` with weights `CRITICAL=10, HIGH=5, MEDIUM=3, LOW=1`; `MANUAL` and `EXCEPTION` excluded from denominator; return `0.0` when denominator is `0`.
- Serial rollout: `harden.yml` runs with `serial: 1` (control node first, then target nodes one at a time) and backups saved in `/var/backups/linux-baseline/<run_id>/` (`0700`) with `manifest.sha256`.

## Review Focus

1. `sshd -T` output with duplicate keys, mixed case, or missing keys -> first-occurrence/lowercase normalized parsing; missing expected keys return `FAIL` (never `KeyError`).
2. `/etc/shadow` locked accounts (`!`, `*`, `!!`, `!$6$...`) vs empty password field (`""`) -> only literal empty second field counts as an empty-password account.
3. All checks `MANUAL`/`EXCEPTION` (`applicable_weight == 0`) -> `compute_summary()` returns `score = 0.0` without `ZeroDivisionError`.
4. Special characters in rendered reports (`<script>`, `"`, `\`, `\n`) -> HTML escapes via Jinja2 `autoescape=True`; Prometheus label values escape `\`, `"`, and `\n`.
5. `secret_scan.py` scanning repository text -> flags private key headers, plaintext password assignments, and non-RFC-5737 public IPv4 addresses while allowing `127.0.0.1`, `0.0.0.0`, `10.0.0.0/8`, `192.0.2.0/24`, `198.51.100.0/24`, and `203.0.113.0/24`.

---

## File Structure Map

| Path | Responsibility |
| :--- | :--- |
| `.gitattributes`, `.gitignore`, `LICENSE`, `requirements.txt`, `ansible.cfg`, `.yamllint` | Repo hygiene, dependency floor, Ansible defaults, lint config |
| `inventory/inventory.example.yml`, `inventory/group_vars/*.yml` | Sanitized RFC 5737 inventory + shared weights, ports, sysctl, exception rules |
| `scripts/secret_scan.py` | Offline secret and non-RFC-5737 IPv4 scanner for CI |
| `scripts/baseline_lib.py` | Pure functions: raw-output parsers, 20-check evaluator, weighted scorer |
| `scripts/render_report.py` | CLI converting single/pair JSON runs into `report.md`, `report.html`, `baseline.prom` |
| `templates/sshd_baseline.conf.j2`, `sysctl_baseline.conf.j2`, `fail2ban_sshd.local.j2`, `report.html.j2` | Config templates + zero-CDN single-file HTML template |
| `roles/baseline_audit`, `baseline_harden`, `baseline_verify`, `baseline_rollback` | Four single-purpose Ansible roles |
| `playbooks/bootstrap_ops.yml`, `audit.yml`, `harden.yml`, `verify.yml`, `rollback.yml`, `site.yml` | Entry-point playbooks |
| `tests/fixtures/*`, `tests/test_*.py` | Offline unit tests covering all 5 Review Focus items |
| `.github/workflows/ci.yml`, `README.md`, `README.zh-CN.md`, `examples/*` | Automated CI + bilingual docs + sanitized sample reports |

---

### Task 1: Repo Scaffolding, Ansible Defaults, and Secret Scanner

**Files:**
- Create: `.gitattributes`
- Create: `.gitignore`
- Create: `LICENSE`
- Create: `requirements.txt`
- Create: `.yamllint`
- Create: `ansible.cfg`
- Create: `inventory/inventory.example.yml`
- Create: `inventory/group_vars/all.yml`
- Create: `inventory/group_vars/control_nodes.yml`
- Create: `inventory/group_vars/proxy_nodes.yml`
- Create: `scripts/secret_scan.py`
- Test: `tests/test_secret_scan.py`

**Interfaces:**
- Produces: `scripts.secret_scan.scan_text(text: str, rel_path: str) -> list[str]` and `scripts.secret_scan.scan_repo(root: Path) -> list[str]`; exit code `0` clean, `1` violations found.

- [ ] **Step 1: Write failing tests for `scripts/secret_scan.py`**

```python
from pathlib import Path
from scripts.secret_scan import scan_text, scan_repo


def test_allows_rfc5737_and_loopback_ips():
    text = "ctrl 192.0.2.10 p1 198.51.100.11 p2 198.51.100.12 p3 203.0.113.21 lo 127.0.0.1 any 0.0.0.0 priv 10.0.0.5"
    assert scan_text(text, "example.yml") == []


def test_flags_public_ipv4_and_private_key_and_password():
    pub_ip = ".".join(["8", "8", "8", "8"])
    key_header = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
    pwd_line = "password" + ": MyRealSecret123"
    bad = f"host={pub_ip}\n{key_header}\n{pwd_line}\n"
    findings = scan_text(bad, "bad.yml")
    assert any(pub_ip in f for f in findings)
    assert any("private key" in f.lower() for f in findings)
    assert any("password" in f.lower() for f in findings)


def test_allows_empty_or_placeholder_password_references():
    ok = "passwordauthentication no\npassword_var: \"{{ ops_password }}\"\n"
    assert scan_text(ok, "group_vars/all.yml") == []


def test_scan_repo_skips_git_and_artifacts(tmp_path: Path):
    pub_ip = ".".join(["8", "8", "4", "4"])
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "x").write_text(pub_ip, encoding="utf-8")
    (tmp_path / "artifacts").mkdir()
    (tmp_path / "artifacts" / "run.json").write_text(pub_ip, encoding="utf-8")
    (tmp_path / "ok.yml").write_text("ansible_host: 192.0.2.10\n", encoding="utf-8")
    assert scan_repo(tmp_path) == []
```

- [ ] **Step 2: Run pytest to verify failure**

Run: `pytest tests/test_secret_scan.py -v`
Expected: FAIL (`ModuleNotFoundError: No module named 'scripts.secret_scan'`).

- [ ] **Step 3: Create scaffolding files and `scripts/secret_scan.py`**

Implement `scan_text()` using `ipaddress.IPv4Address` checks against allowed CIDRs (`0.0.0.0/8`, `10.0.0.0/8`, `127.0.0.0/8`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `255.255.255.255/32`), regex for PEM/OpenSSH private key headers, and literal password assignments (ignoring Jinja `{{ ... }}` references and `passwordauthentication`). Implement `scan_repo()` skipping `.git`, `artifacts`, `__pycache__`, `.pytest_cache`, `.venv`. Add `.gitattributes` (LF rules matching `linux-backup-drill`), `.gitignore` (excluding `artifacts/`, keys, `*.env`, real `inventory.yml` outside `inventory.example.yml`, caches), MIT `LICENSE`, `requirements.txt` (`PyYAML>=6.0`, `Jinja2>=3.1`, `pytest>=8.0`), `.yamllint`, `ansible.cfg`, and sanitized `inventory/` + `group_vars/`.

- [ ] **Step 4: Run pytest and secret scan**

Run: `pytest tests/test_secret_scan.py -v && python scripts/secret_scan.py .`
Expected: PASS (4 passed) and exit code `0` with `OK: no secrets or non-RFC5737 IPv4 found`.

- [ ] **Step 5: Commit Task 1**

```bash
git add .gitattributes .gitignore LICENSE requirements.txt .yamllint ansible.cfg inventory/ scripts/secret_scan.py tests/test_secret_scan.py
git commit -m "chore: scaffold repo hygiene, sanitized inventory, and secret scanner"
```

---

### Task 2: Core Audit Parsers, 20-Check Evaluator, and Scoring Engine

**Files:**
- Create: `scripts/baseline_lib.py`
- Create: `tests/fixtures/ubuntu22_before.json`
- Create: `tests/fixtures/debian13_after.json`
- Test: `tests/test_parsers.py`
- Test: `tests/test_scoring.py`

**Interfaces:**
- Produces:
  - `WEIGHTS: dict[str, int]` (`CRITICAL=10`, `HIGH=5`, `MEDIUM=3`, `LOW=1`)
  - `parse_sshd_t(raw: str) -> dict[str, str]`
  - `parse_shadow_empty(raw: str) -> list[str]`
  - `parse_passwd_uid0(raw: str) -> list[str]`
  - `parse_stat_line(raw: str) -> dict[str, str]`
  - `parse_ufw_status(raw: str) -> dict[str, object]`
  - `parse_listening_ports(raw: str) -> list[int]`
  - `parse_sysctl_map(raw: str) -> dict[str, str]`
  - `evaluate_host(raw_evidence: dict, policy: dict, run_id: str, phase: str, timestamp: str) -> dict`
  - `compute_summary(checks: list[dict]) -> dict`

- [ ] **Step 1: Write failing tests in `tests/test_parsers.py` and `tests/test_scoring.py`**

```python
# tests/test_parsers.py
from scripts.baseline_lib import (
    parse_sshd_t,
    parse_shadow_empty,
    parse_passwd_uid0,
    parse_ufw_status,
    parse_listening_ports,
    parse_sysctl_map,
)


def test_parse_sshd_t_first_match_and_case_normalization():
    raw = "PasswordAuthentication YES\npasswordauthentication no\n  PermitRootLogin   prohibit-password \n"
    parsed = parse_sshd_t(raw)
    assert parsed["passwordauthentication"] == "yes"
    assert parsed["permitrootlogin"] == "prohibit-password"


def test_parse_shadow_empty_ignores_locked_accounts():
    raw = "\n".join([
        "root:$6$hash:19000:0:99999:7:::",
        "daemon:*:19000:0:99999:7:::",
        "nobody:!:19000:0:99999:7:::",
        "sync:!!:19000:0:99999:7:::",
        "locked:!$6$abc:19000:0:99999:7:::",
        "baduser::19000:0:99999:7:::",
    ])
    assert parse_shadow_empty(raw) == ["baduser"]


def test_parse_passwd_uid0_lists_all_uid0_accounts():
    raw = "root:x:0:0:root:/root:/bin/bash\nubuntu:x:1000:1000::/home/ubuntu:/bin/bash\nrogue:x:0:0::/tmp:/bin/sh\n"
    assert parse_passwd_uid0(raw) == ["root", "rogue"]


def test_parse_ufw_status_verbose():
    raw = (
        "Status: active\n"
        "Default: deny (incoming), allow (outgoing), disabled (routed)\n"
        "22/tcp ALLOW IN Anywhere\n"
    )
    info = parse_ufw_status(raw)
    assert info["active"] is True
    assert info["default_incoming"] == "deny"
    assert info["default_outgoing"] == "allow"


def test_parse_listening_ports_extracts_unique_sorted_ports():
    raw = (
        "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
        "tcp LISTEN 0 128 [::]:22 [::]:*\n"
        "tcp LISTEN 0 128 0.0.0.0:23128 0.0.0.0:*\n"
    )
    assert parse_listening_ports(raw) == [22, 23128]


def test_parse_sysctl_map_handles_missing_and_whitespace():
    raw = "net.ipv4.conf.all.rp_filter = 2\nkernel.kptr_restrict=1\nbadline\n"
    assert parse_sysctl_map(raw) == {
        "net.ipv4.conf.all.rp_filter": "2",
        "kernel.kptr_restrict": "1",
    }
```

```python
# tests/test_scoring.py
import json
from pathlib import Path
from scripts.baseline_lib import compute_summary, evaluate_host


def test_compute_summary_excludes_manual_and_exception():
    checks = [
        {"severity": "CRITICAL", "weight": 10, "status": "PASS"},
        {"severity": "HIGH", "weight": 5, "status": "FAIL"},
        {"severity": "MEDIUM", "weight": 3, "status": "WARN"},
        {"severity": "CRITICAL", "weight": 10, "status": "MANUAL"},
        {"severity": "MEDIUM", "weight": 3, "status": "EXCEPTION"},
    ]
    s = compute_summary(checks)
    assert s["passed_weight"] == 10
    assert s["applicable_weight"] == 18
    assert s["score"] == 55.6
    assert s["counts"] == {"PASS": 1, "FAIL": 1, "WARN": 1, "MANUAL": 1, "EXCEPTION": 1}


def test_compute_summary_handles_zero_denominator():
    checks = [{"severity": "MEDIUM", "weight": 3, "status": "EXCEPTION"}]
    s = compute_summary(checks)
    assert s["score"] == 0.0
    assert s["applicable_weight"] == 0


def test_evaluate_host_covers_all_20_checks_and_missing_sshd_keys():
    fixture = json.loads(Path("tests/fixtures/ubuntu22_before.json").read_text(encoding="utf-8"))
    policy = {"allowed_tcp_ports": [22, 23128], "proxy_exception_review_date": "2027-03-31"}
    result = evaluate_host(fixture, policy, "run-1", "before", "2026-12-31T22:00:00Z")
    assert len(result["checks"]) == 20
    ids = {c["id"] for c in result["checks"]}
    assert "BL-SSH-01" in ids and "BL-OPS-02" in ids
    assert result["summary"]["counts"]["EXCEPTION"] == 1
    assert result["summary"]["score"] < 50.0


def test_evaluate_host_debian13_after_scores_100_on_applicable_checks():
    fixture = json.loads(Path("tests/fixtures/debian13_after.json").read_text(encoding="utf-8"))
    policy = {"allowed_tcp_ports": [22, 23128], "proxy_exception_review_date": "2027-03-31"}
    result = evaluate_host(fixture, policy, "run-2", "after", "2026-12-31T23:00:00Z")
    assert len(result["checks"]) == 20
    assert result["summary"]["score"] == 100.0
    assert result["summary"]["counts"]["FAIL"] == 0
```

- [ ] **Step 2: Run pytest to verify failure**

Run: `pytest tests/test_parsers.py tests/test_scoring.py -v`
Expected: FAIL (`ModuleNotFoundError`).

- [ ] **Step 3: Create realistic RFC-5737 fixtures and implement `scripts/baseline_lib.py`**

Implement all parser functions, exact 20 checks (`BL-SSH-01..05`, `BL-ACC-01..03`, `BL-DAC-01..04`, `BL-NET-01..04`, `BL-SYS-01..02`, `BL-OPS-01..02`) matching Section 3.3 of the spec verbatim, `compute_summary()`, `evaluate_host()`, and a small CLI entry point (`python scripts/baseline_lib.py --input raw.json --output host.json ...`) so `baseline_audit` invokes the exact tested code on the control node.

- [ ] **Step 4: Run pytest**

Run: `pytest tests/test_parsers.py tests/test_scoring.py -v`
Expected: PASS (10 passed).

- [ ] **Step 5: Commit Task 2**

```bash
git add scripts/baseline_lib.py tests/fixtures/ tests/test_parsers.py tests/test_scoring.py
git commit -m "feat: add effective-state parsers, 20-check evaluator, and weighted scorer"
```

---

### Task 3: Report Renderer & Prometheus Textfile Exporter

**Files:**
- Create: `scripts/render_report.py`
- Create: `templates/report.html.j2`
- Create: `examples/sample-before-after.md` (generated from fixtures)
- Test: `tests/test_render_report.py`

**Interfaces:**
- Consumes: Host JSON schema produced by `scripts.baseline_lib.evaluate_host()`.
- Produces:
  - `render_markdown(before_hosts: list[dict], after_hosts: list[dict] | None) -> str`
  - `render_html(before_hosts: list[dict], after_hosts: list[dict] | None) -> str`
  - `render_prometheus(hosts: list[dict]) -> str`
  - CLI: `python scripts/render_report.py --before <dir> [--after <dir>] --out-md <file> --out-html <file> --out-prom <file>`

- [ ] **Step 1: Write failing tests in `tests/test_render_report.py`**

```python
from scripts.render_report import render_markdown, render_html, render_prometheus


def _sample(host: str, phase: str, score: float, reason: str = "") -> dict:
    return {
        "schema_version": "1.0",
        "run_id": f"run-{phase}",
        "phase": phase,
        "timestamp": "2026-12-31T22:00:00Z",
        "host": host,
        "group": "proxy_nodes",
        "os": "Ubuntu 22.04 LTS",
        "summary": {
            "score": score,
            "passed_weight": 35,
            "applicable_weight": 85,
            "counts": {"PASS": 6, "FAIL": 9, "WARN": 0, "MANUAL": 4, "EXCEPTION": 1},
        },
        "checks": [
            {
                "id": "BL-NET-04",
                "domain": "NET",
                "title": "Proxy TLS",
                "severity": "MEDIUM",
                "weight": 3,
                "mode": "EXCEPTION",
                "status": "EXCEPTION",
                "expected": "TLS enabled",
                "actual": "BasicAuth HTTP",
                "evidence": "policy",
                "reason": reason,
            }
        ],
    }


def test_render_markdown_includes_before_after_delta():
    md = render_markdown([_sample("proxy-01", "before", 40.0)], [_sample("proxy-01", "after", 100.0)])
    assert "proxy-01" in md
    assert "40.0" in md and "100.0" in md and "+60.0" in md


def test_render_html_is_self_contained_and_escapes_xss():
    html = render_html([_sample("proxy-01", "before", 40.0, '<script>alert("x")</script>')], None)
    assert 'src="http' not in html and 'href="http' not in html and "@import" not in html
    assert "<script>alert" not in html
    assert "&lt;script&gt;" in html
    assert "<svg" in html


def test_render_prometheus_escapes_labels():
    host = _sample('proxy-"01"\\a\nb', "after", 100.0)
    prom = render_prometheus([host])
    assert 'linux_baseline_score{host="proxy-\\"01\\"\\\\a\\nb",group="proxy_nodes",phase="after"} 100.0' in prom
    assert "linux_baseline_check_status{" in prom
```

- [ ] **Step 2: Run pytest to verify failure**

Run: `pytest tests/test_render_report.py -v`
Expected: FAIL (`ModuleNotFoundError`).

- [ ] **Step 3: Implement `scripts/render_report.py` and `templates/report.html.j2`**

Use `jinja2.Environment(loader=..., autoescape=True)` with zero external assets (inline responsive CSS + inline SVG bar chart). Escape `\`, `"`, `\n` in Prometheus label values. Support both single-snapshot and `Before → After` comparison modes. Generate `examples/sample-before-after.md` from sanitized fixture runs.

- [ ] **Step 4: Run pytest + secret scan**

Run: `pytest tests/test_render_report.py -v && python scripts/secret_scan.py .`
Expected: PASS (3 passed), exit code `0`.

- [ ] **Step 5: Commit Task 3**

```bash
git add scripts/render_report.py templates/report.html.j2 tests/test_render_report.py examples/
git commit -m "feat: add Markdown, self-contained HTML, and Prometheus report renderer"
```

---

### Task 4: Hardening Templates and Four Single-Purpose Ansible Roles

**Files:**
- Create: `templates/sshd_baseline.conf.j2`
- Create: `templates/sysctl_baseline.conf.j2`
- Create: `templates/fail2ban_sshd.local.j2`
- Create: `roles/baseline_audit/tasks/main.yml`
- Create: `roles/baseline_harden/defaults/main.yml`
- Create: `roles/baseline_harden/handlers/main.yml`
- Create: `roles/baseline_harden/tasks/main.yml`
- Create: `roles/baseline_harden/tasks/backup.yml`
- Create: `roles/baseline_harden/tasks/ssh.yml`
- Create: `roles/baseline_harden/tasks/dac.yml`
- Create: `roles/baseline_harden/tasks/network.yml`
- Create: `roles/baseline_harden/tasks/sysctl.yml`
- Create: `roles/baseline_verify/tasks/main.yml`
- Create: `roles/baseline_rollback/tasks/main.yml`

**Interfaces:**
- Consumes: `group_vars/all.yml`, `control_nodes.yml`, `proxy_nodes.yml`, `scripts/baseline_lib.py`.
- Produces:
  - `baseline_audit`: writes `<audit_output_dir>/<run_id>/<inventory_hostname>.json` on localhost.
  - `baseline_harden`: backs up to `/var/backups/linux-baseline/<run_id>/` with `manifest.sha256`, applies `10-baseline.conf` (`sshd -t -f %s`), DAC permissions, UFW rules before enable, `fail2ban` + `python3-systemd`, `sysctl` (`rp_filter=2`).
  - `baseline_verify`: asserts `23128/tcp` returns `407` on `proxy_nodes`, `backup-rx` `authorized_keys` SHA256 unchanged + `sshd -T -C user=backup-rx` permits pubkey, and `control_nodes` listens only on declared ports (`22/tcp`).
  - `baseline_rollback`: verifies `manifest.sha256`, restores backups, removes `created_files.json` entries, validates `sshd -t`, reloads `ssh` & `sysctl --system`, disables UFW only if `ufw_before.txt` was `inactive`.

- [ ] **Step 1: Author config templates (`sshd_baseline.conf.j2`, `sysctl_baseline.conf.j2`, `fail2ban_sshd.local.j2`)**
  - Ensure `10-baseline.conf` does NOT contain `AllowUsers`.
  - Ensure `sysctl` sets `net.ipv4.conf.all.rp_filter = 2` and `net.ipv4.conf.default.rp_filter = 2`.
  - Ensure `fail2ban` uses `backend = systemd`, `maxretry = 5`, `bantime = 1h`.
- [ ] **Step 2: Author `roles/baseline_audit/tasks/main.yml`**
  - Runs with `become: true` and `changed_when: false` across all read-only commands; collects raw JSON payload without echoing shadow hashes; calls `scripts/baseline_lib.py` via `delegate_to: localhost`.
- [ ] **Step 3: Author `roles/baseline_harden` (`defaults`, `handlers`, `tasks/*`)**
  - `backup.yml` records original files, `created_files.json`, `ufw_before.txt`, `sysctl_before.txt`, optional `backup_rx.sha256`, and `manifest.sha256`.
  - `ssh.yml` verifies `/root/.ssh/authorized_keys` or `ansible` `authorized_keys` is non-empty before disabling `PasswordAuthentication`; asserts `Include /etc/ssh/sshd_config.d/*.conf` exists in `/etc/ssh/sshd_config`; writes `10-baseline.conf` with `validate: "sshd -t -f %s"`.
  - `network.yml` allows declared TCP ports (`22`, plus `23128` on `proxy_nodes`) **before** `ufw --force enable`; installs `fail2ban` and `python3-systemd` before writing jail config.
  - Idempotency check: tasks report `changed=0` on repeated run (backup task skips re-creating if `run_id` directory already exists or runs only when `--tags backup` / changes occur; even cleaner, run snapshot strictly once per `run_id` with `creates:`).
- [ ] **Step 4: Author `roles/baseline_verify` and `roles/baseline_rollback`**
  - `baseline_verify` checks HTTP proxy `407` via `ansible.builtin.uri` (or `curl` with `--noproxy ''` expecting `status_code == 407`), `backup-rx` SHA256 + `sshd -T -C user=backup-rx`, and `ss -tulnp` port allowlist on `control_nodes`.
  - `baseline_rollback` requires explicit `rollback_run_id`, verifies `sha256sum -c manifest.sha256`, restores files, runs `sshd -t`, reloads `ssh` and `sysctl --system`.
- [ ] **Step 5: Run `yamllint` and `ansible-lint` offline checks**

Run: `yamllint -s . && ansible-lint roles/`
Expected: exit code `0` (if running on Windows without `ansible-lint`, run inside WSL/control node during Task 6 and record exact output).

- [ ] **Step 6: Commit Task 4**

```bash
git add templates/ roles/
git commit -m "feat: add baseline audit, harden, verify, and rollback Ansible roles"
```

---

### Task 5: Playbooks, GitHub Actions CI, and Bilingual Documentation

**Files:**
- Create: `playbooks/bootstrap_ops.yml`
- Create: `playbooks/audit.yml`
- Create: `playbooks/harden.yml`
- Create: `playbooks/verify.yml`
- Create: `playbooks/rollback.yml`
- Create: `playbooks/site.yml`
- Create: `.github/workflows/ci.yml`
- Create: `README.md`
- Create: `README.zh-CN.md`

- [ ] **Step 1: Write all 6 playbooks**
  - `harden.yml` sets `serial: 1` and invokes `baseline_harden` then `baseline_verify` so any regression stops rollout immediately.
  - `site.yml` imports `audit.yml` (before), `harden.yml`, `audit.yml` (after), and invokes `scripts/render_report.py` on localhost.
  - `bootstrap_ops.yml` creates `ansible` user, installs control-node `id_ed25519_ansible.pub`, configures validated `/etc/sudoers.d/90-ansible-ops`, keeps `root` key login intact.
- [ ] **Step 2: Write `.github/workflows/ci.yml`**
  - Runs on `ubuntu-latest` with Python 3.12: `pip install -r requirements.txt ansible-core ansible-lint yamllint`, then `pytest -v`, `python scripts/secret_scan.py .`, `yamllint -s .`, `ansible-lint`, `ansible-playbook -i inventory/inventory.example.yml --syntax-check playbooks/*.yml`.
- [ ] **Step 3: Write bilingual `README.md` and `README.zh-CN.md`**
  - Match `linux-backup-drill` structure: language switcher, Mermaid architecture diagram, 20-check matrix summary, quick start, honest limitations, and a `Pending live run` / `待实测` results table (replaced with verified real numbers in Task 7, never fabricated numbers).
- [ ] **Step 4: Run full offline verification suite**

Run: `pytest -v && python scripts/secret_scan.py .`
Expected: all unit tests pass and secret scan exits `0`.

- [ ] **Step 5: Commit Task 5 (and push Tasks 1–5 once GitHub repo exists)**

```bash
git add playbooks/ .github/ README.md README.zh-CN.md
git commit -m "feat: add playbooks, CI workflow, and bilingual documentation"
git push -u origin main
```

---

### Task 6: Control Node & Target Bootstrap + Real Before Audit

**Prerequisites:** User has bound `~/.ssh/id_ed25519.pub` on `ctrl-01` (real address mapped in external `inventory.yml`) and created `shenao0308/linux-baseline-ansible` on GitHub.

- [ ] **Step 1: Verify SSH key auth to `ctrl-01`, probe full OS/kernel/Python/VPC facts, and update external `inventory.yml`**
- [ ] **Step 2: Install `uv` + Python 3.12 venv (`~/.venvs/ansible`) on `ctrl-01` with `ansible-core`, `ansible-lint`, `yamllint`, `pytest`, `PyYAML`, `Jinja2` (leaving system Python 3.10 untouched)**
- [ ] **Step 3: Generate dedicated `~/.ssh/id_ed25519_ansible` ONLY on `ctrl-01`; distribute its public key to `proxy-01`, `proxy-02`, `proxy-03`; verify VPC intranet reachability from `ctrl-01` to same-region proxies; pin verified host keys into `ctrl-01` `~/.ssh/known_hosts` (`host_key_checking = True`)**
- [ ] **Step 4: Run `yamllint`, `ansible-lint`, and `--syntax-check` on `ctrl-01` against the repo checkout; run `bootstrap_ops.yml` (creating `ansible` user)**
- [ ] **Step 5: Execute real read-only `audit.yml` across all 4 nodes (`run_id=<ts>-before`) and capture real Before scores**

---

### Task 7: Live Balanced Hardening, Idempotency, Verification, Reports & Portfolio Sync

- [ ] **Step 1: Run `harden.yml --check --diff` across all 4 nodes and inspect diff before applying**
- [ ] **Step 2: Keep a backup SSH session open; execute `harden.yml` (`serial: 1`, `ctrl-01` first, then `proxy-01`, `proxy-02`, `proxy-03`)**
- [ ] **Step 3: Verify idempotency by running `harden.yml` a second time; assert `changed=0, failed=0` on all 4 nodes**
- [ ] **Step 4: Verify `verify.yml` business guardrails (`23128` HTTP `407` on `proxy-01..03`, `proxy-03` `backup-rx` SHA256 unchanged & `sshd -T -C user=backup-rx` allows pubkey, `ctrl-01` only `22/tcp`) and verify `rollback.yml --check` on `ctrl-01`**
- [ ] **Step 5: Run real `audit.yml` (`run_id=<ts>-after`), render sanitized `Before → After` MD/HTML/`baseline.prom` reports, update `README.md`/`README.zh-CN.md` with verified real numbers (zero real IPs), run `pytest` + `secret_scan.py`, commit and push to GitHub, verify GitHub Actions CI green**
- [ ] **Step 6: Sync Obsidian docs (`02-Linux安全基线核查与Ansible批量巡检加固.md`, `项目文档/README.md`, `投递前三大加分项目执行计划.md`) and update external `inventory.yml` + `sync_inventory.py` + `pytest`**
