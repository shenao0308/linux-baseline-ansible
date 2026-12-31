# linux-baseline-ansible

[English](README.md) | [简体中文](README.zh-CN.md)

Idempotent, rollback-capable **Linux security baseline audit and Ansible batch hardening** toolchain designed for small-to-medium production fleets (**Balanced Production Hardening / Tier 2**).

All addresses in this repository use RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Real inventories and keys stay strictly outside the repository.

## Key Capabilities

- **Effective-state auditing (20 checks, 6 domains)**: evaluates live `sshd -T`, `/etc/shadow` (counts empty password fields only, zero hash echoing), `ufw status verbose`, `sysctl -n`, DAC permissions, listening sockets, `fail2ban` systemd jail, and business guardrails.
- **Weighted risk governance**: `CRITICAL=10`, `HIGH=5`, `MEDIUM=3`, `LOW=1`; `MANUAL` and `EXCEPTION` items are excluded from the compliance score denominator and reported separately.
- **Balanced production hardening**:
  - OpenSSH drop-in `/etc/ssh/sshd_config.d/10-baseline.conf` (First-Match Wins ahead of `50-cloud-init.conf`), validated with `sshd -t -f %s`, preserving `root` key-only login (`prohibit-password`) for emergency recovery.
  - Refuses to set `AllowUsers` blindly, protecting restricted SSH accounts such as `backup-rx` (`rrsync`).
  - Installs `fail2ban` + `python3-systemd` with `backend = systemd` for Debian 13 (no `rsyslog`) and Ubuntu 22.04 parity.
  - Sets `rp_filter = 2` (loose mode) to avoid breaking asymmetric cloud routing.
- **Backup, serial rollout & rollback**: snapshots target configs and `manifest.sha256` under `/var/backups/linux-baseline/<run_id>/` (`0700`), rolls out with `serial: 1`, and supports manifest-verified rollback.
- **Reports & observability**: outputs Markdown (`Before → After`), zero-CDN single-file HTML (inline CSS + SVG bar chart, Jinja2 autoescaped), and `baseline.prom` for Prometheus `textfile collector`.

## Architecture

```mermaid
flowchart LR
    DEV["Workstation<br/>(Code / Tests / CI)"] -->|"git push (sanitized)"| GH["GitHub Repo<br/>linux-baseline-ansible"]
    DEV -->|"sync + external inventory"| CTRL["Control Node ctrl-01<br/>(Ubuntu 22.04 + uv Python 3.12)"]

    subgraph ANSIBLE["Ansible Control Plane (host_key_checking=True)"]
        PLAY["Playbooks<br/>audit / harden / verify / rollback"]
        ROLES["Roles<br/>audit · harden · verify · rollback"]
        REPORT["scripts/render_report.py"]
    end

    CTRL --> PLAY
    PLAY --> ROLES
    ROLES -->|"local connection"| CTRL
    ROLES -->|"dedicated key (serial: 1)"| P1["proxy-01 (Ubuntu 22.04)"]
    ROLES -->|"dedicated key (serial: 1)"| P2["proxy-02 (Ubuntu 22.04)"]
    ROLES -->|"dedicated key + backup-rx guard"| P3["proxy-03 (Debian 13)"]

    ROLES -->|"JSON evidence"| ART["artifacts/runs/<run_id>/"]
    ART --> REPORT
    REPORT --> MD["report.md"]
    REPORT --> HTML["report.html"]
    REPORT --> PROM["baseline.prom"]
```

## Quick Start

```bash
# Offline tests & sanitization scan
pip install -r requirements.txt
pytest -v
python scripts/secret_scan.py .

# Run against an external real inventory (never commit it)
ansible-playbook -i /path/to/inventory.yml playbooks/audit.yml -e baseline_audit_phase=before -e baseline_run_id=20261231-before
ansible-playbook -i /path/to/inventory.yml playbooks/harden.yml --check --diff
ansible-playbook -i /path/to/inventory.yml playbooks/harden.yml -e baseline_run_id=20261231-harden
ansible-playbook -i /path/to/inventory.yml playbooks/audit.yml -e baseline_audit_phase=after -e baseline_run_id=20261231-after

# Render Before -> After reports + Prometheus textfile
python scripts/render_report.py \
  --before artifacts/runs/20261231-before \
  --after artifacts/runs/20261231-after \
  --out-md artifacts/report.md \
  --out-html artifacts/report.html \
  --out-prom artifacts/baseline.prom

# Roll back from a verified snapshot
ansible-playbook -i /path/to/inventory.yml playbooks/rollback.yml -e rollback_run_id=20261231-harden
```

## Live Results (`Before → After`)

Verified on `2026-12-31` across 4 real domestic cloud nodes (genericized aliases below; real IPs and inventories stay strictly outside this repository):

| Host | Group | OS | Before | After | Delta | Idempotency (2nd Run) | Business Guardrail | `fail2ban` Active Bans (Initial) |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :--- | :---: |
| `ctrl-01` | `control_nodes` | Ubuntu 22.04.1 LTS | `20.6` (`13/63`) | **`100.0`** (`63/63`) | **`+79.4`** | `changed=0` (`ok=25`) | `22/tcp` only, `ssh_allowed=['publickey']` | `0` banned (3 failed probes) |
| `proxy-01` | `proxy_nodes` | Ubuntu 22.04.1 LTS | `20.6` (`13/63`) | **`100.0`** (`63/63`) | **`+79.4`** | `changed=0` (`ok=25`) | External `23128` -> `407`, `ssh_allowed=['publickey']` | `4` banned |
| `proxy-02` | `proxy_nodes` | Ubuntu 22.04.1 LTS | `20.6` (`13/63`) | **`100.0`** (`63/63`) | **`+79.4`** | `changed=0` (`ok=25`) | External `23128` -> `407`, `ssh_allowed=['publickey']` | `6` banned |
| `proxy-03` | `proxy_nodes` | Debian 13 (trixie) | `20.6` (`13/63`) | **`100.0`** (`63/63`) | **`+79.4`** | `changed=0` (`ok=28`) | External `23128` -> `407` + `backup-rx` SHA256 & pubkey OK | `1` banned |

Additional verified checks:
- Control-node runtime: `uv`-managed **Python 3.12.16** (`ansible-core 2.21.7`, `yamllint 1.38.0`, `ansible-lint 26.11.1`, `pytest 9.2.0`), leaving system Python `3.10.4` untouched.
- `yamllint -s .`: `0` errors / `0` warnings; `ansible-lint`: `Passed: 0 failure(s), 0 warning(s)` (`production` profile).
- `rollback.yml --check` on `ctrl-01`: `ok=2 changed=0 failed=0` (`manifest.sha256` verified).
- Dedicated `ansible` ops user key login + `sudo -n` verified on all 4 nodes.
- Real-world lessons captured during rollout:
  1. `sshd -T` canonicalizes `PermitRootLogin prohibit-password` to `without-password` on both OpenSSH 8.9 (Ubuntu 22.04) and OpenSSH 10 (Debian 13) — fixed `BL-SSH-02` with regression test.
  2. Double-quoted YAML + Jinja2 `search('...\\b...')` turned `\b` into ASCII backspace `\x08`, breaking UFW idempotency (`changed=3`) — moved all UFW state checks into Python raw regexes (`changed=0`).
  3. Fresh-image `--check` mode reported missing `fail2ban` service unit before `apt` installed it — guarded service start under `check_mode` when package installation is simulated.
  4. `ansible_python_interpreter` (`auto_silent`) cannot be passed directly in `argv:` — switched inline collector/helper invocations to `python3`.

See sanitized fixture output in [examples/sample-before-after.md](examples/sample-before-after.md).

## Honest Limitations

- Covers 20 high-signal operational checks, not the full 200+ CIS Benchmark L1/L2, HIDS/FIM, or SIEM.
- `BL-NET-04` (Tinyproxy BasicAuth without TLS) is recorded as an explicit risk-acceptance `EXCEPTION` (`review_date: 2027-03-31`).
- `BL-OPS-01` (kernel reboot-required / upgrade lag) is `MANUAL` to prevent unscheduled downtime.
- Scope v1 covers 4 domestic Linux nodes; remaining hosts are tracked as backlog.

## License

[MIT](LICENSE)
