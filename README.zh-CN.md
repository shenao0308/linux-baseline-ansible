# linux-baseline-ansible

[English](README.md) | [简体中文](README.zh-CN.md)

面向中小规模生产主机的 **Linux 安全基线自动核查与 Ansible 批量巡检加固**工具链（**平衡生产型 / 方案二**），主打**生效状态采集、幂等重跑、业务护栏断言与清单校验回滚**。

仓库内全部地址均为 RFC 5737 示例地址（`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`）；真实资产清单与密钥严格保存在仓库外部。

## 核心能力

- **生效状态核查（6 大域 20 项基线）**：直接解析 `sshd -T`（而非仅 grep 配置文件）、`/etc/shadow`（仅统计空密码账号，不回显哈希）、`ufw status verbose`、`sysctl -n`、DAC 权限、`ss -tulnp` 外部监听端口、`fail2ban` systemd 防护与业务护栏。
- **加权评分与三级治理**：权重 `CRITICAL=10`、`HIGH=5`、`MEDIUM=3`、`LOW=1`；`MANUAL` 与 `EXCEPTION` 不计入分母、单独公示，全豁免场景防除零。
- **平衡生产型加固（防锁死 / 不误伤业务）**：
  - OpenSSH drop-in 写入 `/etc/ssh/sshd_config.d/10-baseline.conf`（遵循 First-Match Wins 抢占 `50-cloud-init.conf`），通过 `sshd -t -f %s` 校验后重载，保留 `root` 密钥应急登录（`prohibit-password`）。
  - 绝不盲目写 `AllowUsers`，避免误伤 `backup-rx`（`rrsync`）受限备份接收通道。
  - 同时安装 `fail2ban` 与 `python3-systemd` 并使用 `backend = systemd`，兼容无 `rsyslog` 的 Debian 13 与 Ubuntu 22.04。
  - `rp_filter = 2`（宽松模式），避免破坏云环境非对称路由。
- **备份、串行滚动与回滚**：修改前快照至 `/var/backups/linux-baseline/<run_id>/`（权限 `0700`）并生成 `manifest.sha256`；默认 `serial: 1` 滚动执行；支持校验 manifest 后一键回滚。
- **报告与监控对接**：生成 `Before → After` Markdown、零外部 CDN 单文件 HTML（内联 CSS + SVG 柱状图，开启 Jinja2 XSS 转义）与 Prometheus `textfile collector` 指标文件 `baseline.prom`。

## 架构图

```mermaid
flowchart LR
    DEV["本地开发机<br/>(代码 / 单测 / CI)"] -->|"git push (脱敏)"| GH["GitHub 公开仓库<br/>linux-baseline-ansible"]
    DEV -->|"同步代码 + 外部清单"| CTRL["控制端 ctrl-01<br/>(Ubuntu 22.04 + uv Python 3.12)"]

    subgraph ANSIBLE["Ansible 控制面 (host_key_checking=True)"]
        PLAY["Playbooks<br/>audit / harden / verify / rollback"]
        ROLES["Roles<br/>audit · harden · verify · rollback"]
        REPORT["scripts/render_report.py"]
    end

    CTRL --> PLAY
    PLAY --> ROLES
    ROLES -->|"local connection"| CTRL
    ROLES -->|"专用密钥 (serial: 1)"| P1["proxy-01 (Ubuntu 22.04)"]
    ROLES -->|"专用密钥 (serial: 1)"| P2["proxy-02 (Ubuntu 22.04)"]
    ROLES -->|"专用密钥 + backup-rx 护栏"| P3["proxy-03 (Debian 13)"]

    ROLES -->|"原始 JSON 证据"| ART["artifacts/runs/<run_id>/"]
    ART --> REPORT
    REPORT --> MD["report.md"]
    REPORT --> HTML["report.html"]
    REPORT --> PROM["baseline.prom"]
```

## 快速开始

```bash
# 离线单测与脱敏扫描
pip install -r requirements.txt
pytest -v
python scripts/secret_scan.py .

# 使用外部真实清单执行（严禁提交进本仓库）
ansible-playbook -i /path/to/inventory.yml playbooks/audit.yml -e baseline_audit_phase=before -e baseline_run_id=20261231-before
ansible-playbook -i /path/to/inventory.yml playbooks/harden.yml --check --diff
ansible-playbook -i /path/to/inventory.yml playbooks/harden.yml -e baseline_run_id=20261231-harden
ansible-playbook -i /path/to/inventory.yml playbooks/audit.yml -e baseline_audit_phase=after -e baseline_run_id=20261231-after

# 生成 Before -> After 报告与 Prometheus 指标文件
python scripts/render_report.py \
  --before artifacts/runs/20261231-before \
  --after artifacts/runs/20261231-after \
  --out-md artifacts/report.md \
  --out-html artifacts/report.html \
  --out-prom artifacts/baseline.prom

# 按 manifest 校验并回滚
ansible-playbook -i /path/to/inventory.yml playbooks/rollback.yml -e rollback_run_id=20261231-harden
```

## 实测对比（`Before → After`）

于 `2026-12-31` 在 4 台真实国内云主机上完成实测（以下均使用脱敏逻辑名，真实 IP、清单与封禁 IP 列表严格留在仓库外部）：

| 逻辑节点 | 分组 | 操作系统 | 加固前 | 加固后 | 增量 | 二次运行幂等 | 业务护栏 | `fail2ban` 初期封禁 |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :--- | :---: |
| `ctrl-01` | `control_nodes` | Ubuntu 22.04.1 LTS | `20.6` (`13/63`) | **`100.0`** (`63/63`) | **`+79.4`** | `changed=0` (`ok=25`) | 仅 `22/tcp`，`ssh_allowed=['publickey']` | `0` 个（拦截 3 次失败探测） |
| `proxy-01` | `proxy_nodes` | Ubuntu 22.04.1 LTS | `20.6` (`13/63`) | **`100.0`** (`63/63`) | **`+79.4`** | `changed=0` (`ok=25`) | 外网 `23128` 返回 `407`，`ssh_allowed=['publickey']` | `4` 个 |
| `proxy-02` | `proxy_nodes` | Ubuntu 22.04.1 LTS | `20.6` (`13/63`) | **`100.0`** (`63/63`) | **`+79.4`** | `changed=0` (`ok=25`) | 外网 `23128` 返回 `407`，`ssh_allowed=['publickey']` | `6` 个 |
| `proxy-03` | `proxy_nodes` | Debian 13 (trixie) | `20.6` (`13/63`) | **`100.0`** (`63/63`) | **`+79.4`** | `changed=0` (`ok=28`) | 外网 `23128` 返回 `407` + `backup-rx` SHA256 与公钥完好 | `1` 个 |

补充实测验证：
- 控制端运行时：`uv` 托管独立 **Python 3.12.16**（`ansible-core 2.21.7`、`yamllint 1.38.0`、`ansible-lint 26.11.1`、`pytest 9.2.0`），不改动系统自带 Python `3.10.4`。
- `yamllint -s .`：`0` error / `0` warning；`ansible-lint`：`Passed: 0 failure(s), 0 warning(s)`（`production` profile）。
- `rollback.yml --check`（`ctrl-01`）：`ok=2 changed=0 failed=0`（`manifest.sha256` 校验通过）。
- 4 台节点独立 `ansible` 运维账号密钥登录与 `sudo -n` 均验证通过。
- 实机排障沉淀：
  1. Ubuntu 22.04（OpenSSH 8.9）与 Debian 13（OpenSSH 10）的 `sshd -T` 均将 `PermitRootLogin prohibit-password` 规范化输出为 `without-password`，已补回归测试并兼容 `BL-SSH-02`。
  2. 双引号 YAML + Jinja2 `search('...\\b...')` 会将 `\b` 二次转义成退格符 `\x08`，导致 UFW 3 项二次运行报 `changed`；将 UFW 状态判定全部移入 Python 原始正则后实现严格 `changed=0`。
  3. 净空新机在 `--check` 模式下 `apt` 仅模拟装包导致 `fail2ban.service` 不存在，已加 `check_mode` 保护条件。
  4. `ansible_python_interpreter` 设为 `auto_silent` 时不可直接传入 `argv:`，已改为 `python3`。

脱敏示例输出见 [examples/sample-before-after.md](examples/sample-before-after.md)。

## 诚实局限性

- 聚焦 20 项高频高性价比核心基线，不替代完整 CIS Benchmark L1/L2（200+ 项）、HIDS/FIM 或 SIEM。
- `BL-NET-04`（Tinyproxy BasicAuth 无 TLS）作为显式风险接受例外 `EXCEPTION` 单列（复审日期 `2027-03-31`）。
- `BL-OPS-01`（待重启内核与更新滞后数）保持 `MANUAL`，避免无人值守中断业务。
- v1 仅覆盖 4 台国内节点，其余海外/国内节点纳入后续扩展清单。

## 许可证

[MIT](LICENSE)
