# Linux 安全基线自动核查与 Ansible 批量巡检加固 — 设计规格

- **日期**：2026-12-31
- **仓库名**：`linux-baseline-ansible`（公开脱敏仓库，风格对齐同系列 `linux-backup-drill`）
- **状态**：待审阅（Spec Review Gate）
- **加固等级**：平衡生产型（Balanced Production Hardening / 方案二）

---

## 1. 目标与边界

### 1.1 项目目标
构建一套无侵入、可幂等重跑、可回滚、可出报告的 **Linux 安全基线自动核查与 Ansible 批量加固工具链**，用于在多台生产/准生产 Linux 主机上完成：

1. **基线核查（只读 Audit）**：采集 6 大域共 20 项安全基线项的**实际生效状态**（例如 `sshd -T` 而非仅 grep 配置文件），输出结构化 JSON 与加权合规率评分。
2. **分层加固（Balanced Harden）**：按 `AUTO` / `MANUAL` / `EXCEPTION` 三级治理策略执行可回滚加固；变更前自动快照、校验语法、支持单机串行滚动（`serial: 1`）与一键回滚。
3. **业务回归断言（Verify）**：加固后强断言关键业务不受损（代理端口 `23128/tcp` 返回 `407`、受限备份接收账号 `backup-rx` 的 SSH 配置与 `authorized_keys` 哈希不变、控制端仅暴露 `22/tcp`）。
4. **报告与监控对接**：自动生成 `Before → After` Markdown 对比报告、零外部依赖单文件 HTML 报告，并预留 Prometheus `textfile collector` 指标文件 `baseline.prom`（供后续监控告警项目直接采集）。

### 1.2 范围与脱敏规则
- **覆盖节点（v1 共 4 台）**：公开仓库一律使用 RFC 5737 示例地址与逻辑名，真实资产清单存放在仓库外的本地单一事实源（通过 `-i /path/to/inventory.yml` 注入，严禁入库）。

| 逻辑节点 | 分组 | 示例地址 (RFC 5737) | 操作系统 | 关键业务角色 | 开放端口基线 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ctrl-01` | `control_nodes` | `192.0.2.10` | Ubuntu 22.04 LTS | Ansible 控制端（`ansible_connection: local` 自检加固） | `22/tcp` |
| `proxy-01` | `proxy_nodes` | `198.51.100.11` | Ubuntu 22.04 LTS | HTTP 代理节点（Tinyproxy） | `22/tcp`, `23128/tcp` |
| `proxy-02` | `proxy_nodes` | `198.51.100.12` | Ubuntu 22.04 LTS | HTTP 代理节点（Tinyproxy） | `22/tcp`, `23128/tcp` |
| `proxy-03` | `proxy_nodes` | `203.0.113.21` | Debian 13 (trixie) | HTTP 代理 + 冷备接收端（`backup-rx` / `rrsync`） | `22/tcp`, `23128/tcp` |

- **机密与隐私红线**：
  - 严禁向仓库提交真实公网 IP、密码、私钥、公钥指纹、Token、UUID、个人邮箱或主机真实域名。
  - Git 提交邮箱使用 GitHub `noreply` 地址。
  - 控制端 `ctrl-01` 上单独生成专用密钥 `~/.ssh/id_ed25519_ansible`，**绝不将本地开发机主私钥复制到云端**。
  - `ansible.cfg` 强制启用 `host_key_checking = True`（通过预先核验并固定主机公钥指纹，禁用 `StrictHostKeyChecking=no`）。

### 1.3 非目标与诚实限制（Honest Limitations）
- 本项目聚焦中小企业高频、高性价比的 20 项核心基线，不宣称替代完整 CIS Benchmark L1/L2（200+ 项）或 HIDS/FIM/SIEM。
- v1 仅覆盖上述 4 台国内节点；其余海外/国内节点纳入后续扩展清单。
- Tinyproxy `23128/tcp` 现网采用 BasicAuth 无 TLS，作为显式业务例外 `BL-NET-04`（`EXCEPTION`）记录并在报告中单独公示，不在本项目内强改代理协议。
- 内核升级后的重启与 `unattended-upgrades` 自动重启策略标记为 `MANUAL`（`BL-OPS-01`），避免无人值守中断业务。

---

## 2. 总体架构

```mermaid
flowchart LR
    DEV["本地开发机<br/>(代码/单测/CI)"] -->|"git push (脱敏)"| GH["GitHub 公开仓库<br/>linux-baseline-ansible"]
    DEV -->|"只读同步代码与外部 inventory"| CTRL["控制端 ctrl-01<br/>(Ubuntu 22.04 + uv Python 3.12)"]

    subgraph ANSIBLE["Ansible 控制面 (ansible_host_key_checking=True)"]
        PLAY["Playbooks<br/>audit / harden / verify / rollback"]
        ROLES["Roles<br/>baseline_audit · harden · verify · rollback"]
        REPORT["报告引擎<br/>scripts/render_report.py"]
    end

    CTRL --> PLAY
    PLAY --> ROLES
    ROLES -->|"local connection"| CTRL
    ROLES -->|"专用密钥 id_ed25519_ansible<br/>serial: 1"| P1["proxy-01<br/>Ubuntu 22.04"]
    ROLES -->|"专用密钥 id_ed25519_ansible<br/>serial: 1"| P2["proxy-02<br/>Ubuntu 22.04"]
    ROLES -->|"专用密钥 id_ed25519_ansible<br/>保护 backup-rx"| P3["proxy-03<br/>Debian 13"]

    ROLES -->|"JSON 原始采集"| ART["artifacts/runs/<run_id>/"]
    ART --> REPORT
    REPORT --> MD["report.md<br/>(Before → After)"]
    REPORT --> HTML["report.html<br/>(单文件离线可开)"]
    REPORT --> PROM["baseline.prom<br/>(Prometheus 预留)"]
```

### 2.1 控制端运行时方案
- `ctrl-01` 操作系统为 **Ubuntu 22.04 LTS**（系统默认 Python 3.10，不改动系统 Python 以免影响 `apt` 与系统组件）。
- 使用 `uv` 在控制端安装独立 **Python 3.12** 虚拟环境（`~/.venvs/ansible`），安装 `ansible-core`（支持控制端 Python 3.12 的活跃发行线）、`ansible-lint`、`yamllint`、`pytest`。
- 被控端继续使用各节点自带 `/usr/bin/python3`（Ubuntu 22.04 为 Python 3.10，Debian 13 为 Python 3.13，均受当前 `ansible-core` 托管端支持）。

### 2.2 仓库目录结构

```text
linux-baseline-ansible/
├── .github/workflows/ci.yml        # pytest + yamllint + ansible-lint + syntax-check + 脱敏扫描
├── .gitattributes                  # LF 行尾强制规则
├── .gitignore                      # 排除真实 inventory、密钥、运行产物、缓存
├── LICENSE                         # MIT
├── README.md                       # 英文主文档（与 README.zh-CN.md 互链）
├── README.zh-CN.md                 # 中文主文档（架构图、Before→After 实测、局限性）
├── ansible.cfg                     # host_key_checking=True, pipelining=True, roles_path=roles
├── requirements.txt                # 控制端 Python 依赖（无重量级三方依赖）
├── docs/
│   └── specs/
│       └── 2026-12-31-linux-baseline-ansible-design.md
├── inventory/
│   ├── inventory.example.yml       # RFC 5737 示例清单
│   └── group_vars/
│       ├── all.yml                 # 公共阈值、权重、基线开关、备份目录
│       ├── control_nodes.yml       # 仅放行 22/tcp
│       └── proxy_nodes.yml         # 放行 22/tcp + 23128/tcp、业务断言参数
├── playbooks/
│   ├── bootstrap_ops.yml           # 创建独立 ansible 运维账号（保留 root 密钥应急）
│   ├── audit.yml                   # 只读核查，拉取 JSON 到控制端 artifacts/
│   ├── harden.yml                  # 备份 → 加固 → 校验（支持 serial: 1）
│   ├── verify.yml                  # 业务回归断言（407 / backup-rx / 端口暴露面）
│   ├── rollback.yml                # 按 run_id 还原配置并校验后重载
│   └── site.yml                    # 全流程编排（audit → harden → verify）
├── roles/
│   ├── baseline_audit/
│   │   └── tasks/main.yml          # 采集 20 项原始证据并交由本地解析或远端 fact 汇总
│   ├── baseline_harden/
│   │   ├── defaults/main.yml
│   │   ├── handlers/main.yml       # sshd -t 校验后 reload ssh
│   │   └── tasks/                  # ssh.yml / accounts.yml / dac.yml / network.yml / sysctl.yml / main.yml
│   ├── baseline_verify/
│   │   └── tasks/main.yml          # 业务回归强断言
│   └── baseline_rollback/
│       └── tasks/main.yml          # 按 manifest.sha256 恢复快照
├── scripts/
│   ├── baseline_lib.py             # 纯函数核心库：解析器、20 项判定规则、加权评分
│   ├── render_report.py            # CLI：JSON → Markdown / 单文件 HTML / baseline.prom
│   └── secret_scan.py              # CI 脱敏扫描：拦截私钥/密码/非 RFC 5737 IPv4
├── templates/
│   ├── sshd_baseline.conf.j2       # /etc/ssh/sshd_config.d/10-baseline.conf
│   ├── sysctl_baseline.conf.j2     # /etc/sysctl.d/99-linux-baseline.conf
│   ├── fail2ban_sshd.local.j2      # /etc/fail2ban/jail.d/sshd-baseline.local
│   └── report.html.j2              # 零外部 CDN 单文件 HTML（内联 CSS + SVG 条形图）
├── tests/
│   ├── fixtures/                   # 脱敏样本输出（含 Debian 13 与 Ubuntu 22.04）
│   ├── test_parsers.py
│   ├── test_scoring.py
│   ├── test_render_report.py
│   └── test_secret_scan.py
└── examples/                       # 脱敏示例报告（不含真实 IP / 主机名）
```

---

## 3. 20 项安全基线核查矩阵与评分算法

### 3.1 权重与状态定义
- **严重度权重**：`CRITICAL = 10`、`HIGH = 5`、`MEDIUM = 3`、`LOW = 1`。
- **判定状态**：
  - `PASS`：满足预期基线。
  - `FAIL`：不满足基线且存在明确安全缺口（`AUTO` 或 `MANUAL` 均可落入此状态）。
  - `WARN`：部分达标或建议优化（计入分母，不计入分子）。
  - `MANUAL`：需人工评估或计划窗口处理，**不计入分母**，单独汇总。
  - `EXCEPTION`：业务显式接受的风险豁免（须填写 `reason` 与 `review_date`），**不计入分母**，单独汇总。

### 3.2 合规率公式
$$Score = \operatorname{round}\left(100 \times \frac{\sum_{i \in \text{PASS}} W_i}{\sum_{i \in \text{PASS} \cup \text{FAIL} \cup \text{WARN}} W_i},\ 1\right)$$

若分母为 `0`（例如全部条目均为 `MANUAL`/`EXCEPTION`），返回 `0.0` 并标注 `applicable_weight: 0`。

### 3.3 20 项基线清单

| ID | 域 | 检查项 | 严重度 (权重) | 治理类型 | 核查证据来源（只读） | 加固动作 / 保护约束 |
| :--- | :--- | :--- | :---: | :---: | :--- | :--- |
| `BL-SSH-01` | SSH | 禁用密码登录（`passwordauthentication no`） | `CRITICAL` (10) | `AUTO` | `sshd -T` | 写入 `10-baseline.conf`；前提：已验证目标账号 `authorized_keys` 可用 |
| `BL-SSH-02` | SSH | 限制 root 登录（`permitrootlogin prohibit-password`） | `HIGH` (5) | `AUTO` | `sshd -T` | 平衡生产型：禁密码但保留 root 密钥应急；不直接设 `no` |
| `BL-SSH-03` | SSH | 禁用空密码与 X11 转发（`permitemptypasswords no`, `x11forwarding no`） | `HIGH` (5) | `AUTO` | `sshd -T` | 写入 `10-baseline.conf` |
| `BL-SSH-04` | SSH | 会话超时与尝试限制（`maxauthtries 4`, `clientaliveinterval 300`, `clientalivecountmax 2`, `logingracetime 30`） | `MEDIUM` (3) | `AUTO` | `sshd -T` | 写入 `10-baseline.conf` |
| `BL-SSH-05` | SSH | 禁用 `kbdinteractiveauthentication` 与 `allowagentforwarding` | `MEDIUM` (3) | `AUTO` | `sshd -T` | 写入 `10-baseline.conf`；确保不影响 `backup-rx` 公钥通道 |
| `BL-ACC-01` | 账号 | 无空密码账号（`/etc/shadow` 第二字段非空） | `CRITICAL` (10) | `MANUAL` | 远端只读脚本统计异常账号数（不回显哈希） | 仅告警不自动锁账号，避免误锁系统或运维账号 |
| `BL-ACC-02` | 账号 | 除 `root` 外无 UID=0 账号 | `CRITICAL` (10) | `MANUAL` | `/etc/passwd` | 仅告警并列示账号名 |
| `BL-ACC-03` | 账号 | 存在独立 `ansible` 运维账号与 `sudoers.d` 最小配置 | `HIGH` (5) | `AUTO` | `id ansible` + `visudo -cf` | 由 `bootstrap_ops.yml` 创建，绑定 `id_ed25519_ansible.pub` |
| `BL-DAC-01` | 权限 | `/etc/passwd`、`group` 为 `0644` 且属主 `root:root` | `MEDIUM` (3) | `AUTO` | `stat -c '%a %U:%G'` | 修正至 `0644 root:root` |
| `BL-DAC-02` | 权限 | `/etc/shadow`、`gshadow` 权限不宽于 `0640`（属主 `root:shadow` 或 `root:root`） | `HIGH` (5) | `AUTO` | `stat -c '%a %U:%G'` | Debian/Ubuntu 规范修正至 `0640 root:shadow` |
| `BL-DAC-03` | 权限 | SSH 目录与私钥/授权文件权限（`~/.ssh` ≤ `0700`, `authorized_keys` ≤ `0600`） | `HIGH` (5) | `AUTO` | `stat` 检查 `root`、`ansible` 及存在时的 `backup-rx` | 仅收紧过宽权限，不改写文件内容 |
| `BL-DAC-04` | 权限 | SUID/SGID 文件基线巡检与 `/tmp` sticky bit（`1777`） | `LOW` (1) | `MANUAL` | `stat /tmp` + `find` SUID 清单 | `/tmp` 若缺 sticky bit 则记录告警，SUID 清单用于前后对比 |
| `BL-NET-01` | 网络 | 防火墙 UFW 已启用且默认策略 `deny incoming / allow outgoing` | `CRITICAL` (10) | `AUTO` | `ufw status verbose` | 先放行 `22/tcp`（及 `proxy_nodes` 的 `23128/tcp`），再 `ufw --force enable` |
| `BL-NET-02` | 网络 | 仅允许清单声明的监听端口对外暴露（零多余 `0.0.0.0`/`[::]` 端口） | `HIGH` (5) | `MANUAL` | `ss -tulnp` 对比 `group_vars` 白名单 | 输出未登记监听端口，人工确认归属 |
| `BL-NET-03` | 网络 | `fail2ban` sshd 防护已启用并运行 | `MEDIUM` (3) | `AUTO` | `systemctl is-active fail2ban` + `fail2ban-client status sshd` | 安装 `fail2ban` 与 `python3-systemd`（兼容无 `rsyslog` 的 Debian 13），部署 `jail.d/sshd-baseline.local`（`backend = systemd`, `maxretry = 5`, `bantime = 1h`） |
| `BL-NET-04` | 网络 | 代理服务传输加密（Tinyproxy `23128/tcp` 启用 TLS） | `MEDIUM` (3) | `EXCEPTION` | 按分组判定：`proxy_nodes` 与 `control_nodes` 均记为 `EXCEPTION`（不计入分母） | `proxy_nodes`：BasicAuth 无 TLS，复审日期 `2027-03-31`；`control_nodes`：无代理服务（不适用） |
| `BL-SYS-01` | 内核 | 网络安全参数（`rp_filter=2`, `tcp_syncookies=1`, `accept_redirects=0`, `send_redirects=0`, `accept_source_route=0`） | `MEDIUM` (3) | `AUTO` | `sysctl -n` 逐项读取 | 写入 `/etc/sysctl.d/99-linux-baseline.conf` 并 `sysctl --system`；`rp_filter=2` 防云上非对称路由断流 |
| `BL-SYS-02` | 内核 | 内核与进程加固参数（`kptr_restrict=1`, `dmesg_restrict=1`, `randomize_va_space=2`, `fs.suid_dumpable=0`） | `MEDIUM` (3) | `AUTO` | `sysctl -n` 逐项读取 | 同上持久化文件 |
| `BL-OPS-01` | 运维 | 无高危待处理重启标记（`/var/run/reboot-required`）与安全更新滞后数 | `MEDIUM` (3) | `MANUAL` | 检查 `reboot-required` 与 `apt-get -s upgrade` | 仅报告不自动重启/不自动大版本升级 |
| `BL-OPS-02` | 运维 | 关键业务护栏（`proxy_nodes` 的 `23128` 返回 `407`；`backup-rx` 若存在则 `sshd -T -C user=backup-rx` 仍允许公钥） | `CRITICAL` (10) | `MANUAL` | HTTP 代理探测（无凭据必得 `407`）+ `sshd -T -C` | 在核查评分中作 `MANUAL` 单列（不计入合规率分母）；在 `baseline_verify` 中作为强断言门禁，失败即中止后续主机滚动 |

---

## 4. 关键工程防护与回滚机制

### 4.1 OpenSSH 配置优先级与防锁死
- Debian / Ubuntu 的 OpenSSH 对 `Include /etc/ssh/sshd_config.d/*.conf` 遵循 **First-Match Wins**（先匹配生效）。
- 因此加固文件命名必须为 **`/etc/ssh/sshd_config.d/10-baseline.conf`**，确保优先于云镜像自带的 `50-cloud-init.conf`，而不是容易失效的 `99-baseline.conf`。
- 写入前先在 Ansible `copy`/`template` 的 `validate` 参数中执行 `sshd -t -f %s`；若主配置 `/etc/ssh/sshd_config` 缺少 `Include /etc/ssh/sshd_config.d/*.conf` 行，先报明确错误或受控补齐后再校验。
- 执行加固时保留一条独立已连接的备份 SSH 会话，且 `harden.yml` 使用 `serial: 1`（先 `ctrl-01` 自检加固，再逐台执行 `proxy-01` → `proxy-02` → `proxy-03`）。

### 4.2 `backup-rx` 冷备接收端保护（`proxy-03`）
- 加固前自动探测 `id backup-rx`；若存在：
  - 记录 `/home/backup-rx/.ssh/authorized_keys` 的 SHA256 与权限。
  - **绝不**在 `10-baseline.conf` 中盲目配置 `AllowUsers` 或修改 `ForceCommand` / `AuthorizedKeysFile`。
  - 加固后强断言：文件 SHA256 不变，且 `sshd -T -C user=backup-rx` 返回 `pubkeyauthentication yes`。

### 4.3 变更前快照与回滚契约
- `baseline_harden` 在修改任何文件前，于目标机创建 `/var/backups/linux-baseline/<run_id>/`（目录权限 `0700`）：
  - 原样备份所有即将改写的目标文件（以及记录原先不存在的文件清单 `created_files.json`）。
  - 保存 `ufw_before.txt`、`sysctl_before.txt`、`backup_rx.sha256` 与 `manifest.sha256`。
- `playbooks/rollback.yml -e rollback_run_id=<run_id>` 按 manifest 执行：
  1. 校验备份文件 SHA256 完整性。
  2. 还原已备份文件并删除本次新建的 drop-in 文件。
  3. 执行 `sshd -t`；通过后重载 `ssh`，再执行 `sysctl --system`。
  4. 若 UFW 由本次运行初次启用且 `ufw_before.txt` 显示原为 `inactive`，则执行 `ufw disable`（否则人工复核规则差异）。

---

## 5. 数据契约与报告输出

### 5.1 单机核查 JSON 结构（`artifacts/runs/<run_id>/<host>.json`）
```json
{
  "schema_version": "1.0",
  "run_id": "20261231T220000Z-before",
  "phase": "before",
  "timestamp": "2026-12-31T22:00:00Z",
  "host": "proxy-01",
  "group": "proxy_nodes",
  "os": "Ubuntu 22.04 LTS",
  "summary": {
    "score": 41.2,
    "passed_weight": 35,
    "applicable_weight": 85,
    "counts": {
      "PASS": 6,
      "FAIL": 9,
      "WARN": 1,
      "MANUAL": 3,
      "EXCEPTION": 1
    }
  },
  "checks": [
    {
      "id": "BL-SSH-01",
      "domain": "SSH",
      "title": "Disable SSH password authentication",
      "severity": "CRITICAL",
      "weight": 10,
      "mode": "AUTO",
      "status": "FAIL",
      "expected": "passwordauthentication no",
      "actual": "passwordauthentication yes",
      "evidence": "sshd -T",
      "reason": ""
    }
  ]
}
```

### 5.2 报告与监控产出（`scripts/render_report.py`）
- **Markdown 对比报告（`report.md`）**：汇总表（主机 / Before 分 / After 分 / 增量 / PASS / FAIL / MANUAL / EXCEPTION）+ 逐项差异明细 + 豁免清单。
- **HTML 单文件报告（`report.html`）**：零外部 CDN/字体/JS 依赖，内联响应式 CSS 与纯 SVG 前后对比柱状图；Jinja2 开启 `autoescape=True` 防止 XSS。
- **Prometheus 指标文件（`baseline.prom`）**：
  - `linux_baseline_score{host="...",group="...",phase="..."}`
  - `linux_baseline_check_status{host="...",check_id="...",severity="...",mode="..."}`（`1=PASS, 0=FAIL, 0.5=WARN, -1=MANUAL/EXCEPTION`）
  - `linux_baseline_checks_total{host="...",status="..."}`
  - `linux_baseline_last_run_timestamp_seconds{host="..."}`

---

## 6. 测试、CI 与验证标准

### 6.1 离线自动化测试（`pytest`，无需真实服务器）
1. **解析器单测（`test_parsers.py`）**：覆盖 `sshd -T`（含重复键、大小写、空白）、`/etc/shadow` 空密码判断、UID=0 检查、`stat` DAC 权限、`ufw status verbose`、`sysctl -n` 缺失键/多行输出、`ss -tulnp` 监听端口提取。
2. **评分与规则引擎单测（`test_scoring.py`）**：20 项完整规则判定、`MANUAL`/`EXCEPTION` 不计分母、全豁免零分母保护、权重精确度、`proxy_nodes` vs `control_nodes` 差异化规则（如 `BL-NET-04` 仅适用于 `proxy_nodes`）。
3. **报告渲染单测（`test_render_report.py`）**：单期与 `Before → After` 对比 Markdown、HTML 自包含且转义恶意 `<script>` 字符串、`baseline.prom` 文本格式合规（无非法 label 值）。
4. **脱敏扫描单测（`test_secret_scan.py`）**：拦截私钥头、疑似明文密码、非 RFC 5737 公网 IPv4（允许 `127.0.0.1`、`0.0.0.0`、`10.0.0.0/8`、`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24` 及常见文档/版本号豁免）。

### 6.2 静态校验与 GitHub Actions CI（`.github/workflows/ci.yml`）
每次 `push` / `pull_request` 执行：
- `pytest -v`
- `python scripts/secret_scan.py .`
- `yamllint -s .`
- `ansible-lint`
- `ansible-playbook -i inventory/inventory.example.yml --syntax-check playbooks/*.yml`

### 6.3 现网验收门禁（真实 4 台节点）
1. **Before Audit**：4 台节点完成只读基线核查并落盘真实 `Before` 分数。
2. **Dry-run**：`harden.yml --check --diff` 人工核对无意外删除/误封端口。
3. **滚动加固**：先 `ctrl-01`，再 `proxy-01` → `proxy-02` → `proxy-03`（`serial: 1`）。
4. **幂等性**：立即重跑第二次 `harden.yml`，断言 4 台主机均为 `changed=0, failed=0`。
5. **业务回归**：`proxy-01..03` 的 `23128/tcp` 无凭据访问返回 `407`；`proxy-03` `backup-rx` `authorized_keys` SHA256 与加固前完全一致且 `sshd -T -C user=backup-rx` 仍启用公钥；`ctrl-01` 仅监听 `22/tcp`。
6. **After Audit & 对比报告**：输出脱敏后的真实 `Before → After` MD/HTML 报告并同步至 Obsidian 项目文档。
7. **回滚演练**：在 `ctrl-01`（或任一单节点）验证 `rollback.yml --check` 及恢复能力，确认回滚路径可执行。

---

## 7. 已知前置条件（执行期）
- 用户在 GitHub 新建空公开仓库 `shenao0308/linux-baseline-ansible`（或执行 `gh auth login` 授权）。
- `ctrl-01`（重装后的 Ubuntu 22.04）需先完成本机 `~/.ssh/id_ed25519.pub` 绑定，并立即轮换旧 root 密码；后续在 `ctrl-01` 本地生成专用密钥 `~/.ssh/id_ed25519_ansible` 并分发公钥至 `proxy-01..03`。
- 验证 `ctrl-01` 与同区域节点（如 `proxy-01`、`proxy-02`）的 VPC 内网连通性，以及跨区域至 `proxy-03` 的公网 SSH 连通性。
