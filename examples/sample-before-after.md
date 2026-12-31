# Linux Security Baseline Report

| Host | Group | OS | Before | After | Delta | PASS | FAIL | MANUAL | EXCEPTION |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `proxy-01` | `proxy_nodes` | Ubuntu 22.04 LTS | 12.7 | 100.0 | +87.3 | 13 | 0 | 6 | 1 |

## Check Details

### `proxy-01`

| ID | Domain | Severity | Mode | Before | After | Actual / Notes |
| :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| `BL-SSH-01` | SSH | CRITICAL | AUTO | FAIL | PASS | passwordauthentication no |
| `BL-SSH-02` | SSH | HIGH | AUTO | FAIL | PASS | permitrootlogin prohibit-password |
| `BL-SSH-03` | SSH | HIGH | AUTO | FAIL | PASS | permitemptypasswords no; x11forwarding no |
| `BL-SSH-04` | SSH | MEDIUM | AUTO | FAIL | PASS | maxauthtries=4; clientaliveinterval=300; clientalivecountmax=2; logingracetime=30 |
| `BL-SSH-05` | SSH | MEDIUM | AUTO | FAIL | PASS | kbdinteractiveauthentication no; allowagentforwarding no |
| `BL-ACC-01` | ACC | CRITICAL | MANUAL | MANUAL | MANUAL | Manual review to avoid locking system accounts automatically |
| `BL-ACC-02` | ACC | CRITICAL | MANUAL | MANUAL | MANUAL | Manual governance for privileged accounts |
| `BL-ACC-03` | ACC | HIGH | AUTO | FAIL | PASS | ops_user_exists=True; ops_sudoers_valid=True |
| `BL-DAC-01` | DAC | MEDIUM | AUTO | PASS | PASS | passwd_stat=644 root:root; group_stat=644 root:root |
| `BL-DAC-02` | DAC | HIGH | AUTO | PASS | PASS | shadow=640 root:shadow; gshadow=640 root:shadow |
| `BL-DAC-03` | DAC | HIGH | AUTO | FAIL | PASS | clean |
| `BL-DAC-04` | DAC | LOW | MANUAL | MANUAL | MANUAL | Baseline inventory tracked manually for drift review |
| `BL-NET-01` | NET | CRITICAL | AUTO | FAIL | PASS | active=True; in=deny; out=allow |
| `BL-NET-02` | NET | HIGH | MANUAL | MANUAL | MANUAL | Manual review of externally bound sockets |
| `BL-NET-03` | NET | MEDIUM | AUTO | FAIL | PASS | active=True; sshd_jail=True |
| `BL-NET-04` | NET | MEDIUM | EXCEPTION | EXCEPTION | EXCEPTION | Business risk acceptance (Tinyproxy BasicAuth without TLS); review by 2027-03-31 |
| `BL-SYS-01` | SYS | MEDIUM | AUTO | FAIL | PASS | all matched |
| `BL-SYS-02` | SYS | MEDIUM | AUTO | FAIL | PASS | all matched |
| `BL-OPS-01` | OPS | MEDIUM | MANUAL | MANUAL | MANUAL | Scheduled maintenance window only; never auto-reboot |
| `BL-OPS-02` | OPS | CRITICAL | MANUAL | MANUAL | MANUAL | Excluded from compliance score; enforced as hard gate in verify.yml |
