from scripts.baseline_lib import (
    parse_listening_ports,
    parse_passwd_uid0,
    parse_shadow_empty,
    parse_sshd_t,
    parse_stat_line,
    parse_sysctl_map,
    parse_ufw_status,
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


def test_parse_stat_line_extracts_mode_and_owner():
    assert parse_stat_line("640 root:shadow") == {"mode": "640", "owner": "root", "group": "shadow"}
    assert parse_stat_line("invalid") == {}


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
