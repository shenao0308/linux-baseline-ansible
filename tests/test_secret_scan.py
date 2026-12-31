from pathlib import Path

from scripts.secret_scan import scan_repo, scan_text


def test_allows_rfc5737_and_loopback_ips():
    text = (
        "ctrl 192.0.2.10 p1 198.51.100.11 p2 198.51.100.12 "
        "p3 203.0.113.21 lo 127.0.0.1 any 0.0.0.0 priv 10.0.0.5"
    )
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
    ok = "\n".join([
        "passwordauthentication no",
        'password_var: "{{ ops_password }}"',
        "password: <REDACTED>",
    ]) + "\n"
    assert scan_text(ok, "group_vars/all.yml") == []


def test_scan_repo_skips_git_and_artifacts(tmp_path: Path):
    pub_ip = ".".join(["8", "8", "4", "4"])
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "x").write_text(pub_ip, encoding="utf-8")
    (tmp_path / "artifacts").mkdir()
    (tmp_path / "artifacts" / "run.json").write_text(pub_ip, encoding="utf-8")
    (tmp_path / "ok.yml").write_text("ansible_host: 192.0.2.10\n", encoding="utf-8")
    assert scan_repo(tmp_path) == []


def test_flags_prefixed_passwords_quoted_spaces_hashes_and_pgp_keys():
    pw = "password"
    lines = [
        f"ansible_{pw}: MySecret123",
        f'db_{pw}: "my secret pass"',
        f'{pw}: "#Secret123"',
        f'{pw}: "$6$rounds=5000$saltsalt$hashhash"',
        f'{pw}: "<RealSecretValue>"',
        "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----",
        "ip=" + ".".join(["008", "008", "008", "008"]),
    ]
    findings = scan_text("\n".join(lines), "bypasses.yml")
    assert len(findings) >= 7, findings


def test_allows_env_var_password_reference():
    pw = "password"
    ok = f'db_{pw}: "$DB_PASSWORD"\nssh_pass: "${{SSH_PASS}}"\n'
    assert scan_text(ok, "vars.yml") == []
