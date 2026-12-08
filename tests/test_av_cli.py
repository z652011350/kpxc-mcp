"""Unit tests for kpxc_mcp.av_cli."""

import json
import subprocess
from pathlib import Path

import pytest

from kpxc_mcp import av_cli


class _DummyConn:
    def __init__(self, listed=None, found=None):
        self._listed = listed
        self._found = found if found is not None else []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def list_entries(self):
        return self._listed

    def find_entries(self, assoc, selector):
        return self._found


def test_av_find_json(monkeypatch, capsys):
    monkeypatch.setattr(
        av_cli,
        "find_entries",
        lambda q: {"status": "ok", "entries": [{"title": "GitHub", "url": "https://github.com", "uuid": "abc123"}], "truncated": False},
    )
    rc = av_cli.main(["find", "git", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "ok"
    assert out["entries"][0]["uuid"] == "abc123"
    assert "password" not in out["entries"][0]


def test_av_list_ok_and_unavailable(monkeypatch, capsys):
    monkeypatch.setattr(
        av_cli,
        "connect_associated",
        lambda: (_DummyConn(listed=[{"title": "Prod", "url": "https://prod.example", "uuid": "u1", "password": "SECRET"}]), {}),
    )
    rc = av_cli.main(["list", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["entries"] == [{"title": "Prod", "url": "https://prod.example", "uuid": "u1"}]

    monkeypatch.setattr(av_cli, "connect_associated", lambda: (_DummyConn(listed=None), {}))
    rc = av_cli.main(["list", "--json"])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "unavailable"


def test_av_ssh_list(tmp_path, monkeypatch, capsys):
    ssh_dir = tmp_path / ".ssh"
    pub_dir = ssh_dir / "pub"
    pub_dir.mkdir(parents=True)
    (pub_dir / "root_10.0.0.5.pub").write_text("ssh-ed25519 AAAA\n", encoding="utf-8")

    (ssh_dir / "config").write_text(
        "Host *\n"
        "  ServerAliveInterval 60\n\n"
        "Host prod-box\n"
        "  HostName 10.0.0.5\n"
        "  User root\n"
        "  Port 2222\n"
        "  IdentityFile ~/.ssh/id_ed25519\n\n"
        "Host dev-box\n"
        "  HostName 10.0.0.6\n"
        "  User ubuntu\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))

    rc = av_cli.main(["ssh-list", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    hosts = {h["alias"]: h for h in data["hosts"]}
    assert set(hosts.keys()) == {"prod-box", "dev-box"}
    assert hosts["prod-box"]["port"] == 2222
    assert hosts["prod-box"]["pub_exists"] is True
    assert hosts["dev-box"]["port"] == 22
    assert hosts["dev-box"]["pub_exists"] is False


def test_av_ssh_list_include_dual_alias_circular_and_custom_pub(tmp_path, monkeypatch, capsys):
    ssh_dir = tmp_path / ".ssh"
    conf_d = ssh_dir / "config.d"
    extra_d = ssh_dir / "extra.d"
    pub_dir = ssh_dir / "pub"
    conf_d.mkdir(parents=True)
    extra_d.mkdir(parents=True)
    pub_dir.mkdir(parents=True)

    (pub_dir / "root_43.135.182.249.pub").write_text("ssh-ed25519 AAAA\n", encoding="utf-8")
    custom_pub = tmp_path / "custom_key.pub"
    custom_pub.write_text("ssh-ed25519 BBBB\n", encoding="utf-8")

    (ssh_dir / "config").write_text(
        "Include ~/.ssh/config.d/*.conf\n"
        "Include extra.d/*.conf\n\n"
        "Host *\n"
        "  IdentityFile ~/.ssh/pub/%r_%h.pub\n",
        encoding="utf-8",
    )
    (conf_d / "02-second.conf").write_text(
        "Host second-box\n"
        "  HostName 10.0.0.2\n"
        "  User admin\n"
        "  IdentityFile ~/custom_key.pub\n",
        encoding="utf-8",
    )
    (conf_d / "01-curtain.conf").write_text(
        "Include ~/.ssh/config\n"
        "Host curtain-tx 43.135.182.249\n"
        "  HostName 43.135.182.249\n"
        "  User root\n",
        encoding="utf-8",
    )
    (extra_d / "01-extra.conf").write_text(
        "Host extra-box\n"
        "  HostName 10.0.0.9\n"
        "  User deploy\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    rc = av_cli.main(["ssh-list", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    aliases_in_order = [h["alias"] for h in data["hosts"]]
    assert aliases_in_order == ["curtain-tx", "second-box", "extra-box"]

    curtain = data["hosts"][0]
    assert curtain["alias"] == "curtain-tx"
    assert curtain["aliases"] == ["curtain-tx", "43.135.182.249"]
    assert curtain["pub_exists"] is True

    second = data["hosts"][1]
    assert second["pub_exists"] is True

    extra = data["hosts"][2]
    assert extra["pub_exists"] is False


@pytest.mark.parametrize(
    "spec,expected",
    [
        ("TOK=entry:my-uuid", ("TOK", {"entry": "my-uuid"})),
        ("TOK=url:https://api.github.com", ("TOK", {"url": "https://api.github.com"})),
        ("TOK=url:https://api.github.com,field:password", ("TOK", {"url": "https://api.github.com", "field": "password"})),
        ("TOK=entry:u1,field:totp", ("TOK", {"entry": "u1", "field": "totp"})),
        ("TOK=my-title", ("TOK", {"entry": "my-title"})),
        ("TOK=https://example.com/api", ("TOK", {"url": "https://example.com/api"})),
    ],
)
def test_parse_env_spec(spec, expected):
    assert av_cli._parse_env_spec(spec) == expected


def test_av_run_forwarding(monkeypatch, capsys):
    captured = {}

    def fake_run(argv, env, cwd=None, timeout=120):
        captured["argv"] = argv
        captured["env"] = env
        captured["cwd"] = cwd
        captured["timeout"] = timeout
        return {"status": "ran", "exit_code": 0, "stdout": "hello\n", "stderr": "", "truncated": False}

    monkeypatch.setattr(av_cli, "run_with_secrets", fake_run)
    rc = av_cli.main([
        "run",
        "--env", "GH_TOKEN=url:https://api.github.com,field:password",
        "--cwd", "/tmp",
        "--timeout", "30",
        "--", "gh", "api", "user",
    ])
    assert rc == 0
    assert captured["argv"] == ["gh", "api", "user"]
    assert captured["env"] == {"GH_TOKEN": {"url": "https://api.github.com", "field": "password"}}
    assert captured["cwd"] == "/tmp"
    assert captured["timeout"] == 30.0
    assert capsys.readouterr().out == "hello\n"


def test_av_run_exit_code_json_and_flags(monkeypatch, capsys):
    captured = {}

    def fake_run(argv, env, cwd=None, timeout=120):
        captured["argv"] = argv
        return {"status": "ran", "exit_code": 7, "stdout": "out\n", "stderr": "err\n", "truncated": False}

    monkeypatch.setattr(av_cli, "run_with_secrets", fake_run)
    rc = av_cli.main([
        "run",
        "--env", "TOK=url:https://api.example.com",
        "--json",
        "--", "curl", "-s", "-H", "Authorization: Bearer x",
    ])
    assert rc == 7
    assert captured["argv"] == ["curl", "-s", "-H", "Authorization: Bearer x"]
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "ran"
    assert out["exit_code"] == 7

    monkeypatch.setattr(av_cli, "run_with_secrets", lambda *a, **kw: {"status": "denied"})
    rc_denied = av_cli.main(["run", "--env", "TOK=entry:u1", "--json", "--", "echo", "hi"])
    assert rc_denied == 1
    assert json.loads(capsys.readouterr().out)["status"] == "denied"


def test_av_ssh_sudo_approved_and_redacted(monkeypatch, capsys):
    secret = "s3cr3t-sudo-pw"
    monkeypatch.setattr(
        av_cli,
        "connect_associated",
        lambda: (_DummyConn(found=[{"name": "prod-sudo", "uuid": "u-1", "password": secret}]), {}),
    )
    prompts = []
    monkeypatch.setattr(av_cli, "choose", lambda text, opts: prompts.append(text) or "allow")

    ssh_calls = []

    def fake_subprocess_run(cmd, **kwargs):
        ssh_calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=f"ok {secret}\n",
            stderr=f"warn {secret}\n",
        )

    monkeypatch.setattr(av_cli.subprocess, "run", fake_subprocess_run)

    rc = av_cli.main(["ssh-sudo", "prod-box", "--entry", "prod-sudo", "--", "systemctl", "restart", "nginx"])
    assert rc == 0
    assert len(prompts) == 1
    assert "prod-box" in prompts[0]
    assert "prod-sudo" in prompts[0]

    cmd, kwargs = ssh_calls[0]
    assert cmd[:5] == ["/usr/bin/ssh", "-o", "BatchMode=yes", "--", "prod-box"]
    assert 'sudo -S -p "" -- systemctl restart nginx' in cmd[5]
    assert secret not in " ".join(cmd)
    assert kwargs["input"] == f"{secret}\n"

    io = capsys.readouterr()
    assert secret not in io.out
    assert secret not in io.err
    assert "[redacted]" in io.out
    assert "[redacted]" in io.err


def test_av_ssh_sudo_denied_missing_ambiguous(monkeypatch, capsys):
    # Denied
    monkeypatch.setattr(
        av_cli,
        "connect_associated",
        lambda: (_DummyConn(found=[{"name": "prod-sudo", "uuid": "u-1", "password": "pw"}]), {}),
    )
    monkeypatch.setattr(av_cli, "choose", lambda text, opts: None)
    assert av_cli.main(["ssh-sudo", "prod-box", "--entry", "prod-sudo", "--", "id"]) == 1

    # Missing
    monkeypatch.setattr(av_cli, "connect_associated", lambda: (_DummyConn(found=[]), {}))
    assert av_cli.main(["ssh-sudo", "prod-box", "--entry", "missing", "--", "id"]) == 1

    # Ambiguous
    monkeypatch.setattr(
        av_cli,
        "connect_associated",
        lambda: (_DummyConn(found=[{"name": "a", "password": "1"}, {"name": "a", "password": "2"}]), {}),
    )
    assert av_cli.main(["ssh-sudo", "prod-box", "--entry", "a", "--", "id"]) == 1

    # Leading '-' host_alias rejected
    assert av_cli.main(["ssh-sudo", "--entry", "a", "--", "-oProxyCommand=evil", "--", "id"]) == 1


def test_av_ssh_sudo_json_and_timeout(monkeypatch, capsys):
    monkeypatch.setattr(
        av_cli,
        "connect_associated",
        lambda: (_DummyConn(found=[{"name": "prod-sudo", "uuid": "u-1", "password": "pw"}]), {}),
    )
    monkeypatch.setattr(av_cli, "choose", lambda text, opts: "allow")
    monkeypatch.setattr(
        av_cli.subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 2, stdout="ok\n", stderr=""),
    )
    rc = av_cli.main(["ssh-sudo", "prod-box", "--entry", "prod-sudo", "--json", "--", "id"])
    assert rc == 2
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "ran"
    assert out["exit_code"] == 2
    assert out["truncated"] is False

    def raise_timeout(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 5)

    monkeypatch.setattr(av_cli.subprocess, "run", raise_timeout)
    assert av_cli.main(["ssh-sudo", "prod-box", "--entry", "prod-sudo", "--", "sleep", "10"]) == 1
    assert "timeout" in capsys.readouterr().err

    assert av_cli.main(["ssh-sudo", "prod-box", "--entry", "prod-sudo", "--json", "--", "sleep", "10"]) == 1
    assert json.loads(capsys.readouterr().out) == {"status": "timeout"}


def test_av_put_delegation(monkeypatch, tmp_path):
    fake_vp = tmp_path / "vault-put"
    fake_vp.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    monkeypatch.setattr(av_cli, "VAULT_PUT_PATH", fake_vp)

    calls = []
    monkeypatch.setattr(
        av_cli.subprocess,
        "run",
        lambda cmd: calls.append(cmd) or subprocess.CompletedProcess(cmd, 0),
    )
    rc = av_cli.main(["put", "secret", "--title", "demo"])
    assert rc == 0
    assert calls == [[str(fake_vp), "secret", "--title", "demo"]]
