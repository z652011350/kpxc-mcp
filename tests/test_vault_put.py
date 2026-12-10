"""Unit tests for kpxc_mcp.vault_put and scripts/vault-backup."""

import os
import stat
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from kpxc_mcp import vault_put

BACKUP_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "vault-backup"


def test_keeagent_settings_xml_and_escaping():
    xml_str = vault_put._keeagent_settings_xml("key&<name>")
    root = ET.fromstring(xml_str)
    assert root.tag == "EntrySettings"
    assert root.findtext("AllowUseOfSshKey") == "true"
    assert root.findtext("AddAtDatabaseOpen") == "true"
    assert root.findtext("RemoveAtDatabaseClose") == "true"
    loc = root.find("Location")
    assert loc is not None
    assert loc.findtext("SelectedType") == "attachment"
    assert loc.findtext("AttachmentName") == "key&<name>"
    assert loc.findtext("SaveAttachmentToTempFile") == "false"


def test_read_public_key_prefers_sibling_pub(tmp_path):
    key_file = tmp_path / "passphrase_key"
    subprocess.run(
        ["/usr/bin/ssh-keygen", "-t", "ed25519", "-N", "secret-pass", "-C", "test", "-f", str(key_file)],
        check=True,
        capture_output=True,
    )
    pub = vault_put._read_public_key(key_file)
    assert pub.startswith("ssh-ed25519 ")
    assert pub.endswith("\n")


def test_write_ssh_host_conf_variants(tmp_path, monkeypatch):
    ssh_dir = tmp_path / ".ssh"
    pub_dir = ssh_dir / "pub"
    pub_dir.mkdir(parents=True, mode=0o700)

    monkeypatch.setattr(vault_put, "SSH_DIR", ssh_dir)
    monkeypatch.setattr(vault_put, "SSH_PUB_DIR", pub_dir)
    monkeypatch.setattr(vault_put, "SSH_CONFIG", ssh_dir / "config")
    monkeypatch.setattr(vault_put, "SSH_CONFIG_D", ssh_dir / "config.d")

    p1 = pub_dir / "root_43.135.182.249.pub"
    p1.write_text("ssh-ed25519 AAAA\n", encoding="utf-8")
    vault_put._write_ssh_host_conf("curtain-tx", "43.135.182.249", "root", p1, 22)

    p2 = pub_dir / "deploy_43.135.182.249.pub"
    p2.write_text("ssh-ed25519 BBBB\n", encoding="utf-8")
    vault_put._write_ssh_host_conf("curtain-deploy", "43.135.182.249", "deploy", p2, 2222)

    p3 = pub_dir / "git_github.com.pub"
    p3.write_text("ssh-ed25519 CCCC\n", encoding="utf-8")
    vault_put._write_ssh_host_conf("github.com", "github.com", "git", p3, 443, hostname="ssh.github.com")

    p4 = pub_dir / "root_ttutor-school.pub"
    p4.write_text("ssh-ed25519 DDDD\n", encoding="utf-8")
    vault_put._write_ssh_host_conf(
        "ttutor-school",
        "ttutor-school",
        "root",
        p4,
        22,
        extra_hosts=["172.17.138.101", "172.17.138.102"],
        omit_hostname=True,
    )

    c1 = (ssh_dir / "config.d" / "curtain-tx.conf").read_text(encoding="utf-8")
    assert stat.S_IMODE((ssh_dir / "config.d" / "curtain-tx.conf").stat().st_mode) == 0o600
    assert "Host curtain-tx 43.135.182.249\n" in c1
    assert "HostName 43.135.182.249\n" in c1

    c2 = (ssh_dir / "config.d" / "curtain-deploy.conf").read_text(encoding="utf-8")
    assert "Host curtain-deploy\n" in c2
    assert "Port 2222\n" in c2

    c3 = (ssh_dir / "config.d" / "github.com.conf").read_text(encoding="utf-8")
    assert "Host github.com\n" in c3
    assert "HostName ssh.github.com\n" in c3
    assert "Port 443\n" in c3

    c4 = (ssh_dir / "config.d" / "ttutor-school.conf").read_text(encoding="utf-8")
    assert "Host ttutor-school 172.17.138.101 172.17.138.102\n" in c4
    assert "HostName " not in c4


def test_vault_backup_script_snapshots_dedups_and_rejects_corrupt(tmp_path):
    db = tmp_path / "dev.kdbx"
    backup_dir = tmp_path / "backups"
    state_dir = tmp_path / "state"
    db.write_bytes(b"\x03\xd9\xa2\x9a" + b"\x11" * 600)

    env = dict(
        os.environ,
        AGENT_VAULT_DB=str(db),
        AGENT_VAULT_BACKUP_DIR=str(backup_dir),
        AGENT_VAULT_STATE_DIR=str(state_dir),
        AGENT_VAULT_KEEP_COUNT="2",
    )

    r1 = subprocess.run([str(BACKUP_SCRIPT), "--no-remote"], env=env, capture_output=True, text=True)
    assert r1.returncode == 0, r1.stderr
    assert "[ok] local snapshot:" in r1.stdout
    snaps1 = sorted(backup_dir.glob("dev-*.kdbx"))
    assert len(snaps1) == 1
    assert stat.S_IMODE(snaps1[0].stat().st_mode) == 0o600

    # Same SHA should skip duplicate local snapshot
    r2 = subprocess.run([str(BACKUP_SCRIPT), "--no-remote"], env=env, capture_output=True, text=True)
    assert r2.returncode == 0, r2.stderr
    assert "already up to date" in r2.stdout
    assert len(list(backup_dir.glob("dev-*.kdbx"))) == 1

    # Corrupt non-KDBX magic should abort cleanly without touching good backups
    db.write_bytes(b"NOTK" + b"\x00" * 600)
    r3 = subprocess.run([str(BACKUP_SCRIPT), "--no-remote"], env=env, capture_output=True, text=True)
    assert r3.returncode != 0
    assert "invalid KDBX magic header" in r3.stderr
    assert len(list(backup_dir.glob("dev-*.kdbx"))) == 1
