"""Local helper for storing passwords/tokens and <user>_<ip> SSH keys into KeePassXC without exposing secrets."""

import argparse
import getpass
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from xml.sax.saxutils import escape as xml_escape

from kpxc_mcp.keepassxc import KeePassXCError, connect_associated

DEFAULT_DB = Path.home() / ".local/share/agent-vault/dev.kdbx"
KEEPASSXC_CLI = str(Path.home() / ".local/bin/keepassxc-cli")
SSH_DIR = Path.home() / ".ssh"
SSH_PUB_DIR = SSH_DIR / "pub"
SSH_CONFIG = SSH_DIR / "config"
SSH_CONFIG_D = SSH_DIR / "config.d"


def _find_group(groups, target, prefix=""):
    """Locate a KeePassXC group by name or slash-separated path."""
    for group in groups:
        name = group.get("name", "")
        path = f"{prefix}/{name}" if prefix else name
        if path == target or ("/" not in target and name == target):
            return group
        children = group.get("children", [])
        if children:
            # Check both with and without root prefix so 'Tests' and 'Root/Tests' both work.
            hit = _find_group(children, target, path if prefix else "")
            if hit is not None:
                return hit
            if not prefix:
                hit = _find_group(children, target, name)
                if hit is not None:
                    return hit
    return None


def _ensure_group(conn, group_name):
    """Return (name, uuid) for `group_name`, creating it in KeePassXC if absent."""
    reply = conn.request("get-database-groups")
    roots = reply.get("groups", {}).get("groups", [])
    existing = _find_group(roots, group_name)
    if existing and existing.get("uuid"):
        return existing["name"], existing["uuid"]
    created = conn.request("create-new-group", groupName=group_name)
    return created["name"], created["uuid"]


def _read_secret_input(args):
    """Obtain secret value without echoing or printing it."""
    if args.generate:
        return secrets.token_urlsafe(32)
    if args.clip:
        proc = subprocess.run(["/usr/bin/pbpaste"], capture_output=True, text=True, check=True)
        subprocess.run(["/usr/bin/pbcopy"], input="", text=True, check=True)
        value = proc.stdout.rstrip("\r\n")
        if not value:
            raise SystemExit("vault-put: clipboard is empty")
        return value
    if args.stdin:
        value = sys.stdin.read().rstrip("\r\n")
        if not value:
            raise SystemExit("vault-put: stdin is empty")
        return value
    if not sys.stdin.isatty():
        raise SystemExit("vault-put: interactive TTY required unless --generate, --clip, or --stdin is set")
    value = getpass.getpass("Secret value (hidden): ")
    if not value:
        raise SystemExit("vault-put: secret cannot be empty")
    confirm = getpass.getpass("Confirm secret (hidden): ")
    if value != confirm:
        raise SystemExit("vault-put: secrets do not match")
    return value


def cmd_secret(args):
    """Store or update a password/token entry in the live unlocked KeePassXC database."""
    url = args.url.strip()
    if not url:
        raise SystemExit("vault-put: --url must be non-empty (required by KeePassXC)")
    secret = _read_secret_input(args)
    conn, assoc = connect_associated()
    try:
        params = {
            "id": assoc["id"],
            "url": url,
            "submitUrl": url,
            "login": args.user,
            "password": secret,
        }
        group_label = "(default)"
        if args.group:
            group_name, group_uuid = _ensure_group(conn, args.group.strip("/"))
            params["group"] = group_name
            params["groupUuid"] = group_uuid
            group_label = group_name
        conn.request("set-login", **params)
    finally:
        conn.close()
        del secret
    print(f"Stored entry in KeePassXC: url={url} user={args.user or '-'} group={group_label}")
    return 0


def _run_kpxc_cli(db_path, master_pw, cli_args, ignore_exists=False):
    """Invoke keepassxc-cli passing the database password strictly via stdin."""
    cmd = [KEEPASSXC_CLI, *cli_args[:1], "-q", *cli_args[1:]]
    proc = subprocess.run(cmd, input=f"{master_pw}\n", capture_output=True, text=True)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip()
        if ignore_exists and any(tok in err.lower() for tok in ("already exists", "已经存在", "已存在")):
            return
        if err:
            raise SystemExit(f"vault-put: keepassxc-cli {cli_args[0]} failed: {err}")
        raise SystemExit(
            f"vault-put: keepassxc-cli {cli_args[0]} failed (exit {proc.returncode}; wrong master password or invalid path)"
        )


def _run_kpxc_cli_output(db_path, master_pw, cli_args, ignore_missing=False):
    """Invoke keepassxc-cli and return stdout (or None if group/entry missing when ignore_missing)."""
    cmd = [KEEPASSXC_CLI, *cli_args[:1], "-q", *cli_args[1:]]
    proc = subprocess.run(cmd, input=f"{master_pw}\n", capture_output=True, text=True)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip()
        if ignore_missing and any(tok in err.lower() for tok in ("could not find group", "找不到群组", "group not found")):
            return None
        if err:
            raise SystemExit(f"vault-put: keepassxc-cli {cli_args[0]} failed: {err}")
        raise SystemExit(
            f"vault-put: keepassxc-cli {cli_args[0]} failed (exit {proc.returncode}; wrong master password or invalid path)"
        )
    return proc.stdout


def _keeagent_settings_xml(attachment_name):
    """Build KeePassXC's KeeAgent.settings XML attachment for an attached SSH private key."""
    escaped = xml_escape(attachment_name)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<EntrySettings xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
        'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">\n'
        "  <AllowUseOfSshKey>true</AllowUseOfSshKey>\n"
        "  <AddAtDatabaseOpen>true</AddAtDatabaseOpen>\n"
        "  <RemoveAtDatabaseClose>true</RemoveAtDatabaseClose>\n"
        "  <UseConfirmConstraintWhenAdding>false</UseConfirmConstraintWhenAdding>\n"
        "  <UseLifetimeConstraintWhenAdding>false</UseLifetimeConstraintWhenAdding>\n"
        "  <LifetimeConstraintDuration>600</LifetimeConstraintDuration>\n"
        "  <Location>\n"
        "    <SelectedType>attachment</SelectedType>\n"
        f"    <AttachmentName>{escaped}</AttachmentName>\n"
        "    <SaveAttachmentToTempFile>false</SaveAttachmentToTempFile>\n"
        "    <FileName/>\n"
        "  </Location>\n"
        "</EntrySettings>\n"
    )


def _attach_keeagent_settings(db_path, master_pw, entry_path, attachment_name):
    """Import KeeAgent.settings into a KeePassXC entry to enable SSH Agent auto-loading."""
    with tempfile.TemporaryDirectory(prefix="vault-put-agent-") as tmp:
        os.chmod(tmp, 0o700)
        settings_file = Path(tmp) / "KeeAgent.settings"
        settings_file.write_text(_keeagent_settings_xml(attachment_name), encoding="utf-8")
        _run_kpxc_cli(
            db_path,
            master_pw,
            ["attachment-import", "-f", str(db_path), entry_path, "KeeAgent.settings", str(settings_file)],
        )


def _has_interactive_tty():
    """Return True if stdin is a TTY or /dev/tty is openable for getpass prompts."""
    if sys.stdin.isatty():
        return True
    try:
        fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
        os.close(fd)
        return True
    except OSError:
        return False


def _read_public_key(src_key):
    """Return public key text for src_key, preferring sibling .pub to avoid passphrase prompts."""
    sibling_pub = Path(f"{src_key}.pub")
    if sibling_pub.is_file():
        text = sibling_pub.read_text(encoding="utf-8")
        if not text.strip():
            raise SystemExit(f"vault-put: sibling public key is empty: {sibling_pub}")
        return text if text.endswith("\n") else text + "\n"
    proc = subprocess.run(
        ["/usr/bin/ssh-keygen", "-y", "-f", str(src_key)],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout


def _write_secure_file(path, content, mode=0o600):
    """Atomically write a text file with explicit permissions."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(content)
    os.chmod(path, mode)


def _ensure_main_ssh_config():
    """Ensure ~/.ssh, ~/.ssh/config.d, and ~/.ssh/config with Include + %r_%h.pub defaults exist."""
    SSH_DIR.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(SSH_DIR, 0o700)
    SSH_CONFIG_D.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(SSH_CONFIG_D, 0o700)

    if not SSH_CONFIG.exists():
        content = (
            "# Include MUST stay in global context (before any Host block) so per-host files apply independently.\n"
            "Include ~/.ssh/config.d/*.conf\n\n"
            "# Global defaults for single-server-per-key (<user>_<ip>) workflow with KeePassXC SSH Agent.\n"
            "Host *\n"
            "  IdentityFile ~/.ssh/pub/%r_%h.pub\n"
            "  IdentitiesOnly yes\n"
            "  ServerAliveInterval 25\n"
            "  ServerAliveCountMax 8\n"
        )
        _write_secure_file(SSH_CONFIG, content, 0o600)
        return

    existing = SSH_CONFIG.read_text(encoding="utf-8")
    has_include = False
    for raw_line in existing.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if len(parts) >= 2 and parts[0].lower() == "include" and any("config.d/*.conf" in p for p in parts[1:]):
            has_include = True
            break

    if not has_include:
        backup = SSH_DIR / f"config.bak.{time.strftime('%Y%m%d-%H%M%S')}"
        shutil.copy2(SSH_CONFIG, backup)
        os.chmod(backup, 0o600)
        updated = "Include ~/.ssh/config.d/*.conf\n\n" + existing.lstrip("\n")
        _write_secure_file(SSH_CONFIG, updated, 0o600)


def _existing_host_patterns():
    """Return a dict mapping each non-wildcard Host token to the config file defining it."""
    patterns = {}
    files = []
    if SSH_CONFIG.is_file():
        files.append(SSH_CONFIG)
    if SSH_CONFIG_D.is_dir():
        files.extend(sorted(SSH_CONFIG_D.glob("*.conf")))

    for path in files:
        for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = stripped.split()
            if len(parts) >= 2 and parts[0].lower() == "host":
                for tok in parts[1:]:
                    if "*" in tok or "?" in tok or tok.startswith("!"):
                        continue
                    patterns.setdefault(tok, path)
    return patterns


def _write_ssh_host_conf(
    alias,
    host,
    user,
    pub_path,
    port,
    hostname=None,
    extra_hosts=None,
    omit_hostname=False,
):
    """Write ~/.ssh/config.d/<alias>.conf with Host <alias> <IP> dual matching."""
    alias = alias.strip()
    if not alias or any(ch.isspace() or ch in "/\\" for ch in alias) or ".." in alias:
        raise SystemExit(f"vault-put: invalid SSH alias {alias!r}")

    _ensure_main_ssh_config()
    claimed = _existing_host_patterns()
    if alias in claimed:
        print(f"SSH config already defines Host {alias} in {claimed[alias]}; left unchanged.")
        return

    host_tokens = [alias]
    if extra_hosts:
        for raw_eh in extra_hosts:
            eh = raw_eh.strip()
            if not eh or eh in host_tokens:
                continue
            if eh in claimed:
                print(
                    f"Note: host pattern {eh} is already claimed in {claimed[eh]}; "
                    f"omitted from {alias}.conf."
                )
                continue
            host_tokens.append(eh)
    elif hostname is None and host != alias:
        if host not in claimed:
            host_tokens.append(host)
        else:
            print(
                f"Note: bare Host {host} is already claimed in {claimed[host]}; "
                f"writing Host {alias} only (`ssh {user}@{host}` still auto-matches ~/.ssh/pub/%r_%h.pub)."
            )

    effective_hostname = "" if omit_hostname else (host if hostname is None else hostname)
    host_line = " ".join(host_tokens)
    effective_port = port or 22
    comment_target = effective_hostname or host
    conf_path = SSH_CONFIG_D / f"{alias}.conf"
    lines = [
        f"# {user}@{comment_target} — managed by vault-put (private key in KeePassXC SSH Agent)",
        f"Host {host_line}",
    ]
    if effective_hostname:
        lines.append(f"  HostName {effective_hostname}")
    lines.extend([
        f"  User {user}",
        f"  Port {effective_port}",
        f"  IdentityFile ~/.ssh/pub/{pub_path.name}",
        "  IdentitiesOnly yes",
        "  ServerAliveInterval 25",
        "  ServerAliveCountMax 8",
    ])
    content = "\n".join(lines) + "\n"
    _write_secure_file(conf_path, content, 0o600)
    print(f"Wrote {conf_path} with Host {host_line} -> {user}@{comment_target}")


def _validate_ssh_name(name):
    """Validate <user>_<host> key naming and return (name, user, host)."""
    name = name.strip()
    if "_" not in name or any(ch.isspace() or ch in "/\\" for ch in name):
        raise SystemExit("vault-put: SSH key name must follow <user>_<ip> with no spaces or slashes")
    user, host = name.rsplit("_", 1)
    if not user or not host:
        raise SystemExit("vault-put: SSH key name must follow <user>_<ip>")
    return name, user, host


def _import_one_ssh(
    db_path,
    master_pw,
    name,
    *,
    alias="",
    port=22,
    from_key="",
    group="SSH",
    no_ssh_config=False,
    hostname=None,
    extra_hosts=None,
    omit_hostname=False,
    notes="",
):
    """Import or generate one SSH key into KeePassXC + ~/.ssh/pub/ + ~/.ssh/config.d/."""
    name, user, host = _validate_ssh_name(name)
    SSH_DIR.mkdir(parents=True, mode=0o700, exist_ok=True)
    SSH_PUB_DIR.mkdir(parents=True, mode=0o700, exist_ok=True)
    pub_dest = SSH_PUB_DIR / f"{name}.pub"
    group_clean = group.strip("/") or "SSH"
    entry_path = f"{group_clean}/{name}"

    with tempfile.TemporaryDirectory(prefix="vault-put-ssh-") as tmp:
        os.chmod(tmp, 0o700)
        if from_key:
            src_key = Path(from_key).expanduser()
            if not src_key.is_file():
                raise SystemExit(f"vault-put: key file not found: {src_key}")
            key_path = src_key
            pub_text = _read_public_key(src_key)
        else:
            key_path = Path(tmp) / name
            subprocess.run(
                ["/usr/bin/ssh-keygen", "-t", "ed25519", "-N", "", "-C", name, "-f", str(key_path)],
                capture_output=True, text=True, check=True,
            )
            pub_text = (Path(tmp) / f"{name}.pub").read_text(encoding="utf-8")

        url_host = hostname or host
        entry_notes = notes or "Single-server SSH key managed by KeePassXC SSH Agent"
        _run_kpxc_cli(db_path, master_pw, ["mkdir", str(db_path), group_clean], ignore_exists=True)
        _run_kpxc_cli(
            db_path,
            master_pw,
            [
                "add",
                "--url", f"ssh://{user}@{url_host}",
                "-u", user,
                "--notes", entry_notes,
                str(db_path),
                entry_path,
            ],
            ignore_exists=True,
        )
        _run_kpxc_cli(
            db_path,
            master_pw,
            ["attachment-import", "-f", str(db_path), entry_path, name, str(key_path)],
        )
        _attach_keeagent_settings(db_path, master_pw, entry_path, name)

    pub_dest.write_text(pub_text, encoding="utf-8")
    os.chmod(pub_dest, 0o644)

    effective_alias = alias or name
    if not no_ssh_config:
        _write_ssh_host_conf(
            effective_alias,
            host,
            user,
            pub_dest,
            port,
            hostname=hostname,
            extra_hosts=extra_hosts,
            omit_hostname=omit_hostname,
        )

    print(f"Stored SSH private key attachment in {db_path} ({entry_path}) and wrote public key {pub_dest}")
    return entry_path, name


def cmd_ssh(args):
    """Store a single-server <user>_<ip> SSH key into KeePassXC and write only .pub to ~/.ssh/pub/."""
    name, _, _ = _validate_ssh_name(args.name)
    db_path = Path(args.db).expanduser()
    if not db_path.exists():
        raise SystemExit(f"vault-put: database not found: {db_path}")
    if not _has_interactive_tty():
        raise SystemExit("vault-put: interactive TTY required for database master password prompt")
    master_pw = getpass.getpass(f"KeePassXC master password for {db_path.name}: ")
    if not master_pw:
        raise SystemExit("vault-put: master password cannot be empty")

    try:
        entry_path, key_name = _import_one_ssh(
            db_path,
            master_pw,
            name,
            alias=args.alias,
            port=args.port,
            from_key=args.from_key,
            group=args.group,
            no_ssh_config=args.no_ssh_config,
            hostname=args.hostname,
            extra_hosts=args.extra_host or None,
            omit_hostname=args.omit_hostname,
        )
    finally:
        master_pw = ""

    print("Next in KeePassXC: KeeAgent.settings is already pre-configured.")
    print(f"  Lock & unlock (or reload) {db_path.name} once so {entry_path} loads into ssh-agent automatically.")
    return 0


def cmd_ssh_batch(args):
    """Batch-import existing SSH keys from a JSON manifest with a single master password prompt."""
    db_path = Path(args.db).expanduser()
    if not db_path.exists():
        raise SystemExit(f"vault-put: database not found: {db_path}")

    if args.manifest == "-":
        raw = sys.stdin.read()
    else:
        raw = Path(args.manifest).expanduser().read_text(encoding="utf-8")

    try:
        items = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"vault-put: invalid JSON manifest: {exc}") from exc

    if not isinstance(items, list) or not all(
        isinstance(it, dict) and isinstance(it.get("name"), str) and it["name"].strip()
        and isinstance(it.get("from_key"), str) and it["from_key"].strip()
        for it in items
    ):
        raise SystemExit("vault-put: manifest must be a JSON list of objects with non-empty 'name' and 'from_key'")

    if not items:
        print("Manifest is empty; nothing to import.")
        return 0

    if not _has_interactive_tty():
        raise SystemExit("vault-put: interactive TTY required for database master password prompt")
    master_pw = getpass.getpass(f"KeePassXC master password for {db_path.name}: ")
    if not master_pw:
        raise SystemExit("vault-put: master password cannot be empty")

    imported = 0
    skipped = 0
    try:
        for item in items:
            src_key = Path(item["from_key"]).expanduser()
            if not src_key.is_file():
                print(f"Warning: key file not found, skipping {item['name']}: {src_key}", file=sys.stderr)
                skipped += 1
                continue
            _import_one_ssh(
                db_path,
                master_pw,
                item["name"],
                alias=item.get("alias", ""),
                port=int(item.get("port", 22) or 22),
                from_key=str(src_key),
                group=item.get("group", "SSH"),
                no_ssh_config=bool(item.get("no_ssh_config", False)),
                hostname=item.get("hostname"),
                extra_hosts=item.get("extra_hosts"),
                omit_hostname=bool(item.get("omit_hostname", False)),
                notes=item.get("notes", ""),
            )
            imported += 1
    finally:
        master_pw = ""

    print(f"\nImported {imported} SSH key(s) into {db_path} (skipped {skipped}).")
    print("Next in KeePassXC:")
    print("  1. KeeAgent.settings is pre-configured for each imported entry — lock & unlock (or reload) dev.kdbx once to load them into ssh-agent.")
    print("  2. If a private key has a passphrase (e.g. ttutor_school_ed25519), save that passphrase in the entry's Password field.")
    return 0


def cmd_ssh_enable_agent(args):
    """Attach KeeAgent.settings to existing SSH/Git entries so KeePassXC loads them on unlock."""
    db_path = Path(args.db).expanduser()
    if not db_path.exists():
        raise SystemExit(f"vault-put: database not found: {db_path}")
    if not _has_interactive_tty():
        raise SystemExit("vault-put: interactive TTY required for database master password prompt")
    master_pw = getpass.getpass(f"KeePassXC master password for {db_path.name}: ")
    if not master_pw:
        raise SystemExit("vault-put: master password cannot be empty")

    groups = [g.strip("/") for g in (args.group or ["SSH", "Git"]) if g.strip("/")]
    enabled = 0
    try:
        for group in groups:
            out = _run_kpxc_cli_output(db_path, master_pw, ["ls", "-f", str(db_path), group], ignore_missing=True)
            if out is None:
                continue
            prefix = f"{group}/"
            for raw_line in out.splitlines():
                line = raw_line.strip()
                if not line or line.endswith("/"):
                    continue
                rel = line[len(prefix):] if line.startswith(prefix) else line
                title = rel.rsplit("/", 1)[-1]
                entry_path = f"{group}/{rel}"
                _attach_keeagent_settings(db_path, master_pw, entry_path, title)
                print(f"Enabled KeeAgent.settings on {entry_path} (attachment '{title}')")
                enabled += 1
    finally:
        master_pw = ""

    print(f"\nEnabled KeePassXC SSH Agent auto-load on {enabled} entry(ies) in {db_path}.")
    print("Next in KeePassXC: reload dev.kdbx (if open), then lock (Cmd+L) & unlock once so ssh-agent loads the keys.")
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="vault-put",
        description="Store secrets and <user>_<ip> SSH keys in KeePassXC without exposing plaintext to agents.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_sec = sub.add_parser("secret", help="Store/update a password or API token in the unlocked KeePassXC vault")
    p_sec.add_argument("--url", required=True, help="Non-empty URL for the entry (required by KeePassXC)")
    p_sec.add_argument("--user", default="", help="Optional username / login field")
    p_sec.add_argument("--group", default="", help="Optional KeePassXC group name (created if missing)")
    mode = p_sec.add_mutually_exclusive_group()
    mode.add_argument("--generate", action="store_true", help="Generate a random 32-byte URL-safe token in memory")
    mode.add_argument("--clip", action="store_true", help="Read secret from clipboard and clear clipboard immediately")
    mode.add_argument("--stdin", action="store_true", help="Read secret from stdin (trailing newline stripped)")
    p_sec.set_defaults(func=cmd_secret)

    p_ssh = sub.add_parser("ssh", help="Store a single-server <user>_<ip> SSH key into KeePassXC + ~/.ssh/pub/")
    p_ssh.add_argument("name", help="Key name strictly matching <user>_<ip> (e.g. ubuntu_10.0.1.25)")
    p_ssh.add_argument("--alias", default="", help="Host alias in ~/.ssh/config.d/<alias>.conf (defaults to <user>_<ip>)")
    p_ssh.add_argument("--port", type=int, default=22, help="Optional SSH port if not 22")
    p_ssh.add_argument("--hostname", default=None, help="Explicit HostName (overrides <host> parsed from name)")
    p_ssh.add_argument("--extra-host", action="append", default=[], help="Additional Host pattern to match (repeatable)")
    p_ssh.add_argument("--omit-hostname", action="store_true", help="Do not write a HostName directive in the config file")
    p_ssh.add_argument("--from-key", default="", help="Import an existing private key instead of generating ed25519")
    p_ssh.add_argument("--db", default=str(DEFAULT_DB), help=f"Path to .kdbx database (default: {DEFAULT_DB})")
    p_ssh.add_argument("--group", default="SSH", help="KeePassXC group for SSH keys (default: SSH)")
    p_ssh.add_argument("--no-ssh-config", action="store_true", help="Do not write ~/.ssh/config.d/<alias>.conf")
    p_ssh.set_defaults(func=cmd_ssh)

    p_batch = sub.add_parser("ssh-batch", help="Batch-import existing SSH keys from a JSON manifest (one password prompt)")
    p_batch.add_argument("manifest", help="Path to JSON manifest file or '-' for stdin")
    p_batch.add_argument("--db", default=str(DEFAULT_DB), help=f"Path to .kdbx database (default: {DEFAULT_DB})")
    p_batch.set_defaults(func=cmd_ssh_batch)

    p_agent = sub.add_parser("ssh-enable-agent", help="Enable KeePassXC SSH Agent auto-load on existing SSH/Git entries")
    p_agent.add_argument("--db", default=str(DEFAULT_DB), help=f"Path to .kdbx database (default: {DEFAULT_DB})")
    p_agent.add_argument("--group", action="append", default=[], help="Target group (repeatable; defaults to SSH and Git)")
    p_agent.set_defaults(func=cmd_ssh_enable_agent)

    return parser


def main():
    args = build_parser().parse_args()
    try:
        return args.func(args)
    except KeePassXCError as exc:
        print(f"vault-put: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
