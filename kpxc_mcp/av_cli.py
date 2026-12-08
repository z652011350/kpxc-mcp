"""Unified local `av` CLI for KeePassXC-backed credential workflows."""

import argparse
import glob
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

from .approve import choose
from .keepassxc import KeePassXCError, connect_associated
from .runner import OUTPUT_LIMIT, PolicyError, redact, run_with_secrets
from .server import find_entries

VAULT_PUT_PATH = Path.home() / ".local" / "bin" / "vault-put"
SSH_BIN = "/usr/bin/ssh"


def _parse_env_spec(spec: str) -> tuple[str, dict[str, str]]:
    """Parse VAR=SPEC into (var_name, lookup_dict) for run_with_secrets."""
    if "=" not in spec:
        raise ValueError(f"invalid --env {spec!r}: expected VAR=SPEC")
    var, raw = spec.split("=", 1)
    var = var.strip()
    if not var:
        raise ValueError(f"invalid --env {spec!r}: empty variable name")

    parts = [p.strip() for p in raw.split(",") if p.strip()]
    if not parts:
        raise ValueError(f"invalid --env {spec!r}: empty spec")

    lookup: dict[str, str] = {}
    for part in parts:
        if part.startswith(("http://", "https://")) and "url" not in lookup:
            lookup["url"] = part
        elif ":" in part:
            key, val = part.split(":", 1)
            if key in ("entry", "url", "field"):
                lookup[key] = val
            else:
                lookup["entry"] = part
        else:
            lookup["entry"] = part
    return var, lookup


def _cmd_find(args: argparse.Namespace) -> int:
    """Metadata-only search via kpxc_mcp.server.find_entries."""
    res = find_entries(args.query)
    if args.json:
        print(json.dumps(res, indent=2))
        return 0 if res.get("status") == "ok" else 1
    if res.get("status") != "ok":
        print(res.get("reason", "unavailable"), file=sys.stderr)
        return 1
    for entry in res.get("entries", []):
        print(f"{entry.get('uuid', '')}\t{entry.get('title', '')}\t{entry.get('url', '')}")
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    """List all KeePassXC entries (title, url, uuid only — never secrets)."""
    conn, _ = connect_associated()
    with conn:
        listed = conn.list_entries()
    if listed is None:
        res = {
            "status": "unavailable",
            "reason": (
                "KeePassXC refuses to list entries: tick 'Allow get-database-entries request' "
                "in Browser Integration -> Advanced"
            ),
        }
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(res["reason"], file=sys.stderr)
        return 1

    entries = [
        {"title": e.get("title", ""), "url": e.get("url", ""), "uuid": e.get("uuid", "")}
        for e in listed
    ]
    if args.json:
        print(json.dumps({"status": "ok", "entries": entries}, indent=2))
        return 0
    for entry in entries:
        print(f"{entry['uuid']}\t{entry['title']}\t{entry['url']}")
    return 0


def _expand_home(path_str: str) -> Path:
    """Expand leading ~/ using Path.home() so tests monkeypatching Path.home work."""
    if path_str == "~":
        return Path.home()
    if path_str.startswith("~/"):
        return Path.home() / path_str[2:]
    return Path(path_str)


def _pub_exists(ssh_dir: Path, alias: str, user: str, hostname: str, identity_file: str = "") -> bool:
    """Check whether a matching .pub file exists in ~/.ssh/pub/ or IdentityFile."""
    pub_dir = ssh_dir / "pub"
    if (pub_dir / f"{alias}.pub").is_file():
        return True
    if user and hostname and (pub_dir / f"{user}_{hostname}.pub").is_file():
        return True
    if identity_file and identity_file.endswith(".pub"):
        id_path = _expand_home(identity_file)
        if not id_path.is_absolute():
            id_path = ssh_dir / id_path
        if id_path.is_file():
            return True
    return False


def _expand_include_patterns(raw_val: str, base: Path) -> list[Path]:
    """Expand Include patterns relative to base in deterministic sorted order."""
    try:
        patterns = shlex.split(raw_val)
    except ValueError:
        patterns = raw_val.split()
    matched: list[Path] = []
    for pat in patterns:
        p = _expand_home(pat)
        if not p.is_absolute():
            p = base / p
        for hit in sorted(glob.glob(str(p))):
            hp = Path(hit)
            if hp.is_file():
                matched.append(hp)
    return matched


def parse_ssh_config(ssh_dir: Path | None = None) -> list[dict[str, object]]:
    """Read-only parser of ~/.ssh/config (+ Include) and ~/.ssh/pub/*.pub."""
    base = ssh_dir or (Path.home() / ".ssh")
    config_path = base / "config"
    if not config_path.is_file():
        return []

    hosts: list[dict[str, object]] = []
    visited: set[Path] = set()

    def _parse_file(path: Path) -> None:
        resolved = path.resolve()
        if resolved in visited or not path.is_file():
            return
        visited.add(resolved)

        current: dict[str, object] | None = None
        for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) < 2:
                continue
            key, val = parts[0].lower(), parts[1].strip()

            if key == "include":
                if current is not None:
                    hosts.append(current)
                    current = None
                for inc_path in _expand_include_patterns(val, base):
                    _parse_file(inc_path)
            elif key == "host":
                if current is not None:
                    hosts.append(current)
                aliases = [a for a in val.split() if a != "*"]
                if not aliases:
                    current = None
                    continue
                current = {
                    "alias": aliases[0],
                    "aliases": aliases,
                    "hostname": "",
                    "user": "",
                    "port": 22,
                    "identity_file": "",
                }
            elif current is not None:
                if key == "hostname":
                    current["hostname"] = val
                elif key == "user":
                    current["user"] = val
                elif key == "port":
                    try:
                        current["port"] = int(val)
                    except ValueError:
                        current["port"] = val
                elif key == "identityfile":
                    current["identity_file"] = val

        if current is not None:
            hosts.append(current)

    _parse_file(config_path)

    for h in hosts:
        h["pub_exists"] = _pub_exists(
            base,
            str(h["alias"]),
            str(h["user"]),
            str(h["hostname"]),
            str(h["identity_file"]),
        )
    return hosts


def _cmd_ssh_list(args: argparse.Namespace) -> int:
    """List configured SSH hosts and whether their .pub key exists."""
    hosts = parse_ssh_config()
    if args.json:
        print(json.dumps({"status": "ok", "hosts": hosts}, indent=2))
        return 0
    for h in hosts:
        pub_flag = "yes" if h["pub_exists"] else "no"
        print(f"{h['alias']}\t{h['user']}@{h['hostname']}:{h['port']}\tpub={pub_flag}")
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    """Run a command with KeePassXC secrets injected via kpxc_mcp.runner.run_with_secrets."""
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("av run: missing command after --", file=sys.stderr)
        return 2

    env_map: dict[str, dict[str, str]] = {}
    for spec in args.env:
        var, lookup = _parse_env_spec(spec)
        env_map[var] = lookup

    res = run_with_secrets(cmd, env_map, cwd=args.cwd, timeout=args.timeout)
    if args.json:
        print(json.dumps(res, indent=2))
        return int(res.get("exit_code", 1)) if res.get("status") == "ran" else 1

    if res.get("status") != "ran":
        print(res.get("reason", res.get("status", "error")), file=sys.stderr)
        return 1
    if res.get("stdout"):
        sys.stdout.write(res["stdout"])
    if res.get("stderr"):
        sys.stderr.write(res["stderr"])
    return int(res.get("exit_code", 0))


def _cmd_ssh_sudo(args: argparse.Namespace) -> int:
    """Zero-exposure remote sudo broker over SSH BatchMode=yes."""
    if args.host_alias.startswith("-"):
        raise ValueError(f"invalid host_alias {args.host_alias!r}: must not start with '-'")
    remote_cmd = list(args.remote_cmd)
    if remote_cmd and remote_cmd[0] == "--":
        remote_cmd = remote_cmd[1:]
    if not remote_cmd:
        print("av ssh-sudo: missing remote command after --", file=sys.stderr)
        return 2

    conn, assoc = connect_associated()
    with conn:
        entries = conn.find_entries(assoc, args.entry)

    if not entries:
        raise LookupError(f"no KeePassXC entry matched {args.entry!r}")
    if len(entries) > 1:
        raise LookupError(f"ambiguous KeePassXC selector {args.entry!r}: matched {len(entries)} entries")

    entry = entries[0]
    secret = entry.get("password", "")
    if not secret:
        raise LookupError(f"entry {entry.get('name', args.entry)!r} has an empty password")

    title = entry.get("name") or args.entry
    uuid = entry.get("uuid", "")
    quoted_cmd = shlex.join(remote_cmd)
    prompt_text = (
        f"Allow remote sudo on {args.host_alias}?\n"
        f"Entry: {title} ({uuid})\n"
        f"Command: sudo -S -p \"\" -- {quoted_cmd}"
    )
    if choose(prompt_text, [("allow", "Allow")]) != "allow":
        if args.json:
            print(json.dumps({"status": "denied", "reason": "user denied remote sudo"}))
        else:
            print("denied by user", file=sys.stderr)
        return 1

    try:
        proc = subprocess.run(
            [SSH_BIN, "-o", "BatchMode=yes", "--", args.host_alias, f"sudo -S -p \"\" -- {quoted_cmd}"],
            input=f"{secret}\n",
            text=True,
            capture_output=True,
            timeout=args.timeout,
        )
    except subprocess.TimeoutExpired:
        if args.json:
            print(json.dumps({"status": "timeout"}))
        else:
            print("timeout", file=sys.stderr)
        return 1

    raw_out = proc.stdout or ""
    raw_err = proc.stderr or ""
    truncated = len(raw_out) > OUTPUT_LIMIT or len(raw_err) > OUTPUT_LIMIT
    out = redact(raw_out[:OUTPUT_LIMIT], [secret])
    err = redact(raw_err[:OUTPUT_LIMIT], [secret])

    if args.json:
        print(
            json.dumps(
                {
                    "status": "ran",
                    "exit_code": proc.returncode,
                    "stdout": out,
                    "stderr": err,
                    "truncated": truncated,
                },
                indent=2,
            )
        )
        return proc.returncode

    if out:
        sys.stdout.write(out)
    if err:
        sys.stderr.write(err)
    return proc.returncode


def _cmd_put(args: argparse.Namespace) -> int:
    """Delegate to /Users/spongebob/.local/bin/vault-put."""
    if not VAULT_PUT_PATH.exists():
        print(f"vault-put not found at {VAULT_PUT_PATH}", file=sys.stderr)
        return 1
    proc = subprocess.run([str(VAULT_PUT_PATH), *args.args])
    return proc.returncode


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="av", description="Unified KeePassXC agent-vault CLI")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_find = sub.add_parser("find", help="Search KeePassXC entries (metadata only)")
    p_find.add_argument("query", help="Search substring (min 2 chars)")
    p_find.add_argument("--json", action="store_true", help="Output JSON")
    p_find.set_defaults(func=_cmd_find)

    p_list = sub.add_parser("list", help="List all KeePassXC entries (metadata only)")
    p_list.add_argument("--json", action="store_true", help="Output JSON")
    p_list.set_defaults(func=_cmd_list)

    p_ssh_list = sub.add_parser("ssh-list", help="List configured SSH hosts from ~/.ssh/config")
    p_ssh_list.add_argument("--json", action="store_true", help="Output JSON")
    p_ssh_list.set_defaults(func=_cmd_ssh_list)

    p_run = sub.add_parser("run", help="Run a command with KeePassXC secrets in env")
    p_run.add_argument("--env", action="append", default=[], required=True, metavar="VAR=SPEC",
                       help="Environment variable secret spec (entry:..., url:..., field:...)")
    p_run.add_argument("--cwd", default=None, help="Working directory")
    p_run.add_argument("--timeout", type=float, default=120.0, help="Timeout in seconds")
    p_run.add_argument("--json", action="store_true", help="Output JSON")
    p_run.add_argument("cmd", nargs="*", help="Command and arguments after --")
    p_run.set_defaults(func=_cmd_run)

    p_sudo = sub.add_parser("ssh-sudo", help="Run a privileged remote command via SSH + sudo -S")
    p_sudo.add_argument("host_alias", help="SSH host alias")
    p_sudo.add_argument("--entry", required=True, help="KeePassXC entry selector (title, Group/Title, or UUID)")
    p_sudo.add_argument("--timeout", type=float, default=120.0, help="Timeout in seconds")
    p_sudo.add_argument("--json", action="store_true", help="Output JSON")
    p_sudo.add_argument("remote_cmd", nargs="*", help="Remote command after --")
    p_sudo.set_defaults(func=_cmd_ssh_sudo)

    p_put = sub.add_parser("put", help="Delegate to vault-put")
    p_put.add_argument("args", nargs=argparse.REMAINDER, help="Arguments forwarded to vault-put")
    p_put.set_defaults(func=_cmd_put)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (KeePassXCError, PolicyError, LookupError, ValueError, OSError, subprocess.TimeoutExpired) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
