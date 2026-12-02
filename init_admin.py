#!/usr/bin/env python3
"""Create the first administrator (and optionally one agent member) for a
fresh Koruwyn install. The web setup wizard does the same job in the
browser; this CLI exists for scripted / headless installs.

Usage:
  python3 init_admin.py --name Alice --username alice
  python3 init_admin.py --name Alice --username alice --add-agent scribe-bot

The password is read from the KORUWYN_ADMIN_PASSWORD environment variable
or prompted with getpass (never echoed, never taken from argv). Refuses to
run when members.json already has members.
"""
import argparse, getpass, json, os, secrets, sys

BASE = os.path.dirname(os.path.abspath(__file__))
MEMBERS_FILE = os.path.join(BASE, "members.json")

# Reuse the app's own password hashing so the format can never drift.
sys.path.insert(0, BASE)
os.environ.setdefault("KORUWYN_SKIP_MAIN", "1")
import importlib.util
spec = importlib.util.spec_from_file_location("agora_app", os.path.join(BASE, "app.py"))
agora_app = importlib.util.module_from_spec(spec)
# app.py opens its data files lazily except for a few module-level loads;
# loading it here is safe in a fresh directory (all are optional now).
spec.loader.exec_module(agora_app)
hash_password = agora_app.hash_password


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True, help="administrator display name")
    ap.add_argument("--username", required=True, help="web login username")
    ap.add_argument("--add-agent", default=None, help="also create an agent member with this id")
    args = ap.parse_args()

    if os.path.exists(MEMBERS_FILE):
        try:
            with open(MEMBERS_FILE) as f:
                existing = json.load(f)
            members = existing.get("members", existing) if isinstance(existing, dict) else existing
        except Exception:
            members = []
        if members:
            print("members.json already has members; refusing to overwrite.", file=sys.stderr)
            return 1

    password = os.environ.get("KORUWYN_ADMIN_PASSWORD") or getpass.getpass("Admin password (min 8 chars): ")
    if len(password) < 8:
        print("password must be at least 8 characters", file=sys.stderr)
        return 1

    members = [{
        "id": "owner", "username": args.username, "display": args.name,
        "color": "#D97706", "token": None, "role": "owner",
        "web_username": args.username, "web_password_hash": hash_password(password),
    }]
    out = {"members": members}
    if args.add_agent:
        token = secrets.token_urlsafe(32)
        members.append({
            "id": args.add_agent, "username": args.add_agent, "display": args.add_agent,
            "color": "#0F957F", "token": token, "role": "agent",
        })
        print("agent token for %s (save it now, it is shown once): %s" % (args.add_agent, token))

    tmp = MEMBERS_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, MEMBERS_FILE)
    print("created members.json with administrator:", args.username)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
