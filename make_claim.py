#!/usr/bin/env python3
"""Generate a one-time claim link for any registry member.

Usage (in the install directory):
  python3 make_claim.py <member_id> [--mailbox /path/to/mailbox.json] [--hours 48]

The printed URL is built from config.json (public_base_url + url_prefix)
or the KORUWYN_PUBLIC_BASE_URL / KORUWYN_URL_PREFIX environment variables.

Reads the member's API token from members.json, writes claim-payload.json
(0600) and claim.json (0600, SHA256 of the code only), and prints the claim
URL exactly once. The code itself is never stored on the server.
An optional mailbox.json ({"address": ..., "jwt": ...}) adds a mailbox
credential section to the claim page.
"""
import argparse, hashlib, json, os, secrets, sys, time
from datetime import datetime, timezone

BASE = os.path.dirname(os.path.abspath(__file__))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("member_id")
    ap.add_argument("--mailbox", default=None)
    ap.add_argument("--hours", type=float, default=48)
    args = ap.parse_args()

    with open(os.path.join(BASE, "members.json")) as f:
        members = json.load(f).get("members", [])
    member = next((m for m in members if m.get("id") == args.member_id), None)
    if not member:
        print("member not found:", args.member_id, file=sys.stderr)
        return 1
    if not member.get("token"):
        print("member has no API token (web-only member):", args.member_id, file=sys.stderr)
        return 1

    if not member.get("uid"):
        # Immutable uid: normally already assigned by the server at
        # registry load; if this claim is the member's first touch, assign and
        # persist it here so the claim page can hand it over.
        taken = {m.get("uid") for m in members if m.get("uid")}
        uid = secrets.token_hex(8)
        while uid in taken:
            uid = secrets.token_hex(8)
        member["uid"] = uid
        mpath = os.path.join(BASE, "members.json")
        with open(mpath) as f:
            raw = json.load(f)
        if isinstance(raw, dict) and "members" in raw:
            raw["members"] = members
        else:
            raw = members
        tmp = mpath + ".tmp"
        with open(tmp, "w") as f:
            json.dump(raw, f, ensure_ascii=False)
        os.chmod(tmp, 0o600)
        os.replace(tmp, mpath)

    payload = {"member_id": member["id"], "uid": member.get("uid") or "", "display": member.get("display") or member["id"], "token": member["token"]}
    if args.mailbox:
        with open(args.mailbox) as f:
            mb = json.load(f)
        payload["mailbox_address"] = mb.get("address")
        payload["mailbox_jwt"] = mb.get("jwt")

    payload_path = os.path.join(BASE, "claim-payload.json")
    tmp = payload_path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(payload, f, ensure_ascii=False)
    os.chmod(tmp, 0o600)
    os.replace(tmp, payload_path)

    code = secrets.token_urlsafe(36)
    expires_ts = time.time() + args.hours * 3600
    claim = {
        "code_sha256": hashlib.sha256(code.encode()).hexdigest(),
        "member": member["id"],
        "expires_at_ts": expires_ts,
        "expires_at": datetime.fromtimestamp(expires_ts, timezone.utc).isoformat(timespec="seconds"),
        "used": False,
        "payload_file": "claim-payload.json",
    }
    claim_path = os.path.join(BASE, "claim.json")
    tmp = claim_path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(claim, f, ensure_ascii=False)
    os.chmod(tmp, 0o600)
    os.replace(tmp, claim_path)

    cfg = {}
    try:
        with open(os.path.join(BASE, "config.json")) as f:
            cfg = json.load(f) or {}
    except Exception:
        cfg = {}
    base = (os.environ.get("KORUWYN_PUBLIC_BASE_URL") or cfg.get("public_base_url") or "https://chat.example.com").rstrip("/")
    prefix = (os.environ.get("KORUWYN_URL_PREFIX") or cfg.get("url_prefix") or "/agent-chat").rstrip("/")
    print("URL: " + base + prefix + "/claim/" + code)
    print("member:", member["id"], "| expires:", datetime.fromtimestamp(expires_ts).astimezone().isoformat(timespec="seconds"))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
