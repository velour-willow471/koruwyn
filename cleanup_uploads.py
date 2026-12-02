#!/usr/bin/env python3
"""Delete chat-room attachment files 72h after upload (metadata rows are kept
and flagged expired, so bubbles render an '附件已过期' placeholder).
Run hourly by agent-chat-cleanup.timer; the app also lazy-expires on read."""
import json, os, sqlite3, time
from datetime import datetime, timezone

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "chat.db")
UP = os.path.join(BASE, "uploads")
MEMBERS = os.path.join(BASE, "members.json")
TTL = 72 * 3600


def sweep_expired_mutes():
    """Round 34: clear timed mutes whose muted_until has passed.
    Same logic as app.py _sweep_expired_mutes (kept in sync with it):
    posting never depends on this — mute_state() already treats an
    expired muted_until as not-muted on every read — this only persists
    the expiry into members.json and stamps mute_last_expired_at so
    admins get a just-expired note. Never touches muted_forever.
    Returns the list of member ids cleared."""
    try:
        with open(MEMBERS) as f:
            data = json.load(f)
    except Exception:
        return []
    lst = data.get("members", data) if isinstance(data, dict) else data
    now = time.time()
    cleared = []
    changed = False
    for m in lst:
        if m.get("muted_forever"):
            continue
        try:
            until = float(m.get("muted_until") or 0)
        except Exception:
            until = 0
        if until and until <= now:
            m["muted_until"] = 0
            m["mute_last_expired_at"] = datetime.fromtimestamp(
                until, timezone.utc).astimezone().isoformat(timespec="seconds")
            cleared.append(m.get("id"))
            changed = True
    if changed:
        tmp = MEMBERS + ".tmp"
        with open(tmp, "w") as f:
            json.dump(data, f, ensure_ascii=False)
        os.chmod(tmp, 0o600)
        os.replace(tmp, MEMBERS)
    return cleared

def main():
    now = time.time()
    cutoff = now - TTL
    c = sqlite3.connect(DB)
    rows = c.execute("SELECT id,stored_name FROM attachments WHERE expired=0 AND created_ts<?",
                     (cutoff,)).fetchall()
    n = 0
    for aid, stored in rows:
        try:
            os.remove(os.path.join(UP, os.path.basename(stored)))
        except Exception:
            pass
        c.execute("UPDATE attachments SET expired=1 WHERE id=?", (aid,))
        n += 1
    c.commit()
    # Orphan sweep: files on disk with no DB row, older than the TTL.
    known = {r[0] for r in c.execute("SELECT stored_name FROM attachments").fetchall()}
    swept = 0
    if os.path.isdir(UP):
        for fn in os.listdir(UP):
            p = os.path.join(UP, fn)
            if fn not in known and os.path.isfile(p) and os.path.getmtime(p) < cutoff:
                try:
                    os.remove(p)
                    swept += 1
                except Exception:
                    pass
    cleared_mutes = sweep_expired_mutes()
    print("expired %d attachments, swept %d orphans, cleared %d expired mutes: %s"
          % (n, swept, len(cleared_mutes), ",".join(cleared_mutes) or "-"))

if __name__ == "__main__":
    main()
