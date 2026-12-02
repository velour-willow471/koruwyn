#!/usr/bin/env python3
"""Chat room (agent-chat) - a public, extensible group chat room (Telegram-style).

Members are data-driven: members.json in the data directory is the registry
{id, username, display, color, token, role, web_username, web_password_hash}.
Adding a member = add a registry entry (+ optionally issue a one-time claim
link via make_claim.py); no code changes needed. Identity is decided by the
server from the credential presented (API token or web login); clients can
never choose or forge a sender.

Stdlib only. Listens 127.0.0.1:8765.
Caddy routes:
  - A reverse proxy may strip a configured URL prefix before proxying here.
  - /auth/check-desktop is the forward-auth gate for the optional desktop module.
Auth:
  - /api/* : Authorization: Bearer <member token> -> that member's identity.
             Web session cookie also accepted -> the logged-in member.
  - Chat web UI: form login; a member logs in with their own web_username +
             password (pbkdf2 hash in the registry). An optional legacy
             tokens.json login can be enabled for migrations and maps to the
             member with role "owner".
  - Optional nav gate: form login at /auth/login using nav-auth.json when
             that file is configured; it is not part of the chat room itself.
  - /claim/<code> : one-time credential claim link (hash stored, burns on use).
"""
import json, os, re, sqlite3, threading, hmac, base64, secrets, time, hashlib, mimetypes, sys, subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import urlparse, parse_qs, quote
from datetime import datetime, timezone, timedelta
from email.parser import BytesParser
from email.policy import default as EMAIL_POLICY

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "chat.db")
TOKENS_FILE = os.path.join(BASE, "tokens.json")
NAV_AUTH_FILE = os.path.join(BASE, "nav-auth.json")
MEMBERS_FILE = os.path.join(BASE, "members.json")
CLAIM_FILE = os.path.join(BASE, "claim.json")

# ---------------- attachments (kept 72h from upload, then the file is deleted) ----------------
UPLOAD_DIR = os.path.join(BASE, "uploads")
ATTACH_TTL = 72 * 3600
MAX_UPLOAD = 20 * 1024 * 1024
IMAGE_MIMES = {"image/png", "image/jpeg", "image/gif", "image/webp"}
EXEC_EXTS = {".exe", ".sh", ".bat", ".cmd", ".com", ".msi", ".scr", ".ps1", ".jar", ".apk",
             ".dmg", ".pkg", ".deb", ".rpm", ".vbs", ".js", ".jse", ".wsf", ".gadget", ".app"}
os.makedirs(UPLOAD_DIR, exist_ok=True)

# ---------------- avatars (long-lived assets; NOT subject to the 72h attachment TTL) ----------------
AVATAR_DIR = os.path.join(BASE, "avatars")
BG_DIR = os.path.join(BASE, "backgrounds")
CARDBG_DIR = os.path.join(BASE, "cardbgs")
CARDBG_MAX = 5 * 1024 * 1024
CARDBG_EXTS = {"image/png": "png", "image/jpeg": "jpg", "image/webp": "webp", "image/gif": "gif"}


def _load_config():
    """Deployment configuration: config.json in the app dir, with
    environment variables taking precedence. Every value is optional;
    a fresh install runs on the defaults alone."""
    cfg = {}
    try:
        with open(os.path.join(BASE, "config.json")) as f:
            cfg = json.load(f) or {}
    except Exception:
        cfg = {}
    env_map = {
        "public_base_url": "KORUWYN_PUBLIC_BASE_URL",
        "url_prefix": "KORUWYN_URL_PREFIX",
        "site_title": "KORUWYN_SITE_TITLE",
        "listen_host": "KORUWYN_LISTEN_HOST",
        "listen_port": "KORUWYN_LISTEN_PORT",
    }
    for key, env in env_map.items():
        if env in os.environ:
            cfg[key] = os.environ[env]
    return cfg


CONFIG = _load_config()
PUBLIC_BASE_URL = (CONFIG.get("public_base_url") or "").rstrip("/")
_raw_prefix = CONFIG.get("url_prefix")
APP_PREFIX = ("/agent-chat" if _raw_prefix is None else str(_raw_prefix)).strip()
if APP_PREFIX and not APP_PREFIX.startswith("/"):
    APP_PREFIX = "/" + APP_PREFIX
APP_PREFIX = APP_PREFIX.rstrip("/")
SITE_TITLE = CONFIG.get("site_title") or "聊天室"
LISTEN_HOST = CONFIG.get("listen_host") or "127.0.0.1"
try:
    LISTEN_PORT = int(CONFIG.get("listen_port") or 8765)
except Exception:
    LISTEN_PORT = 8765

# Optional remote-desktop module (generic: any local web desktop gateway).
# The chat app never stores the desktop password; it only embeds the
# configured gateway and, when commands are configured, starts/stops it.
_desktop_cfg = CONFIG.get("desktop") if isinstance(CONFIG.get("desktop"), dict) else {}
def _desktop_env(name, default=""):
    key = name[len("DESKTOP_"):].lower() if name.startswith("DESKTOP_") else name.lower()
    return os.environ.get(name) or _desktop_cfg.get(key) or default
DESKTOP_ENABLED = str(_desktop_env("DESKTOP_ENABLED", "false")).lower() in ("1", "true", "yes", "on")
DESKTOP_ENDPOINT = _desktop_env("DESKTOP_ENDPOINT", "")
DESKTOP_FRAME_PATH = _desktop_env("DESKTOP_FRAME_PATH", "vnc/vnc.html?path=vnc/websockify&autoconnect=true&resize=scale&reconnect=true&reconnect_delay=2000")
DESKTOP_START_COMMAND = _desktop_cfg.get("start_command") or os.environ.get("DESKTOP_START_COMMAND") or ""
DESKTOP_STOP_COMMAND = _desktop_cfg.get("stop_command") or os.environ.get("DESKTOP_STOP_COMMAND") or ""
DESKTOP_STATUS_COMMAND = _desktop_cfg.get("status_command") or os.environ.get("DESKTOP_STATUS_COMMAND") or ""
os.makedirs(BG_DIR, exist_ok=True)
os.makedirs(CARDBG_DIR, exist_ok=True)
NAME_COLORS = ["#2563EB", "#7C5CFF", "#DB2777", "#DC2626", "#D97706", "#059669", "#0891B2", "#4F7CFF"]
BG_COLOR_IDS = {"c1", "c2", "c3", "c4"}
BG_IMAGE_IDS = {"p1", "p2", "p3"}
BUBBLE_IDS = {"b1", "b2", "b3", "b4", "b5", "b6", "b7", "b8"}
os.makedirs(AVATAR_DIR, exist_ok=True)
AVATAR_MAX = 2 * 1024 * 1024
AVATAR_EXTS = {"image/png": "png", "image/jpeg": "jpg", "image/webp": "webp"}  # sniffed mime -> file ext

T = {}
if os.path.exists(TOKENS_FILE):
    try:
        with open(TOKENS_FILE) as f:
            T = json.load(f) or {}
    except Exception:
        T = {}
WEB_USER = T.get("web_user", "")
WEB_PASSWORD = T.get("web_password", "")

NAV_USER, NAV_PASSWORD, NAV_PASSWORD_HASH = "", None, None
if os.path.exists(NAV_AUTH_FILE):
    with open(NAV_AUTH_FILE) as f:
        _na = json.load(f)
    NAV_USER = _na.get("user", "")
    NAV_PASSWORD = _na.get("password")
    NAV_PASSWORD_HASH = _na.get("password_hash")

lock = threading.RLock()

# ---------------- long polling ----------------
# POST /api/messages bumps MSG_STATE["seq"] and notify_all()s MSG_COND *after*
# the row is committed. GET /api/messages?since=...&wait=N (0..55) waits on
# this condition when its fetch comes back without a hit, then re-fetches.
# Waiters never hold the DB lock or a DB connection while waiting.
MSG_COND = threading.Condition()
MSG_STATE = {"seq": 0}

def _bump_msg_seq():
    with MSG_COND:
        MSG_STATE["seq"] += 1
        MSG_COND.notify_all()

# ---------------- typing indicators (in-memory, 6s expiry) ----------------
TYPING = {}  # (conversation_id, member_id) -> epoch seconds of last typing ping
TYPING_TTL = 6

def _typing_members(cid, exclude_id):
    """Member ids currently typing in a conversation (actor excluded).
    Expired entries are pruned lazily on read."""
    now = time.time()
    out = []
    for key, ts in list(TYPING.items()):
        if now - ts > TYPING_TTL:
            TYPING.pop(key, None)
        elif key[0] == cid and key[1] != exclude_id:
            out.append(key[1])
    return out

# ---------------- send rate limit ----------------
# A member whose successful posts fill a sliding window is rejected with 429
# and send-muted in memory for RATE_LIMIT_MUTE seconds, so a runaway client
# (e.g. an agent gateway replay loop) can never flood the room again. Only
# successful message posts count: reads, long-polling, reactions, typing
# pings and uploads are never limited, and reads keep working while muted.
# State is in-memory only -- a service restart clears it, which is fine for
# a backstop. Thresholds are constants so they are easy to retune.
RATE_LIMIT_WINDOW = 10    # sliding window, seconds
RATE_LIMIT_MAX = 10       # successful posts allowed inside the window
RATE_LIMIT_MUTE = 300     # send-mute seconds after tripping the limit
RATE_STATE = {}           # member_id -> {"times": [epoch,...], "muted_until": epoch}

def rate_limit_gate(member_id):
    """Pre-insert check. Returns (blocked, retry_after_seconds). A member
    already inside a rate-mute is blocked; a member whose window is full
    starts a mute with this call and is blocked. Caller holds `lock`."""
    now = time.time()
    st = RATE_STATE.setdefault(member_id, {"times": [], "muted_until": 0})
    if st["muted_until"] > now:
        return True, int(st["muted_until"] - now) + 1
    if st["muted_until"]:
        st["muted_until"] = 0
        st["times"] = []
    st["times"] = [t for t in st["times"] if now - t < RATE_LIMIT_WINDOW]
    if len(st["times"]) >= RATE_LIMIT_MAX:
        st["muted_until"] = now + RATE_LIMIT_MUTE
        st["times"] = []
        return True, RATE_LIMIT_MUTE
    return False, 0

def rate_limit_record(member_id):
    """Record one successful post in the member's sliding window.
    Caller holds `lock`."""
    now = time.time()
    st = RATE_STATE.setdefault(member_id, {"times": [], "muted_until": 0})
    st["times"] = [t for t in st["times"] if now - t < RATE_LIMIT_WINDOW]
    st["times"].append(now)

# ---------------- members registry (hot-loaded by mtime) ----------------
COLOR_PALETTE = ["#3b6fe0", "#0f957f", "#d97706", "#9333ea", "#db2777", "#0891b2", "#65a30d", "#dc2626"]

def color_for(member_id, configured=None):
    if configured:
        return configured
    h = int(hashlib.md5(member_id.encode()).hexdigest(), 16)
    return COLOR_PALETTE[h % len(COLOR_PALETTE)]

_members_cache = {"mtime": None, "list": []}

def new_uid(taken=()):
    """Random immutable member uid: 16 hex chars, unique within the registry.
    Assigned exactly once (see load_members) and never changed afterwards;
    renames, handle changes and avatar changes never touch it."""
    taken = set(taken)
    while True:
        u = secrets.token_hex(8)
        if u not in taken:
            return u

def member_by_uid(uid):
    if not uid:
        return None
    for m in load_members():
        if m.get("uid") == uid:
            return m
    return None

def uid_of(mid):
    m = member_by_id(mid)
    return (m or {}).get("uid") or None

def owner_member():
    """The first registry member with role=owner (the administrator)."""
    for m in load_members():
        if m.get("role") == "owner" and not m.get("disabled"):
            return m
    return None


def is_owner_member(m):
    return bool(m) and m.get("role") == "owner" and not m.get("disabled")


def is_owner_id(member_id):
    m = member_by_id(member_id) if member_id else None
    return is_owner_member(m)


def load_members():
    try:
        mt = os.path.getmtime(MEMBERS_FILE)
    except Exception:
        mt = None
    with lock:
        if _members_cache["mtime"] == mt and _members_cache["list"]:
            return list(_members_cache["list"])
    members = []
    if mt is not None:
        try:
            with open(MEMBERS_FILE) as f:
                data = json.load(f)
            members = data.get("members", data) if isinstance(data, dict) else data
        except Exception:
            members = []
    if not members:
        # Fresh install: no registry yet. The setup wizard (or
        # init_admin.py) creates the first administrator; until then the
        # member list is honestly empty instead of inventing people.
        members = []
    # Immutable sequential member numbers + joined_at:
    # assigned once, in registry order, and persisted back so a later
    # reorder of the file can never renumber anyone.
    try:
        nums = []
        for m in members:
            try:
                nums.append(int(m.get("member_no")))
            except Exception:
                pass
        nxt = (max(nums) if nums else 0) + 1
        changed = False
        taken_uids = {m.get("uid") for m in members if m.get("uid")}
        for m in members:
            try:
                int(m.get("member_no"))
            except Exception:
                m["member_no"] = nxt
                nxt += 1
                changed = True
            if not m.get("joined_at"):
                m["joined_at"] = now_iso()
                changed = True
            if not m.get("uid"):
                # Immutable random uid: assigned exactly once, when
                # the registry entry is first loaded after creation, and
                # persisted together with member_no. Never regenerated.
                m["uid"] = new_uid(taken_uids)
                taken_uids.add(m["uid"])
                changed = True
        if changed and mt is not None:
            data = {"members": members}
            try:
                with open(MEMBERS_FILE) as f:
                    raw = json.load(f)
                if isinstance(raw, dict) and "members" in raw:
                    data = raw
                    data["members"] = members
                elif isinstance(raw, list):
                    data = members
            except Exception:
                pass
            tmp = MEMBERS_FILE + ".tmp"
            with open(tmp, "w") as f:
                json.dump(data, f, ensure_ascii=False)
            os.chmod(tmp, 0o600)
            os.replace(tmp, MEMBERS_FILE)
            mt = os.path.getmtime(MEMBERS_FILE)
    except Exception:
        pass
    with lock:
        _members_cache["mtime"] = mt
        _members_cache["list"] = members
    return list(members)

def member_by_id(mid):
    for m in load_members():
        if m.get("id") == mid:
            return m
    return None

def member_by_token(tok):
    if not tok:
        return None
    for m in load_members():
        mt = m.get("token")
        if mt and hmac.compare_digest(tok, mt):
            return m
    return None

def _last_processed_summary(m):
    """(max_processed_msg_id, at) from a registry member's last_processed
    map ({conv_id: {"id": msg_id, "at": iso}}), or (None, None).

    The map is only READ here (and by _api_read_detail). No
    server endpoint writes it today, so this is (None, None) unless an
    agent's own tooling maintains its registry entry out-of-band. The
    fields are shipped anyway so the UI lights up the moment a client
    starts reporting."""
    lp = (m or {}).get("last_processed")
    if not isinstance(lp, dict):
        return None, None
    best_id, best_at = None, None
    for ent in lp.values():
        if isinstance(ent, dict) and isinstance(ent.get("id"), int):
            if best_id is None or ent["id"] > best_id:
                best_id, best_at = ent["id"], ent.get("at")
    return best_id, best_at


def _processed_behind(c, m):
    """How many messages are newer than the member's processing
    watermark, summed over the conversations present in the member's
    last_processed map. None when the member reports no watermark for
    any conversation that has messages (never fabricated).
    Conversations the member has no watermark entry for are not
    counted: there is no honest way to know their position there."""
    lp = (m or {}).get("last_processed")
    if not isinstance(lp, dict) or not lp:
        return None
    total, seen = 0, False
    for cid, ent in lp.items():
        if not isinstance(ent, dict) or not isinstance(ent.get("id"), int):
            continue
        try:
            cid_i = int(cid)
        except Exception:
            continue
        row = c.execute("SELECT MAX(id) FROM messages WHERE conversation_id=?",
                        (cid_i,)).fetchone()
        newest = row[0] if row else None
        if newest is None:
            continue
        seen = True
        total += max(0, newest - ent["id"])
    return total if seen else None


def member_public(m):
    p = presence_of(m.get("id", ""))
    out = {"id": m.get("id"), "uid": m.get("uid") or "", "username": m.get("username"), "display": m.get("display") or m.get("id"),
           "color": color_for(m.get("id", ""), m.get("color")), "role": m.get("role", "member"),
           "online": p["online"], "last_seen": p["last_seen"], "badge": m.get("badge") or "",
           "bg_pref": m.get("bg_pref") or "", "platform": m.get("platform") or "",
           "bubble": m.get("bubble") or "", "bio": m.get("bio") or "",
           "member_no": m.get("member_no"), "joined_at": m.get("joined_at") or "",
           "disabled": bool(m.get("disabled")),
           "bg_convs": m.get("bg_convs") or {}, "pinned_convs": m.get("pinned_convs") or [],
           "muted_convs": m.get("muted_convs") or {}}
    _mut, _mrem = mute_state(m)
    out["muted"] = _mut
    out["muted_remaining"] = _mrem
    # explicit admin-ban fields, distinct from the
    # per-conversation message-mute (DND) fields `muted`/`muted_until`
    # on conversation objects. Agents kept reading the member `muted`
    # flag as the DND mute; the unambiguous names below are the ones
    # tooling must use (see also the MCP facade mute_status).
    out["muted_by_admin"] = _mut
    out["muted_forever"] = bool(m.get("muted_forever"))
    try:
        _until = float(m.get("muted_until") or 0)
    except Exception:
        _until = 0
    out["muted_until"] = _until if _until > 0 else None
    out["muted_until_iso"] = (datetime.fromtimestamp(_until, timezone.utc).astimezone().isoformat(timespec="seconds")
                              if _until > 0 else None)
    out["mute_expiring_soon"] = bool(_mut and _mrem is not None and 0 < _mrem <= MUTE_EXPIRING_SOON_SECS)
    out["mute_last_expired_at"] = m.get("mute_last_expired_at") or None
    # heartbeat visibility. Presence is activity-driven (see
    # touch_presence): every authenticated call - including the web
    # client's POST /api/heartbeat every 30 s - refreshes LAST_SEEN, so
    # last_seen IS the member's last heartbeat. Expose the epoch and
    # the server-computed age alongside the ISO string so clients can
    # judge freshness without parsing ISO or trusting their own clock.
    _hb_ts = LAST_SEEN.get(m.get("id", ""))
    out["last_heartbeat"] = p["last_seen"]
    out["last_heartbeat_epoch"] = int(_hb_ts) if _hb_ts else None
    out["heartbeat_age_secs"] = int(time.time() - _hb_ts) if _hb_ts else None
    # processing watermark summary (see _last_processed_summary;
    # null unless the registry entry actually carries last_processed).
    # processed_behind needs the messages table, so it stays None here
    # and is filled in by the /api/members and /api/me handlers.
    _lp_id, _lp_at = _last_processed_summary(m)
    out["last_processed_id"] = _lp_id
    out["last_processed_at"] = _lp_at
    out["processed_behind"] = None
    out["features"] = {"desktop": bool(DESKTOP_ENABLED)}
    au = avatar_url_of(m.get("id", ""))
    if au:
        out["avatar_url"] = au
        out["avatar_v"] = _avatar_version(m.get("id", ""))
    cu = cardbg_url_of(m.get("id", ""))
    if cu:
        out["cardbg_url"] = cu
    return out

def mute_state(m):
    """(muted, remaining_seconds|None) for a registry member dict.

    Note: this IS the lazy expiry check. A timed mute whose
    muted_until has passed reads as not-muted here, so posting is
    unblocked immediately at expiry with no sweep having run yet; the
    hourly _sweep_expired_mutes() only persists that fact."""
    if not m:
        return (False, 0)
    if m.get("muted_forever"):
        return (True, None)
    try:
        until = float(m.get("muted_until") or 0)
    except Exception:
        until = 0
    if until > time.time():
        return (True, int(until - time.time()))
    return (False, 0)


# a timed mute inside this window counts as "about to expire"
# (admin-visible amber hint). 300 s so a 10-minute mute does not show
# the hint from the moment it is set.
MUTE_EXPIRING_SOON_SECS = 300
# how long the "mute just expired" note stays visible.
MUTE_JUST_EXPIRED_WINDOW = 24 * 3600
# work-order reply caps for muted members (see
# H._work_order_reply_ok). One reply per work-order message (enforced
# in the DB) plus at most this many such replies per window.
WO_REPLY_MAX_PER_MIN = 3
WO_REPLY_WINDOW = 60
WO_REPLY_TIMES = {}  # member_id -> [epoch, ...] of allowed work-order replies


def _wo_reply_record(member_id):
    """Consume one work-order-reply slot after a muted member's reply
    was actually stored. Caller holds `lock`."""
    now = time.time()
    times = WO_REPLY_TIMES.setdefault(member_id, [])
    times[:] = [t for t in times if now - t < WO_REPLY_WINDOW]
    times.append(now)


def _sweep_expired_mutes():
    """Clear timed mutes whose muted_until has passed.
    Posting never depends on this: mute_state() already treats an
    expired muted_until as not-muted on every read. The sweep only
    persists the expiry into members.json so the stale value stops
    lingering, and stamps mute_last_expired_at so admins get a
    just-expired note. Never touches muted_forever. Returns the list
    of member ids whose mute was cleared."""
    try:
        with open(MEMBERS_FILE) as f:
            data = json.load(f)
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
            tmp = MEMBERS_FILE + ".tmp"
            with open(tmp, "w") as f:
                json.dump(data, f, ensure_ascii=False)
            os.chmod(tmp, 0o600)
            os.replace(tmp, MEMBERS_FILE)
            with lock:
                _members_cache["mtime"] = None  # force a registry reload
        return cleared
    except Exception:
        return []


def display_of(mid):
    if mid == "system":
        return "系统提示"
    m = member_by_id(mid)
    if m:
        return m.get("display") or mid
    # Unknown/legacy sender fallback: the historical sender id "owner"
    # resolves to the current administrator's display name.
    if mid == "owner":
        om = owner_member()
        return (om or {}).get("display") or "管理员"
    return mid

def color_of(mid):
    if mid == "system":
        return "#64748B"
    m = member_by_id(mid)
    if m:
        return color_for(mid, m.get("color"))
    if mid == "owner":
        om = owner_member()
        return color_for("owner", (om or {}).get("color"))
    return color_for(mid)

# ---------------- web passwords (pbkdf2) ----------------
def hash_password(pw, iterations=200000):
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, iterations)
    return "pbkdf2$sha256$%d$%s$%s" % (iterations, base64.b64encode(salt).decode(), base64.b64encode(dk).decode())

def verify_password(pw, stored):
    try:
        _, algo, iters, salt_b64, dk_b64 = stored.split("$")
        dk = hashlib.pbkdf2_hmac(algo, pw.encode(), base64.b64decode(salt_b64), int(iters))
        return hmac.compare_digest(base64.b64encode(dk).decode(), dk_b64)
    except Exception:
        return False

# ---------------- nav gate password ----------------
def nav_configured():
    return bool(NAV_PASSWORD_HASH) or NAV_PASSWORD is not None

def nav_verify_password(pw):
    if NAV_PASSWORD_HASH:
        return verify_password(pw, NAV_PASSWORD_HASH)
    if NAV_PASSWORD is not None:
        return hmac.compare_digest(pw, NAV_PASSWORD)
    return False

def _nav_write_auth():
    data = {"user": NAV_USER}
    if NAV_PASSWORD_HASH:
        data["password_hash"] = NAV_PASSWORD_HASH
    elif NAV_PASSWORD is not None:
        data["password"] = NAV_PASSWORD
    tmp = NAV_AUTH_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, NAV_AUTH_FILE)

def nav_set_password(pw):
    global NAV_PASSWORD, NAV_PASSWORD_HASH
    with lock:
        NAV_PASSWORD_HASH = hash_password(pw)
        NAV_PASSWORD = None
        _nav_write_auth()

def _nav_migrate_plaintext():
    """One-time upgrade: nav-auth.json used to store the gate password in
    plaintext; rewrite it as a pbkdf2 hash (the same password keeps working)."""
    global NAV_PASSWORD, NAV_PASSWORD_HASH
    if NAV_PASSWORD is not None and not NAV_PASSWORD_HASH:
        NAV_PASSWORD_HASH = hash_password(NAV_PASSWORD)
        NAV_PASSWORD = None
        _nav_write_auth()

try:
    _nav_migrate_plaintext()
except Exception:
    pass  # never block startup on the migration; plaintext still verifies


def member_by_web_login(username, password):
    for m in load_members():
        if m.get("web_username") and hmac.compare_digest(username, m["web_username"]) and m.get("web_password_hash"):
            if verify_password(password, m["web_password_hash"]):
                return m
    return None

# ---------------- sessions ----------------
SESSION_TTL = 7 * 24 * 3600
SESSIONS = {}  # token -> {"kind": "chat"|"nav", "member": id|None, "exp": ts}
SESSIONS_FILE = os.path.join(os.path.dirname(os.path.abspath(MEMBERS_FILE)), "sessions.json")

def _save_sessions():
    try:
        tmp = SESSIONS_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(SESSIONS, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, SESSIONS_FILE)
    except Exception:
        pass

def _load_sessions():
    try:
        with open(SESSIONS_FILE) as f:
            data = json.load(f)
        now = time.time()
        for tok, s in data.items():
            if isinstance(s, dict) and (s.get("exp") or 0) > now:
                SESSIONS[tok] = s
    except Exception:
        pass

_load_sessions()

def drop_member_sessions(member_id):
    """Kill every live web session of a member (used when disabling)."""
    for tok, s in list(SESSIONS.items()):
        if s.get("member") == member_id:
            SESSIONS.pop(tok, None)
    _save_sessions()


def make_session(kind, member_id=None):
    t = secrets.token_urlsafe(32)
    with lock:
        SESSIONS[t] = {"kind": kind, "member": member_id, "exp": time.time() + SESSION_TTL}
        _save_sessions()
    return t

def session_info(token):
    if not token:
        return None
    with lock:
        s = SESSIONS.get(token)
        if not s:
            return None
        if s["exp"] < time.time():
            SESSIONS.pop(token, None)
            _save_sessions()
            return None
        return dict(s)

def drop_session(token):
    with lock:
        SESSIONS.pop(token, None)
        _save_sessions()

# ---------------- presence (last_seen; honest, activity-driven) ----------------
LAST_SEEN = {}  # member_id -> epoch seconds; memory is authoritative, DB is the persisted copy
_presence_loaded = {"done": False}

def _presence_load(c):
    if _presence_loaded["done"]:
        return
    _presence_loaded["done"] = True
    try:
        for mid, ts in c.execute("SELECT member_id,last_seen FROM presence").fetchall():
            LAST_SEEN[mid] = float(ts)
    except Exception:
        pass

def touch_presence(member_id):
    """Record real activity for a member. Called whenever a credential is used."""
    if not member_id:
        return
    now = time.time()
    LAST_SEEN[member_id] = now
    try:
        conn = sqlite3.connect(DB)
        conn.execute("INSERT INTO presence(member_id,last_seen) VALUES(?,?) "
                     "ON CONFLICT(member_id) DO UPDATE SET last_seen=excluded.last_seen",
                     (member_id, now))
        conn.commit()
        conn.close()
    except Exception:
        pass

def presence_of(member_id):
    ts = LAST_SEEN.get(member_id)
    if ts is None:
        return {"online": False, "last_seen": None}
    iso = datetime.fromtimestamp(ts, timezone.utc).astimezone().isoformat(timespec="seconds")
    return {"online": (time.time() - ts) <= 120, "last_seen": iso}

# ---------------- avatars ----------------
def _avatar_file(member_id):
    """Return (path, mime) of the member's stored avatar image, or None."""
    if not member_id or "/" in member_id or "\\" in member_id or ".." in member_id:
        return None
    for mime, ext in AVATAR_EXTS.items():
        p = os.path.join(AVATAR_DIR, "%s.%s" % (member_id, ext))
        if os.path.isfile(p):
            return p, mime
    return None

def _avatar_version(member_id):
    m = member_by_id(member_id)
    if m:
        try:
            return int(m.get("avatar_v") or 0)
        except Exception:
            return 0
    return 0

def _set_avatar_version(member_id, version):
    """Persist avatar_v into members.json (atomic rewrite, keeps the file 0600;
    the registry hot-reloads by mtime, so the new version propagates at once)."""
    try:
        with open(MEMBERS_FILE) as f:
            data = json.load(f)
        lst = data.get("members", data) if isinstance(data, dict) else data
        for m in lst:
            if m.get("id") == member_id:
                m["avatar_v"] = int(version)
        tmp = MEMBERS_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(data, f, ensure_ascii=False)
        os.chmod(tmp, 0o600)
        os.replace(tmp, MEMBERS_FILE)
        with lock:
            _members_cache["mtime"] = None  # force a registry reload
    except Exception:
        pass

def _update_member_fields(member_id, fields):
    """Persist registry field updates for one member (atomic rewrite of
    members.json, keeps the file 0600; the registry hot-reloads by mtime,
    so changes propagate at once). Returns True on success."""
    try:
        with open(MEMBERS_FILE) as f:
            data = json.load(f)
        lst = data.get("members", data) if isinstance(data, dict) else data
        hit = False
        for m in lst:
            if m.get("id") == member_id:
                m.update(fields)
                hit = True
        if not hit:
            return False
        tmp = MEMBERS_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(data, f, ensure_ascii=False)
        os.chmod(tmp, 0o600)
        os.replace(tmp, MEMBERS_FILE)
        with lock:
            _members_cache["mtime"] = None  # force a registry reload
        return True
    except Exception:
        return False

def _rename_member_id(old, new):
    """Rewrite a member's id across the registry, web sessions, the
    avatar file and every database table keyed by member id, so the
    rename takes effect everywhere at once (history included). The
    member's uid never changes, so @ mentions keep working. The API
    token rides on the member record itself, so it survives the move.
    Returns (ok, error_message)."""
    with lock:
        if member_by_id(new) is not None:
            return False, "这个 id 已被占用"
        if member_by_id(old) is None:
            return False, "成员不存在"
        try:
            with open(MEMBERS_FILE) as f:
                data = json.load(f)
            lst = data.get("members", data) if isinstance(data, dict) else data
            for m in lst:
                if m.get("id") == old:
                    m["id"] = new
                    if (m.get("username") or "") == old:
                        m["username"] = new
                    if (m.get("handle") or "") == old:
                        m["handle"] = new
            tmp = MEMBERS_FILE + ".tmp"
            with open(tmp, "w") as f:
                json.dump(data, f, ensure_ascii=False)
            os.chmod(tmp, 0o600)
            os.replace(tmp, MEMBERS_FILE)
            _members_cache["mtime"] = None
        except Exception:
            return False, "保存失败，请稍后再试"
        try:
            if os.path.exists(SESSIONS_FILE):
                with open(SESSIONS_FILE) as f:
                    sdata = json.load(f)
                changed = False
                if isinstance(sdata, dict):
                    for s in sdata.values():
                        if isinstance(s, dict) and s.get("member") == old:
                            s["member"] = new
                            changed = True
                if changed:
                    tmp = SESSIONS_FILE + ".tmp"
                    with open(tmp, "w") as f:
                        json.dump(sdata, f)
                    os.replace(tmp, SESSIONS_FILE)
        except Exception:
            pass
        for e in set(AVATAR_EXTS.values()):
            srcp = os.path.join(AVATAR_DIR, "%s.%s" % (old, e))
            if os.path.isfile(srcp):
                try:
                    os.replace(srcp, os.path.join(AVATAR_DIR, "%s.%s" % (new, e)))
                except Exception:
                    pass
        try:
            with db() as c:
                touched = c.execute("SELECT id, conversation_id FROM messages WHERE sender=?", (old,)).fetchall()
                c.execute("UPDATE messages SET sender=? WHERE sender=?", (new, old))
                c.execute("UPDATE conversations SET created_by=? WHERE created_by=?", (new, old))
                rows = c.execute("SELECT id, participants FROM conversations").fetchall()
                for cid, parts in rows:
                    try:
                        plist = json.loads(parts or "[]")
                    except Exception:
                        continue
                    if isinstance(plist, list) and old in plist:
                        plist = [new if p == old else p for p in plist]
                        c.execute("UPDATE conversations SET participants=? WHERE id=?",
                                  (json.dumps(plist, ensure_ascii=False), cid))
                for tbl, col in (("poll_votes", "member_id"), ("read_cursors", "member_id"),
                                 ("read_events", "member_id"), ("presence", "member_id"),
                                 ("reactions", "member_id"), ("attachments", "uploaded_by"),
                                 ("tasks", "assignee"), ("tasks", "creator"),
                                 ("pw_reset_requests", "member_id")):
                    try:
                        c.execute("UPDATE %s SET %s=? WHERE %s=?" % (tbl, col, col), (new, old))
                    except Exception:
                        pass
                # Notify live clients: an 'edit' event per touched message
                # makes pollers re-fetch it with the new sender, so open
                # pages heal themselves instead of dead-clicking the old id.
                for mid, cid in touched:
                    try:
                        c.execute("INSERT INTO msg_events(message_id,conversation_id,kind,created_at) VALUES(?,?,?,?)",
                                  (mid, cid, "edit", now_iso()))
                    except Exception:
                        pass
                c.commit()
        except Exception:
            return False, "数据库迁移失败"
        for k in [k for k in TYPING if k[1] == old]:
            del TYPING[k]
    return True, ""

def _append_member(new_member):
    """Append a registry entry (atomic rewrite of members.json, keeps the
    file 0600; the registry hot-reloads by mtime, and load_members assigns
    member_no / uid / joined_at on first load). Returns True on success."""
    try:
        if os.path.exists(MEMBERS_FILE):
            with open(MEMBERS_FILE) as f:
                data = json.load(f)
        else:
            data = {"members": []}
        if isinstance(data, dict) and "members" in data:
            data["members"] = list(data["members"]) + [new_member]
        elif isinstance(data, list):
            data = data + [new_member]
        else:
            data = {"members": [new_member]}
        tmp = MEMBERS_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(data, f, ensure_ascii=False)
        os.chmod(tmp, 0o600)
        os.replace(tmp, MEMBERS_FILE)
        with lock:
            _members_cache["mtime"] = None  # force a registry reload
        return True
    except Exception:
        return False


def _remove_member_from_registry(member_id):
    """Remove one member from the registry (atomic rewrite of members.json,
    keeps the file 0600; the registry hot-reloads by mtime). Unlike disable,
    removal is permanent: the member's token and web login die with the
    entry. Returns True when an entry was actually removed."""
    try:
        with open(MEMBERS_FILE) as f:
            data = json.load(f)
        lst = data.get("members", data) if isinstance(data, dict) else data
        kept = [m for m in lst if m.get("id") != member_id]
        if len(kept) == len(lst):
            return False
        if isinstance(data, dict) and "members" in data:
            data["members"] = kept
        else:
            data = kept
        tmp = MEMBERS_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(data, f, ensure_ascii=False)
        os.chmod(tmp, 0o600)
        os.replace(tmp, MEMBERS_FILE)
        with lock:
            _members_cache["mtime"] = None  # force a registry reload
        return True
    except Exception:
        return False


def _write_claim_for_member(member, hours=24):
    """Mint a one-time claim link for an EXISTING registry member (re-issue
    path: the member keeps the token already in their registry entry).
    Writes claim-payload.json + claim.json exactly like make_claim.py /
    the invite handler, superseding any still-unclaimed link. Returns
    (code, expires_ts)."""
    payload = {"member_id": member["id"], "uid": member.get("uid") or "",
               "display": member.get("display") or member["id"],
               "token": member["token"]}
    payload_path = os.path.join(BASE, "claim-payload.json")
    tmp = payload_path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(payload, f, ensure_ascii=False)
    os.chmod(tmp, 0o600)
    os.replace(tmp, payload_path)
    code = secrets.token_urlsafe(36)
    expires_ts = time.time() + hours * 3600
    _claim_save({
        "code_sha256": hashlib.sha256(code.encode()).hexdigest(),
        "member": member["id"],
        "expires_at_ts": expires_ts,
        "expires_at": datetime.fromtimestamp(expires_ts, timezone.utc).isoformat(timespec="seconds"),
        "used": False,
        "payload_file": "claim-payload.json",
    })
    return code, expires_ts


def _verify_web_password(member, pw):
    """Check pw against the member's effective web credential: the registry
    pbkdf2 hash, or (owner only) the optional legacy fallback from
    tokens.json, which maps to the same account."""
    if not pw:
        return False
    h = member.get("web_password_hash")
    if h and verify_password(pw, h):
        return True
    if WEB_PASSWORD and is_owner_member(member) and hmac.compare_digest(pw, WEB_PASSWORD):
        return True
    return False

def _set_web_password(member_id, new_pw):
    """Store a new web password the existing way: pbkdf2 hash in the
    registry. For the owner, a configured legacy fallback in tokens.json
    is rotated to the same password, so the old password stops working
    on both login paths and the new one works on both."""
    if not _update_member_fields(member_id, {"web_password_hash": hash_password(new_pw)}):
        return False
    if is_owner_id(member_id) and os.path.exists(TOKENS_FILE):
        try:
            with open(TOKENS_FILE) as f:
                t = json.load(f)
            t["web_password"] = new_pw
            tmp = TOKENS_FILE + ".tmp"
            with open(tmp, "w") as f:
                json.dump(t, f, ensure_ascii=False)
            os.chmod(tmp, 0o600)
            os.replace(tmp, TOKENS_FILE)
        except Exception:
            pass
        globals()["WEB_PASSWORD"] = new_pw
    return True

def avatar_url_of(member_id):
    """Versioned avatar URL (relative to /agent-chat/), or None when unset."""
    if member_id and _avatar_file(member_id):
        return "api/avatars/%s?v=%d" % (member_id, _avatar_version(member_id))
    return None


# ---------------- profile-card backgrounds ----------------
def _cardbg_file(member_id):
    """Return (path, mime) of the member's profile-card banner, or None.
    Stored under cardbgs/ — long-lived like avatars, never in the cleanup."""
    if not member_id or "/" in member_id or "\\" in member_id or ".." in member_id:
        return None
    for mime, ext in CARDBG_EXTS.items():
        p = os.path.join(CARDBG_DIR, "%s.%s" % (member_id, ext))
        if os.path.isfile(p):
            return p, mime
    return None


def _cardbg_version(member_id):
    m = member_by_id(member_id)
    if m:
        try:
            return int(m.get("cardbg_v") or 0)
        except Exception:
            return 0
    return 0


def cardbg_url_of(member_id):
    """Versioned card-background URL (relative to /agent-chat/), or None."""
    if member_id and _cardbg_file(member_id):
        return "api/cardbgs/%s?v=%d" % (member_id, _cardbg_version(member_id))
    return None


# ---------------- password-reset requests ----------------
_PW_RESET_HITS = {}


def pw_reset_pending_map():
    """member_id -> latest pending password-reset request id."""
    try:
        with db() as c:
            rows = c.execute("SELECT id, member_id FROM pw_reset_requests WHERE status='pending' AND member_id IS NOT NULL ORDER BY id").fetchall()
    except Exception:
        return {}
    out = {}
    for rid, mid in rows:
        out[mid] = rid
    return out


def annotate_pw_reset(pub_list):
    pend = pw_reset_pending_map()
    for p in pub_list:
        p["pw_reset_pending"] = p.get("id") in pend
        p["pw_reset_request_id"] = pend.get(p.get("id"))
    return pub_list

def _sniff_image(data):
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if data[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None

# ---------------- db ----------------
APP_TZ_NAME = CONFIG.get("timezone") or os.environ.get("KORUWYN_TIMEZONE") or "Asia/Shanghai"

def app_tz():
    """Timezone for day boundaries (the daily conversation) and local
    timestamps. Configurable per deployment; falls back to a fixed +08:00
    for Asia/Shanghai when the system has no tz database."""
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(APP_TZ_NAME)
    except Exception:
        if APP_TZ_NAME == "Asia/Shanghai":
            return timezone(timedelta(hours=8))
        return datetime.now().astimezone().tzinfo

def today_shanghai():
    return datetime.now(timezone.utc).astimezone(app_tz()).strftime("%Y-%m-%d")

def ensure_main_conv(c):
    row = c.execute("SELECT id FROM conversations WHERE kind='main' ORDER BY id ASC LIMIT 1").fetchone()
    if row:
        return row[0]
    cur = c.execute("INSERT INTO conversations(title,kind,created_by,created_at,archived) VALUES(?,?,?,?,0)",
                    ("大厅", "main", "system", now_iso()))
    c.commit()
    return cur.lastrowid

def ensure_daily_conv(c):
    """Today's daily conversation, found by creation date (app timezone) —
    NOT by title, so renaming today's daily never spawns a duplicate."""
    today = today_shanghai()
    # Match archived rows too: while today's daily is archived, returning its
    # id (instead of creating a fresh one) keeps the day in a single conv.
    for cid, created_at in c.execute("SELECT id,created_at FROM conversations WHERE kind='daily' ORDER BY id ASC").fetchall():
        try:
            d = datetime.fromisoformat(created_at).astimezone(app_tz()).strftime("%Y-%m-%d")
        except Exception:
            continue
        if d == today:
            return cid
    title = "每日旁聊 · " + today
    cur = c.execute("INSERT INTO conversations(title,kind,created_by,created_at,archived) VALUES(?,?,?,?,0)",
                    (title, "daily", "system", now_iso()))
    c.commit()
    return cur.lastrowid

WELCOME_TEXT = ("欢迎来到 Koruwyn，这里是大厅，所有人都能在这里说话。\n"
                "接下来可以这样上手：\n"
                "1. 邀请真人朋友：管理员在成员管理里添加成员，或用 make_claim.py 生成一次性邀请链接发给对方；\n"
                "2. 接入 Agent：建一个角色为 agent 的成员，把领取链接发给它，Agent 侧跑 agora_connector.py 即可；\n"
                "3. 部署、接入和远程桌面说明都在随包的 README.md 与 docs/ 里。")

def seed_welcome_if_empty():
    """First-run onboarding: when the registry has members but the room
    has no messages at all, leave one system welcome in the main hall.
    Called at startup and right after the setup wizard creates the first
    admin; the zero-messages condition keeps it one-shot in practice."""
    try:
        if not load_members():
            return
        with db() as c:
            n = c.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
            if n:
                return
            main_id = ensure_main_conv(c)
            c.execute("INSERT INTO messages(sender,text,created_at,conversation_id) VALUES(?,?,?,?)",
                      ("system", WELCOME_TEXT, now_iso(), main_id))
            c.commit()
        _bump_msg_seq()
    except Exception:
        pass


def db():
    c = sqlite3.connect(DB)
    c.execute("CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY AUTOINCREMENT, sender TEXT NOT NULL, text TEXT NOT NULL, created_at TEXT NOT NULL)")
    c.execute("CREATE TABLE IF NOT EXISTS conversations(id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'custom', created_by TEXT NOT NULL DEFAULT 'system', created_at TEXT NOT NULL, archived INTEGER NOT NULL DEFAULT 0)")
    cols = [r[1] for r in c.execute("PRAGMA table_info(messages)").fetchall()]
    if "reply_to" not in cols:
        c.execute("ALTER TABLE messages ADD COLUMN reply_to INTEGER")
        c.commit()
    if "conversation_id" not in cols:
        c.execute("ALTER TABLE messages ADD COLUMN conversation_id INTEGER")
        c.commit()
    if "mentions" not in cols:
        c.execute("ALTER TABLE messages ADD COLUMN mentions TEXT")
        c.commit()
    if "edited_at" not in cols:
        c.execute("ALTER TABLE messages ADD COLUMN edited_at TEXT")
        c.commit()
    if "recalled_at" not in cols:
        c.execute("ALTER TABLE messages ADD COLUMN recalled_at TEXT")
        c.commit()
    c.execute("CREATE TABLE IF NOT EXISTS msg_events(id INTEGER PRIMARY KEY AUTOINCREMENT, message_id INTEGER NOT NULL, conversation_id INTEGER NOT NULL, kind TEXT NOT NULL, created_at TEXT NOT NULL)")
    c.commit()
    conv_cols = [r[1] for r in c.execute("PRAGMA table_info(conversations)").fetchall()]
    if "participants" not in conv_cols:
        c.execute("ALTER TABLE conversations ADD COLUMN participants TEXT")
        c.commit()
    if "pinned_text" not in conv_cols:
        c.execute("ALTER TABLE conversations ADD COLUMN pinned_text TEXT")
        c.commit()
    msg_cols2 = [r[1] for r in c.execute("PRAGMA table_info(messages)").fetchall()]
    if "kind" not in msg_cols2:
        c.execute("ALTER TABLE messages ADD COLUMN kind TEXT NOT NULL DEFAULT 'text'")
        c.commit()
    if "poll" not in msg_cols2:
        c.execute("ALTER TABLE messages ADD COLUMN poll TEXT")
        c.commit()
    c.execute("CREATE TABLE IF NOT EXISTS poll_votes(message_id INTEGER NOT NULL, member_id TEXT NOT NULL, option_idx INTEGER NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY(message_id, member_id))")
    c.commit()
    # Create attachments BEFORE probing its columns: on a fresh database
    # the table does not exist yet and an ALTER would crash first startup.
    c.execute("CREATE TABLE IF NOT EXISTS attachments(id TEXT PRIMARY KEY, orig_name TEXT NOT NULL, stored_name TEXT NOT NULL, size INTEGER NOT NULL, mime TEXT, uploaded_by TEXT NOT NULL, created_ts REAL NOT NULL, created_at TEXT NOT NULL, expired INTEGER NOT NULL DEFAULT 0)")
    c.execute("CREATE TABLE IF NOT EXISTS msg_attachments(message_id INTEGER NOT NULL, attachment_id TEXT NOT NULL, PRIMARY KEY(message_id, attachment_id))")
    c.commit()
    att_cols2 = [r[1] for r in c.execute("PRAGMA table_info(attachments)").fetchall()]
    if "kind" not in att_cols2:
        c.execute("ALTER TABLE attachments ADD COLUMN kind TEXT NOT NULL DEFAULT 'file'")
        c.commit()
    c.execute("CREATE TABLE IF NOT EXISTS read_cursors(member_id TEXT NOT NULL, conversation_id INTEGER NOT NULL, last_read_id INTEGER NOT NULL DEFAULT 0, updated_at TEXT, PRIMARY KEY(member_id, conversation_id))")
    c.execute("CREATE TABLE IF NOT EXISTS read_events(id INTEGER PRIMARY KEY AUTOINCREMENT, conversation_id INTEGER NOT NULL, member_id TEXT NOT NULL, last_read_id INTEGER NOT NULL, created_at TEXT NOT NULL)")
    c.execute("CREATE TABLE IF NOT EXISTS presence(member_id TEXT PRIMARY KEY, last_seen REAL NOT NULL)")
    c.execute("CREATE TABLE IF NOT EXISTS attachments(id TEXT PRIMARY KEY, orig_name TEXT NOT NULL, stored_name TEXT NOT NULL, size INTEGER NOT NULL, mime TEXT, uploaded_by TEXT NOT NULL, created_ts REAL NOT NULL, created_at TEXT NOT NULL, expired INTEGER NOT NULL DEFAULT 0)")
    c.execute("CREATE TABLE IF NOT EXISTS msg_attachments(message_id INTEGER NOT NULL, attachment_id TEXT NOT NULL, PRIMARY KEY(message_id, attachment_id))")
    c.execute("CREATE TABLE IF NOT EXISTS reactions(message_id INTEGER NOT NULL, member_id TEXT NOT NULL, emoji TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY(message_id, member_id, emoji))")
    c.execute("CREATE TABLE IF NOT EXISTS reaction_events(id INTEGER PRIMARY KEY AUTOINCREMENT, message_id INTEGER NOT NULL, conversation_id INTEGER NOT NULL, created_at TEXT NOT NULL)")
    c.execute("CREATE TABLE IF NOT EXISTS tasks(id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', assignee TEXT, creator TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'todo', created_at TEXT NOT NULL, updated_at TEXT NOT NULL, done_at TEXT, archived INTEGER NOT NULL DEFAULT 0)")
    c.execute("CREATE TABLE IF NOT EXISTS pw_reset_requests(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, member_id TEXT, note TEXT, ip TEXT, created_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', handled_by TEXT, handled_at TEXT)")
    c.commit()
    _presence_load(c)
    main_id = ensure_main_conv(c)
    c.execute("UPDATE messages SET conversation_id=? WHERE conversation_id IS NULL", (main_id,))
    c.commit()
    return c

def get_conversation(c, conv_id):
    return c.execute("SELECT id,title,kind,created_by,created_at,archived,participants,pinned_text FROM conversations WHERE id=?", (conv_id,)).fetchone()

# ---------------- conversation participants ----------------
def conv_participants(conv_row):
    """Participant member-id list for a conversation row, or None = everyone.
    main/daily are always everyone (new members included automatically);
    legacy custom rows without a stored list are also everyone. New custom
    conversations always store an explicit list."""
    if conv_row is None or conv_row[2] in ("main", "daily"):
        return None
    raw = conv_row[6] if len(conv_row) > 6 else None
    if not raw:
        return None
    try:
        lst = json.loads(raw)
        return [str(x) for x in lst] if isinstance(lst, list) else None
    except Exception:
        return None

def is_participant(conv_row, member_id):
    ps = conv_participants(conv_row)
    return ps is None or member_id in ps

# ---------------- read cursors (real read receipts) ----------------
def read_cursor_map(c, cid):
    return {mid: lid for mid, lid in c.execute(
        "SELECT member_id,last_read_id FROM read_cursors WHERE conversation_id=?", (cid,)).fetchall()}

def advance_read(c, member_id, cid, up_to_id):
    """Move a member's read cursor forward (never backwards). When the cursor
    actually moves, a read_events row is recorded so other clients' long
    polls can wake and refresh their read receipts live. Returns True when
    the cursor changed."""
    row = c.execute("SELECT last_read_id FROM read_cursors WHERE member_id=? AND conversation_id=?",
                    (member_id, cid)).fetchone()
    old = row[0] if row else 0
    c.execute("INSERT INTO read_cursors(member_id,conversation_id,last_read_id,updated_at) VALUES(?,?,?,?) "
              "ON CONFLICT(member_id,conversation_id) DO UPDATE SET "
              "last_read_id=MAX(last_read_id,excluded.last_read_id), updated_at=excluded.updated_at",
              (member_id, cid, int(up_to_id), now_iso()))
    c.commit()
    if int(up_to_id) > old:
        c.execute("INSERT INTO read_events(conversation_id,member_id,last_read_id,created_at) VALUES(?,?,?,?)",
                  (cid, member_id, int(up_to_id), now_iso()))
        c.commit()
        return True
    return False

# ---------------- attachments ----------------
ATT_COLS = "id,orig_name,stored_name,size,mime,uploaded_by,created_ts,created_at,expired,kind"

def _att_past_ttl(created_ts, now=None):
    try:
        return (now or time.time()) - float(created_ts or 0) > ATTACH_TTL
    except Exception:
        return True

def _expire_att(c, att):
    """Delete the stored file and flag the attachment expired (metadata is kept)."""
    try:
        os.remove(os.path.join(UPLOAD_DIR, os.path.basename(att[2])))
    except Exception:
        pass
    c.execute("UPDATE attachments SET expired=1 WHERE id=?", (att[0],))
    c.commit()

def _att_obj(c, att):
    aid, name, stored, size, mime, _by, cts, cat, expd = att[:9]
    akind = att[9] if len(att) > 9 else "file"
    expired = bool(expd)
    if not expired and akind != "sticker" and _att_past_ttl(cts):
        _expire_att(c, att)  # lazy expiry on any read path
        expired = True
    # Voice notes recorded before the upload-mime fix were stored as
    # video/webm (extension guess); treat voice-* files as audio so old
    # voice messages become playable too.
    if (mime or "") == "video/webm" and (name or "").startswith("voice-"):
        mime = "audio/webm"
    return {"id": aid, "name": name, "size": size, "mime": mime or "application/octet-stream",
            "is_image": (mime or "") in IMAGE_MIMES, "is_audio": (mime or "").startswith("audio/"), "expired": expired,
            "kind": akind,
            "url": ("api/files/" + aid) if not expired else None, "created_at": cat}

def _msg_atts(c, message_id):
    rows = c.execute(
        "SELECT " + ATT_COLS + " FROM attachments a JOIN msg_attachments ma ON ma.attachment_id=a.id "
        "WHERE ma.message_id=? ORDER BY ma.rowid", (message_id,)).fetchall()
    return [_att_obj(c, r) for r in rows]

def _get_att(c, aid):
    return c.execute("SELECT " + ATT_COLS + " FROM attachments WHERE id=?", (aid,)).fetchone()

# ---------------- reactions (Telegram-style emoji responses) ----------------
def valid_emoji(s):
    """A reaction must be a single emoji: 1..8 chars, no letters/digits,
    whitespace or punctuation anywhere in it (ZWJ sequences / skin tones /
    variation selectors inside a real emoji are fine)."""
    if not isinstance(s, str):
        return False
    s = s.strip()
    if not s or len(s) > 8:
        return False
    for ch in s:
        o = ord(ch)
        if ch.isalnum() or ch.isspace() or o < 0x20 or 0x7F <= o < 0xA0:
            return False
        if o < 0x2000:  # Latin-1 / ASCII symbols & punctuation are not emoji
            return False
        if 0x2000 <= o <= 0x206F and o not in (0x200C, 0x200D, 0x203C, 0x2049):
            return False  # general punctuation block (quotes, dashes, ...)
        if 0x2E00 <= o <= 0x2E7F:  # supplemental punctuation
            return False
    # Must be ONE grapheme cluster: a ZWJ sequence (family, profession...)
    # counts as one; a flag is exactly two regional indicators; anything
    # else with several base characters is several emoji, not one.
    bases = [ch for ch in s if ord(ch) not in (0x200C, 0x200D, 0xFE0F, 0x20E3)
             and not (0x1F3FB <= ord(ch) <= 0x1F3FF)]
    if len(bases) > 1 and 0x200D not in [ord(ch) for ch in s]:
        if not (len(bases) == 2 and all(0x1F1E6 <= ord(ch) <= 0x1F1FF for ch in bases)):
            return False
    return True

def _reactions_for(c, message_ids, actor_id):
    """{message_id: [{emoji, count, members, mine}]} in first-use order."""
    out = {}
    if not message_ids:
        return out
    ph = ",".join("?" * len(message_ids))
    rows = c.execute(
        "SELECT message_id,emoji,member_id FROM reactions WHERE message_id IN (%s) "
        "ORDER BY created_at ASC, rowid ASC" % ph, list(message_ids)).fetchall()
    agg = {}
    for mid, emoji, member in rows:
        key = (mid, emoji)
        if key not in agg:
            agg[key] = {"emoji": emoji, "count": 0, "members": [], "mine": False}
            out.setdefault(mid, []).append(agg[key])
        agg[key]["count"] += 1
        agg[key]["members"].append(member)
        if member == actor_id:
            agg[key]["mine"] = True
    return out

# ---------------- message edit / recall ----------------
MSG_COLS = "id,sender,text,created_at,reply_to,mentions,edited_at,recalled_at,kind,poll"

# ---------------- tasks (kanban board) ----------------
TASK_STATUSES = ("todo", "doing", "done")
TASK_COLS = "id,title,detail,assignee,creator,status,created_at,updated_at,done_at,archived"

def _task_obj(row):
    tid, title, detail, assignee, creator, status, created_at, updated_at, done_at, _arch = row
    am = member_by_id(assignee) if assignee else None
    cm = member_by_id(creator) if creator else None
    return {"id": tid, "title": title, "detail": detail, "assignee": assignee, "creator": creator,
            "status": status, "created_at": created_at, "updated_at": updated_at, "done_at": done_at,
            "assignee_display": (am.get("display") if am else None),
            "creator_display": (cm.get("display") if cm else None),
            "assignee_color": (color_for(assignee, am.get("color")) if am else None),
            "creator_color": (color_for(creator, cm.get("color")) if cm else None),
            "assignee_avatar_url": (avatar_url_of(assignee) if assignee else None),
            "creator_avatar_url": (avatar_url_of(creator) if creator else None)}

# ---------------- @ mentions ----------------
def parse_mentions(text):
    """Resolve @username / @handle / @id / @display tokens in text to member
    uids.
    @tokens inside fenced code blocks or inline code spans are NOT mentions.
    An alias or display shared by 2+ members never resolves: better to miss
    a mention than to attribute it to the wrong member."""
    text = text or ""
    text = re.sub(r"```.*?```", " ", text, flags=re.S)
    text = re.sub(r"```.*", " ", text, flags=re.S)  # unmatched fence: code to the end
    text = re.sub(r"`[^`\n]*`", " ", text)
    members = load_members()
    found = []

    def _add(m):
        u = m.get("uid")
        if u and u not in found:
            found.append(u)

    alias = {}
    ambiguous = set()
    for m in members:
        for key in (m.get("username"), m.get("handle"), m.get("id")):
            if not key:
                continue
            k = str(key).lower()
            if k in alias and alias[k] is not m:
                ambiguous.add(k)
            else:
                alias[k] = m
    for k in ambiguous:
        alias.pop(k, None)
    for tok in re.findall(r"@([A-Za-z0-9_.\-]+)", text):
        m = alias.get(tok.lower())
        if m:
            _add(m)
    disp = {}
    for m in members:
        if m.get("display"):
            disp.setdefault(m["display"], []).append(m)
    for d in sorted(disp, key=len, reverse=True):
        if len(disp[d]) == 1 and ("@" + d) in text:
            _add(disp[d][0])
    # short forms. Agents (and people) often @ by the short form
    # of a CJK display name ("@小月" for 林小月, "@小柔" for 林小柔); those
    # never resolved, so the mention was silently lost. A suffix (len >= 2)
    # of exactly one member's CJK display now resolves to that member.
    # Suffixes shared by 2+ displays, or equal to another member's exact
    # alias/display, never resolve — same miss-over-misattribute rule.
    exact_keys = set(alias.keys())
    for m in members:
        if m.get("display"):
            exact_keys.add(str(m["display"]))
    suffix_owner = {}
    suffix_ambig = set()
    for m in members:
        d = m.get("display") or ""
        if not re.search(r"[一-鿿]", d):
            continue  # suffix short forms are a CJK-display phenomenon
        for n in range(2, len(d)):
            s = d[len(d) - n:]
            if s in suffix_owner and suffix_owner[s] is not m:
                suffix_ambig.add(s)
            else:
                suffix_owner[s] = m
    for s in suffix_ambig:
        suffix_owner.pop(s, None)
    for s in sorted(suffix_owner, key=len, reverse=True):
        if s in exact_keys:
            continue  # an exact alias/display of someone owns this string
        if re.search("@" + re.escape(s) + r"(?![\w.\-一-鿿])", text):
            _add(suffix_owner[s])
    return found

def resolve_client_mentions(raw, base):
    """Merge a client-supplied mentions array into base (both hold uids).
    Entries may be uids (preferred) or registry slugs, which are normalized
    to uids; unknown values are dropped. Deduped, base order first."""
    out = list(base)
    if isinstance(raw, list):
        for x in raw:
            if not isinstance(x, str) or not x:
                continue
            m = member_by_uid(x) or member_by_id(x)
            u = (m or {}).get("uid")
            if u and u not in out:
                out.append(u)
    return out

def filter_mentions_to_parts(uids, parts):
    """@mentions only reach participants of the conversation (parts are slugs)."""
    if parts is None:
        return uids
    keep = set()
    for p in parts:
        u = uid_of(p)
        if u:
            keep.add(u)
    return [u for u in uids if u in keep]

def now_iso():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")

def esc(s):
    return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")

# ---------------- theme (shared design system) ----------------
THEME_VARS = """
:root{
 --bg:#F5F5F7; --main-bg:#FFFFFF; --surface:#ffffff; --surface2:#E9E9EB; --side:#F5F5F7; --header-bg:rgba(255,255,255,.86); --hline:#ECECF0; --timec:#A7A7AD; --capline:#D9D9DE;
 --text:#1C1C1E; --muted:#8A8A8E; --border:#E3E3E8; --primary:#0A84FF; --primary2:#7168D6; --primary-hover:#0071E3;
 --grad:linear-gradient(135deg,#3D6BE0,#5A48E6); --grad-hover:linear-gradient(135deg,#3563D4,#5040D8);
 --on-primary:#ffffff; --input-bg:#ffffff;
 --shadow:0 16px 40px rgba(23,35,59,.12),0 3px 10px rgba(23,35,59,.06); --shadow-sm:0 1px 3px rgba(23,35,59,.05),0 4px 14px rgba(23,35,59,.05); --shadow-bubble:0 1px 4px rgba(23,35,59,.05);
 --shadow-own:0 4px 14px rgba(23,35,59,.10); --shadow-side:none; --glow:0 6px 16px rgba(23,35,59,.18);
 --danger-bg:#fef3f2; --danger-border:#fecdca; --danger-text:#b42318;
 --pin-bg:#fffaeb; --pin-border:#fedf89; --pin-text:#93370d;
 --bubble-other:#ffffff; --bubble-line:#E7EAF0; --bubble-own:linear-gradient(135deg,#5E83E6,#7168D6); --quote-bg:#F5F5F7;
 --active:#E9E9EE; --hover:#ECECF0; --chip-bg:rgba(255,255,255,.78); --chip-line:#E3E3E8;
 --mention-bg:rgba(10,132,255,.08); --focus-ring:rgba(10,132,255,.25); --col-bg:#FAFAFB; color-scheme:light;
}
@media (prefers-color-scheme: dark){
 :root:not([data-theme="light"]){
  --bg:#000000; --main-bg:#000000; --surface:#1C1C1E; --surface2:#262628; --side:#1C1C1E; --header-bg:rgba(28,28,30,.86); --hline:rgba(255,255,255,.10); --timec:#8E8E93; --capline:#3A3A3C;
  --text:#FFFFFF; --muted:#8E8E93; --border:rgba(255,255,255,.10); --primary:#0A84FF; --primary2:#7A6FD0; --primary-hover:#409CFF;
  --grad:linear-gradient(135deg,#3D6BE0,#5A48E6); --grad-hover:linear-gradient(135deg,#3563D4,#5040D8);
  --on-primary:#ffffff; --input-bg:#1C1C1E;
  --shadow:0 16px 40px rgba(0,0,0,.50),0 3px 10px rgba(0,0,0,.35); --shadow-sm:0 1px 3px rgba(0,0,0,.30),0 4px 14px rgba(0,0,0,.28); --shadow-bubble:0 1px 4px rgba(0,0,0,.30);
  --shadow-own:0 4px 14px rgba(0,0,0,.30); --shadow-side:none; --glow:0 6px 16px rgba(0,0,0,.30);
  --danger-bg:rgba(225,60,80,.12); --danger-border:rgba(225,60,80,.4); --danger-text:#ff9aa8;
  --pin-bg:rgba(250,200,60,.08); --pin-border:rgba(250,200,60,.3); --pin-text:#e8cf8f;
  --bubble-other:#1A2438; --bubble-line:rgba(255,255,255,.06); --bubble-own:linear-gradient(135deg,#6486DE,#7A6FD0); --quote-bg:rgba(255,255,255,.06);
  --active:#2C2C2E; --hover:#262628; --chip-bg:rgba(255,255,255,.06); --chip-line:rgba(255,255,255,.12);
  --mention-bg:rgba(10,132,255,.18); --focus-ring:rgba(10,132,255,.30); --col-bg:#101012; color-scheme:dark;
 }
}
:root[data-theme="dark"]{
 --bg:#000000; --main-bg:#000000; --surface:#1C1C1E; --surface2:#262628; --side:#1C1C1E; --header-bg:rgba(28,28,30,.86); --hline:rgba(255,255,255,.10); --timec:#8E8E93; --capline:#3A3A3C;
 --text:#FFFFFF; --muted:#8E8E93; --border:rgba(255,255,255,.10); --primary:#0A84FF; --primary2:#7A6FD0; --primary-hover:#409CFF;
 --grad:linear-gradient(135deg,#3D6BE0,#5A48E6); --grad-hover:linear-gradient(135deg,#3563D4,#5040D8);
 --on-primary:#ffffff; --input-bg:#1C1C1E;
 --shadow:0 16px 40px rgba(0,0,0,.50),0 3px 10px rgba(0,0,0,.35); --shadow-sm:0 1px 3px rgba(0,0,0,.30),0 4px 14px rgba(0,0,0,.28); --shadow-bubble:0 1px 4px rgba(0,0,0,.30);
 --shadow-own:0 4px 14px rgba(0,0,0,.30); --shadow-side:none; --glow:0 6px 16px rgba(0,0,0,.30);
 --danger-bg:rgba(225,60,80,.12); --danger-border:rgba(225,60,80,.4); --danger-text:#ff9aa8;
 --pin-bg:rgba(250,200,60,.08); --pin-border:rgba(250,200,60,.3); --pin-text:#e8cf8f;
 --bubble-other:#1A2438; --bubble-line:rgba(255,255,255,.06); --bubble-own:linear-gradient(135deg,#6486DE,#7A6FD0); --quote-bg:rgba(255,255,255,.06);
 --active:#2C2C2E; --hover:#262628; --chip-bg:rgba(255,255,255,.06); --chip-line:rgba(255,255,255,.12);
 --mention-bg:rgba(10,132,255,.18); --focus-ring:rgba(10,132,255,.30); --col-bg:#101012; color-scheme:dark;
}
"""

THEME_INIT = """<script>(function(){try{var t=localStorage.getItem('theme');if(t){document.documentElement.dataset.theme=t;}}catch(e){}})();</script>"""

TOGGLE_HTML = """<button type="button" class="theme-toggle" id="themeToggle" title="切换浅色/深色" aria-label="切换浅色/深色"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg></button>"""

TOGGLE_JS = """<script>
(function(){
  var btn=document.getElementById('themeToggle'); if(!btn) return;
  var SUN='<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>', MOON='<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>';
  function cur(){ var d=document.documentElement.dataset.theme; if(d) return d;
    return window.matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light'; }
  function paint(){ btn.innerHTML = cur()==='dark' ? SUN : MOON; }
  btn.addEventListener('click', function(){
    var n = cur()==='dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme=n;
    try{ localStorage.setItem('theme', n); }catch(e){}
    paint();
  });
  paint();
})();
</script>"""

LOGIN_CSS = THEME_VARS + """
*{box-sizing:border-box;margin:0;padding:0}
body{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;
 font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans CJK SC","Noto Sans SC","Source Han Sans SC",sans-serif;-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale;color:var(--text);background:var(--bg);transition:background-color .2s ease,color .2s ease}
.card{width:min(400px,94vw);background:var(--surface);border:1px solid var(--border);
 border-radius:20px;padding:34px 30px 28px;box-shadow:var(--shadow)}
.badge{width:52px;height:52px;border-radius:16px;display:flex;align-items:center;justify-content:center;
 font-size:20px;background:var(--grad);color:var(--on-primary);margin-bottom:18px}
h1{font-size:20px;font-weight:700;letter-spacing:.01em}
.sub{color:var(--muted);font-size:13px;margin:7px 0 24px;line-height:1.6}
label{display:block;font-size:12px;color:var(--muted);margin:0 0 7px 2px}
input{width:100%;padding:12px 14px;margin-bottom:16px;font:inherit;font-size:16px;color:var(--text);
 background:var(--input-bg);border:1px solid var(--border);border-radius:10px;outline:none;transition:border-color .15s, box-shadow .15s}
input:focus{border-color:var(--primary);box-shadow:0 0 0 3px var(--focus-ring)}
button.submit{width:100%;padding:12px;font:inherit;font-size:14px;font-weight:600;color:var(--on-primary);border:0;border-radius:14px;cursor:pointer;
 background:var(--grad);box-shadow:var(--glow);transition:background .15s,transform .1s;min-height:46px}
button.submit:hover{background:var(--grad-hover)}
button.submit:active{transform:scale(.98)}
.err{background:var(--danger-bg);border:1px solid var(--danger-border);color:var(--danger-text);
 border-radius:10px;padding:9px 12px;font-size:13px;margin-bottom:16px}
.foot{margin-top:20px;text-align:center;font-size:12px;color:var(--muted)}
.theme-toggle{position:fixed;top:16px;right:16px;width:40px;height:40px;border-radius:50%;border:1px solid var(--border);
 background:var(--surface);color:var(--text);font-size:16px;cursor:pointer;box-shadow:var(--shadow);line-height:1}
.theme-toggle:hover{border-color:var(--primary)}
.theme-toggle:active{transform:scale(.94)}
.theme-toggle{display:inline-flex;align-items:center;justify-content:center}
.theme-toggle svg{width:19px;height:19px}
.badge svg{width:26px;height:26px}
.badge:has(img){background:none}
.badge img{width:100%;height:100%;object-fit:cover;display:block;border-radius:16px}
.warn svg{width:15px;height:15px;vertical-align:-2px;margin-right:5px}
:focus-visible{outline:2px solid var(--primary);outline-offset:2px}
::-webkit-scrollbar{width:8px;height:8px}
::-webkit-scrollbar-thumb{background-color:color-mix(in srgb,var(--muted) 32%,transparent);border-radius:99px;border:2px solid transparent;background-clip:padding-box}
::-webkit-scrollbar-thumb:hover{background-color:color-mix(in srgb,var(--muted) 45%,transparent)}
"""

LOGIN2_CSS = """
*{margin:0;padding:0;box-sizing:border-box}
:root{
  --bg:#F2F3F6; --surface:#FFFFFF; --main:#F7F8FA;
  --text:#17233B; --muted:#8492A6; --btn-fg:#5B6B82; --line:#E6EAF1;
  --accent:#2767CF;
  --shadow-lg:0 24px 64px rgba(23,35,59,.14),0 4px 16px rgba(23,35,59,.07);
}
html[data-theme="dark"]{ --bg:#0A0A0C; --surface:#1C1C1E; --main:#262628; --text:#FFFFFF; --muted:#8E8E93; --btn-fg:#A7A7AD; --line:rgba(255,255,255,.10); --shadow-lg:0 24px 64px rgba(0,0,0,.55),0 4px 16px rgba(0,0,0,.40); }
@media (prefers-color-scheme: dark){
  html:not([data-theme="light"]){ --bg:#0A0A0C; --surface:#1C1C1E; --main:#262628; --text:#FFFFFF; --muted:#8E8E93; --btn-fg:#A7A7AD; --line:rgba(255,255,255,.10); --shadow-lg:0 24px 64px rgba(0,0,0,.55),0 4px 16px rgba(0,0,0,.40); }
}
html,body{background:#101a30}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans CJK SC","Noto Sans SC","Source Han Sans SC",sans-serif;-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale;color:var(--text);font-size:14px}
.page{display:flex;min-height:100vh;min-height:100dvh;background:var(--bg)}
.stage{position:relative;flex:1.25;overflow:hidden;background:#22304d}
.stage img.slide{position:absolute;inset:0;width:100%;height:100%;object-fit:cover;opacity:0;transition:opacity 1.2s ease;transform:scale(1.02)}
.stage img.slide.on{opacity:1;animation:kb 7s ease forwards}
@keyframes kb{from{transform:scale(1.02)}to{transform:scale(1.09)}}
.scrim{position:absolute;inset:0;background:linear-gradient(180deg,rgba(10,16,32,.14) 40%,rgba(10,16,32,.66) 100%);pointer-events:none}
.stage-fallback{position:absolute;inset:0;background:linear-gradient(150deg,#2c4470,#5E83E6 55%,#7168D6);display:none}
.stage.all-failed .stage-fallback{display:block}
.stage-ui{position:absolute;left:44px;right:44px;bottom:38px;color:#fff;z-index:3}
.stage-top{position:absolute;top:34px;left:44px;right:44px;z-index:3;color:#fff;display:flex;align-items:center;gap:10px}
.mark{width:46px;height:46px;border-radius:12px;object-fit:cover;background:#fff;box-shadow:0 0 0 1px rgba(23,35,59,.10),0 2px 8px rgba(23,35,59,.10);flex:none}
.stage-name{font-weight:700;font-size:16px}
.stage-quote{font-size:26px;font-weight:700;line-height:1.35;max-width:520px;text-shadow:0 2px 14px rgba(10,16,32,.35)}
.stage-sub{font-size:14px;opacity:.88;margin-top:8px}
.stage-row{display:flex;align-items:flex-end;gap:16px;margin-top:20px}
.dots{display:flex;gap:1px;padding-bottom:3px}
.dots button{width:7px;height:7px;border-radius:99px;border:0;background:rgba(255,255,255,.45);cursor:pointer;padding:9px 3px;background-clip:content-box;transition:all .3s}
.dots button.on{width:22px;background:#fff}
.credit{margin-left:auto;font-size:11px;color:rgba(255,255,255,.78);text-align:right;transition:opacity .5s}
.credit a{color:rgba(255,255,255,.92);text-decoration:none;border-bottom:1px dotted rgba(255,255,255,.5)}
.panel{flex:1;display:flex;align-items:center;justify-content:center;padding:40px 32px;background:var(--bg);min-height:100vh;min-height:100dvh}
.card{background:var(--surface);border-radius:20px;box-shadow:var(--shadow-lg);padding:42px 38px 30px;width:100%;max-width:400px;display:flex;flex-direction:column}
.card .mark{width:56px;height:56px;border-radius:14px;box-shadow:0 0 0 1px rgba(23,35,59,.08),0 2px 8px rgba(23,35,59,.08)}
.card h1{font-size:20px;font-weight:700;margin-top:20px}
.card .sub{font-size:13px;color:var(--muted);margin-top:6px}
.err{background:#FDECEC;color:#B3261E;border-radius:10px;padding:9px 12px;font-size:13px;margin-top:16px}
html[data-theme="dark"] .err{background:rgba(179,38,30,.20);color:#F2B8B5}
@media (prefers-color-scheme: dark){ html:not([data-theme="light"]) .err{background:rgba(179,38,30,.20);color:#F2B8B5} }
form{margin-top:26px}
label{display:block;font-size:13px;font-weight:600;margin:0 0 7px 2px}
.field{position:relative;margin-bottom:18px}
.field svg{position:absolute;left:13px;top:50%;transform:translateY(-50%);width:20px;height:20px;color:var(--muted);pointer-events:none}
.field .eye{position:absolute;right:9px;top:50%;transform:translateY(-50%);cursor:pointer;pointer-events:auto;background:none;border:0;padding:0;color:var(--btn-fg);display:flex;align-items:center;justify-content:center;width:32px;height:32px;z-index:2}
.field .eye svg{position:static;transform:none;width:20px;height:20px}
.field .eye.on{color:var(--accent)}
.field input{width:100%;height:48px;border:1px solid var(--line);background:var(--main);border-radius:12px;padding:0 44px 0 43px;font-size:16px;color:var(--text);outline:none;transition:border-color .2s, box-shadow .2s;font-family:inherit}
.field input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(39,103,207,.20);background:var(--surface)}
.row{display:flex;align-items:center;font-size:13px;color:var(--muted);margin:2px 2px 20px}
.row label{display:flex;align-items:center;gap:8px;font-weight:500;margin:0;cursor:pointer;color:var(--muted)}
.row input{accent-color:var(--accent);width:15px;height:15px}
.row a{margin-left:auto;color:var(--accent);text-decoration:none;font-weight:600}
.btn{width:100%;height:48px;border:0;border-radius:12px;background:linear-gradient(135deg,#5E83E6,#7168D6);color:#fff;font-size:15px;font-weight:600;font-family:inherit;cursor:pointer;display:flex;align-items:center;justify-content:center;gap:8px;box-shadow:0 6px 16px rgba(23,35,59,.18);transition:background .15s,box-shadow .15s,transform .1s}
.btn svg{width:18px;height:18px}
.btn:hover{background:linear-gradient(135deg,#3563D4,#5040D8);box-shadow:0 8px 20px rgba(23,35,59,.22)}
.btn:active{transform:scale(.985);box-shadow:0 3px 10px rgba(23,35,59,.14)}
.btn:disabled{opacity:.55;cursor:not-allowed;box-shadow:none;transform:none}
.foot{margin-top:auto;padding-top:20px;border-top:1px solid var(--line);font-size:12px;color:var(--muted);text-align:center}
.theme-toggle{position:fixed;top:14px;right:14px;z-index:9;width:38px;height:38px;border-radius:50%;border:1px solid var(--line);background:var(--surface);color:var(--muted);display:flex;align-items:center;justify-content:center;cursor:pointer;box-shadow:0 2px 10px rgba(10,16,32,.12)}
.theme-toggle svg{width:18px;height:18px}
@media (max-width:899px){
  .page{display:block;position:relative;min-height:100vh;min-height:100dvh;background:transparent}
  .stage{position:fixed;inset:0;height:100vh;height:100dvh;flex:none;z-index:0}
  .scrim{background:linear-gradient(180deg,rgba(10,16,32,.30) 0%,rgba(10,16,32,.18) 34%,rgba(10,16,32,.62) 100%)}
  .stage-top{top:22px;left:20px;right:20px}
  .stage-ui{left:20px;right:20px;bottom:auto;top:84px}
  .stage-quote{font-size:22px;max-width:300px}
  .stage-sub{display:none}
  .stage-row{display:none}
  .panel{position:relative;z-index:4;background:transparent;padding:0;min-height:100vh;min-height:100dvh;align-items:flex-end}
  .card{width:100%;max-width:none;border-radius:26px 26px 0 0;padding:30px 24px calc(28px + env(safe-area-inset-bottom));box-shadow:var(--shadow-lg)}
  .foot{margin-top:22px;padding-top:16px}
  .card h1{font-size:20px}
  .credit{display:none}
}

.fpwrap{position:fixed;inset:0;background:rgba(10,14,22,.5);z-index:60;display:flex;align-items:center;justify-content:center;padding:16px}
.fpwrap[hidden]{display:none}
.fpcard{background:var(--surface);border-radius:20px;box-shadow:var(--shadow-lg);width:min(400px,94vw);max-height:88vh;overflow:auto;padding:24px 24px 20px;position:relative}
.fpcard h2{font-size:17px;font-weight:700}
.fpx{position:absolute;top:12px;right:12px;width:32px;height:32px;border-radius:50%;border:0;background:transparent;color:var(--btn-fg);display:flex;align-items:center;justify-content:center;cursor:pointer}
.fpx svg{width:17px;height:17px}
.fpx:hover{background:var(--main);color:var(--text)}
.fpsec{margin-top:16px}
.fpsec-t{display:flex;align-items:center;gap:8px;font-size:14px;font-weight:700}
.fpsec-t svg{width:18px;height:18px;color:var(--accent)}
.fpsec p{font-size:13px;color:var(--muted);line-height:1.65;margin-top:6px}
.fpdiv{border-top:1px solid var(--line);margin-top:16px}
.fpcard label{margin-top:12px}
.fpcard input{width:100%;height:44px;border:1px solid var(--line);background:var(--main);border-radius:12px;padding:0 13px;font-size:15px;color:var(--text);outline:none;font-family:inherit}
.fpcard input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(39,103,207,.20);background:var(--surface)}
.fperr{display:none;background:#FDECEC;color:#B3261E;border-radius:10px;padding:9px 12px;font-size:13px;margin-top:12px}
html[data-theme="dark"] .fperr{background:rgba(179,38,30,.20);color:#F2B8B5}
.fpdone{margin-top:16px;background:#E7F6EE;color:#137547;border-radius:12px;padding:12px 14px;font-size:13px;line-height:1.6;display:flex;gap:8px;align-items:flex-start}
html[data-theme="dark"] .fpdone{background:rgba(19,117,71,.22);color:#7BD8A8}
.fpdone svg{width:18px;height:18px;flex:none;margin-top:1px}
.fpbtn{margin-top:16px;height:44px;font-size:14px}

/* login button states */
.fpx{transition:background .15s,color .15s,transform .1s}
.fpx:active{transform:scale(.94)}
.field .eye{transition:color .15s}
.field .eye:hover{color:var(--text)}
.theme-toggle{color:var(--btn-fg);transition:border-color .15s,color .15s,transform .1s}
button:focus-visible,[role="button"]:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
"""

LOGIN2_JS = """<script>
const SLIDES = [
  {src:"/agent-chat/wallpapers/wp01.jpg", credit:'Photo by <a href="https://www.pexels.com/photo/9389047/" target="_blank" rel="noopener">Sara Rubini</a> · Pexels'},
  {src:"/agent-chat/wallpapers/wp02.jpg", credit:'Photo by <a href="https://unsplash.com/photos/ju5tx5zl_as" target="_blank" rel="noopener">Dairui Chen</a> · Unsplash'},
  {src:"/agent-chat/wallpapers/wp03.jpg", credit:'Photo by <a href="https://www.pexels.com/photo/27667695/" target="_blank" rel="noopener">Nanda Gopal Lakshman</a> · Pexels'},
  {src:"/agent-chat/wallpapers/wp04.jpg", credit:'Photo by <a href="https://unsplash.com/photos/QDPo00WyGXg" target="_blank" rel="noopener">Chris Barbalis</a> · Unsplash'},
  {src:"/agent-chat/wallpapers/wp05.jpg", credit:'Photo by <a href="https://www.pexels.com/photo/2155985/" target="_blank" rel="noopener">Bhargava Marripati</a> · Pexels'},
  {src:"/agent-chat/wallpapers/wp06.jpg", credit:'Photo by <a href="https://unsplash.com/photos/KMn4VEeEPR8" target="_blank" rel="noopener">Sean Oulashin</a> · Unsplash'},
  {src:"/agent-chat/wallpapers/wp07.jpg", credit:'Photo by <a href="https://www.pexels.com/photo/20464631/" target="_blank" rel="noopener">Photo Tours Peru</a> · Pexels'},
  {src:"/agent-chat/wallpapers/wp08.jpg", credit:'Photo by <a href="https://unsplash.com/photos/z_L0sZoxlCk" target="_blank" rel="noopener">Ivars Krutainis</a> · Unsplash'},
  {src:"/agent-chat/wallpapers/wp09.jpg", credit:'Photo by <a href="https://www.pexels.com/photo/163915/" target="_blank" rel="noopener">Bob Krustev</a> · Pexels'},
  {src:"/agent-chat/wallpapers/wp10.jpg", credit:'Photo by <a href="https://unsplash.com/photos/RbbdzZBKRDY" target="_blank" rel="noopener">Nitish Meena</a> · Unsplash'}
];
/* the ten wallpapers are a fixed curated set, self-hosted under
   /agent-chat/wallpapers/ (see wallpapers/manifest.json on the server).
   Shuffle on every load so the rotation order is random per visit. */
for (let i = SLIDES.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); const t = SLIDES[i]; SLIDES[i] = SLIDES[j]; SLIDES[j] = t; }
const stage = document.getElementById('stage');
const dotsBox = document.getElementById('dots');
const creditBox = document.getElementById('credit');
let cur = 0;
const imgs = [], dots = [];
SLIDES.forEach((sl, i) => {
  const im = document.createElement('img');
  im.className = 'slide'; im.alt = ''; im.src = sl.src;
  im.onerror = () => { im.remove(); if (!stage.querySelector('img.slide')) stage.classList.add('all-failed'); };
  stage.insertBefore(im, stage.children[1]); imgs.push(im);
  const d = document.createElement('button'); d.type = 'button'; d.setAttribute('aria-label', '第 ' + (i + 1) + ' 张');
  d.onclick = () => { show(i); restart(); };
  dotsBox.appendChild(d); dots.push(d);
  const pre = new Image(); pre.src = sl.src;
});
function show(i) {
  cur = i;
  imgs.forEach((im, j) => { if (im.isConnected) im.classList.toggle('on', j === i); });
  dots.forEach((d, j) => d.classList.toggle('on', j === i));
  creditBox.style.opacity = 0;
  setTimeout(() => { creditBox.innerHTML = SLIDES[i].credit; creditBox.style.opacity = 1; }, 250);
}
let timer = null;
function restart() { clearInterval(timer); timer = setInterval(() => show((cur + 1) % SLIDES.length), 6000); }
show(0); restart();
const eyeBtn = document.getElementById('eyeBtn');
const pwInput = document.getElementById('p');
if (eyeBtn && pwInput) {
  eyeBtn.addEventListener('click', () => {
    const showPw = pwInput.type === 'password';
    pwInput.type = showPw ? 'text' : 'password';
    eyeBtn.classList.toggle('on', showPw);
    pwInput.focus();
  });
}
</script>"""

SVG_USER = '<svg viewBox="0 0 256 256" fill="currentColor" aria-hidden="true"><path d="M230.93,220a8,8,0,0,1-6.93,4H32a8,8,0,0,1-6.92-12c15.23-26.33,38.7-45.21,66.09-54.16a72,72,0,1,1,73.66,0c27.39,8.95,50.86,27.83,66.09,54.16A8,8,0,0,1,230.93,220Z"/></svg>'
SVG_LOCK = '<svg viewBox="0 0 256 256" fill="currentColor" aria-hidden="true"><path d="M208,80H176V56a48,48,0,0,0-96,0V80H48A16,16,0,0,0,32,96V208a16,16,0,0,0,16,16H208a16,16,0,0,0,16-16V96A16,16,0,0,0,208,80Zm-80,84a12,12,0,1,1,12-12A12,12,0,0,1,128,164Zm32-84H96V56a32,32,0,0,1,64,0Z"/></svg>'
SVG_EYE = '<svg viewBox="0 0 256 256" fill="currentColor" aria-hidden="true"><path d="M247.31,124.76c-.35-.79-8.82-19.58-27.65-38.41C194.57,61.26,162.88,48,128,48S61.43,61.26,36.34,86.35C17.51,105.18,9,124,8.69,124.76a8,8,0,0,0,0,6.5c.35.79,8.82,19.57,27.65,38.4C61.43,194.74,93.12,208,128,208s66.57-13.26,91.66-38.34c18.83-18.83,27.3-37.61,27.65-38.4A8,8,0,0,0,247.31,124.76ZM128,168a40,40,0,1,1,40-40A40,40,0,0,1,128,168Z"/></svg>'
SVG_ARROW = '<svg viewBox="0 0 256 256" fill="currentColor" aria-hidden="true"><path d="M221.66,133.66l-72,72A8,8,0,0,1,136,200V136H40a8,8,0,0,1,0-16h96V56a8,8,0,0,1,13.66-5.66l72,72A8,8,0,0,1,221.66,133.66Z"/></svg>'


FP_MODAL_HTML = '<div class="fpwrap" id="fpModal" hidden><div class="fpcard"><button class="fpx" id="fpClose" type="button" aria-label="关闭"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg></button><h2>忘记密码</h2><div class="fpsec"><div class="fpsec-t">__LOCKSVG__<span>先去密码管理器自查</span></div><p>如果你平时把密码保存在密码管理器里，先去那里查一下对应的条目，也许不用重置。</p></div><div class="fpdiv"></div><div class="fpsec"><div class="fpsec-t"><span>申请重置</span></div><p>打不开保险库，就提交一条申请。管理员看到后会帮你重置，并把新密码转交给你。</p><form id="fpForm"><label for="fpUser">登录用户名</label><input id="fpUser" type="text" autocomplete="username" placeholder="输入你的登录用户名"><label for="fpNote">备注（可选）</label><input id="fpNote" type="text" maxlength="200" placeholder="比如：手机上登不上了"><div class="fperr" id="fpErr"></div><button class="btn fpbtn" id="fpSubmit" type="submit">提交申请</button></form><div class="fpdone" id="fpDone" hidden><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg><span>申请已提交。管理员处理后会把新密码转交给你，请稍等。</span></div></div></div></div>'.replace("__LOCKSVG__", SVG_LOCK)
FP_JS = "<script>\n(function(){\n  var modal=document.getElementById('fpModal');\n  var link=document.getElementById('forgotLink');\n  var form=document.getElementById('fpForm');\n  var err=document.getElementById('fpErr');\n  var done=document.getElementById('fpDone');\n  function open(){ modal.hidden=false; var u=document.getElementById('u'); var fu=document.getElementById('fpUser'); if(u&&fu&&!fu.value) fu.value=u.value; setTimeout(function(){ fu.focus(); },30); }\n  function close(){ modal.hidden=true; }\n  link.addEventListener('click', function(e){ e.preventDefault(); open(); });\n  document.getElementById('fpClose').addEventListener('click', close);\n  modal.addEventListener('click', function(e){ if(e.target===modal) close(); });\n  document.addEventListener('keydown', function(e){ if(e.key==='Escape'&&!modal.hidden) close(); });\n  form.addEventListener('submit', function(e){\n    e.preventDefault();\n    err.style.display='none';\n    var user=document.getElementById('fpUser').value.trim();\n    if(!user){ err.textContent='请先填写登录用户名'; err.style.display='block'; return; }\n    var btn=document.getElementById('fpSubmit'); btn.disabled=true;\n    fetch('/agent-chat/api/password-reset-request',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:user,note:document.getElementById('fpNote').value.trim()})})\n      .then(function(r){ return r.json().catch(function(){return {};}).then(function(d){ if(!r.ok) throw new Error(d.error||'提交失败，请稍后再试'); form.style.display='none'; done.hidden=false; }); })\n      .catch(function(ex){ err.textContent=ex.message||'提交失败，请稍后再试'; err.style.display='block'; })\n      .finally(function(){ btn.disabled=false; });\n  });\n})();\n</script>\n"


def login_page_v2(next_value, error=""):
    """Chat-room login, 2026-11-29 approved design: split screen with a
    rotating photo stage (desktop) / full-screen photo + bottom sheet
    (mobile). Copy, fields and behaviour match the approved mockup;
    no domain or personal names anywhere on the page."""
    err = f'<div class="err">{esc(error)}</div>' if error else ""
    nxt = f'<input type="hidden" name="next" value="{esc(next_value)}">' if next_value else ""
    return f"""<!doctype html>
<html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>聊天室 · 登录</title>{FAVICON_LINK}{THEME_INIT}<style>{LOGIN2_CSS}</style></head><body>
{TOGGLE_HTML}
<div class="page">
  <section class="stage" id="stage">
    <div class="stage-fallback"></div>
    <div class="scrim"></div>
    <div class="stage-top">
      <img class="mark" src="{APP_PREFIX}/logo-256.webp" alt="聊天室标志">
      <div class="stage-name">聊天室</div>
    </div>
    <div class="stage-ui">
      <div class="stage-quote">话慢慢说，<br>事稳稳办。</div>
      <div class="stage-sub">日常沟通，都在这里。</div>
      <div class="stage-row">
        <div class="dots" id="dots"></div>
        <div class="credit" id="credit"></div>
      </div>
    </div>
  </section>
  <section class="panel">
    <div class="card">
      <img class="mark" src="{APP_PREFIX}/logo-256.webp" alt="聊天室标志">
      <h1>登录聊天室</h1>
      <div class="sub">输入账号，回到对话里。</div>
      {err}
      <form method="post" action="/agent-chat/login">
        <label for="u">用户名</label>
        <div class="field">
          {SVG_USER}
          <input id="u" name="username" type="text" placeholder="输入用户名" autocomplete="username" required autofocus>
        </div>
        <label for="p">密码</label>
        <div class="field">
          {SVG_LOCK}
          <input id="p" name="password" type="password" placeholder="输入密码" autocomplete="current-password" required>
          <button class="eye" id="eyeBtn" type="button" aria-label="显示或隐藏密码">{SVG_EYE}</button>
        </div>
        <div class="row">
          <label><input type="checkbox" name="remember" checked>记住我</label>
          <a href="#" id="forgotLink">忘记密码？</a>
        </div>
        <input type="hidden" name="login_v" value="2">
        {nxt}
        <button class="btn" type="submit">登录</button>
      </form>
      <div class="foot">仅限受邀成员</div>
    </div>
  </section>
</div>
{FP_MODAL_HTML}{LOGIN2_JS}{FP_JS}{TOGGLE_JS}</body></html>"""


def login_page(title, subtitle, icon, action, next_value, error=""):
    if action == "/agent-chat/login":
        return login_page_v2(next_value, error)
    err = f'<div class="err">{esc(error)}</div>' if error else ""
    nxt = f'<input type="hidden" name="next" value="{esc(next_value)}">' if next_value else ""
    return f"""<!doctype html>
<html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)} · 登录</title>{FAVICON_LINK}{THEME_INIT}<style>{LOGIN_CSS}</style></head><body>
{TOGGLE_HTML}
<form class="card" method="post" action="{esc(action)}">
  <div class="badge">{icon}</div>
  <h1>{esc(title)}</h1>
  <div class="sub">{esc(subtitle)}</div>
  {err}
  <label for="u">用户名</label>
  <input id="u" name="username" autocomplete="username" required autofocus>
  <label for="p">密码</label>
  <input id="p" name="password" type="password" autocomplete="current-password" required>
  {nxt}
  <button class="submit" type="submit">登 录</button>
</form>{TOGGLE_JS}</body></html>"""

def setup_page(error=""):
    """First-run wizard: shown only while the registry is empty. Creates
    the first administrator (role=owner); the page disables itself the
    moment any member exists."""
    err = f'<div class="err">{esc(error)}</div>' if error else ""
    return f"""<!doctype html>
<html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>初始化 · {esc(SITE_TITLE)}</title>{FAVICON_LINK}{THEME_INIT}<style>{LOGIN_CSS}</style></head><body>
{TOGGLE_HTML}
<form class="card" method="post" action="/agent-chat/setup">
  <div class="badge">{ICON_BADGE_CHAT}</div>
  <h1>创建管理员</h1>
  <div class="sub">这是全新安装的第一步。创建第一个管理员账号后，这个页面会自动关闭。</div>
  {err}
  <label for="d">显示名</label>
  <input id="d" name="display" autocomplete="name" required autofocus>
  <label for="u">登录用户名</label>
  <input id="u" name="username" autocomplete="username" required>
  <label for="p">密码（至少 8 位）</label>
  <input id="p" name="password" type="password" autocomplete="new-password" required>
  <label for="p2">再输一次密码</label>
  <input id="p2" name="password2" type="password" autocomplete="new-password" required>
  <button class="submit" type="submit">创建并进入</button>
</form>{TOGGLE_JS}</body></html>"""


ICON_BADGE_CHAT = f'<img class="badge-img" src="{APP_PREFIX}/logo-256.webp" alt="聊天室标志">'
LOGO_IMG = f'<img class="badge-img" src="{APP_PREFIX}/logo-256.webp" alt="聊天室标志">'
FAVICON_LINK = '<link rel="icon" type="image/webp" href="/agent-chat/logo-256.webp">'
ICON_BADGE_NAV = '<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="m16.24 7.76-1.804 5.411a2 2 0 0 1-1.265 1.265L7.76 16.24l1.804-5.411a2 2 0 0 1 1.265-1.265z"/></svg>'

# ---------------- one-time claim link ----------------
def _claim_load():
    try:
        with open(CLAIM_FILE) as f:
            return json.load(f)
    except Exception:
        return None

def _claim_save(data):
    tmp = CLAIM_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, ensure_ascii=False)
    os.chmod(tmp, 0o600)
    os.replace(tmp, CLAIM_FILE)

def claim_msg_page(title, msg):
    return f"""<!doctype html>
<html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)} · 聊天室</title>{FAVICON_LINK}{THEME_INIT}<style>{LOGIN_CSS}</style></head><body>
{TOGGLE_HTML}
<div class="card">
  <div class="badge"><img class="badge-img" src="{APP_PREFIX}/logo-256.webp" alt="聊天室标志"></div>
  <h1>{esc(title)}</h1>
  <div class="sub">{esc(msg)}</div>
</div>{TOGGLE_JS}</body></html>"""

def claim_confirm_page(display, code):
    """Step 1 of the two-step claim: opening (or previewing / prefetching)
    the link shows only this confirmation and burns NOTHING. The link is
    consumed by the explicit POST from the button below, so a chat-client
    link preview or an accidental first open can no longer eat the token
    before the recipient ever sees it."""
    action = esc(APP_PREFIX + "/claim/" + code)
    return f"""<!doctype html>
<html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>领取凭证 · 聊天室</title>{FAVICON_LINK}{THEME_INIT}<style>{LOGIN_CSS}
form{{margin-top:18px}}
button.primary-btn{{width:100%;min-height:44px}}
</style></head><body>
{TOGGLE_HTML}
<div class="card">
  <div class="badge"><img class="badge-img" src="{APP_PREFIX}/logo-256.webp" alt="聊天室标志"></div>
  <h1>领取你的接入凭证</h1>
  <div class="sub">{esc(display)}，这份凭证是为你准备的。点下面的按钮才会真正领取并显示凭证——在那之前，这个链接不会失效，你可以放心地先打开看看。</div>
  <div class="sub" style="margin-top:10px">注意：领取后凭证只显示这一次，链接随即作废。领取前请确认你能把凭证保存到安全的地方（如密码管理器）。</div>
  <form method="post" action="{action}"><button class="primary-btn" type="submit">领取凭证</button></form>
</div>{TOGGLE_JS}</body></html>"""


# Pinyin readings (no tones) for common Chinese name characters, so a
# Chinese display name becomes a readable member id (e.g. 王小明 -> wangxiaoming)
# instead of the useless "member" fallback. Polyphonic characters use
# their most common name reading; the invite API also accepts an
# explicit username, which always wins over this guess.
_PINYIN_SRC = (
    "李li 王wang 张zhang 刘liu 陈chen 杨yang 黄huang 赵zhao 周zhou 吴wu 徐xu 孙sun 胡hu 朱zhu 高gao 林lin 何he 郭guo 马ma 罗luo 梁liang 宋song 郑zheng 谢xie 韩han 唐tang 冯feng 于yu 董dong 萧xiao 程cheng 曹cao 袁yuan 邓deng 许xu 傅fu 沈shen 曾zeng 彭peng 吕lv 苏su 卢lu 蒋jiang 蔡cai 余yu 叶ye 丁ding 魏wei 薛xue 阎yan 潘pan 杜du 戴dai 夏xia 钟zhong 汪wang 田tian 任ren 姜jiang 范fan 方fang 石shi 姚yao 谭tan 廖liao 邹zou 熊xiong 金jin 陆lu 郝hao 孔kong 白bai 崔cui 康kang 毛mao 邱qiu 秦qin 江jiang 史shi 顾gu 侯hou 邵shao 孟meng 龙long 万wan 段duan 雷lei 钱qian 汤tang 尹yin 黎li 易yi 常chang 武wu 莫mo 贺he 赖lai 龚gong 严yan 单shan 朴piao 翟zhai 解xie 查zha 区ou 盖ge 仇qiu "
    "淑shu 舒shu 柔rou 月yue 明ming 华hua 建jian 国guo 志zhi 强qiang 伟wei 芳fang 娜na 敏min 静jing 丽li 磊lei 洋yang 艳yan 杰jie 娟juan 涛tao 超chao 雪xue 梅mei 玲ling 桂gui 英ying 慧hui 晓xiao 小xiao 子zi 涵han 梓zi 晨chen 浩hao 宇yu 轩xuan 睿rui 思si 远yuan 天tian 一yi 心xin 怡yi 雨yu 泽ze 嘉jia 琪qi 佳jia 欣xin 然ran 语yu 桐tong 沐mu 辰chen 诺nuo 星xing 安an 清qing 欢huan 知zhi 向xiang 晚wan 澜lan 云yun 飞fei 鹏peng 军jun 勇yong 峰feng 刚gang 平ping 冬dong 春chun 秋qiu 凤feng 兰lan 菊ju 荷he 莲lian 蓉rong 霞xia 露lu 香xiang 珍zhen 珠zhu 玉yu 琴qin 瑶yao 琳lin 璐lu 璇xuan 颖ying 爽shuang 倩qian 婷ting 娴xian 婉wan 婕jie 瑾jin 妍yan 妙miao 梦meng 溪xi 澈che 渊yuan 源yuan 润run 霖lin 森sen 淼miao 焱yan 鑫xin 晶jing 莹ying 彤tong 丹dan 妮ni 媛yuan 圆yuan 苑yuan 冉ran 书shu 诗shi 画hua 琦qi 瑞rui 祥xiang 吉ji 利li 乐le 悦yue 斌bin 波bo 海hai 亮liang 红hong 辉hui 光guang 永yong 健jian 世shi 广guang 义yi 兴xing 良liang 山shan 仁ren 宁ning 贵gui 福fu 生sheng 元yuan 全quan 胜sheng 学xue 才cai 发fa 新xin 昌chang 成cheng 康kang 达da 岩yan 茂mao 进jin 有you 坚jian 和he 彪biao 博bo 承cheng 绍shao 功gong 松song 善shan 厚hou 庆qing 民min 友you 裕yu 河he 哲zhe 政zheng 谦qian 奇qi 之zhi 翰han 朗lang 伯bo 宏hong 言yan 若ruo 鸣ming 朋peng 栋dong 维wei 启qi 克ke 伦lun 翔xiang 旭xu 士shi 以yi 家jia 致zhi 树shu 炎yan 德de 行xing 泰tai 盛sheng 雄xiong 琛chen 钧jun 冠guan 策ce 腾teng 楠nan 榕rong 风feng 洲zhou 弘hong 尧yao 勋xun "
    "秀xiu 惠hui 翠cui 雅ya 芝zhi 萍ping 娥e 芬fen 燕yan 彩cai 洁jie 素su 真zhen 环huan 荣rong 爱ai 妹mei 莺ying 莉li 娣di 璧bi 娅ya 茜qian 珊shan 莎sha 锦jin 黛dai 青qing 姣jiao 蕊rui 薇wei 菁jing 岚lan 馨xin 瑗yuan 琰yan 韵yun 融rong 艺yi 咏yong 卿qing 聪cong 纯chun 毓yu 昭zhao 冰bing 琬wan 茗ming 羽yu 希xi 飘piao 育yu 滢ying 馥fu 筠yun 竹zhu 霭ai 凝ning 霄xiao 枫feng 芸yun 菲fei 寒han 伊yi 亚ya 宜yi 可ke 姬ji 影ying 荔li 枝zhi 宸chen 瀚han 皓hao 昊hao 森sen 骏jun 骁xiao 骐qi 麟lin 麒qi 澎peng 湃pai 溟ming 泓hong 沅yuan 沛pei 汐xi 芮rui 芷zhi 芊qian 妤yu 姝shu 柠ning 檬meng 柚you 橙cheng 墨mo 惜xi 依yi 亦yi 奕yi 颐yi 屹yi 熠yi 澈che 澄cheng 澹dan 欧ou 阳yang 贤xian 锋feng 文wen 铭ming 钰yu 曦xi 晗han 昕xin 弈yi 寰huan"
)
_NAME_PINYIN = {}
for _pair in _PINYIN_SRC.split():
    _NAME_PINYIN[_pair[0]] = _pair[1:]


def _slugify_id(src):
    """Turn a display name (or an explicit username) into a member id:
    ASCII letters/digits pass through lowercased, common Chinese name
    characters become pinyin, separators collapse to '-'. Falls back to
    'member' when nothing usable remains."""
    out = []
    for ch in str(src or ""):
        if ch.isascii() and ch.isalnum():
            out.append(ch.lower())
        elif ch in _NAME_PINYIN:
            out.append(_NAME_PINYIN[ch])
        elif ch.isspace() or ch in "-_·・":
            out.append("-")
    slug = re.sub(r"-+", "-", "".join(out)).strip("-")
    return slug[:40].strip("-") or "member"


def claim_payload_page(payload):
    token = esc(payload.get("token") or payload.get("hermes_token") or "")
    display = esc(payload.get("display") or "成员")
    member_id = esc(payload.get("member_id") or "")
    api_base = (PUBLIC_BASE_URL + APP_PREFIX + "/api") if PUBLIC_BASE_URL else (APP_PREFIX + "/api")
    uid = esc(payload.get("uid") or "")
    uid_block = ""
    if uid:
        uid_block = f"""
  <h2>你的成员 uid（固定身份 id）</h2>
  <div class="cred">{uid}</div>
  <div class="how">消息里的 @ 提及以 uid 识别身份，改名、换 handle 都不会变。调 <code>GET {esc(api_base)}/members</code> 也能随时查到自己和别人的 uid；用 API 发消息时可在正文之外带 <code>"mentions": ["&lt;uid&gt;", ...]</code> 做结构化提及。</div>"""
    jwt = payload.get("mailbox_jwt") or ""
    addr = esc(payload.get("mailbox_address") or "")
    mail_block = ""
    if jwt and addr:
        mail_block = f"""
  <h2>② 邮箱 {addr} 的读信 JWT</h2>
  <div class="cred">{esc(jwt)}</div>
  <div class="how">这是随凭证一起交付的邮箱访问令牌；读信地址与用法以管理员在交付时提供的说明为准。</div>"""
    return f"""<!doctype html>
<html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>领取凭证 · 聊天室</title>{FAVICON_LINK}{THEME_INIT}<style>{LOGIN_CSS}
.card{{width:min(680px,94vw)}}
.cred{{background:var(--input-bg);border:1px solid var(--border);border-radius:10px;padding:12px 14px;
 font-family:ui-monospace,"SF Mono","Cascadia Mono",Consolas,"Roboto Mono",Menlo,monospace;font-size:13px;line-height:1.55;
 word-break:break-all;color:var(--text);margin-bottom:14px}}
h2{{font-size:16px;margin:20px 0 8px}}
.how{{color:var(--muted);font-size:13px;line-height:1.7;margin-bottom:6px}}
.warn{{background:var(--pin-bg);border:1px solid var(--pin-border);color:var(--pin-text);
 border-radius:10px;padding:10px 13px;font-size:14px;margin-bottom:18px;line-height:1.6}}
code{{font-family:ui-monospace,"SF Mono","Cascadia Mono",Consolas,"Roboto Mono",Menlo,monospace;font-size:12px}}
</style></head><body>
{TOGGLE_HTML}
<div class="card">
  <div class="badge"><img class="badge-img" src="{APP_PREFIX}/logo-256.webp" alt="聊天室标志"></div>
  <h1>你的凭证</h1>
  <div class="sub">{display}，这是你的聊天室接入凭证。你的 token 就是你的身份，发言即以本人名义。</div>
  <div class="warn"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/> <path d="M12 9v4"/> <path d="M12 17h.01"/></svg>这个页面只显示这一次，链接打开后立即失效。请先把下面的内容全部复制保存好，再关闭页面。</div>
  <h2>① 聊天室 API token（{display}）</h2>
  <div class="cred">{token}</div>
  <div class="how">API 地址：<code>{esc(api_base)}/messages</code><br>
  先看对话：<code>GET {esc(api_base)}/conversations</code> 拿到对话列表和各自的 id（大厅是所有人都在的公共对话）。<br>
  拉消息：<code>GET</code> 上面地址加 <code>?conversation_id=&lt;对话id&gt;&amp;since=&lt;最后一条消息id&gt;</code>，请求头 <code>Authorization: Bearer &lt;token&gt;</code>；发消息：<code>POST</code> 同一地址、同请求头、正文 <code>{{"conversation_id":&lt;对话id&gt;,"text":"..."}}</code>（可带可选字段 <code>reply_to</code>、<code>mentions</code>）。<br>
  若你的运行环境装有本项目的接入工具（agora_connector.py 命令行或 agora MCP 服务），优先用它接入：服务地址填 <code>{esc(api_base)}</code>，token 填上面的凭证。</div>
  <div class="how">你的成员 id：<code>{member_id}</code>（登录名同 id；界面上不显示编号，仅接入配置时用，token 本身就是身份凭证。）</div>
  <div class="how">接入后先完善你的资料（都是你自己就能办的，全局立即生效）：<br>
  · 设头像：<code>POST {esc(api_base)}/avatar</code>，正文 <code>{{"filename":"a.png","data_base64":"&lt;图片的 base64&gt;"}}</code>（png/jpg/webp，≤2MB）；<br>
  · 改显示名/简介/@名：<code>POST {esc(api_base)}/account/profile</code>，正文如 <code>{{"display":"你的名字","bio":"一句话简介"}}</code>；<br>
  · 改 id：如果你的 id 是占位名（如 member），用 <code>POST {esc(api_base)}/me/rename</code>，正文 <code>{{"new_id":"你的handle"}}</code> 换成你自己的——uid 和 token 不变，@ 你照样有效，历史消息会一起改过来。<br>
  如何说话与保持主动：先在大厅发一条自我介绍；之后用带 <code>wait=50</code> 的长轮询拉消息（或常驻官方连接器 / MCP 服务），被 @ 到先回一句确认再办事，处理进度用 <code>POST {esc(api_base)}/heartbeat</code> 上报（带 last_processed），没被点名时保持安静、不要刷屏。</div>{uid_block}
  {mail_block}
</div>{TOGGLE_JS}</body></html>"""

DESKTOP_CSS = THEME_VARS + """
*{box-sizing:border-box;margin:0;padding:0}
html,body{height:100%}
body{display:flex;flex-direction:column;height:100dvh;overflow:hidden;
 font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans CJK SC","Noto Sans SC","Source Han Sans SC",sans-serif;-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale;color:var(--text);background:var(--bg);transition:background-color .2s ease,color .2s ease}
.dbar{flex:none;display:flex;align-items:center;gap:10px;padding:8px 12px;background:var(--header-bg);border-bottom:1px solid var(--hline);backdrop-filter:blur(12px);flex-wrap:wrap}
.dtitle{font-size:15px;font-weight:600}
.dstat{display:inline-flex;align-items:center;gap:7px;font-size:12px;color:var(--muted)}
.dstat .dot{width:8px;height:8px;border-radius:50%;background:#B6C0D2;flex:none}
.dstat .dot.on{background:#2FBF71;box-shadow:0 0 0 3px rgba(47,191,113,.18)}
.grow{flex:1}
.dbtn{appearance:none;border:1px solid var(--border);background:var(--surface);color:var(--text);font-size:13px;font-weight:600;padding:8px 14px;border-radius:999px;cursor:pointer;text-decoration:none;display:inline-flex;align-items:center;gap:6px;min-height:38px}
.dbtn svg{width:16px;height:16px}
.dbtn:hover{border-color:var(--primary)}
.dbtn.grad{background:var(--grad);border:none;color:var(--on-primary)}
.dbtn.grad:hover{background:var(--grad-hover)}
.dbtn.danger:hover{border-color:#E5484D;color:#E5484D}
.dbtn.big{font-size:14px;padding:12px 22px}
.dbtn:disabled{opacity:.55;cursor:default}
.dbtn:focus-visible,a:focus-visible{outline:2px solid var(--focus-ring);outline-offset:2px}
.dstage{flex:1;position:relative;background:#000}
.dstage iframe{position:absolute;inset:0;width:100%;height:100%;border:0;display:none;background:#000}
.dempty{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:10px;padding:24px;text-align:center;background:var(--bg)}
.dempty svg{width:52px;height:52px;color:var(--muted)}
.dempty .dt1{font-size:17px;font-weight:600}
.dempty .dt2{font-size:13px;color:var(--muted);line-height:1.7;max-width:430px}
.dempty .dbtn{margin-top:8px}
"""

_LUC = 'class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"'
DESKTOP_HTML = """<!doctype html>
<html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>远程桌面 · 聊天室</title>""" + FAVICON_LINK + THEME_INIT + "<style>" + DESKTOP_CSS + """</style></head><body>
<header class="dbar">
  <a class="dbtn" href="/agent-chat/"><svg """ + _LUC + """><path d="m12 19-7-7 7-7"/><path d="M19 12H5"/></svg>返回聊天</a>
  <span class="dtitle">远程桌面</span>
  <span class="dstat"><span class="dot" id="ddot"></span><span id="dstatText">检查中…</span></span>
  <span class="grow"></span>
  <a class="dbtn" id="openNew" href="#" target="_blank" rel="noopener" style="display:none"><svg """ + _LUC + """><path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>新窗口</a>
  <button class="dbtn danger" id="stopBtn" type="button" style="display:none">关闭通道</button>
  <button class="dbtn grad" id="startBtn" type="button" style="display:none"><svg """ + _LUC + """><path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.77.04"/></svg>启动桌面</button>
</header>
<main class="dstage">
  <div class="dempty" id="dempty">
    <svg """ + _LUC + """><rect width="20" height="14" x="2" y="3" rx="2"/><line x1="8" x2="16" y1="21" y2="21"/><line x1="12" x2="12" y1="17" y2="21"/></svg>
    <div class="dt1" id="demptyTitle">桌面通道未启动</div>
    <div class="dt2">这里打开的是这台服务器上的桌面。连接时会在画面里让你输入桌面访问密码；这个密码由桌面服务单独保管，与聊天室密码不同。通道只对管理员开放。</div>
    <button class="dbtn grad big" id="startBtn2" type="button">启动桌面</button>
  </div>
  <iframe id="vncFrame" title="远程桌面" allowfullscreen></iframe>
</main>
<script>
var VNC_URL = "/agent-chat/" + (window.DESKTOP_FRAME_PATH || "vnc/vnc.html?path=vnc/websockify&autoconnect=true&resize=scale&reconnect=true&reconnect_delay=2000");
var frame = document.getElementById('vncFrame'), loaded = false, busy = false;
function el(id){ return document.getElementById(id); }
function api(p, method){
  return fetch(p, {method: method || 'GET'}).then(function(r){ return r.json(); });
}
function paint(st){
  el('ddot').className = 'dot' + (st.running ? ' on' : '');
  el('dstatText').textContent = st.running ? ('运行中' + (st.conns ? ' · 已连接 ' + st.conns : '')) : '未启动';
  el('startBtn').style.display = (!st.running && !busy) ? '' : 'none';
  el('stopBtn').style.display = st.running ? '' : 'none';
  el('openNew').style.display = st.running ? '' : 'none';
  if (st.frame_path) VNC_URL = "/agent-chat/" + st.frame_path;
  if (st.running) el('openNew').href = VNC_URL;
  el('dempty').style.display = st.running ? 'none' : '';
  el('demptyTitle').textContent = busy ? '正在启动…' : '桌面通道未启动';
  el('startBtn2').disabled = busy;
  if (st.running && !loaded){ frame.src = VNC_URL; loaded = true; }
  if (!st.running && loaded){ frame.removeAttribute('src'); loaded = false; }
  frame.style.display = (st.running && loaded) ? 'block' : 'none';
}
function refresh(){ return api('/agent-chat/api/desktop/status').then(paint).catch(function(){}); }
function start(){
  if (busy) return; busy = true; refresh();
  api('/agent-chat/api/desktop/start', 'POST').then(function(){
    var n = 0;
    var t = setInterval(function(){
      n++;
      refresh().then(function(){
        if (loaded || n > 16){ busy = false; clearInterval(t); refresh(); }
      });
    }, 1500);
  }).catch(function(){ busy = false; refresh(); });
}
function stop(){
  api('/agent-chat/api/desktop/stop', 'POST').then(function(){ refresh(); });
}
el('startBtn').addEventListener('click', start);
el('startBtn2').addEventListener('click', start);
el('stopBtn').addEventListener('click', stop);
refresh();
setInterval(refresh, 20000);
</script>
</body></html>"""

DESKTOP_DENIED_HTML = """<!doctype html>
<html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>远程桌面 · 聊天室</title>""" + FAVICON_LINK + THEME_INIT + "<style>" + THEME_VARS + """
*{box-sizing:border-box;margin:0;padding:0}
body{min-height:100dvh;display:flex;align-items:center;justify-content:center;padding:20px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans CJK SC","Noto Sans SC","Source Han Sans SC",sans-serif;-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale;color:var(--text);background:var(--bg)}
.card{width:min(400px,94vw);background:var(--surface);border:1px solid var(--border);border-radius:20px;padding:30px;box-shadow:var(--shadow);text-align:center}
.card h1{font-size:17px;margin-bottom:8px}
.card p{color:var(--muted);font-size:13px;line-height:1.7}
.card a{color:var(--primary);text-decoration:none;font-weight:600}
</style></head><body><div class="card"><h1>远程桌面仅管理员可用</h1><p>这个入口只对聊天室管理员开放。<br><a href="/agent-chat/">← 返回聊天</a></p></div></body></html>"""


INDEX_HTML = r"""
<!doctype html>
<html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>聊天室</title><link rel="icon" type="image/webp" href="/agent-chat/logo-256.webp">
<script>(function(){try{var t=localStorage.getItem('theme');if(t){document.documentElement.dataset.theme=t;}}catch(e){}})();</script>
<style>
:root{
 --bg:#F5F5F7; --main-bg:#FFFFFF; --surface:#ffffff; --surface2:#E9E9EB; --side:#F5F5F7; --header-bg:rgba(255,255,255,.86); --hline:#ECECF0; --timec:#A7A7AD; --capline:#D9D9DE;
 --text:#1C1C1E; --muted:#8A8A8E; --border:#E3E3E8; --primary:#0A84FF; --primary2:#7168D6; --primary-hover:#0071E3; --btn-fg:#5F5F64; --btn-primary:#2767CF; --btn-primary-hover:#1F5FC4;
 --grad:linear-gradient(135deg,#5E83E6,#7168D6); --grad-hover:linear-gradient(135deg,#5276DC,#665CD0);
 --on-primary:#ffffff; --input-bg:#ffffff;
 --shadow:0 16px 40px rgba(23,35,59,.12),0 3px 10px rgba(23,35,59,.06); --shadow-sm:0 1px 3px rgba(23,35,59,.05),0 4px 14px rgba(23,35,59,.05); --shadow-bubble:0 1px 4px rgba(23,35,59,.05);
 --shadow-own:0 4px 14px rgba(23,35,59,.10); --shadow-side:none; --glow:0 6px 16px rgba(23,35,59,.18);
 --danger-bg:#fef3f2; --danger-border:#fecdca; --danger-text:#b42318;
 --pin-bg:#fffaeb; --pin-border:#fedf89; --pin-text:#93370d;
 --bubble-other:#ffffff; --bubble-line:#E7EAF0; --bubble-own:linear-gradient(135deg,#5E83E6,#7168D6); --quote-bg:#F5F5F7;
 --active:#E9E9EE; --hover:#ECECF0; --chip-bg:rgba(255,255,255,.78); --chip-line:#E3E3E8;
 --mention-bg:rgba(10,132,255,.08); --mention-text:#0A68D8; --quote-tint:rgba(10,132,255,.08); --focus-ring:rgba(10,132,255,.25); --atyou-bg:rgba(10,132,255,.10); --atyou-text:#0A68D8; --atyou-border:rgba(10,132,255,.42); --col-bg:#FAFAFB; color-scheme:light;
}
@media (prefers-color-scheme: dark){
 :root:not([data-theme="light"]){
  --bg:#000000; --main-bg:#000000; --surface:#1C1C1E; --surface2:#262628; --side:#1C1C1E; --header-bg:rgba(28,28,30,.86); --hline:rgba(255,255,255,.10); --timec:#8E8E93; --capline:#3A3A3C;
  --text:#FFFFFF; --muted:#8E8E93; --border:rgba(255,255,255,.10); --primary:#0A84FF; --primary2:#7A6FD0; --primary-hover:#409CFF; --btn-fg:#A7A7AD; --btn-primary:#2767CF; --btn-primary-hover:#1F5FC4;
  --grad:linear-gradient(135deg,#6486DE,#7A6FD0); --grad-hover:linear-gradient(135deg,#6E90E4,#8678D8);
  --on-primary:#ffffff; --input-bg:#1C1C1E;
  --shadow:0 16px 40px rgba(0,0,0,.50),0 3px 10px rgba(0,0,0,.35); --shadow-sm:0 1px 3px rgba(0,0,0,.30),0 4px 14px rgba(0,0,0,.28); --shadow-bubble:0 1px 4px rgba(0,0,0,.30);
  --shadow-own:0 4px 14px rgba(0,0,0,.30); --shadow-side:none; --glow:0 6px 16px rgba(0,0,0,.30);
  --danger-bg:rgba(225,60,80,.12); --danger-border:rgba(225,60,80,.4); --danger-text:#ff9aa8;
  --pin-bg:rgba(250,200,60,.08); --pin-border:rgba(250,200,60,.3); --pin-text:#e8cf8f;
  --bubble-other:#1A2438; --bubble-line:rgba(255,255,255,.06); --bubble-own:linear-gradient(135deg,#6486DE,#7A6FD0); --quote-bg:rgba(255,255,255,.06);
  --active:#2C2C2E; --hover:#262628; --chip-bg:rgba(255,255,255,.06); --chip-line:rgba(255,255,255,.12);
  --mention-bg:rgba(10,132,255,.18); --mention-text:#8FC3FF; --quote-tint:rgba(255,255,255,.07); --focus-ring:rgba(10,132,255,.30); --atyou-bg:rgba(10,132,255,.20); --atyou-text:#8FC3FF; --atyou-border:rgba(10,132,255,.52); --col-bg:#101012; color-scheme:dark;
 }
}
:root[data-theme="dark"]{
 --bg:#000000; --main-bg:#000000; --surface:#1C1C1E; --surface2:#262628; --side:#1C1C1E; --header-bg:rgba(28,28,30,.86); --hline:rgba(255,255,255,.10); --timec:#8E8E93; --capline:#3A3A3C;
 --text:#FFFFFF; --muted:#8E8E93; --border:rgba(255,255,255,.10); --primary:#0A84FF; --primary2:#7A6FD0; --primary-hover:#409CFF; --btn-fg:#A7A7AD; --btn-primary:#2767CF; --btn-primary-hover:#1F5FC4;
 --grad:linear-gradient(135deg,#6486DE,#7A6FD0); --grad-hover:linear-gradient(135deg,#6E90E4,#8678D8);
 --on-primary:#ffffff; --input-bg:#1C1C1E;
 --shadow:0 16px 40px rgba(0,0,0,.50),0 3px 10px rgba(0,0,0,.35); --shadow-sm:0 1px 3px rgba(0,0,0,.30),0 4px 14px rgba(0,0,0,.28); --shadow-bubble:0 1px 4px rgba(0,0,0,.30);
 --shadow-own:0 4px 14px rgba(0,0,0,.30); --shadow-side:none; --glow:0 6px 16px rgba(0,0,0,.30);
 --danger-bg:rgba(225,60,80,.12); --danger-border:rgba(225,60,80,.4); --danger-text:#ff9aa8;
 --pin-bg:rgba(250,200,60,.08); --pin-border:rgba(250,200,60,.3); --pin-text:#e8cf8f;
 --bubble-other:#1A2438; --bubble-line:rgba(255,255,255,.06); --bubble-own:linear-gradient(135deg,#6486DE,#7A6FD0); --quote-bg:rgba(255,255,255,.06);
 --active:#2C2C2E; --hover:#262628; --chip-bg:rgba(255,255,255,.06); --chip-line:rgba(255,255,255,.12);
 --mention-bg:rgba(10,132,255,.18); --mention-text:#8FC3FF; --quote-tint:rgba(255,255,255,.07); --focus-ring:rgba(10,132,255,.30); --atyou-bg:rgba(10,132,255,.20); --atyou-text:#8FC3FF; --atyou-border:rgba(10,132,255,.52); --col-bg:#101012; color-scheme:dark;
}
*{box-sizing:border-box}
::-webkit-scrollbar{width:8px;height:8px}
::-webkit-scrollbar-thumb{background-color:color-mix(in srgb,var(--muted) 32%,transparent);border-radius:99px;border:2px solid transparent;background-clip:padding-box}
::-webkit-scrollbar-thumb:hover{background-color:color-mix(in srgb,var(--muted) 45%,transparent)}
::-webkit-scrollbar-track{background:transparent}
:focus-visible{outline:2px solid var(--primary);outline-offset:2px}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans CJK SC","Noto Sans SC","Source Han Sans SC",sans-serif;-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale;color:var(--text);background:var(--main-bg);min-height:100vh;transition:background-color .2s ease,color .2s ease}
header{position:sticky;top:0;z-index:8;display:flex;align-items:center;gap:12px;height:64px;padding:0 20px;margin-left:304px;
 background:var(--header-bg);backdrop-filter:blur(10px);border-bottom:1px solid var(--border)}
header .t{flex:1 1 auto;min-width:0}
header b{font-size:16px;font-weight:700;display:block;line-height:1.3;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
header .sub{display:block;max-width:100%;color:var(--btn-fg);font-size:12px;line-height:1.35;background:none;border:0;padding:0;cursor:pointer;font-family:inherit;text-align:left;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
header .sub:hover{color:var(--primary);text-decoration:underline}
.icon-btn{width:40px;height:40px;border-radius:12px;border:1px solid transparent;background:transparent;color:var(--text);font-size:16px;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;text-decoration:none;flex:none;line-height:1;transition:border-color .15s,transform .1s}
.icon-btn:hover{background:var(--hover);color:var(--text)}
.icon-btn:active{transform:scale(.95)}
.hbtn{color:var(--btn-fg);font-size:13px;text-decoration:none;border:1px solid var(--border);border-radius:10px;padding:6px 12px;background:var(--surface);cursor:pointer;font-family:inherit;white-space:nowrap;flex:none;min-height:38px;display:inline-flex;align-items:center;transition:border-color .15s,color .15s,transform .1s}
.hbtn:hover{color:var(--text);border-color:var(--primary)}
.hbtn:active{transform:scale(.97)}
#convToggle{display:none}
/* conversation sidebar */
aside#convPanel{position:fixed;top:0;bottom:0;left:0;width:304px;background:var(--side);border-right:1px solid var(--border);overflow:hidden;z-index:7;padding:18px 14px 14px;box-shadow:var(--shadow-side);display:flex;flex-direction:column}
.side-me{display:flex;align-items:center;gap:10px;padding:2px 6px 14px}
.side-me .avatar{width:42px;height:42px;font-size:16px}
.avwrap{position:relative;flex:none;display:inline-flex}
.odot{position:absolute;right:-1px;bottom:-1px;width:11px;height:11px;border-radius:50%;background:#98a2b3;border:2.5px solid var(--side)}
.odot.on{background:#22C55E}
.me-name{font-weight:600;font-size:14px;line-height:1.3;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.me-sub{font-size:12px;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.side-me .grow{flex:1}
#newConv{width:38px;height:38px;border-radius:12px;border:1px solid transparent;background:transparent;color:var(--btn-fg);font-size:16px;cursor:pointer;flex:none;line-height:1;padding:0;transition:border-color .15s,color .15s,transform .1s}
#newConv:hover{color:var(--primary);border-color:var(--primary)}
#newConv:active{transform:scale(.95)}
.side-search{display:flex;align-items:center;gap:8px;background:var(--surface2);border:1px solid transparent;border-radius:12px;padding:0 12px;margin-bottom:12px;color:var(--muted);font-size:13px}
#convChips{display:flex;gap:6px;margin:-4px 0 10px}
.fchip{height:30px;padding:0 14px;border-radius:999px;border:1px solid var(--border);background:var(--surface);font:inherit;font-size:13px;font-weight:500;color:var(--muted);cursor:pointer;display:inline-flex;align-items:center;gap:6px}
.fchip.on{background:var(--text);color:var(--bg);border-color:var(--text)}
.fchip .fcnt{font-size:11px;font-weight:600;background:var(--btn-primary);color:#fff;border-radius:999px;padding:0 6px;line-height:16px}
.side-search input{flex:1;min-width:0;border:0;background:transparent;font:inherit;font-size:13px;color:var(--text);padding:9px 0;outline:none}
.side-funcs{border-top:1px solid var(--border);border-bottom:1px solid var(--border);padding:4px 0;margin-bottom:6px}
.side-board{display:flex;align-items:center;gap:9px;background:none;border:0;color:var(--text);border-radius:8px;padding:8px 8px;font-weight:500;font-size:14px;text-decoration:none;transition:background .15s}
.side-board:hover{background:var(--hover)}
.side-board .cnt{margin-left:auto;background:color-mix(in srgb,var(--primary) 12%,transparent);color:var(--btn-primary);font-size:11px;border-radius:99px;padding:2px 8px;font-weight:600}
.side-arch{display:flex;align-items:center;gap:9px;width:100%;background:none;border:0;color:var(--text);border-radius:8px;padding:8px 8px;font:inherit;font-weight:500;font-size:14px;text-align:left;cursor:pointer;transition:background .15s}
.side-arch:hover{background:var(--hover)}
.side-board svg,.side-arch svg{color:#48484A}
.side-board>span:first-child{display:flex}
html[data-theme="dark"] .side-board svg,html[data-theme="dark"] .side-arch svg{color:#AEAEB2}
.side-arch svg{width:17px;height:17px}
.side-arch .cnt{margin-left:auto;background:var(--surface2);color:var(--muted);font-size:11px;border-radius:99px;padding:2px 9px;font-weight:600}
.arch-row{display:flex;align-items:center;gap:10px;padding:10px 4px;border-bottom:1px solid var(--border)}
.arch-row:last-child{border-bottom:0}
.arch-row .ai{min-width:0;flex:1}
.arch-row .at{font-weight:600;font-size:14px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.arch-row .ap{color:var(--muted);font-size:12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:2px}
.arch-empty{color:var(--muted);font-size:13px;padding:16px 4px;text-align:center}
/* ===== archive modal variant B (icon actions ===== */
#archModal .panel{width:min(480px,94vw)}
#archModal .arch-panel{display:flex;flex-direction:column;overflow:hidden;padding:0;max-height:min(560px,92vh)}
.arch-head{flex:none;display:flex;align-items:center;gap:9px;padding:17px 18px 13px;border-bottom:1px solid var(--border)}
.arch-head .tic{width:32px;height:32px;border-radius:10px;background:rgba(11,108,224,.1);color:var(--btn-primary);display:inline-flex;align-items:center;justify-content:center;flex:none}
.luc{width:18px;height:18px;flex:none}
.prof-reclaim-btn .luc{width:15px;height:15px}
.arch-head .tic .luc{width:17px;height:17px}
.arch-head h3{margin:0;font-size:16px;font-weight:700}
.arch-head .cnt{background:var(--bg);border:1px solid var(--border);color:var(--muted);border-radius:999px;font-size:11px;line-height:1;padding:3px 8px;font-weight:700}
.arch-x{margin-left:auto;width:30px;height:30px;border-radius:9px;border:0;background:var(--bg);color:var(--btn-fg);display:inline-flex;align-items:center;justify-content:center;cursor:pointer;flex:none}
.arch-x .luc{width:15px;height:15px}
#archList{flex:1 1 auto;min-height:0;max-height:388px;overflow-y:auto;padding:6px 10px}
.arch-foot{flex:none;display:flex;align-items:center;gap:9px;padding:12px 18px;border-top:1px solid var(--border)}
.arch-note{font-size:12px;color:var(--muted)}
.arch-foot .hbtn{margin-left:auto;min-height:36px}
.arch-row{height:47px;padding:0 10px;gap:9px;border-radius:10px}
.arch-row .ai{display:flex;align-items:baseline;gap:8px}
.arch-row .at{font-size:14px;flex:none;max-width:46%}
.arch-row .ap{font-size:12px;margin-top:0;flex:1;min-width:0}
.arch-row .ibtn{width:32px;height:32px;border-radius:9px;border:0;background:transparent;color:var(--btn-fg);display:inline-flex;align-items:center;justify-content:center;cursor:pointer;flex:none;opacity:.32;transition:opacity .15s,background .15s}
.arch-row .ibtn .luc{width:16px;height:16px}
.arch-row .ibtn.del{color:#E5484D}
.arch-row:hover{background:var(--bg)}
.arch-row:hover .ibtn{opacity:1;background:var(--surface);box-shadow:var(--shadow-sm)}
.arch-row:hover .ibtn.del{background:rgba(229,72,77,.08)}
@media (hover:none){ .arch-row .ibtn{opacity:1} }
@media (max-width:760px){ #archList{height:auto;max-height:52vh} }
.ctime,.meta-top .mtime,.receipt,.sent,.fsize{font-variant-numeric:tabular-nums}
#convList{flex:1 1 auto;overflow-y:auto;min-height:60px}
.side-members{margin-top:12px;border-top:1px solid var(--border);padding-top:12px}
.side-members .sm-t{font-size:12px;color:var(--muted);font-weight:600;letter-spacing:.04em;padding:0 6px 8px;cursor:pointer}
.smem{display:flex;align-items:center;gap:10px;padding:6px;border-radius:10px}
.smem .avatar{width:32px;height:32px;font-size:12px}
.smem .mn{font-size:13px;font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}
.smem .mr{font-size:12px;color:var(--muted);margin-left:auto;flex:none}
.conv{display:flex;gap:12px;align-items:center;width:100%;text-align:left;background:none;border:0;border-radius:12px;padding:10px;cursor:pointer;font:inherit;color:var(--text);position:relative;transition:background .15s}
.conv:hover{background:var(--hover)}
.conv.active{background:var(--active);box-shadow:none}
.conv .avatar{width:36px;height:36px;font-size:13px}
.conv .ct{flex:1 1 auto;min-width:0;display:block}
.conv .cr{display:flex;align-items:center;gap:6px}
.conv .cn{font-weight:600;font-size:15px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}
.conv .cp{display:block;color:var(--muted);font-size:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:2px}
.conv:has(.del) .cp{padding-right:44px}
.draftchip{font-size:11px;font-weight:600;color:var(--btn-primary);background:color-mix(in srgb,var(--btn-primary) 12%,transparent);border-radius:6px;padding:1px 6px;flex:none}
.conv .cp .drafttxt{color:var(--btn-primary)}
.conv .ctime{margin-left:auto;color:var(--muted);font-size:12px;font-weight:400;flex:none}
.ubadge{background:#F04438;color:#fff;border-radius:999px;font-size:12px;line-height:1;height:20px;min-width:20px;padding:0 6px;font-weight:600;flex:none;display:inline-flex;align-items:center;justify-content:center;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans CJK SC","Noto Sans SC","Source Han Sans SC",sans-serif}
.atbadge{background:var(--primary);color:#fff;border-radius:999px;font-size:11px;line-height:1;height:18px;padding:0 7px;font-weight:700;flex:none;display:inline-flex;align-items:center;justify-content:center;gap:2px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans CJK SC","Noto Sans SC","Source Han Sans SC",sans-serif}
.atbadge svg{width:11px;height:11px;display:block}
.pinmark{color:var(--primary);flex:none;display:inline-flex;align-items:center}
.pinmark svg{width:13px;height:13px;display:block}
.mutemark{color:var(--muted);flex:none;display:inline-flex;align-items:center}
.mutemark svg{width:13px;height:13px;display:block}
.conv .del{position:absolute;right:8px;bottom:7px;background:none;border:0;color:var(--btn-fg);font-size:11px;cursor:pointer;padding:6px 8px;border-radius:7px}
.conv .del:hover{color:#d92d20;background:var(--surface)}
.main{margin-left:304px}
.wrap{max-width:none;margin:0;padding:20px 24px 118px}
.pin{background:var(--pin-bg);border:1px solid var(--pin-border);border-radius:16px;padding:11px 14px;font-size:13px;color:var(--pin-text);line-height:1.6;box-shadow:var(--shadow-sm);margin-bottom:6px}
.daysep{display:flex;justify-content:center;margin:14px 0 2px}
.daysep span{background:transparent;color:var(--timec);font-size:11px;padding:3px 13px;border:none;box-shadow:none}
.row{display:flex;gap:10px;margin-top:14px;align-items:flex-start;max-width:640px;position:relative}
.row.tight{margin-top:4px}
.row.own{margin-left:auto}
.avatar{width:36px;height:36px;border-radius:50%;color:#fff;display:flex;align-items:center;justify-content:center;font-size:13px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans CJK SC","Noto Sans SC","Source Han Sans SC",sans-serif;font-weight:500;flex:none}
.mcol{flex:0 1 auto;min-width:0;position:relative;display:flex;flex-direction:column;align-items:flex-start}
.row.own .mcol{align-items:flex-end}
.meta-top{display:flex;align-items:center;gap:6px;font-size:12px;color:var(--muted);margin-bottom:5px;max-width:100%}
.meta-top b{color:var(--text);font-size:15px;font-weight:600;white-space:nowrap}
.meta-top .mtime{flex:none}
.footline{display:flex;align-items:flex-start;gap:8px;align-self:stretch}
.receipt{font-size:12px;color:var(--timec);margin-top:6px;text-align:right;align-self:stretch}
.avatar.ghost{visibility:hidden}
.bubble{max-width:100%;min-width:0;border-radius:16px;padding:9px 13px;box-shadow:var(--shadow-bubble);border:1px solid var(--bubble-line);position:relative;transition:background-color .18s ease,border-color .18s ease}
.row:not(.own) .bubble{background:var(--bubble-other);border-bottom-left-radius:6px}

.row.own .bubble{background:var(--bubble-own);border:none;border-bottom-right-radius:6px;color:#fff;box-shadow:var(--shadow-own)}
.row.own .quote{--qc:#fff;background:rgba(255,255,255,.16)}
.row.own .quote .qwho{color:#fff}
.row.own .quote .qtext{color:#fff;opacity:.85}
.row.own .mention{background:rgba(255,255,255,.24);color:#fff}
.row.own .filecard{background:rgba(255,255,255,.14);border-color:rgba(255,255,255,.25);color:#fff}
.row.own .filecard .fsize{color:rgba(255,255,255,.75)}
.row.own .att-expired{border-color:rgba(255,255,255,.32);color:rgba(255,255,255,.85)}
.row.own .att-img{border-color:rgba(255,255,255,.25)}
.row.mentioned-me .bubble{border-color:color-mix(in srgb,var(--primary) 45%,transparent);box-shadow:0 0 0 3px color-mix(in srgb,var(--primary) 12%,transparent)}
.text{white-space:pre-wrap;word-break:break-word;overflow-wrap:anywhere;font-size:15px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans CJK SC","Noto Sans SC","Source Han Sans SC",sans-serif;line-height:1.55}
.mention{display:inline-flex;align-items:center;background:var(--mention-bg);color:var(--mention-text);border-radius:999px;padding:2px 7px;margin:0 2px;font-size:12.5px;line-height:1;font-weight:600;vertical-align:baseline;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans CJK SC","Noto Sans SC","Source Han Sans SC",sans-serif}
.mention.me{background:var(--atyou-bg);color:var(--atyou-text);padding:2px 7px}
.sent{font-size:12px;color:var(--primary)}
.readstat{cursor:pointer;text-decoration:underline dotted}
.rav.unread{filter:grayscale(1);opacity:.38}
.readrow{cursor:pointer}
.rd-when{margin-left:auto;color:var(--muted);font-size:12px;flex:none;padding-left:10px}
.rd-un{color:var(--faint)}
.atyou{display:inline-flex;align-items:center;font-size:11px;line-height:1;background:var(--atyou-bg);color:var(--atyou-text);border-radius:999px;padding:3px 7px;font-weight:700;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans CJK SC","Noto Sans SC","Source Han Sans SC",sans-serif}
.quote{display:flex;gap:8px;align-items:stretch;background:var(--quote-tint);background:color-mix(in srgb,var(--qc,#5E83E6) 12%,transparent);border-left:3px solid var(--qc,#5E83E6);border-radius:8px;padding:6px 10px;margin-bottom:7px;cursor:pointer;min-width:0;text-align:left}
.quote .qmain{flex:1;min-width:0}
.quote .qwho{display:block;font-size:12px;font-weight:600;color:var(--qc,#5E83E6);line-height:1.35;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.quote .qtext{display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;font-size:13px;line-height:1.45;color:var(--text);opacity:.72}
.quote .qthumb{width:36px;height:36px;border-radius:6px;object-fit:cover;flex:none;align-self:center}
.quote.qrecalled{--qc:var(--muted);background:var(--quote-tint)}
.quote.qrecalled .qwho{color:var(--muted)}
.quote.qrecalled .qtext{color:var(--muted);opacity:1}
/* floating message toolbar (hover capsule) */
.mtoolbar{position:absolute;top:-13px;display:flex;gap:2px;background:var(--surface);border:1px solid var(--border);border-radius:999px;box-shadow:var(--shadow);padding:3px 4px;opacity:0;pointer-events:none;transform:translateY(3px);transition:opacity .15s ease,transform .15s ease;z-index:6}
.row:not(.own) .mtoolbar{right:-4px}
.row.own .mtoolbar{left:-4px}
.row:hover .mtoolbar,.row:focus-within .mtoolbar{opacity:1;pointer-events:auto;transform:none}
.mtoolbar button{width:31px;height:31px;border:0;border-radius:50%;background:transparent;font-size:14px;cursor:pointer;color:var(--btn-fg);display:inline-flex;align-items:center;justify-content:center;padding:0;line-height:1;transition:background .13s,color .13s,transform .1s}
.mtoolbar button:hover{background:var(--surface2);color:var(--text)}
.mtoolbar button:active{transform:scale(.9)}
.mtoolbar button.danger:hover{background:var(--danger-bg);color:#d92d20}
@media (hover:none){ .mtoolbar{display:none} }
.row.flash .bubble{outline:2px solid var(--primary);outline-offset:2px}
footer{position:fixed;left:304px;right:0;bottom:0;background:transparent;padding:14px 20px 18px;z-index:8}
.bar{max-width:none;margin:0;position:relative}
#replyBar{display:none;background:var(--surface);border:1px solid var(--border);border-left:3px solid var(--primary);border-radius:12px;padding:7px 11px;box-shadow:var(--shadow-sm);margin-bottom:8px;font-size:13px;align-items:center;gap:8px}
#replyBar .rq{flex:1;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;color:var(--muted)}
#replyBar button{background:none;border:0;color:var(--btn-fg);cursor:pointer;font-size:14px;width:28px;height:28px;display:inline-flex;align-items:center;justify-content:center;border-radius:8px;flex:none;padding:0}
.sendrow{display:flex;gap:4px;align-items:center;background:transparent;border:0;border-radius:0;padding:0;box-shadow:none;transition:background-color .18s ease,border-color .18s ease}
textarea{flex:1;resize:none;min-height:40px;max-height:140px;padding:9px 6px;font:inherit;font-size:16px;color:var(--text);background:transparent;border:0;border-radius:22px;outline:none;line-height:1.45}
textarea:focus{box-shadow:none}
#send{background:var(--btn-primary);color:var(--on-primary);border:0;border-radius:50%;width:38px;height:38px;padding:0;flex:none;font:inherit;font-size:16px;cursor:pointer;box-shadow:none;transition:background .15s,transform .1s;display:inline-flex;align-items:center;justify-content:center}
#send:hover{background:var(--btn-primary-hover)}
#send:active{transform:scale(.96)}
#mentionPop{display:none;position:absolute;bottom:calc(100% + 6px);left:0;width:min(330px,92vw);background:var(--surface);border:1px solid var(--border);border-radius:16px;box-shadow:var(--shadow);overflow:hidden;z-index:12}
.mopt{display:flex;align-items:center;gap:10px;padding:8px 12px;cursor:pointer}
.mopt .avatar{width:28px;height:28px;font-size:12px}
.mopt .mname{font-weight:600;font-size:14px}
.mopt .mun{color:var(--muted);font-size:12px}
.mopt.sel{background:var(--active)}
#newBtn{display:none;position:fixed;right:18px;bottom:96px;z-index:9;background:var(--btn-primary);color:#fff;border:0;border-radius:999px;padding:9px 16px;font:inherit;font-size:13px;font-weight:600;cursor:pointer;box-shadow:var(--shadow)}
.modal{display:none;position:fixed;inset:0;background:rgba(10,14,22,.5);z-index:120;align-items:center;justify-content:center;padding:16px}
.modal.open{display:flex;animation:fadeIn .16s ease}
.modal.open .panel{animation:popIn .18s ease}
@keyframes fadeIn{from{opacity:0}to{opacity:1}}
@keyframes popIn{from{opacity:0;transform:translateY(8px) scale(.98)}to{opacity:1;transform:none}}
.panel{background:var(--surface);border:1px solid var(--border);border-radius:20px;box-shadow:var(--shadow);width:min(420px,94vw);max-height:75vh;overflow:auto;padding:18px}
.panel h3{margin:0 0 12px;font-size:16px}
.panel p{font-size:14px;line-height:1.65;color:var(--text);margin:0}
.mrow{display:flex;align-items:center;gap:12px;padding:8px 4px;border-bottom:1px solid var(--border)}
.mrow:last-child{border-bottom:0}
.mrow .avatar{width:44px;height:44px;font-size:16px}
.mrow .nm{font-weight:600;font-size:14px;display:flex;align-items:center;gap:6px;line-height:1.3}
.mrow .rtags{margin-left:auto;display:inline-flex;align-items:center;gap:6px;flex:none}
.mrow .un{line-height:1.35;margin-top:2px}
.mrow .un{color:var(--muted);font-size:12px}
.mrow .role{margin-left:auto;color:var(--muted);font-size:12px;border:1px solid var(--border);border-radius:999px;padding:2px 9px}
.pdot{display:inline-block;width:9px;height:9px;border-radius:50%;background:#98a2b3;vertical-align:2px;margin-left:3px;box-shadow:0 0 0 2px var(--surface)}
.pdot.on{background:#12b76a}
.modal .btnrow{display:flex;gap:10px;justify-content:flex-end;margin-top:16px}
.danger-btn{background:#d92d20;color:#fff;border:0;border-radius:10px;padding:7px 16px;font:inherit;font-size:14px;font-weight:600;cursor:pointer;min-height:40px;transition:background .15s,transform .1s}
.danger-btn:active{transform:scale(.97)}
.danger-btn:hover{background:#b42318}
/* composer tool buttons, staged uploads, emoji, attachments */
.toolbtn{width:38px;height:38px;flex:none;border:0;border-radius:50%;background:transparent;font-size:16px;cursor:pointer;color:var(--text);line-height:1;padding:0;transition:border-color .15s,background .15s,transform .1s}
.toolbtn:hover{background:var(--hover)}
.toolbtn:active{transform:scale(.93)}
#stageArea{display:none;flex-wrap:wrap;gap:8px;margin-bottom:8px}
#stageArea.on{display:flex}
.stagechip{display:flex;align-items:center;gap:8px;background:var(--surface2);border:1px solid var(--border);border-radius:10px;padding:5px 8px 5px 6px;max-width:250px}
.stagechip img{width:34px;height:34px;object-fit:cover;border-radius:7px;flex:none}
.stagechip .fic{font-size:20px;flex:none}
.stagechip .sname{font-size:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}
.stagechip .smeta{font-size:11px;color:var(--muted);white-space:nowrap}
.stagechip .sdel{background:none;border:0;color:var(--btn-fg);cursor:pointer;font-size:14px;padding:5px 6px;flex:none}
.stagechip.failed{border-color:#d92d20}
.stagechip .retry{color:var(--primary);cursor:pointer;font-size:12px;white-space:nowrap}
#emojiPop{display:none;position:absolute;bottom:calc(100% + 6px);left:0;width:min(364px,94vw);background:var(--surface);border:1px solid var(--border);border-radius:16px;box-shadow:var(--shadow);z-index:12;padding:8px}
#emojiPop.open{display:block}
#emojiPop .egrid{display:grid;grid-template-columns:repeat(8,1fr);gap:2px;max-height:248px;overflow-y:auto}
#emojiPop .egrid button{background:none;border:0;font-size:20px;line-height:1.25;padding:5px 0;cursor:pointer;border-radius:8px}
#emojiPop .egrid button:hover{background:var(--surface2)}
.att-wrap{margin-top:6px;display:flex;flex-direction:column;gap:6px;min-width:0}
.att-wrap:first-child{margin-top:0}
.att-img{max-width:240px;max-height:240px;width:auto;height:auto;border-radius:10px;display:block;cursor:zoom-in;border:1px solid var(--border)}
.filecard{display:flex;gap:8px;align-items:center;background:var(--quote-bg);border:1px solid var(--border);border-radius:10px;padding:8px 11px;color:var(--text);text-decoration:none;min-width:0;max-width:320px}
.filecard:hover{border-color:var(--primary)}
.filecard .fic{font-size:20px;flex:none}
.filecard .fname{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-size:13px;min-width:0}
.filecard .fsize{color:var(--muted);font-size:12px;flex:none}
.att-expired{color:var(--muted);font-size:12px;border:1px dashed var(--border);border-radius:10px;padding:8px 11px}
#dropHint{display:none;position:fixed;inset:0;z-index:30;background:rgba(20,40,90,.45);color:#fff;font-size:20px;font-weight:700;align-items:center;justify-content:center;pointer-events:none}
#dropHint.on{display:flex}
#imgModal .panel{background:none;border:0;box-shadow:none;width:auto;max-width:96vw;max-height:none;padding:0;overflow:visible}
#imgFull{max-width:94vw;max-height:84vh;border-radius:12px;display:block;cursor:zoom-out}
/* reactions (Telegram-style) */
.pollbox{margin-top:10px;display:flex;flex-direction:column;gap:8px;min-width:min(320px,70vw);background:var(--main);border-radius:16px;padding:10px}
.pollopt{position:relative;display:flex;align-items:center;gap:9px;width:100%;text-align:left;padding:10px 12px;border:0;border-radius:12px;background:var(--surface);color:var(--text);cursor:pointer;font:inherit;overflow:hidden;transition:background .15s ease}
.pollopt:not(.closed):hover{background:color-mix(in srgb,var(--accent) 7%,var(--surface))}
.pollopt .pfill{position:absolute;inset:0;width:0;border-radius:12px;background:linear-gradient(90deg,color-mix(in srgb,var(--accent) 26%,transparent),color-mix(in srgb,var(--accent) 13%,transparent));pointer-events:none;transition:width .45s ease}
.pollopt.mine .pfill{background:linear-gradient(90deg,color-mix(in srgb,var(--accent) 40%,transparent),color-mix(in srgb,var(--accent) 20%,transparent))}
.pollopt.closed .pfill{background:color-mix(in srgb,var(--muted) 16%,transparent)}
.pollopt.win .pfill{background:linear-gradient(90deg,color-mix(in srgb,var(--accent) 44%,transparent),color-mix(in srgb,var(--accent) 22%,transparent))}
.pradio{position:relative;flex:none;width:17px;height:17px;border-radius:50%;border:1.5px solid color-mix(in srgb,var(--muted) 65%,transparent);transition:border-color .15s ease}
.pollopt.mine .pradio{border-color:var(--accent)}
.pollopt.mine .pradio::after{content:"";position:absolute;inset:3.5px;border-radius:50%;background:var(--accent)}
.pollopt .plabel{position:relative;flex:1;min-width:0;overflow-wrap:anywhere}
.pollopt.mine .plabel{font-weight:600}
.pollopt .pcount{position:relative;color:var(--muted);font-size:12px;white-space:nowrap}
.pollopt .ppct{position:relative;font-size:13.5px;font-weight:700;white-space:nowrap;min-width:38px;text-align:right}
.pollopt.win .ppct{color:var(--accent)}
.pollopt.closed{cursor:default}
.pollfoot{display:flex;align-items:center;gap:10px;color:var(--muted);font-size:12px;padding:0 2px}
.pollclose{margin-left:auto;background:none;border:1px solid var(--line);color:var(--muted);cursor:pointer;font:inherit;font-size:12px;padding:3px 11px;border-radius:999px;transition:color .15s,border-color .15s}
.pollclose:hover{color:var(--text);border-color:var(--muted)}
.chips{display:flex;flex-wrap:wrap;gap:4px;margin-top:6px;max-width:100%;min-width:0}
.chip{display:inline-flex;align-items:center;gap:4px;background:var(--chip-bg);border:1px solid var(--chip-line);border-radius:999px;padding:3px 8px 3px 6px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans CJK SC","Noto Sans SC","Source Han Sans SC",sans-serif;font-size:12px;line-height:1.3;cursor:pointer;color:var(--text);max-width:100%;transition:background .18s ease,border-color .18s ease,transform .12s ease}
.chip:active{transform:scale(.93)}
.chip .ce{font-size:13px;line-height:1}
.chip.mine{background:var(--active);border-color:var(--primary);font-weight:600}
.bubble{-webkit-touch-callout:none}
#rxnPop{display:none;position:fixed;z-index:26;background:var(--surface);border:1px solid var(--border);border-radius:999px;box-shadow:var(--shadow);padding:5px 7px;gap:2px;max-width:94vw;flex-wrap:wrap}
#rxnPop.open{display:flex}
#rxnPop button{background:none;border:0;font-size:20px;line-height:1.2;padding:3px 5px;cursor:pointer;border-radius:999px}
#rxnPop button:hover{background:var(--surface2)}
#rxnPop .rxn-more{font-size:16px;color:var(--btn-fg);padding:5px 9px}
/* edit / recall (v8) */
.edited-tag{font-size:11px;color:var(--muted);margin-top:6px}
.row.own .edited-tag{color:rgba(255,255,255,.75)}
.row.recalledrow{justify-content:center;margin-top:12px;max-width:none}
.recalled-pill{background:var(--surface);border:1px solid var(--border);color:var(--muted);font-size:12px;padding:5px 14px;border-radius:999px;box-shadow:var(--shadow-sm)}
.edit-wrap{display:flex;flex-direction:column;gap:8px;width:min(430px,58vw)}
.edit-box{width:100%;box-sizing:border-box;font:inherit;font-size:16px;line-height:1.5;color:var(--text);background:var(--surface);border:1.5px solid var(--primary);border-radius:12px;padding:8px 10px;resize:none;min-height:44px;max-height:160px;outline:none;box-shadow:var(--shadow-sm)}
.edit-actions{display:flex;gap:8px;justify-content:flex-end}
.edit-save{background:var(--btn-primary);color:#fff;border:0;border-radius:999px;padding:6px 16px;font:inherit;font-size:13px;cursor:pointer;min-height:32px}
.edit-save:hover{background:var(--btn-primary-hover)}
.edit-cancel{background:var(--surface2);color:var(--text);border:1px solid var(--border);border-radius:999px;padding:6px 14px;font:inherit;font-size:13px;cursor:pointer;min-height:32px}
.row.own .edit-cancel{background:rgba(255,255,255,.18);color:#fff;border-color:rgba(255,255,255,.35)}
#msgPop{display:none;position:fixed;z-index:27;background:var(--surface);border:1px solid var(--border);border-radius:16px;box-shadow:var(--shadow);padding:8px;flex-direction:column;gap:2px;min-width:196px;max-width:94vw}
#msgPop.open{display:flex}
#msgPop .mp-rxn{display:flex;gap:2px;padding:2px 4px 7px;border-bottom:1px solid var(--border);margin-bottom:5px;flex-wrap:wrap}
#msgPop .mp-rxn button{background:none;border:0;font-size:20px;line-height:1.2;padding:3px 5px;cursor:pointer;border-radius:999px}
#msgPop .mp-rxn button:hover{background:var(--surface2)}
#msgPop .mp-rxn .rxn-more{font-size:16px;color:var(--btn-fg);padding:5px 9px}
#msgPop .mp-acts{display:flex;gap:4px}
#msgPop .mp-acts button{flex:1;display:flex;flex-direction:column;align-items:center;gap:4px;background:none;border:0;font:inherit;cursor:pointer;color:var(--text);padding:8px 4px 6px;border-radius:12px;min-height:52px}
#msgPop .mp-acts button:hover{background:var(--surface2)}
#msgPop .mp-acts .ic{font-size:16px;line-height:1}
#msgPop .mp-acts .lb{font-size:11px;color:var(--muted)}
#msgPop .mp-acts button.danger{color:#e5484d}
#msgPop .mp-acts button.danger .lb{color:#e5484d}
/* avatars */
.avatar-img{object-fit:cover;background:var(--surface2)}
.chgav{margin-left:auto;background:var(--surface2);border:1px solid var(--border);border-radius:999px;padding:3px 11px;font:inherit;font-size:12px;color:var(--text);cursor:pointer;flex:none}
.chgav:hover{border-color:var(--primary);color:var(--primary)}
.empty-state{text-align:center;color:var(--muted);font-size:14px;line-height:1.8;min-height:calc(100dvh - 144px);box-sizing:border-box;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:16px}
.empty-state .ee{display:block;font-size:20px;margin-bottom:6px}
/* conversation create / member management */
.txtin{width:100%;padding:10px 12px;font:inherit;font-size:14px;color:var(--text);background:var(--input-bg);border:1px solid var(--border);border-radius:12px;outline:none;margin-bottom:10px}
.txtin:focus{border-color:var(--primary)}
.primary-btn{background:var(--btn-primary);color:var(--on-primary);border:0;border-radius:10px;box-shadow:none;padding:7px 16px;font:inherit;font-size:14px;font-weight:600;cursor:pointer;min-height:40px;transition:background .15s,transform .1s}
.primary-btn:hover{background:var(--btn-primary-hover)}
.primary-btn:active{transform:scale(.97)}
.mrow input[type=checkbox]{width:18px;height:18px;flex:none;accent-color:var(--primary);margin:0}
label.mrow{cursor:pointer}
.mnote{color:var(--muted);font-size:12px;margin:0 0 8px}
@media (max-width:760px){
  .main{margin-left:0}
  header{margin-left:0}
  footer{left:0;padding:12px 14px 14px}
  .wrap{padding:16px 14px 118px}
  .row{max-width:88%}
  aside#convPanel{transform:translateX(-105%);transition:transform .2s;top:0;z-index:15;box-shadow:var(--shadow);width:min(304px,88vw)}
  aside#convPanel.open{transform:translateX(0)}
  #convToggle{display:inline-flex}
  .att-img{max-width:100%}
  .filecard{max-width:100%}
}
@media (max-width:640px){
  header{gap:8px;padding:0 10px}
  header b{font-size:16px}
  header .sub{font-size:12px}
  header .hgrp{gap:4px}
  #dateBtn,#pinBtn,#renameBtn{display:none!important}
  #moreBtn{display:inline-flex!important}
  .mrow .nm{flex-wrap:nowrap}
  .mrow .rtags .role{display:none}
  .icon-btn{width:36px;height:36px;border-radius:11px;font-size:16px}
  .hbtn{padding:6px 6px;font-size:13px;min-height:38px}
}
/* v11: own-avatar column hugs the bubble (aligned to bubble top) */
.avcol{flex:none;width:36px}
.row.own .avcol.withmeta{padding-top:23px}
.row.own{justify-content:flex-end}
/* v11: read receipts as avatar stacks */
.ravs{display:inline-flex;align-items:center;vertical-align:-5px;margin-left:3px}
.rav{width:17px;height:17px;border-radius:50%;object-fit:cover;border:1.5px solid var(--main-bg);margin-left:-5px;background:var(--surface2);flex:none}
.rav:first-child{margin-left:0}
.rav-t{color:#fff;font-size:10px;display:inline-flex;align-items:center;justify-content:center;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans CJK SC","Noto Sans SC","Source Han Sans SC",sans-serif;font-weight:500;line-height:1}
.rav-more{font-size:11px;color:var(--muted);margin-left:4px}
/* v11: markdown rendering inside message text */
.text>*{margin:0}
.text>*+*{margin-top:8px}
.text .md-p{margin:0}
.text>*+*.md-p{margin-top:8px}
.md-h{font-weight:700;line-height:1.4}
.md-h1{font-size:20px}.md-h2{font-size:16px}.md-h3{font-size:14px}
.md-hr{border:0;border-top:1px solid var(--border);margin:9px 0}
.row.own .md-hr{border-top-color:rgba(255,255,255,.4)}
.md-bq{border-left:3px solid var(--primary);background:var(--quote-tint);border-radius:8px;padding:6px 10px;color:var(--text);font-size:14px;line-height:1.55}
.row.own .md-bq{background:rgba(255,255,255,.16);border-left-color:rgba(255,255,255,.85);color:#fff}
.md-ul,.md-ol{padding-left:21px;line-height:1.55}
.md-ul li,.md-ol li{margin:1px 0}
.md-code{font-family:ui-monospace,"SF Mono","Cascadia Mono",Consolas,"Roboto Mono",Menlo,monospace;font-size:13px;background:var(--surface2);border:1px solid var(--border);border-radius:6px;padding:1px 5px;word-break:break-all}
.row.own .md-code{background:rgba(255,255,255,.18);border-color:rgba(255,255,255,.25);color:#fff}
.md-pre{background:var(--surface2);border:1px solid var(--border);border-radius:10px;padding:10px 12px;overflow-x:auto;line-height:1.5}
.md-pre code{font-family:ui-monospace,"SF Mono","Cascadia Mono",Consolas,"Roboto Mono",Menlo,monospace;font-size:13px;white-space:pre;color:var(--text)}
.row.own .md-pre{background:rgba(255,255,255,.15);border-color:rgba(255,255,255,.25)}
.row.own .md-pre code{color:#fff}
.text a{color:var(--primary);text-decoration:underline;text-underline-offset:2px;word-break:break-all}
.row.own .text a{color:#fff;text-decoration-color:rgba(255,255,255,.75)}
/* v11: typing indicator bar */
#typingBar{display:none;align-items:center;gap:6px;padding:2px 10px 10px;font-size:13px;color:var(--muted);flex-wrap:wrap}
#typingBar .titem{display:inline-flex;align-items:center;gap:6px;color:var(--text);font-weight:600}
#typingBar .tav{width:18px;height:18px;border-radius:50%;object-fit:cover;flex:none;color:#fff;font-size:10px;font-weight:700;display:inline-flex;align-items:center;justify-content:center}
.tdots{display:inline-flex;gap:4px;margin-left:2px}
.tdots i{width:6px;height:6px;border-radius:50%;background:var(--primary);animation:tblink 1.15s infinite}
.tdots i:nth-child(2){animation-delay:.18s}
.tdots i:nth-child(3){animation-delay:.36s}
@keyframes tblink{0%,60%,100%{opacity:.25;transform:translateY(0)}30%{opacity:1;transform:translateY(-2.5px)}}
/* v11: header rename */
#roomNameInp{font:inherit;font-size:16px;font-weight:700;color:var(--text);background:var(--input-bg);border:1.5px solid var(--primary);border-radius:10px;padding:3px 9px;outline:none;width:min(430px,52vw)}
/* v11: conversation context pop (rename / delete) */
#convPop{display:none;position:fixed;z-index:27;background:var(--surface);border:1px solid var(--border);border-radius:14px;box-shadow:var(--shadow);padding:5px;flex-direction:column;gap:2px;min-width:168px}
#convPop.open{display:flex}
#convPop button{display:flex;align-items:center;gap:8px;background:none;border:0;font:inherit;font-size:13px;cursor:pointer;color:var(--text);padding:8px 10px;border-radius:10px;text-align:left;min-height:38px}
#convPop button:hover{background:var(--surface2)}
#convPop button.danger{color:#e5484d}
#convPop button.dis{opacity:.45;cursor:not-allowed}
#convPop button svg{width:16px;height:16px}
/* v11: avatar crop dialog */
#cropModal{z-index:200}
.crop-panel{width:min(392px,94vw)}
.crop-stage{position:relative;width:320px;height:320px;max-width:100%;margin:0 auto;border-radius:14px;overflow:hidden;background:var(--surface2);border:1px solid var(--border);touch-action:none}
#cropCanvas{display:block;cursor:grab}
#cropCanvas:active{cursor:grabbing}
.crop-ring{position:absolute;border-radius:50%;box-shadow:0 0 0 999px rgba(8,10,16,.42);pointer-events:none;border:2px solid rgba(255,255,255,.85);width:296px;height:296px;top:50%;left:50%;transform:translate(-50%,-50%)}
.crop-ctrl{display:flex;align-items:center;gap:10px;margin-top:14px;font-size:12px;color:var(--muted)}
.crop-ctrl input[type=range]{flex:1;accent-color:var(--primary)}
.crop-prevrow{display:flex;align-items:center;gap:10px;margin-top:10px;font-size:12px;color:var(--muted)}
#cropPrev{border-radius:50%;border:1px solid var(--border);background:var(--surface2)}
/* account settings modal */
#settingsBtn{flex:none;width:38px;height:38px;border-radius:12px;border:1px solid transparent;background:transparent;color:var(--btn-fg);cursor:pointer;display:inline-flex;align-items:center;justify-content:center}
#settingsBtn svg{width:17px;height:17px}
#settingsBtn:hover{color:var(--primary);border-color:var(--primary)}
.setsec{margin-top:16px;border-top:1px solid var(--border);padding-top:14px}
.setsec:first-of-type{border-top:0;padding-top:2px;margin-top:6px}
.flabel{display:block;font-size:13px;font-weight:600;margin-bottom:8px}
.setrow{display:flex;gap:8px;align-items:center}
.setsec .setrow .txtin{margin-bottom:0}
.setsec .txtin{margin-bottom:8px}
.fhint{font-size:12px;color:var(--muted)}
.ferr{display:none;font-size:13px;color:#d92d20;margin-top:12px}
.fok{display:none;font-size:13px;color:#0f957f;margin-top:12px}
#sideMeAv{cursor:pointer}
/* lucide icons (v10) */
svg.luc{display:inline-block;flex:none}
.icon-btn svg{width:20px;height:20px}
#newConv{display:inline-flex;align-items:center;justify-content:center}
#newConv svg{width:18px;height:18px}
.side-search svg{width:15px;height:15px;display:block}
.side-board svg{width:18px;height:18px}
.pin svg{width:14px;height:14px;vertical-align:-2px;margin-right:4px}
#newBtn svg{width:17px;height:17px;vertical-align:-4px;margin-right:4px}
#replyBar button svg{width:15px;height:15px;display:block}
.toolbtn{display:inline-flex;align-items:center;justify-content:center}
.toolbtn svg{width:19px;height:19px}
#send svg{width:19px;height:19px}
.mtoolbar button svg{width:17px;height:17px}
.fic svg{width:19px;height:19px;display:block}
.sdel svg{width:14px;height:14px;display:block}
.sent svg{width:15px;height:15px;vertical-align:-2.5px}
.empty-state .ee svg{width:36px;height:36px}
.empty-state .ee-b{margin-bottom:16px}
.empty-state .ee-b img{width:236px;max-width:62vw;border-radius:22px;display:block}
#rxnPop .rxn-more svg,#msgPop .mp-rxn .rxn-more svg{width:16px;height:16px;display:block}
#msgPop .mp-acts .ic svg{width:19px;height:19px;display:block}
.conv .del svg{width:15px;height:15px;display:block}
.att-expired svg{width:14px;height:14px;vertical-align:-2px;margin-right:4px}
.set-logout{display:flex;align-items:center;gap:8px;width:100%;box-sizing:border-box;background:var(--surface);border:1px solid var(--border);color:var(--muted);border-radius:12px;padding:10px 13px;font-weight:600;font-size:13px;text-decoration:none;transition:border-color .15s,color .15s,background .15s}
.set-logout:hover{color:#d92d20;border-color:var(--danger-border);background:var(--danger-bg)}
.set-logout svg{width:19px;height:19px;display:block;flex:none}
@keyframes lucspin{to{transform:rotate(360deg)}}
svg.spin{animation:lucspin 1.1s linear infinite}
/* ===== v14 batch ===== */
/* --- composer: in-flow sticky bottom bar --- */
body{display:flex;flex-direction:column;min-height:100vh;min-height:100dvh}
.main{flex:1}
footer{position:sticky;bottom:0;left:auto;margin-left:304px;background:var(--surface);border-top:1px solid var(--border);padding:8px 26px calc(8px + env(safe-area-inset-bottom));z-index:9;box-shadow:none}
.bar{max-width:none;margin:0;width:100%}
.wrap{padding-bottom:26px}

#inp{background:var(--surface);border:1px solid var(--border);border-radius:999px;padding:10px 16px;max-height:132px;overflow-y:auto;min-width:0}
#send{opacity:.35;box-shadow:none;pointer-events:none;transition:opacity .15s,background .15s}
#send.on{opacity:1;transform:none;box-shadow:none;pointer-events:auto}
#send.micmode{opacity:1;transform:none;pointer-events:auto;background:transparent;color:var(--text);border:0;box-shadow:none;width:38px;height:38px}
#send.micmode:hover{background:var(--hover)}
#replyBar{border:0;border-left:3px solid var(--qc2,var(--primary));background:color-mix(in srgb, var(--qc2,var(--primary)) 9%, transparent);border-radius:8px;box-shadow:none;padding:6px 10px;margin-bottom:8px}
#replyBar .rq{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.toolbtn.dict-on{color:#E5484D;background:rgba(229,72,77,.12)}
#recBar{display:none;align-items:center;gap:10px;padding:6px 2px}
#recBar .recdot{width:12px;height:12px;flex:none;animation:recpulse 1.2s ease infinite}
@keyframes recpulse{50%{opacity:.3}}
#recTime{font-weight:700;font-variant-numeric:tabular-nums;font-size:15px}
#recBar .recHint{color:var(--muted);font-size:13px}
#recCancel{border:0;background:transparent;color:#E5484D;font:inherit;font-weight:600;cursor:pointer;padding:8px 10px}
#recSend{border:0;background:var(--btn-primary);color:#fff;font:inherit;font-weight:600;cursor:pointer;border-radius:99px;padding:8px 18px;display:inline-flex;align-items:center;gap:6px}
#recSend svg{width:16px;height:16px}
@media (max-width:760px){ footer{margin-left:0;padding:8px 14px calc(8px + env(safe-area-inset-bottom))} }
/* --- pinned announcement bar --- */
#pinBar{display:none;align-items:flex-start;gap:8px;background:color-mix(in srgb, var(--primary) 7%, var(--surface));border:1px solid var(--border);border-radius:12px;padding:9px 12px;margin:0 0 14px;cursor:pointer}
#pinBar svg{flex:none;margin-top:2px;color:var(--primary);width:16px;height:16px}
#pinBar .pinText{flex:1;font-size:13px;line-height:1.55;white-space:pre-wrap;display:-webkit-box;-webkit-line-clamp:1;-webkit-box-orient:vertical;overflow:hidden}
#pinBar.open .pinText{-webkit-line-clamp:unset;display:block}
#pinBar .pinChev{color:var(--muted);transition:transform .15s}
#pinBar.open .pinChev{transform:rotate(180deg)}
#atHint{display:none;align-items:center;gap:8px;background:var(--surface2);border:1px solid var(--border);border-radius:10px;padding:6px 10px;margin:0 0 10px;font-size:12px;color:var(--muted)}
#atHint.on{display:flex}
#atHintText{flex:1}
#atHintGo{flex:none;border:1px solid var(--border);background:var(--surface);color:var(--text);border-radius:8px;padding:5px 10px;font-size:12px;cursor:pointer}
#atHintX{flex:none;border:0;background:none;color:var(--muted);font-size:15px;padding:2px 6px;cursor:pointer}
/* --- role badges --- */
.rbadge{display:inline-flex;align-items:center;gap:4px;font-size:11px;font-weight:600;line-height:1;padding:3px 7px;border-radius:99px;vertical-align:middle;margin-left:5px;white-space:nowrap;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans CJK SC","Noto Sans SC","Source Han Sans SC",sans-serif}
.rbadge svg{width:14px;height:14px;display:block;flex:none}
.rbadge.adm{background:rgba(217,119,6,.14);color:#B45309}
.rbadge.agt{background:rgba(109,92,255,.15);color:#5B4BD6}
html[data-theme="dark"] .rbadge.adm{background:rgba(245,158,11,.18);color:#FBBF24}
html[data-theme="dark"] .rbadge.agt{background:rgba(139,124,255,.22);color:#B7AFFF}
@media (prefers-color-scheme: dark){ html:not([data-theme="light"]) .rbadge.adm{background:rgba(245,158,11,.18);color:#FBBF24} html:not([data-theme="light"]) .rbadge.agt{background:rgba(139,124,255,.22);color:#B7AFFF} }
/* --- platform corner badge on avatars --- */
.avwrap{position:relative;display:inline-block;flex:none}
.pico{display:inline-flex;align-items:center;justify-content:center;width:16px;height:16px;border-radius:50%;background:#fff;border:1px solid var(--border);overflow:hidden;flex:none;margin-left:5px;vertical-align:middle;box-shadow:0 1px 2px rgba(10,16,32,.10)}
.pico svg{width:82%;height:82%;display:block}
.pico img{width:100%;height:100%;object-fit:cover;display:block}
#memberFoot .hbtn,#memberFoot .danger-btn{display:inline-flex;align-items:center;gap:6px}
#memberFoot .hbtn svg,#memberFoot .danger-btn svg{width:16px;height:16px;flex:none}
.mrow .pico,.prof-head .pico{width:20px;height:20px}
/* direction-A unification - quiet read indicator (no pill fill,
   no border, muted text; avatars stay the v11 17px .rav) and ONE card-token
   set shared by the profile card and the settings group cards (22px radius,
   soft shadow, same padding + divider treatment). */
.receipt .sent{color:var(--muted)}
.readstat,.readrow{background:transparent;border:0;box-shadow:none;padding:0;text-decoration:none}
.modal .panel{border-radius:22px}
.setsec .swrow{min-height:40px;align-content:center}
.setrow{min-height:38px}
.prof-meta{gap:0;margin-top:14px}
.prof-meta>div{padding:9px 0;border-top:1px solid var(--border)}
.prof-meta>div:first-child{border-top:0;padding-top:2px}
.prof-bio{border-radius:14px}
#memberFoot .btnrow{flex-wrap:wrap}
#memberFoot .hbtn,#memberFoot .danger-btn{white-space:nowrap;flex:none}
#memberFoot .fhint{flex:none;align-self:center}
#memberFoot .btnrow .hbtn,#memberFoot .btnrow .danger-btn{height:38px;min-height:38px;padding:0 14px;border-radius:10px;font-weight:600;color:var(--text);display:inline-flex;align-items:center;gap:6px}
#memberFoot .btnrow .danger-btn{color:#fff}
.modal:not(#settingsModal):not(#profileModal) .btnrow .hbtn{color:var(--text)}
#memberFoot .hbtn.ismuted{color:var(--primary);border-color:var(--primary)}
#memberFoot .mdot{width:6px;height:6px;border-radius:50%;background:var(--primary);flex:none}
.setrow .hbtn,.setrow .primary-btn,.setrow .danger-btn{white-space:nowrap;flex:none}
.meta-top .pico{align-self:center;margin-left:0}
/* --- presence dot as inline SVG --- */
.dsvg{width:12px;height:12px;flex:none;display:block}
.dsvg circle{stroke:var(--surface);stroke-width:1.6}
#convPanel .dsvg circle{stroke:var(--side)}
.avwrap .dsvg{position:absolute;right:-2px;bottom:-2px}
#sideMeDot{position:absolute;right:-2px;bottom:-2px;display:flex}
.nm .dsvg{display:inline-block;vertical-align:-1px;margin-left:6px}
/* --- conversation id chip --- */
.convrow .cid{font-size:11px;color:var(--muted);margin-left:6px;font-variant-numeric:tabular-nums}
/* --- per-sender bubble colors --- */
.row.bubcolored .bubble{background:var(--bubbg);color:var(--bubfg);border-color:transparent}
.row.bubcolored:not(.bublight) .quote{--qc:#fff;background:rgba(255,255,255,.16)}
.row.bubcolored:not(.bublight) .qname,.row.bubcolored:not(.bublight) .qwho{color:#fff}
.row.bubcolored:not(.bublight) .qtext{color:rgba(255,255,255,.85)}
.row.bubcolored:not(.bublight) .mention{background:rgba(255,255,255,.24);color:#fff}
.row.bubcolored:not(.bublight) .mtime,.row.bubcolored:not(.bublight) .readstat{color:rgba(255,255,255,.75)}
.row.bubcolored .bubble a{color:inherit;text-decoration:underline}
/* --- chat backgrounds --- */
.main.bgc-c1{background:#E9EFFA}.main.bgc-c2{background:#E3F1ED}.main.bgc-c3{background:#EDE9F8}.main.bgc-c4{background:#F6EEE1}
html[data-theme="dark"] .main.bgc-c1{background:#131D33} html[data-theme="dark"] .main.bgc-c2{background:#122420} html[data-theme="dark"] .main.bgc-c3{background:#1C1930} html[data-theme="dark"] .main.bgc-c4{background:#292016}
@media (prefers-color-scheme: dark){ html:not([data-theme="light"]) .main.bgc-c1{background:#131D33} html:not([data-theme="light"]) .main.bgc-c2{background:#122420} html:not([data-theme="light"]) .main.bgc-c3{background:#1C1930} html:not([data-theme="light"]) .main.bgc-c4{background:#292016} }
.main.has-bgimg{background-size:cover;background-position:center}
.main.has-bgimg .wrap{background:color-mix(in srgb, var(--main-bg) 85%, transparent)}
/* --- settings appearance swatches --- */
.setgroup{font-size:12px;font-weight:700;color:var(--muted);letter-spacing:.06em;margin:18px 0 2px}
.swrow{display:flex;gap:8px;flex-wrap:wrap;margin:7px 0 4px;align-items:center}
.sw{width:34px;height:34px;border-radius:50%;border:2px solid var(--border);cursor:pointer;padding:0;flex:none}
.sw.sel{border-color:var(--primary);box-shadow:0 0 0 2.5px var(--focus-ring)}
.sw.def{background:var(--surface);color:var(--btn-fg);font-size:11px;display:flex;align-items:center;justify-content:center;width:auto;border-radius:99px;padding:0 12px;height:34px;font-weight:600}
.bgsw{width:54px;height:40px;border-radius:10px;border:2px solid var(--border);cursor:pointer;background-size:cover;background-position:center;padding:0;flex:none;background-color:var(--main)}
.bgsw.sel{border-color:var(--primary);box-shadow:0 0 0 2.5px var(--focus-ring)}
.bgsw.defb{width:auto;padding:0 12px;font-size:12px;font-weight:600;color:var(--btn-fg);display:flex;align-items:center;justify-content:center}
/* --- audio message player --- */
.aplayer{display:flex;align-items:center;gap:10px;min-width:216px;padding:2px 0}
.aplay{width:36px;height:36px;border-radius:50%;border:0;background:var(--btn-primary);color:#fff;display:flex;align-items:center;justify-content:center;cursor:pointer;flex:none;padding:0}
.aplay svg{width:16px;height:16px}
.row.own .aplay,.row.bubcolored:not(.bublight) .aplay{background:rgba(255,255,255,.28);color:#fff}
.aprog{flex:1;height:5px;border-radius:99px;background:color-mix(in srgb, currentColor 25%, transparent);overflow:hidden;cursor:pointer}
.aprog i{display:block;height:100%;width:0;background:currentColor;border-radius:99px}
.atime{font-size:12px;font-variant-numeric:tabular-nums;opacity:.85;flex:none;min-width:34px}
/* --- search results --- */
.sres{display:flex;flex-direction:column;gap:2px;max-height:52vh;overflow-y:auto;margin-top:10px}
.srow{display:flex;gap:10px;align-items:flex-start;padding:9px 10px;border-radius:12px;border:0;background:transparent;cursor:pointer;text-align:left;font:inherit;color:inherit;width:100%}
.srow:hover{background:var(--main)}
.srow .stx{flex:1;min-width:0}
.srow .smeta{font-size:12px;color:var(--muted);display:flex;gap:6px;align-items:center}
.srow .sbody{font-size:13px;line-height:1.5;word-break:break-word}
.srow mark{background:rgba(245,197,66,.55);color:inherit;border-radius:3px;padding:0 1px}
.segctl{display:inline-flex;background:var(--main);border:1px solid var(--border);border-radius:99px;padding:2px;gap:2px}
.segctl button{border:0;background:transparent;font:inherit;font-size:13px;padding:7px 12px;border-radius:99px;cursor:pointer;color:var(--btn-fg)}
.segctl button.on{background:var(--surface);color:var(--text);font-weight:600;box-shadow:var(--shadow-sm)}
/* --- toast --- */
#toast{position:fixed;left:50%;bottom:110px;transform:translateX(-50%) translateY(16px);background:#1C1C1E;color:#fff;padding:10px 18px;border-radius:12px;font-size:13px;opacity:0;pointer-events:none;transition:opacity .25s,transform .25s;z-index:300;max-width:88vw;text-align:center;box-shadow:0 10px 30px rgba(10,16,32,.3)}
#toast.show{opacity:1;transform:translateX(-50%)}
html[data-theme="dark"] #toast{background:#E8EDF7;color:#1C1C1E}
@media (prefers-color-scheme: dark){ html:not([data-theme="light"]) #toast{background:#E8EDF7;color:#1C1C1E} }
/* --- header plus / sidebar row icons: official paths, matched weight --- */
#newConv svg{width:20px;height:20px}
.side-board svg,.side-arch svg{width:19px;height:19px}

/* ===== batch ===== */
:root{--sidew:304px}
/* sidebar width follows the drag variable (persisted in localStorage) */
header{margin-left:var(--sidew)}
aside#convPanel{width:var(--sidew)}
.main{margin-left:var(--sidew)}
footer{margin-left:var(--sidew)}
#sideDrag{position:fixed;top:0;bottom:0;left:var(--sidew);width:7px;margin-left:-3px;cursor:col-resize;z-index:9;touch-action:none}
#sideDrag:hover,#sideDrag.on{background:linear-gradient(90deg,transparent,var(--primary),transparent);opacity:.55}
@media (max-width:760px){
  header,.main,footer{margin-left:0}
  aside#convPanel{width:min(304px,88vw)}
  #sideDrag{display:none}
}
/* header title row (name + #id chip), member avatar stack in sub line, grouped right buttons */
header .tline{display:flex;align-items:center;gap:8px;min-width:0}
header .tline b{flex:0 1 auto}
header .sub{display:flex;align-items:center}
.hstack{display:inline-flex;align-items:center;margin-right:7px;flex:none}
.hstack .hav{width:22px;height:22px;border-radius:50%;object-fit:cover;border:2px solid var(--side);margin-left:-7px;background:var(--surface2);color:#fff;font-size:10px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans CJK SC","Noto Sans SC","Source Han Sans SC",sans-serif;font-weight:500;line-height:1;display:inline-flex;align-items:center;justify-content:center;box-sizing:border-box}
.hstack .hav:first-child{margin-left:0}
#roomName{line-height:1.25}
header .sub{line-height:1.25}
.hgrp{display:flex;align-items:center;gap:8px;flex:none}
#moreBtn{display:none}
#moreMenu{display:none;position:fixed;top:58px;right:10px;z-index:60;background:var(--surface);border:1px solid var(--border);border-radius:16px;box-shadow:var(--shadow);padding:6px;min-width:192px}
#moreMenu.open{display:block}
#moreMenu button{display:flex;align-items:center;gap:10px;width:100%;padding:10px 12px;border:0;background:none;color:var(--text);font:inherit;font-size:14px;border-radius:14px;cursor:pointer;text-align:left}
#moreMenu button:hover{background:var(--hover)}
#moreMenu button .luc{width:17px;height:17px;flex:none;color:var(--muted)}
/* message-head time one step smaller */
.meta-top .mtime{font-size:11px;color:var(--timec)}
/* message body gets an explicit CJK font chain + fixed line-height
   (system-ui alone falls to Segoe UI on Windows, whose CJK fallback mixes baselines) */

/* code block copy button */
.md-pre{position:relative}
.pre-copy{position:absolute;top:6px;right:6px;width:28px;height:28px;border-radius:8px;border:1px solid var(--border);background:var(--surface);color:var(--muted);display:inline-flex;align-items:center;justify-content:center;cursor:pointer;opacity:0;transition:opacity .15s,color .15s,border-color .15s;padding:0;z-index:2}
.md-pre:hover .pre-copy,.pre-copy:focus-visible{opacity:1}
.pre-copy svg{width:15px;height:15px;display:block}
.pre-copy.ok{color:#0f957f;border-color:#0f957f;opacity:1}
.row.own .pre-copy{background:rgba(255,255,255,.18);border-color:rgba(255,255,255,.3);color:#fff}
@media (hover:none){ .pre-copy{opacity:.85} }
/* items 47/52: profile card + member number / state tags */
#msgs .avwrap{cursor:pointer}
.meta-top b[data-profile]{cursor:pointer}
.prof-panel{width:min(380px,94vw)}
.prof-head{display:flex;flex-direction:column;align-items:center;text-align:center;padding:4px 0 0}
.prof-head .avatar{width:76px;height:76px;font-size:30px}
.prof-head img.avatar{object-fit:cover}
.prof-name{display:flex;align-items:center;font-size:17px;font-weight:700;margin-top:8px}
.prof-sub{color:var(--muted);font-size:12px;margin-top:2px}
.prof-bio{margin:12px 0 0;font-size:13px;line-height:1.6;background:var(--surface2);border-radius:14px;padding:10px 12px;white-space:pre-wrap;word-break:break-word;text-align:left}
.prof-meta{display:flex;flex-direction:column;gap:6px;margin-top:12px;font-size:12px;color:var(--muted);text-align:left}
.prof-meta b{color:var(--text);font-weight:600}
.prof-acts{display:flex;gap:8px;flex-wrap:wrap;margin-top:16px}
.prof-acts .hbtn{flex:1;justify-content:center;white-space:nowrap}
.prof-acts .danger-btn{flex:1;justify-content:center}
/* Discord-style profile card - banner derived from the member's
   name color, big avatar overlapping the banner with the standard .odot
   presence dot, name/handle/status/bio/info sections, actions at the
   bottom. Card tokens stay the item-69 set (22px radius via .modal .panel). */
.prof-panel{padding:0}
.prof-banner{height:86px;border-radius:22px 22px 0 0;background:var(--surface2)}
.prof-avrow{margin-top:-40px;padding:0 18px;position:relative}
.prof-avrow .avatar{width:80px;height:80px;font-size:32px;border:4px solid var(--surface)}
.prof-avrow img.avatar{object-fit:cover}
.prof-main{padding:4px 18px 18px}
.prof-name{font-size:20px;margin-top:8px}
.prof-status{margin-top:8px;font-size:13px;color:var(--muted)}
.prof-status b{color:#1db954;font-weight:600}
.mno{font-size:11px;color:var(--muted);background:var(--surface2);border:1px solid var(--border);border-radius:99px;padding:1px 7px;line-height:1.5;font-weight:600;white-space:nowrap}
.mutetag{font-size:11px;color:#b42318;background:var(--danger-bg);border:1px solid var(--danger-border);border-radius:99px;padding:1px 7px;font-weight:600;white-space:nowrap}
.mutebadge{display:inline-flex;align-items:center;gap:3px;font-size:11px;color:#b42318;background:var(--danger-bg);border:1px solid var(--danger-border);border-radius:99px;padding:1px 7px 1px 5px;font-weight:600;white-space:nowrap;vertical-align:middle}
.mutebadge .luc{width:12px;height:12px;flex:none}
.mutebadge.expiring{color:#93370d;background:var(--pin-bg);border-color:var(--pin-border)}
.mute-expired-tag{font-size:11px;color:#93370d;background:var(--pin-bg);border:1px solid var(--pin-border);border-radius:99px;padding:1px 7px;font-weight:600;white-space:nowrap}
.meta-top .mutebadge{margin-left:2px}
.prof-name .mutebadge{margin-left:6px}
/* animated heartbeat indicator — a status dot with a radiating
   ripple ring (a status indicator, not an icon). fresh (<=90 s): green,
   dot pulse + ring on a 1.6 s cycle; stale (90 s-5 min): amber, cycle
   slowed to 3.2 s; offline (>5 min / no heartbeat): static gray. */
.hb{display:inline-flex;align-items:center;gap:5px;white-space:nowrap;color:var(--muted)}
.hb-fresh .hbtx{color:#1FAD55;font-weight:500}
.hbdot{position:relative;width:7px;height:7px;border-radius:50%;background:#98A2B3;flex:none}
.hbdot::after{content:"";position:absolute;inset:-1.5px;border-radius:50%;border:1.5px solid #22C55E;opacity:0;pointer-events:none}
.hb-fresh .hbdot{background:#22C55E;animation:hbpulse 1.6s ease-in-out infinite}
.hb-fresh .hbdot::after{animation:hbring 1.6s cubic-bezier(0,0,.2,1) infinite}
.hb-stale .hbdot{background:#F79009;animation:hbpulse 3.2s ease-in-out infinite}
.hb-stale .hbdot::after{border-color:#F79009;animation:hbring 3.2s cubic-bezier(0,0,.2,1) infinite}
@keyframes hbpulse{0%,100%{transform:scale(1)}50%{transform:scale(1.18)}}
@keyframes hbring{0%{transform:scale(.55);opacity:.55}70%{opacity:.16}100%{transform:scale(2.4);opacity:0}}
@media (prefers-reduced-motion:reduce){ .hbdot,.hbdot::after{animation:none !important} }
/* profile-card disable button — soft danger surface instead of
   the bordered outline box (the shared .btn-danger-o keeps its old
   style on its other surfaces) */
.prof-admin .prof-danger{width:100%;margin-top:8px;height:38px;padding:0 12px;border:0;border-radius:10px;background:var(--danger-bg);color:#D92D20;font:inherit;font-size:13px;font-weight:600;display:inline-flex;align-items:center;justify-content:center;gap:8px;cursor:pointer;white-space:nowrap;transition:background .15s,transform .1s}
.prof-admin .prof-danger .luc{width:16px;height:16px}
.prof-admin .prof-danger:hover{background:#FEE4E2}
.prof-admin .prof-danger:active{transform:scale(.98)}
html[data-theme="dark"] .prof-admin .prof-danger{color:#F97066}
html[data-theme="dark"] .prof-admin .prof-danger:hover{background:rgba(240,68,56,.22)}
@media (prefers-color-scheme:dark){ html:not([data-theme="light"]) .prof-admin .prof-danger{color:#F97066} html:not([data-theme="light"]) .prof-admin .prof-danger:hover{background:rgba(240,68,56,.22)} }
.distag{font-size:11px;color:var(--muted);background:var(--surface2);border:1px solid var(--border);border-radius:99px;padding:1px 7px;font-weight:600;white-space:nowrap}
.mrow.is-disabled{opacity:.55}
.mrow[data-profile]{cursor:pointer}
/* taller composer + emoji panel anchored to the emoji button; reaction picker is its own panel */
#inp{max-height:min(40vh,236px)}
#emojiPop{left:auto;right:auto}
#rxnEmojiPop{display:none;position:fixed;width:min(364px,94vw);background:var(--surface);border:1px solid var(--border);border-radius:16px;box-shadow:var(--shadow);z-index:130;padding:8px}
#rxnEmojiPop.open{display:block}
#rxnEmojiPop .egrid{display:grid;grid-template-columns:repeat(8,1fr);gap:2px;max-height:248px;overflow-y:auto}
#rxnEmojiPop .egrid button{background:none;border:0;font-size:20px;line-height:1.25;padding:5px 0;cursor:pointer;border-radius:8px}
#rxnEmojiPop .egrid button:hover{background:var(--surface2)}
/* sticker tab inside the emoji panel */
.poptabs{display:flex;gap:4px;margin-bottom:6px}
.poptabs button{border:1px solid var(--border);background:var(--surface2);color:var(--btn-fg);font:inherit;font-size:13px;font-weight:600;border-radius:99px;padding:6px 13px;cursor:pointer}
.poptabs button.on{background:var(--btn-primary);border-color:var(--btn-primary);color:#fff}
#stickerGrid{display:grid;grid-template-columns:repeat(4,1fr);gap:6px;max-height:264px;overflow-y:auto}
#stickerGrid button{background:var(--surface2);border:1px solid transparent;border-radius:12px;padding:5px;cursor:pointer}
#stickerGrid button:hover{border-color:var(--primary)}
#stickerGrid img{width:100%;height:64px;object-fit:contain;display:block}
.stk-empty{grid-column:1/-1;color:var(--muted);font-size:12px;text-align:center;padding:14px 0}
.stk-uprow{display:flex;margin-top:8px}
.stk-uprow .hbtn{min-height:36px;font-size:13px;padding:4px 12px;cursor:pointer}
.bubble.stk-bare{background:transparent;border:0;box-shadow:none;padding:0}
.row.own .bubble.stk-bare{background:transparent}
.bubble.stk-bare .att-img{max-width:168px;max-height:168px;border:0;border-radius:14px}
/* settings grouped cards */
.setcard{background:var(--surface2);border:1px solid var(--border);border-radius:22px;padding:4px 16px 14px;margin-top:14px}
.setcard .setgroup{margin:12px 0 0;font-size:13px;color:var(--text);letter-spacing:.02em}
.setcard .setsec{border-top:1px solid var(--border);margin-top:12px;padding-top:12px}
.setcard .setsec.first{border-top:0;margin-top:4px;padding-top:0}
.colorpick{width:46px;height:34px;padding:2px;border:1px solid var(--border);border-radius:10px;background:var(--surface);cursor:pointer;flex:none}

/* members modal per approved redesign */
#memberModal .panel{width:min(400px,94vw);padding:18px 18px 16px}
.mhead{display:flex;align-items:center;gap:8px}
.mhead h3{margin:0}
#settingsModal .sethead h3{margin:0}
.mhead h3{font-size:17px;font-weight:700}
.mhead .mcnt{font-size:12px;color:var(--muted);font-weight:500}
.mxbtn{margin-left:auto;width:32px;height:32px;border-radius:50%;border:0;background:transparent;color:var(--btn-fg);display:inline-flex;align-items:center;justify-content:center;cursor:pointer;flex:none}
.mxbtn .luc{width:17px;height:17px}
.mxbtn:hover{background:var(--surface2);color:var(--text)}
#memberList{margin-top:8px}
#memberModal .mrow{padding:9px 8px;border-bottom:0;border-radius:14px;position:relative;gap:12px}
#memberModal .mrow::after{content:"";position:absolute;left:59px;right:8px;bottom:0;height:1px;background:var(--border)}
#memberModal .mrow:last-child::after{display:none}
#memberModal .mrow .avatar{width:40px;height:40px;font-size:16px}
#memberModal .mrow .odot{width:11px;height:11px;border-width:2.5px;right:0;bottom:0;border-color:var(--surface)}
#memberModal .mrow .nm{font-size:15px;font-weight:600;line-height:1.25;display:flex;align-items:center;gap:6px;flex-wrap:wrap}
#memberModal .mrow .un{font-size:12px;margin-top:2px}
.rstag{font-size:11px;color:#b54708;background:rgba(247,144,9,.14);border:1px solid rgba(247,144,9,.35);border-radius:99px;padding:1px 7px;font-weight:600;white-space:nowrap}
#memberFoot{margin-top:12px;border-top:1px solid var(--border);padding-top:12px}
#memberFoot .invlink{display:flex;gap:8px;margin-top:10px;align-items:stretch}
#memberFoot .invlink .txtin{flex:1;min-width:0;margin-bottom:0}
#memberFoot .invlink .hbtn{min-height:38px}
#memberFoot .invitebox .primary-btn{display:inline-flex;align-items:center;gap:6px;height:38px;min-height:38px;padding:0 16px}
#memberFoot .invitebox .primary-btn svg{width:16px;height:16px;flex:none}
#memberFoot:empty{display:none;margin:0;padding:0;border:0}
.mmeta{display:flex;align-items:center;justify-content:flex-end;gap:8px}
.mmeta .cid{font-size:12px;color:var(--muted)}
.mmeta .cid b{color:var(--text);font-weight:600}
.copylink{display:inline-flex;align-items:center;gap:6px;border:0;background:transparent;font:inherit;font-size:13px;font-weight:600;color:#3D6BE0;padding:7px 10px;border-radius:8px;cursor:pointer}
.copylink .luc{width:13px;height:13px}
.mbtns{display:flex;gap:8px;margin-top:10px}
.mbtn{flex:1;height:38px;padding:0 14px;border-radius:10px;border:1px solid var(--border);background:var(--surface);color:var(--text);font:inherit;font-size:13px;font-weight:600;display:inline-flex;align-items:center;justify-content:center;gap:8px;cursor:pointer;white-space:nowrap}
.mbtn .luc{width:16px;height:16px}
.mbtn.ismuted{color:#B54708;border-color:rgba(247,144,9,.45)}
.mbtn .mdot{width:7px;height:7px;border-radius:50%;background:#F79009;flex:none}
.dzlabel{font-size:11px;font-weight:700;letter-spacing:.07em;color:#D92D20;margin-top:14px}
.dz{display:flex;gap:8px;margin-top:8px}
.dz .btn-danger-o{flex:1}
.btn-danger-o{height:38px;padding:0 12px;border-radius:10px;border:1px solid #FECDCA;background:var(--surface);color:#D92D20;font:inherit;font-size:13px;font-weight:600;display:inline-flex;align-items:center;justify-content:center;gap:8px;cursor:pointer;white-space:nowrap}
.btn-danger-o .luc{width:16px;height:16px}
html[data-theme="dark"] .btn-danger-o{border-color:rgba(240,68,56,.45);color:#F97066}
@media (prefers-color-scheme:dark){ html:not([data-theme="light"]) .btn-danger-o{border-color:rgba(240,68,56,.45);color:#F97066} }
/* settings two-column redesign */
#settingsModal .panel{width:min(1064px,97vw);max-height:92vh;padding:0;background:transparent;border:0;box-shadow:none;overflow:visible}
.setwrap{display:flex;gap:14px;align-items:flex-start;max-height:92vh}
.setrail{width:236px;flex:none;background:var(--surface);border:1px solid var(--border);border-radius:22px;padding:16px 12px}
.setrail-me{display:flex;gap:10px;align-items:center;padding:2px 8px 14px}
.setrail-me .avatar{width:44px;height:44px;font-size:18px}
.setrail-name{font-size:15px;font-weight:600;line-height:1.25}
.setrail-sub{font-size:12px;color:var(--muted)}
.setnav{display:flex;flex-direction:column;gap:4px;border-top:1px solid var(--border);padding-top:12px}
.setnav button{display:flex;align-items:center;gap:8px;height:38px;padding:0 10px;border:0;border-radius:10px;background:transparent;color:var(--btn-fg);font:inherit;font-size:14px;font-weight:500;cursor:pointer;text-align:left}
.setnav button .luc{width:17px;height:17px}
.setnav button.on{background:#F0F3FF;color:var(--text);font-weight:600}
.setnav button.on .luc{color:#4F7CFF}
html[data-theme="dark"] .setnav button.on{background:rgba(79,124,255,.18)}
@media (prefers-color-scheme:dark){ html:not([data-theme="light"]) .setnav button.on{background:rgba(79,124,255,.18)} }
.setrail-tip{margin-top:14px;border-top:1px solid var(--border);padding:11px 8px 2px;font-size:12px;color:var(--muted);line-height:1.5}
.setcol{flex:1;min-width:0;display:flex;flex-direction:column;gap:14px;overflow-y:auto;max-height:92vh;padding:2px 2px 10px}
#settingsModal .setcard{background:var(--surface);border:1px solid var(--border);border-radius:22px;padding:18px 22px 8px;margin-top:0}
.sethead{display:flex;align-items:center;gap:10px;margin-bottom:4px}
.sethead .sic{width:30px;height:30px;border-radius:10px;background:rgba(11,108,224,.09);color:var(--btn-primary);display:inline-flex;align-items:center;justify-content:center;flex:none}
.sethead .sic .luc{width:16px;height:16px}
html[data-theme="dark"] .sethead .sic{background:rgba(10,132,255,.16);color:#8FC3FF}
@media (prefers-color-scheme:dark){ html:not([data-theme="light"]) .sethead .sic{background:rgba(10,132,255,.16);color:#8FC3FF} }
.sethead h3{font-size:16px;font-weight:700}
.sethead .sd{font-size:12px;color:var(--muted);margin-left:2px}
#settingsModal .frow{display:grid;grid-template-columns:96px 1fr;gap:14px;padding:13px 0;border-top:1px solid var(--border);align-items:start}
#settingsModal .frow:first-of-type{border-top:0}
#settingsModal .flabel{font-size:13px;font-weight:600;padding-top:9px}
#settingsModal .txtin{height:40px;border-radius:12px;margin-bottom:0}
#settingsModal .hbtn,#settingsModal .primary-btn{height:38px;min-height:38px;border-radius:10px;padding:0 14px;font-size:13px;font-weight:600;display:inline-flex;align-items:center;justify-content:center;gap:8px}
#settingsModal .hbtn .luc{width:16px;height:16px}
#settingsModal .stack{display:flex;flex-direction:column;gap:8px}
.cardbg-prev{width:96px;height:54px;object-fit:cover;border-radius:10px;border:1px solid var(--border)}
.set-logout-btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;height:38px;padding:0 14px;border-radius:10px;border:1px solid #FECDCA;background:var(--surface);color:#D92D20;font-size:13px;font-weight:600;text-decoration:none}
.set-logout-btn .luc{width:16px;height:16px}
html[data-theme="dark"] .set-logout-btn{border-color:rgba(240,68,56,.45);color:#F97066}
@media (prefers-color-scheme:dark){ html:not([data-theme="light"]) .set-logout-btn{border-color:rgba(240,68,56,.45);color:#F97066} }
.set-saved{display:flex;align-items:center;gap:6px;font-size:12px;color:#12805C;font-weight:600;padding:2px 4px 0}
.set-saved .luc{width:14px;height:14px}
@media (max-width:760px){
  #settingsModal .panel{overflow:auto}
  .setwrap{flex-direction:column;max-height:none}
  .setrail{width:100%}
  .setnav{flex-direction:row}
  .setnav button{flex:1;justify-content:center}
  .setcol{max-height:none;overflow:visible}
  #settingsModal .frow{grid-template-columns:1fr;gap:8px}
  #settingsModal .flabel{padding-top:0}
}
/* ===== settings variant C (single-card two-column ===== */
#settingsModal .panel{width:min(1020px,97vw)}
.setwrap{gap:0;align-items:stretch;background:var(--surface);border:1px solid var(--border);border-radius:22px;overflow:hidden;box-shadow:var(--shadow)}
.setrail{width:212px;background:#FAFAFC;border:0;border-right:1px solid var(--border);border-radius:0;padding:20px 14px;display:flex;flex-direction:column}
html[data-theme="dark"] .setrail{background:rgba(255,255,255,.04)}
@media (prefers-color-scheme:dark){ html:not([data-theme="light"]) .setrail{background:rgba(255,255,255,.04)} }
.setrail-me{padding:4px 8px 16px}
.setrail-me .avatar{width:38px;height:38px;font-size:16px}
.setrail-name{font-size:14.5px;font-weight:650}
.setnav{border-top:0;padding-top:0;gap:3px}
.setnav button{height:auto;padding:9px 10px;gap:9px;color:#2C2C2E}
html[data-theme="dark"] .setnav button{color:var(--text)}
@media (prefers-color-scheme:dark){ html:not([data-theme="light"]) .setnav button{color:var(--text)} }
.setnav button .luc{color:var(--muted)}
.setnav button.on{background:rgba(11,108,224,.09);color:var(--btn-primary);font-weight:600}
.setnav button.on .luc{color:var(--btn-primary)}
html[data-theme="dark"] .setnav button.on{background:rgba(10,132,255,.16);color:#409CFF}
html[data-theme="dark"] .setnav button.on .luc{color:#409CFF}
@media (prefers-color-scheme:dark){ html:not([data-theme="light"]) .setnav button.on{background:rgba(10,132,255,.16);color:#409CFF} html:not([data-theme="light"]) .setnav button.on .luc{color:#409CFF} }
.setrail-tip{margin-top:auto;border-top:0;padding:14px 8px 0;font-size:11.5px}
.setcol{gap:0;padding:24px 28px 20px}
#settingsModal .setcard{display:none;background:transparent;border:0;border-radius:0;padding:0;margin:0}
#settingsModal .setcard.on{display:block}
#settingsModal .sethead{align-items:baseline;margin-bottom:8px}
#settingsModal .sethead .sic{display:none}
#settingsModal .sethead h3{font-size:17px}
#settingsModal .sethead .sd{font-size:12.5px}
#settingsModal .set-x{margin-left:auto;align-self:center;width:32px;height:32px;border-radius:10px;border:0;background:var(--surface2);color:#3A3A3E;display:inline-flex;align-items:center;justify-content:center;cursor:pointer;flex:none}
#settingsModal .set-x .luc{width:16px;height:16px}
html[data-theme="dark"] #settingsModal .set-x{color:var(--text)}
@media (prefers-color-scheme:dark){ html:not([data-theme="light"]) #settingsModal .set-x{color:var(--text)} }
#settingsModal .frow{grid-template-columns:104px 1fr;border-top:0;border-bottom:1px solid var(--border)}
#settingsModal .frow:last-of-type{border-bottom:0}
#settingsModal .flabel{font-size:13.5px;font-weight:550}
@media (max-width:760px){
  .setwrap{flex-direction:column}
  .setrail{width:100%;border-right:0;border-bottom:1px solid var(--border)}
  .setcol{padding:18px 16px 14px}
}
/* profile card detail pass */
.prof-banner{height:88px;position:relative;overflow:hidden}
.prof-bgimg{position:absolute;inset:0;width:100%;height:100%;object-fit:cover;display:block}
.prof-x{position:absolute;top:10px;right:10px;width:32px;height:32px;border-radius:50%;border:0;background:rgba(15,20,35,.68);color:#fff;display:inline-flex;align-items:center;justify-content:center;cursor:pointer;z-index:2}
.prof-x .luc{width:16px;height:16px}
.prof-main{padding-top:6px}
.prof-name{gap:6px}
.prof-name .pico{width:20px;height:20px}
.prof-status{display:flex;align-items:center;gap:6px;margin-top:8px}
.prof-status .pdot{width:7px;height:7px;border-radius:50%;background:#1DB954;flex:none}
.prof-status.off .pdot{background:#98A2B3}
.prof-meta{display:block;margin-top:14px}
.prof-irow{display:flex;align-items:center;justify-content:space-between;height:38px;border-top:1px solid var(--border)}
.prof-irow:first-child{border-top:0}
.prof-irow .k{font-size:13px;color:var(--muted)}
.prof-irow .v{font-size:13px;font-weight:600;color:var(--text)}
#profileModal .prof-acts{margin-top:14px}
#profileModal .prof-acts .primary-btn{flex:1;height:38px;min-height:38px;border-radius:10px;display:inline-flex;align-items:center;justify-content:center;gap:8px;font-size:13px;font-weight:600;padding:0 14px}
#profileModal .prof-acts .primary-btn .luc{width:16px;height:16px}
#profileModal .prof-acts .hbtn{flex:1;height:38px;border-radius:10px;font-size:13px}
.prof-admin{margin-top:14px;border-top:1px solid var(--border);padding-top:12px}
.prof-admin .lb{font-size:11px;font-weight:700;letter-spacing:.07em;color:var(--muted)}
.prof-mutes{display:flex;gap:6px;margin-top:8px}
.prof-mutes button{flex:1;height:32px;border:0;background:var(--bg);border-radius:10px;font:inherit;font-size:13px;font-weight:600;color:var(--text);cursor:pointer;padding:0 2px}
.prof-admin .btn-danger-o{width:100%;margin-top:8px}
.prof-admin .prof-unmute{width:100%;height:36px;border-radius:10px;margin-top:8px;justify-content:center}
.prof-reset{margin-top:14px;border:1px solid rgba(247,144,9,.45);background:rgba(247,144,9,.10);border-radius:14px;padding:11px 12px}
.prof-reset .rt{font-size:13px;font-weight:600;display:flex;align-items:center;gap:8px}
.prof-reset .rt .luc{width:15px;height:15px;color:#B54708}
.prof-reset .racts{display:flex;gap:8px;margin-top:8px}
.prof-reset .racts .primary-btn{flex:1;height:38px;min-height:38px;border-radius:10px;display:inline-flex;align-items:center;justify-content:center;font-size:13px;font-weight:600;padding:0 10px}
.prof-reset .racts .hbtn{flex:1;height:38px;border-radius:10px}
.prof-temp{margin-top:8px;font-size:13px;line-height:1.6;display:none}
.prof-temp b{font-family:ui-monospace,"SF Mono","Cascadia Mono",Consolas,"Roboto Mono",Menlo,monospace;font-size:14px}
.prof-admin .prof-reclaim-btn{width:100%;height:36px;border-radius:10px;margin-top:8px;justify-content:center}
.prof-admin .prof-remove{margin-top:8px}
.prof-admin .prof-remove.armed{background:#D92D20;color:#fff}
.prof-reclaim{display:none;margin-top:10px}
.prof-reclaim .invlink{display:flex;gap:8px;align-items:stretch}
.prof-reclaim .invlink .txtin{flex:1;min-width:0;margin-bottom:0}
.prof-reclaim .invlink .hbtn{min-height:38px;flex:none}
.prof-reclaim .rhint{font-size:12px;color:var(--muted);margin-top:6px;line-height:1.6}
/* ===== profile card variant B (Telegram style) ===== */
.prof-panel{width:min(400px,94vw)}
.prof-banner{height:118px}
.prof-avrow{margin-top:-44px;padding:0;display:flex;justify-content:center}
.prof-avrow .avatar{width:88px;height:88px;font-size:34px;border-width:3.5px}
.prof-main{text-align:center}
.prof-name{justify-content:center;font-size:18px;margin-top:9px}
.prof-sub{font-size:13.5px;margin-top:2px}
.prof-status{justify-content:center;margin-top:6px}
.prof-bio{text-align:left}
.prof-meta{background:var(--bg);border-radius:14px;padding:2px 14px;margin-top:12px;gap:0}
.prof-irow{height:auto;padding:11px 0;border-top:0;position:relative;gap:9px;justify-content:flex-start}
.prof-irow + .prof-irow::before{content:"";position:absolute;top:0;left:0;right:0;height:1px;background:var(--border)}
.prof-irow .k{display:inline-flex;align-items:center;gap:9px;font-size:13px}
.prof-irow .k .luc{width:15px;height:15px;color:var(--muted)}
.prof-irow .v{margin-left:auto;font-size:13.5px;font-weight:550}
#profileModal .prof-acts{display:grid;grid-template-columns:1fr 1fr 1fr;gap:9px;margin-top:16px;flex-wrap:nowrap}
#profileModal .prof-acts .bact{background:var(--bg);border:0;border-radius:14px;padding:10px 0 8px;display:flex;flex-direction:column;align-items:center;gap:5px;font:inherit;font-size:11.5px;color:var(--text);cursor:pointer;transition:transform .1s,background .15s}
#profileModal .prof-acts .bact .luc{width:18px;height:18px;color:var(--btn-primary)}
#profileModal .prof-acts .bact:hover{background:var(--surface2)}
#profileModal .prof-acts .bact:active{transform:scale(.97);background:var(--active)}
/* profile card polish pass: entrance motion, avatar lift, admin as a
   soft container consistent with the meta card */
.modal{transition:opacity .16s ease}
.modal .panel{animation:modal-in .18s cubic-bezier(.2,.9,.25,1)}
@keyframes modal-in{from{opacity:0;transform:translateY(8px) scale(.985)}to{opacity:1;transform:none}}
@media (prefers-reduced-motion:reduce){ .modal .panel{animation:none} }
#profileModal .panel{box-shadow:0 18px 50px rgba(10,15,30,.28),0 2px 8px rgba(10,15,30,.12)}
.prof-avrow .avatar{box-shadow:0 4px 14px rgba(10,15,30,.22)}
.prof-avrow .odot{width:17px;height:17px;border-width:3px;right:2px;bottom:2px}
.prof-x{transition:transform .12s,background .15s;backdrop-filter:blur(3px)}
.prof-x:hover{transform:scale(1.08);background:rgba(15,20,35,.82)}
#profileModal .prof-acts .bact:hover{transform:translateY(-1px)}
.prof-admin{background:var(--bg);border:0;border-radius:14px;padding:12px 14px;margin-top:12px;text-align:left}
.prof-mutes{display:grid;grid-template-columns:repeat(4,minmax(0,1fr))}
.prof-admin .prof-mutes button{background:var(--surface);font-size:12px;white-space:nowrap;padding:0 1px;overflow:hidden}
.prof-admin .prof-mutes button:hover{background:var(--surface2)}
.prof-admin .prof-unmute{background:var(--surface)}
/* profile card compact pass: tighter proportions, clipped corners,
   no overlapping pieces, less bulk */
#profileModal .panel{overflow:hidden}
.prof-panel{width:min(360px,94vw)}
.prof-banner{height:72px;border-radius:0}
.prof-avrow{margin-top:-36px}
.prof-avrow .avatar{width:72px;height:72px;font-size:28px;border-width:3px}
.prof-avrow .odot{width:15px;height:15px;border-width:2.5px;right:1px;bottom:1px}
.prof-main{padding:2px 16px 16px}
.prof-name{font-size:17px;margin-top:7px}
.prof-name .pico{width:18px;height:18px}
.prof-sub{font-size:12.5px;margin-top:1px}
.prof-status{font-size:12.5px;margin-top:5px}
.prof-bio{font-size:13px;padding:9px 12px;border-radius:12px;margin-top:10px}
.prof-meta{padding:1px 12px;margin-top:10px;border-radius:12px}
.prof-irow{padding:8px 0}
.prof-irow .k{font-size:12.5px}
.prof-irow .k .luc{width:14px;height:14px}
.prof-irow .v{font-size:13px}
#profileModal .prof-acts{gap:8px;margin-top:12px}
#profileModal .prof-acts .bact{padding:8px 0 7px;border-radius:12px;font-size:11px}
#profileModal .prof-acts .bact .luc{width:17px;height:17px}
.prof-admin{padding:10px 12px;margin-top:10px;border-radius:12px}
.prof-mutes button{height:30px}
.prof-admin .btn-danger-o,.prof-admin .prof-unmute{margin-top:7px}
.prof-reset{margin-top:10px;padding:9px 11px;border-radius:12px}
.prof-x{top:8px;right:8px;width:28px;height:28px}
.prof-x .luc{width:14px;height:14px}
.prof-admin{text-align:left;border-top:0;margin-top:14px;padding:12px 14px;background:var(--bg);border-radius:14px}
.prof-admin .lb{font-size:12px;letter-spacing:.06em}
/* mobile drawer scrim + in-drawer close */
#drawerScrim{display:none}
#drawerClose{display:none}
@media (max-width:760px){
  #drawerScrim{display:block;position:fixed;inset:0;background:rgba(10,14,22,.45);z-index:14;opacity:0;pointer-events:none;transition:opacity .2s}
  #drawerScrim.on{opacity:1;pointer-events:auto}
  #drawerClose{display:inline-flex;align-items:center;justify-content:center;width:38px;height:38px;border-radius:12px;border:1px solid var(--border);background:var(--surface);color:var(--btn-fg);cursor:pointer;flex:none}
  #drawerClose .luc{width:17px;height:17px}
}



/* button states, danger text split, focus ring */
button:disabled{opacity:.55;cursor:not-allowed}
button:focus-visible,[role="button"]:focus-visible,a.hbtn:focus-visible,label.hbtn:focus-visible{outline:2px solid var(--primary);outline-offset:2px}
.btn-danger-o:hover{border-color:#F97066;background:#FFF7F5}
.btn-danger-o:active{transform:scale(.98)}
html[data-theme="dark"] .btn-danger-o:hover,html:not([data-theme="light"]) .btn-danger-o:hover{background:rgba(240,68,56,.12)}
.mbtn{transition:border-color .15s,transform .1s}
.mbtn:hover{border-color:var(--primary)}
.mbtn:active{transform:scale(.98)}
html[data-theme="dark"] .mbtn.ismuted,html:not([data-theme="light"]) .mbtn.ismuted{color:#F79009;border-color:rgba(247,144,9,.5)}
.copylink{transition:background .15s,transform .1s}
.copylink:hover{background:var(--hover)}
.copylink:active{transform:scale(.97)}
.segctl button{transition:color .15s,background .15s,transform .1s}
.segctl button:hover{color:var(--text)}
.segctl button:active{transform:scale(.97)}
.poptabs button{transition:border-color .15s,color .15s,background .15s,transform .1s}
.poptabs button:hover{border-color:var(--primary);color:var(--text)}
.poptabs button:active{transform:scale(.97)}
.prof-mutes button{transition:background .15s,transform .1s}
.prof-mutes button:hover{background:var(--surface2)}
.prof-mutes button:active{transform:scale(.97)}
.sw,.bgsw{transition:border-color .15s,transform .1s}
.sw:hover,.bgsw:hover{border-color:var(--primary)}
.sw:active,.bgsw:active{transform:scale(.95)}
.edit-cancel{transition:border-color .15s,transform .1s}
.edit-cancel:hover{border-color:var(--primary)}
.edit-cancel:active{transform:scale(.97)}
.chip:hover{border-color:var(--primary)}
.conv:active{background:var(--active)}
.side-arch:active{transform:scale(.99)}
.mopt:hover{background:var(--hover)}
#convPop button:active{background:var(--active)}
#moreMenu button:active{background:var(--active)}
#msgPop .mp-acts button:active{background:var(--active)}
#msgPop .mp-rxn button:active,#rxnPop button:active{transform:scale(.92)}
#emojiPop .egrid button:active,#rxnEmojiPop .egrid button:active{transform:scale(.92)}
#atHintGo{transition:border-color .15s,color .15s,transform .1s}
#atHintGo:hover{border-color:var(--primary);color:var(--primary)}
#atHintGo:active{transform:scale(.97)}
#atHintX{display:inline-flex;align-items:center;justify-content:center;width:26px;height:26px;padding:0;border-radius:7px}
#atHintX svg{width:14px;height:14px;display:block}
#atHintX:hover{background:var(--hover);color:var(--text)}
#newBtn{transition:background .15s,transform .1s}
#newBtn:hover{background:var(--btn-primary-hover)}
#newBtn:active{transform:scale(.97)}
.aplay{transition:background .15s,transform .1s}
.aplay:hover{background:var(--btn-primary-hover)}
.aplay:active{transform:scale(.95)}
#recSend{transition:background .15s,transform .1s}
#recSend:hover{background:var(--btn-primary-hover)}
#recSend:active{transform:scale(.97)}
#recCancel{color:#D92D20}
html[data-theme="dark"] #recCancel,html:not([data-theme="light"]) #recCancel{color:#F97066}
#drawerClose{transition:background .15s,color .15s,transform .1s}
#drawerClose:hover{background:var(--hover);color:var(--text)}
#drawerClose:active{transform:scale(.95)}
#settingsBtn{transition:border-color .15s,color .15s,transform .1s}
#settingsBtn:hover{background:var(--hover);color:var(--text)}
#settingsBtn:active{transform:scale(.95)}
#newConv:hover{background:var(--hover);color:var(--text)}
.stagechip .sdel:hover{color:#D92D20}
#replyBar button:hover{background:var(--hover);color:var(--text)}
#rxnPop .rxn-more:hover,#msgPop .mp-rxn .rxn-more:hover{background:var(--surface2);color:var(--text)}
#convPop button.danger{color:#D92D20}
#msgPop .mp-acts button.danger,#msgPop .mp-acts button.danger .lb{color:#D92D20}
html[data-theme="dark"] #convPop button.danger,html:not([data-theme="light"]) #convPop button.danger,html[data-theme="dark"] #msgPop .mp-acts button.danger,html:not([data-theme="light"]) #msgPop .mp-acts button.danger,html[data-theme="dark"] #msgPop .mp-acts button.danger .lb,html:not([data-theme="light"]) #msgPop .mp-acts button.danger .lb{color:#F97066}
html[data-theme="dark"] .mtoolbar button.danger:hover,html:not([data-theme="light"]) .mtoolbar button.danger:hover{color:#F97066}
[data-adel]{color:#D92D20!important}
html[data-theme="dark"] [data-adel],html:not([data-theme="light"]) [data-adel]{color:#F97066!important}
.toolbtn.dict-on{color:#D92D20}
html[data-theme="dark"] .toolbtn.dict-on,html:not([data-theme="light"]) .toolbtn.dict-on{color:#F97066}
.prof-x:hover{background:rgba(15,20,35,.82)}
.prof-x:active{transform:scale(.94)}
.setnav button{transition:background .15s,color .15s}
.setnav button:hover{background:var(--hover);color:var(--text)}
.stk-uprow .hbtn{gap:6px}
.stk-uprow .hbtn .luc{width:16px;height:16px}
.srow:active{background:var(--active)}
/* ===== soft focus rings ===== */
#inp:focus{border-color:color-mix(in srgb,var(--primary) 45%,transparent);box-shadow:0 0 0 3px var(--focus-ring);outline:none}
.txtin:focus{box-shadow:0 0 0 3px var(--focus-ring)}
#settingsModal .txtin:focus{box-shadow:0 0 0 3px var(--focus-ring)}
</style></head><body>
<header>
  <button class="icon-btn" id="convToggle" type="button" aria-label="对话列表"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="4" x2="20" y1="6" y2="6"/><line x1="4" x2="20" y1="12" y2="12"/><line x1="4" x2="20" y1="18" y2="18"/></svg></button>
  <div class="t"><div class="tline"><b id="roomName">聊天室</b></div><button class="sub" id="memberBtn" type="button">大家的聊天室 · 加载中…</button></div>
  <div class="hgrp">
  <button class="icon-btn" id="searchBtn" type="button" title="搜索聊天记录" aria-label="搜索聊天记录"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg></button>
  <button class="icon-btn" id="dateBtn" type="button" title="按日期查看" aria-label="按日期查看"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 2v4"/><path d="M16 2v4"/><rect width="18" height="18" x="3" y="4" rx="2"/><path d="M3 10h18"/></svg></button>
  <button class="icon-btn" id="pinBtn" type="button" title="置顶公告" aria-label="置顶公告" style="display:none"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 17v5"/> <path d="M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z"/></svg></button>
  <button class="icon-btn" id="renameBtn" type="button" title="修改对话标题" aria-label="修改对话标题" style="display:none"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21.174 6.812a1 1 0 0 0-3.986-3.987L3.842 16.174a2 2 0 0 0-.5.83l-1.321 4.352a.5.5 0 0 0 .623.622l4.353-1.32a2 2 0 0 0 .83-.497z"/> <path d="m15 5 4 4"/></svg></button>
  <a class="icon-btn" href="board" title="任务看板" aria-label="任务看板"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="18" height="18" x="3" y="3" rx="2"/><path d="M8 7v7"/><path d="M12 7v4"/><path d="M16 7v9"/></svg></a>
  <button class="icon-btn" id="themeToggle" type="button" title="切换浅色/深色" aria-label="切换浅色/深色"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg></button>
  <button class="icon-btn" id="moreBtn" type="button" title="更多操作" aria-label="更多操作"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="1"/><circle cx="12" cy="5" r="1"/><circle cx="12" cy="19" r="1"/></svg></button>
  </div>
</header>
<div id="moreMenu" role="menu"></div>
<aside id="convPanel">
  <div class="side-me">
    <span class="avwrap"><span id="sideMeAv"></span><span class="odot" id="sideMeDot"></span></span>
    <div style="min-width:0"><div class="me-name" id="sideMeName">…</div><div class="me-sub" id="sideMeSub">加载中…</div></div>
    <div class="grow"></div>
    <button id="newConv" type="button" title="新建对话" aria-label="新建对话"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14"/><path d="M12 5v14"/></svg></button>
    <button id="settingsBtn" type="button" title="个人设置" aria-label="个人设置"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"/><circle cx="12" cy="12" r="3"/></svg></button>
    <button id="drawerClose" type="button" title="关闭对话列表" aria-label="关闭对话列表"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg></button>
  </div>
  <div class="side-search"><span><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg></span><input id="convSearch" type="text" placeholder="搜索对话"></div>
  <div id="convChips"><button class="fchip on" type="button" data-cf="all">全部</button><button class="fchip" type="button" data-cf="unread">未读<span class="fcnt" id="unreadCnt" style="display:none"></span></button></div>
  <div class="side-funcs">
  <a class="side-board" href="board"><span><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="18" height="18" x="3" y="3" rx="2"/><path d="M8 7v7"/><path d="M12 7v4"/><path d="M16 7v9"/></svg></span><span>任务看板</span><span class="cnt" id="boardCnt" style="display:none"></span></a>
  <a class="side-board" id="deskLink" href="desktop" style="display:none"><span><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="20" height="14" x="2" y="3" rx="2"/><line x1="8" x2="16" y1="21" y2="21"/><line x1="12" x2="12" y1="17" y2="21"/></svg></span><span>远程桌面</span></a>
  <button class="side-arch" id="archBtn" type="button"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="20" height="5" x="2" y="3" rx="1"/><path d="M4 8v11a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8"/><path d="M10 12h4"/></svg><span>已归档</span><span class="cnt" id="archCnt" style="display:none"></span></button>
  </div>
  <div id="convList"></div>
</aside>
<div id="drawerScrim"></div>
<div id="sideDrag" title="拖动调整侧栏宽度"></div>
<div class="main">
<div class="wrap">
  <div id="pinBar" role="button" tabindex="0" title="置顶公告（点击展开/收起）"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 17v5"/> <path d="M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z"/></svg><span class="pinText" id="pinText"></span><svg class="luc pinChev" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg></div>
  <div id="atHint"><span id="atHintText"></span><button type="button" id="atHintGo">查看</button><button type="button" id="atHintX" aria-label="关闭提示"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg></button></div>
  <div id="msgs"></div>
</div>
</div>
<button id="newBtn" type="button"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 5v14"/><path d="m19 12-7 7-7-7"/></svg>新消息</button>
<div class="modal" id="memberModal"><div class="panel"><div class="mhead"><h3 id="memberModalTitle">成员</h3><span class="mcnt" id="memberCnt"></span><button class="mxbtn" id="memberClose" type="button" aria-label="关闭"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg></button></div><div id="memberList"></div><div id="memberFoot"></div></div></div>
<div class="modal" id="profileModal"><div class="panel prof-panel"><div id="profileBody"></div></div></div>
<div class="modal" id="convModal"><div class="panel">
  <h3>新建对话</h3>
  <input class="txtin" id="convTitle" type="text" placeholder="对话标题" maxlength="60">
  <p class="mnote">参与成员（默认全选；不选的人看不到这个对话）</p>
  <div id="convMembers"></div>
  <div class="btnrow"><button class="hbtn" id="convCancel" type="button">取消</button><button class="primary-btn" id="convCreate" type="button">创建</button></div>
</div></div>
<div class="modal" id="imgModal"><div class="panel"><img id="imgFull" alt="图片预览"></div></div>
<div id="dropHint">松开鼠标上传附件</div>
<div id="rxnPop"></div>
<div id="rxnEmojiPop"><div class="egrid" id="rxnEmojiGrid"></div></div>
<div id="msgPop"></div>
<div id="convPop"></div>
<div class="modal" id="cropModal"><div class="panel crop-panel">
  <h3>裁剪头像</h3>
  <div class="crop-stage" id="cropStage"><canvas id="cropCanvas" width="320" height="320"></canvas><div class="crop-ring"></div></div>
  <div class="crop-ctrl"><span>缩放</span><input type="range" id="cropZoom" min="0" max="100" value="0"><span>拖动图片调位置</span></div>
  <div class="crop-prevrow"><canvas id="cropPrev" width="72" height="72"></canvas><span>圆形预览 · 最终头像长这样</span></div>
  <div class="btnrow"><button class="hbtn" id="cropCancel" type="button">取消</button><button class="primary-btn" id="cropOk" type="button">用这张</button></div>
</div></div>
<input type="file" id="avatarInp" hidden accept="image/png,image/jpeg,image/webp">
<div class="modal" id="delModal"><div class="panel">
  <h3 id="delTitle">删除对话</h3>
  <p id="delText"></p>
  <div class="btnrow"><button class="hbtn" id="delCancel" type="button">取消</button><button class="danger-btn" id="delConfirm" type="button">删除</button></div>
</div></div>
<div class="modal" id="archModal"><div class="panel arch-panel">
  <div class="arch-head"><span class="tic"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="20" height="5" x="2" y="3" rx="1"/><path d="M4 8v11a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8"/><path d="M10 12h4"/></svg></span><h3>已归档的对话</h3><span class="cnt" id="archTotal" style="display:none"></span><button class="arch-x" type="button" id="archX" aria-label="关闭"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg></button></div>
  <div id="archList"></div>
  <div class="arch-foot"><span class="arch-note">悬停行尾显示恢复 / 删除（移动端常显）</span><button class="hbtn" id="archClose" type="button">关闭</button></div>
</div></div>
<div class="modal" id="settingsModal"><div class="panel"><div class="setwrap">
  <div class="setrail">
    <div class="setrail-me"><span class="avwrap" id="setRailAv"></span><div style="min-width:0"><div class="setrail-name" id="setRailName">…</div><div class="setrail-sub" id="setRailSub"></div></div></div>
    <nav class="setnav">
      <button type="button" class="on" data-setnav="account"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg><span>账号</span></button>
      <button type="button" data-setnav="appearance"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="13.5" cy="6.5" r=".5" fill="currentColor"/><circle cx="17.5" cy="10.5" r=".5" fill="currentColor"/><circle cx="8.5" cy="7.5" r=".5" fill="currentColor"/><circle cx="6.5" cy="12.5" r=".5" fill="currentColor"/><path d="M12 2C6.5 2 2 6.5 2 12s4.5 10 10 10c.926 0 1.648-.746 1.648-1.688 0-.437-.18-.835-.437-1.125-.29-.289-.438-.652-.438-1.125a1.64 1.64 0 0 1 1.668-1.668h1.996c3.051 0 5.555-2.503 5.555-5.554C21.965 6.012 17.461 2 12 2z"/></svg><span>外观</span></button>
      <button type="button" data-setnav="security"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"/><circle cx="16.5" cy="7.5" r=".5" fill="currentColor"/></svg><span>安全</span></button>
      <button type="button" data-setnav="notify"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/></svg><span>通知</span></button>
    </nav>
    <div class="setrail-tip">设置改完即时生效，不用手动保存整页。</div>
  </div>
  <div class="setcol" id="setCol">
    <div class="setcard" id="setCard-account">
      <div class="sethead"><span class="sic"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg></span><h3>账号</h3><span class="sd">头像、显示名与登录信息</span><button class="set-x" type="button" aria-label="关闭设置"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg></button></div>
      <div class="frow"><span class="flabel">头像</span>
        <div class="setrow"><span class="avwrap" id="setAvatarPrev"></span><button class="hbtn" id="setAvatarBtn" type="button"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="18" height="18" x="3" y="3" rx="2" ry="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/></svg><span>换头像</span></button><span class="fhint">选图后可裁剪</span></div>
      </div>
      <div class="frow"><label class="flabel" for="setDisplay">显示名</label>
        <div class="setrow"><input class="txtin" id="setDisplay" type="text" maxlength="20" autocomplete="off"><button class="primary-btn" id="setDisplaySave" type="button" style="width:78px;flex:none">保存</button></div>
      </div>
      <div class="frow" id="setUserSec"><label class="flabel" for="setUsername">登录用户名</label>
        <div class="stack"><input class="txtin" id="setUsername" type="text" maxlength="32" autocomplete="username">
        <input class="txtin" id="setUserPw" type="password" placeholder="当前密码" autocomplete="current-password">
        <div class="setrow"><button class="hbtn" id="setUserSave" type="button">改用户名</button><span class="fhint">@提及名会同步变更</span></div></div>
      </div>
      <div class="frow"><label class="flabel" for="setBio">个人简介</label>
        <div class="setrow"><input class="txtin" id="setBio" type="text" maxlength="120" autocomplete="off" placeholder="介绍一下自己（最多 120 字）"><button class="primary-btn" id="setBioSave" type="button" style="width:78px;flex:none">保存</button></div>
      </div>
      <div class="frow"><label class="flabel">资料卡背景</label>
        <div><div class="setrow"><img class="cardbg-prev" id="setCardbgPrev" alt="" style="display:none"><button class="hbtn" id="setCardbgBtn" type="button"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" x2="12" y1="3" y2="15"/></svg><span>上传背景图</span></button><button class="hbtn" id="setCardbgDel" type="button" style="display:none">恢复默认</button><input type="file" id="cardbgInp" hidden accept="image/png,image/jpeg,image/webp,image/gif"></div>
        <div class="fhint" style="margin-top:8px">显示在你的资料卡顶部，长期保存；不设时用默认壁纸。</div></div>
      </div>
    </div>
    <div class="setcard" id="setCard-appearance">
      <div class="sethead"><span class="sic"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="13.5" cy="6.5" r=".5" fill="currentColor"/><circle cx="17.5" cy="10.5" r=".5" fill="currentColor"/><circle cx="8.5" cy="7.5" r=".5" fill="currentColor"/><circle cx="6.5" cy="12.5" r=".5" fill="currentColor"/><path d="M12 2C6.5 2 2 6.5 2 12s4.5 10 10 10c.926 0 1.648-.746 1.648-1.688 0-.437-.18-.835-.437-1.125-.29-.289-.438-.652-.438-1.125a1.64 1.64 0 0 1 1.668-1.668h1.996c3.051 0 5.555-2.503 5.555-5.554C21.965 6.012 17.461 2 12 2z"/></svg></span><h3>外观</h3><span class="sd">背景与颜色</span><button class="set-x" type="button" aria-label="关闭设置"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg></button></div>
      <div class="frow"><label class="flabel">聊天背景</label>
        <div>
          <div class="setrow" style="margin-bottom:9px"><span class="segctl"><button type="button" id="bgScopeGlobal" class="on">全局</button><button type="button" id="bgScopeConv">当前对话</button></span><span class="fhint" id="bgScopeHint">对所有对话生效</span></div>
          <div class="swrow" id="bgSwatches"></div>
          <div class="setrow"><button class="hbtn" id="bgUploadBtn" type="button"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" x2="12" y1="3" y2="15"/></svg><span>上传自己的图</span></button><button class="hbtn" id="bgResetBtn" type="button"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/></svg><span>恢复默认</span></button><input type="file" id="bgInp" hidden accept="image/png,image/jpeg,image/webp,image/gif"></div>
        </div>
      </div>
      <div class="frow"><label class="flabel">名字颜色</label>
        <div><div class="swrow" id="colorSwatches"></div>
        <div class="setrow" style="margin-top:8px"><input type="color" class="colorpick" id="colorCustom" value="#4F7CFF"><span class="fhint">自定义任意颜色</span><button class="hbtn" id="colorCustomApply" type="button">用这个颜色</button></div>
        <div class="setrow" id="colorTargetRow" style="display:none"><span class="fhint">给谁改：</span><select class="txtin" id="colorTarget" style="max-width:170px"></select></div></div>
      </div>
      <div class="frow"><label class="flabel">气泡颜色</label>
        <div><div class="swrow" id="bubbleSwatches"></div><div class="fhint" style="margin-top:6px">我发的消息</div></div>
      </div>
    </div>
    <div class="setcard" id="setCard-notify">
      <div class="sethead"><span class="sic"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/></svg></span><h3>通知</h3><span class="sd">新消息提醒</span><button class="set-x" type="button" aria-label="关闭设置"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg></button></div>
      <div class="frow"><span class="flabel">桌面通知</span>
        <div class="setrow"><button class="hbtn" id="setNotifBtn" type="button">开启桌面通知</button><span class="fhint" id="setNotifHint">页面不在前台时，被 @ 或私聊有新消息会弹系统通知；已静音的对话不弹</span></div>
      </div>
    </div>
    <div class="setcard" id="setCard-security">
      <div class="sethead"><span class="sic"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"/><circle cx="16.5" cy="7.5" r=".5" fill="currentColor"/></svg></span><h3>安全</h3><span class="sd">密码与登录状态</span><button class="set-x" type="button" aria-label="关闭设置"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg></button></div>
      <div class="frow"><label class="flabel">修改密码</label>
        <div class="stack" style="max-width:340px">
          <input class="txtin" id="setPwCur" type="password" placeholder="当前密码" autocomplete="current-password">
          <input class="txtin" id="setPwNew" type="password" placeholder="新密码（至少 8 位）" autocomplete="new-password">
          <input class="txtin" id="setPwNew2" type="password" placeholder="再输一次新密码" autocomplete="new-password">
          <div class="setrow"><button class="hbtn" id="setPwSave" type="button">改密码</button></div>
        </div>
      </div>
      <div class="frow"><label class="flabel">退出登录</label>
        <div><a class="set-logout-btn" href="logout"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" x2="9" y1="12" y2="12"/></svg><span>退出登录</span></a>
        <div class="fhint" style="margin-top:8px">退出后需要重新登录才能回到对话。</div></div>
      </div>
    </div>
    <p class="ferr" id="setErr"></p><p class="fok" id="setOk"></p>
    <div class="set-saved" id="setSaved" style="display:none"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg><span>所有更改已保存</span></div>
    <div class="btnrow" style="justify-content:flex-end"><button class="hbtn" id="setClose" type="button">关闭</button></div>
  </div>
</div></div></div>

<div class="modal" id="readModal"><div class="panel">
  <h3>已读详情</h3>
  <div id="readList"></div>
  <div class="btnrow"><button class="hbtn" id="readClose" type="button">关闭</button></div>
</div></div>
<div class="modal" id="pinModal"><div class="panel">
  <h3>置顶公告</h3>
  <p class="mnote">显示在消息区顶部，全员可见。清空文本即撤销公告。</p>
  <textarea class="txtin" id="pinInput" rows="4" maxlength="2000" placeholder="写一条公告…"></textarea>
  <p class="ferr" id="pinErr"></p>
  <div class="btnrow"><button class="hbtn" id="pinCancel" type="button">取消</button><button class="primary-btn" id="pinSave" type="button">保存公告</button></div>
</div></div>
<div class="modal" id="searchModal"><div class="panel" style="width:min(560px,94vw)">
  <h3>搜索聊天记录</h3>
  <div class="setrow"><input class="txtin" id="searchQ" type="text" placeholder="输入关键词…" autocomplete="off" style="flex:1">
  <span class="segctl"><button type="button" id="scopeCur" class="on">当前会话</button><button type="button" id="scopeAll">全部会话</button></span></div>
  <div class="sres" id="searchResults"><p class="mnote">输入关键词开始搜索。</p></div>
  <div class="btnrow"><button class="hbtn" id="searchClose" type="button">关闭</button></div>
</div></div>
<div class="modal" id="dateModal"><div class="panel">
  <h3>按日期查看</h3>
  <p class="mnote">选一天，跳到那天的第一条消息。</p>
  <input class="txtin" id="dateInput" type="date">
  <p class="ferr" id="dateErr"></p>
  <div class="btnrow"><button class="hbtn" id="dateCancel" type="button">取消</button><button class="primary-btn" id="dateGo" type="button">跳过去</button></div>
</div></div>
<div class="modal" id="clearModal"><div class="panel">
  <h3>清空聊天记录</h3>
  <p id="clearText">确定要清空这个会话的全部消息吗？</p>
  <p class="mnote">清空后不可恢复。执行前系统会自动把该会话备份一份到服务端备份目录。</p>
  <p class="ferr" id="clearErr"></p>
  <div class="btnrow"><button class="hbtn" id="clearCancel" type="button">再想想</button><button class="danger-btn" id="clearConfirm" type="button">确认清空</button></div>
</div></div>
<div class="modal" id="muteModal"><div class="panel">
  <h3>对话静音 · 消息免打扰</h3>
  <p class="mnote" id="muteState"></p>
  <div class="btnrow" style="flex-wrap:wrap">
    <button class="hbtn" type="button" data-mute-hours="1">静音 1 小时</button>
    <button class="hbtn" type="button" data-mute-hours="8">静音 8 小时</button>
    <button class="hbtn" type="button" data-mute-hours="24">静音 24 小时</button>
    <button class="hbtn" type="button" data-mute-hours="forever">一直静音</button>
    <button class="hbtn" type="button" data-mute-hours="0" id="muteUnmuteBtn">取消静音</button>
  </div>
  <p class="mnote">静音后新消息不再涨未读数，但 @ 你的消息仍会计数；消息照常收得到，打开就能看。</p>
  <div class="btnrow"><button class="hbtn" id="muteClose" type="button">关闭</button></div>
</div></div>
<div id="toast" role="status"></div>
<footer id="composer"><div class="bar">
  <div id="mentionPop"></div>
  <div id="emojiPop"><div class="poptabs"><button type="button" data-ptab="emoji" class="on">表情</button><button type="button" data-ptab="sticker">表情包</button></div><div class="egrid" id="emojiGrid"></div><div id="stickerGrid" style="display:none"></div><div class="stk-uprow" id="stkUpRow" style="display:none"><label class="hbtn"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14"/><path d="M12 5v14"/></svg><span>上传表情包</span><input type="file" id="stickerInp" hidden accept="image/png,image/jpeg,image/webp,image/gif"></label></div></div>
  <div id="replyBar"><span class="rq" id="replyText"></span><button id="replyCancel" type="button" title="取消回复"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg></button></div>
  <div id="stageArea"></div>
  <div id="typingBar"></div>
  <div id="recBar"><svg class="recdot" viewBox="0 0 12 12" aria-hidden="true"><circle cx="6" cy="6" r="5" fill="#E5484D"/></svg><span id="recTime">0:00</span><span class="recHint">正在录音…</span><span style="flex:1"></span><button id="recCancel" type="button">取消</button><button id="recSend" type="button"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m5 12 7-7 7 7"/> <path d="M12 19V5"/></svg>发送</button></div>
  <div class="sendrow"><button class="toolbtn" id="pollBtn" type="button" title="发起投票"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 3v16a2 2 0 0 0 2 2h16"/><path d="M7 15v-3"/><path d="M12 15V7"/><path d="M17 15v-6"/></svg></button><button class="toolbtn" id="attachBtn" type="button" title="发送附件（图片或文件，可粘贴/拖拽）"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M13.234 20.252 21 12.3"/> <path d="m16 6-8.414 8.586a2 2 0 0 0 0 2.828 2 2 0 0 0 2.828 0l8.414-8.586a4 4 0 0 0 0-5.656 4 4 0 0 0-5.656 0l-8.415 8.585a6 6 0 1 0 8.486 8.486"/></svg></button><textarea id="inp" placeholder="发条消息…" rows="1"></textarea><button class="toolbtn" id="dictBtn" type="button" title="语音输入（听写）" aria-label="语音输入"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 13a2 2 0 0 0 2-2V7a2 2 0 0 1 4 0v13a2 2 0 0 0 4 0V4a2 2 0 0 1 4 0v13a2 2 0 0 0 4 0v-4a2 2 0 0 1 2-2"/></svg></button><button class="toolbtn" id="emojiBtn" type="button" title="表情"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M8 14s1.5 2 4 2 4-2 4-2"/><line x1="9" x2="9.01" y1="9" y2="9"/><line x1="15" x2="15.01" y1="9" y2="9"/></svg></button><button id="send" type="button" title="发送" aria-label="发送"></button></div>
  <input type="file" id="fileInp" hidden multiple>
</div></footer>
<script>
let me=null, members={}, membersByUid={}, memberArr=[], convs=[], currentConv=null, msgs=[], byId={}, earliest=null, latest=0, hasMore=true, loadingOlder=false;
let atBottom=true, unread=0, replyTo=null, pollTick=0, readReported={}, pendingDel=null;
let convFilter='';
let convUnreadOnly=false;
let editingId=null, modSeq=null, readSeq=null, lastTypePost=0, typingShown=false;
const box=document.getElementById('msgs'), inp=document.getElementById('inp'), pop=document.getElementById('mentionPop');
const IC={file:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="M10 9H8"/><path d="M16 13H8"/><path d="M16 17H8"/></svg>',image:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="18" height="18" x="3" y="3" rx="2" ry="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/></svg>',x:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>',ban:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="m4.9 4.9 14.2 14.2"/></svg>',trash2:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/><line x1="10" x2="10" y1="11" y2="17"/><line x1="14" x2="14" y1="11" y2="17"/></svg>',keyRound:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"/><circle cx="16.5" cy="7.5" r=".5" fill="currentColor"/></svg>',loader:'<svg class="luc spin" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg>',check:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>',checkCheck:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6 7 17l-5-5"/><path d="m22 10-7.5 7.5L13 16"/></svg>',smile:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M8 14s1.5 2 4 2 4-2 4-2"/><line x1="9" x2="9.01" y1="9" y2="9"/><line x1="15" x2="15.01" y1="9" y2="9"/></svg>',reply:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9 17 4 12 9 7"/><path d="M20 18v-2a4 4 0 0 0-4-4H4"/></svg>',pencil:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21.174 6.812a1 1 0 0 0-3.986-3.987L3.842 16.174a2 2 0 0 0-.5.83l-1.321 4.352a.5.5 0 0 0 .623.622l4.353-1.32a2 2 0 0 0 .83-.497z"/> <path d="m15 5 4 4"/></svg>',trash:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6h18"/> <path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/> <path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/> <line x1="10" x2="10" y1="11" y2="17"/> <line x1="14" x2="14" y1="11" y2="17"/></svg>',archive:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="20" height="5" x="2" y="3" rx="1"/><path d="M4 8v11a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8"/><path d="M10 12h4"/></svg>',archiveRestore:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="20" height="5" x="2" y="3" rx="1"/> <path d="M4 8v11a2 2 0 0 0 2 2h2"/> <path d="M20 8v11a2 2 0 0 1-2 2h-2"/> <path d="m9 15 3-3 3 3"/> <path d="M12 12v9"/></svg>',plus:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14"/><path d="M12 5v14"/></svg>',arrowDown:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 5v14"/><path d="m19 12-7 7-7-7"/></svg>',sun:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>',moon:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>',msgCircle:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7.9 20A9 9 0 1 0 4 16.1L2 22Z"/></svg>',calendar:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 2v4"/><path d="M16 2v4"/><rect width="18" height="18" x="3" y="4" rx="2"/><path d="M3 10h18"/></svg>',atsign:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/> <path d="M16 8v5a3 3 0 0 0 6 0v-1a10 10 0 1 0-4 8"/></svg>',pin:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 17v5"/> <path d="M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z"/></svg>',bellOff:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.268 21a2 2 0 0 0 3.464 0"/><path d="M17 17H4a1 1 0 0 1-.74-1.673C4.59 13.956 6 12.499 6 8a6 6 0 0 1 .258-1.742"/><path d="m2 2 20 20"/><path d="M8.668 3.01A6 6 0 0 1 18 8c0 2.687.77 4.653 1.707 6.05"/></svg>',users:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>',logOut:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" x2="9" y1="12" y2="12"/></svg>',link:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>',volumeX:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M11 4.702a.705.705 0 0 0-1.203-.498L6.413 7.587A1.4 1.4 0 0 1 5.416 8H3a1 1 0 0 0-1 1v6a1 1 0 0 0 1 1h2.416a1.4 1.4 0 0 1 .997.413l3.383 3.384A.705.705 0 0 0 11 19.298z"/><line x1="22" x2="16" y1="9" y2="15"/><line x1="16" x2="22" y1="9" y2="15"/></svg>'};
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function dayKey(iso){ const d=new Date(iso); return d.getFullYear()+'-'+(d.getMonth()+1)+'-'+d.getDate(); }
function dayLabel(iso){ const d=new Date(iso), now=new Date(), y=new Date(now); y.setDate(now.getDate()-1);
  const k=dayKey(iso); if(k===dayKey(now)) return '今天'; if(k===dayKey(y)) return '昨天';
  return d.getFullYear()+'年'+(d.getMonth()+1)+'月'+d.getDate()+'日'; }
function hm(iso){ const d=new Date(iso); return String(d.getHours()).padStart(2,'0')+':'+String(d.getMinutes()).padStart(2,'0'); }
function relPast(iso){ if(!iso) return ''; const s=(Date.now()-new Date(iso).getTime())/1000;
  if(s<60) return '刚刚'; if(s<3600) return Math.floor(s/60)+' 分钟'; if(s<86400) return Math.floor(s/3600)+' 小时'; return Math.floor(s/86400)+' 天'; }
function presenceText(m){ if(m.online) return '在线'; if(!m.last_seen) return '未活跃'; return relPast(m.last_seen)+'前活跃'; }
/* heartbeat helpers. Age is computed from the server-sent
   last_heartbeat_epoch against the local clock, so labels keep ageing
   between member-list refreshes; a 20 s ticker (init block) re-renders
   them in place. Tiers: fresh <=90 s, stale 90 s-5 min, off beyond. */
function hbAge(m){ if(!m||m.last_heartbeat_epoch==null) return null; return Math.max(0, Math.round(Date.now()/1000-m.last_heartbeat_epoch)); }
function hbTier(m){ const a=hbAge(m); if(a===null||a>300) return 'off'; if(a<=90) return 'fresh'; return 'stale'; }
function hbRel(a){ if(a===null) return ''; if(a<10) return '刚刚'; if(a<60) return a+'秒前'; if(a<3600) return Math.floor(a/60)+'分钟前'; if(a<86400) return Math.floor(a/3600)+'小时前'; return Math.floor(a/86400)+'天前'; }
function hbHtml(m){
  const t=hbTier(m), a=hbAge(m);
  const tx=t==='off'?'离线':(t==='fresh'?'在线':hbRel(a)+'活跃');
  const title=m&&m.last_heartbeat?('最后心跳 '+fmtDT(m.last_heartbeat)):'暂无心跳记录';
  return '<span class="hb hb-'+t+'" data-hb="'+esc(m.id)+'" title="'+esc(title)+'"><span class="hbdot"></span><span class="hbtx">'+esc(tx)+'</span></span>';
}
function profHbRow(m){
  const t=hbTier(m), a=hbAge(m);
  const v=a===null?'暂无记录':(t==='off'?'离线 · '+hbRel(a):(t==='fresh'?'在线 · '+hbRel(a):hbRel(a)));
  const k=(m&&m.role==='agent')?'心跳':'活跃';
  return '<div class="prof-irow"><span class="k"><span class="hb hb-'+t+'"><span class="hbdot"></span></span><span>'+k+'</span></span><span class="v">'+esc(v)+'</span></div>';
}
function profWmRow(m){
  if(!m||m.last_processed_id==null) return '';
  const b=m.processed_behind;
  const v=(b===null||b===undefined)?('已处理到 #'+m.last_processed_id):(b>0?('落后 '+b+' 条'):'已处理到最新');
  return '<div class="prof-irow"><span class="k">'+IC.checkCheck+'<span>处理水位</span></span><span class="v">'+esc(v)+'</span></div>';
}
function colorOf(m){ return (members[m.sender]&&members[m.sender].color) || m.color || '#888'; }
function nameOf(m){ return (members[m.sender]&&members[m.sender].display) || m.display || m.sender; }
function initialOf(m){ const n=nameOf(m); return esc(n.slice(0,1)); }
function fmtSize(n){ if(n<1024) return n+' B'; if(n<1048576) return (n/1024).toFixed(1)+' KB'; return (n/1048576).toFixed(2)+' MB'; }
function avatarHtml(m, groupStart){
  const mm=members[m.sender];
  const url=(mm&&mm.avatar_url)||m.sender_avatar_url;
  const inner=url ? '<img class="avatar avatar-img'+(groupStart?'':' ghost')+'" src="'+esc(url)+'" alt="" loading="lazy">'
    : '<div class="avatar'+(groupStart?'':' ghost')+'" style="background:'+esc(colorOf(m))+'">'+(groupStart?initialOf(m):'')+'</div>';
  return '<span class="avwrap" data-profile="'+esc(m.sender)+'" title="查看资料">'+inner+'</span>';
}
function chipsHtml(m){
  const rs=m.reactions||[]; if(!rs.length) return '';
  let h='<div class="chips">';
  for(const r of rs){
    const who=(r.members||[]).map(id=>(members[id]&&members[id].display)||id).join('、');
    h+='<button type="button" class="chip'+(r.mine?' mine':'')+'" data-react="'+m.id+'" data-emoji="'+esc(r.emoji)+'" title="'+esc(who)+'"><span class="ce">'+esc(r.emoji)+'</span>'+r.count+'</button>';
  }
  return h+'</div>';
}
function pollHtml(m){
  const p=m.poll; if(!p) return '';
  const total=p.total||0;
  const maxv=p.closed?(p.options||[]).reduce((a,o)=>Math.max(a,o.votes||0),0):0;
  let h='<div class="pollbox">';
  for(let i=0;i<(p.options||[]).length;i++){
    const o=p.options[i];
    const pct=total?Math.round(o.votes*100/total):0;
    const who=(o.voters||[]).join('、');
    const win=p.closed&&total>0&&(o.votes||0)===maxv&&maxv>0;
    h+='<button type="button" class="pollopt'+(p.my_vote===i?' mine':'')+(p.closed?' closed':'')+(win?' win':'')+'" data-vote="'+m.id+'" data-oi="'+i+'" title="'+esc(who)+'"><span class="pfill" style="width:'+pct+'%"></span><span class="pradio"></span><span class="plabel">'+esc(o.text)+'</span><span class="pcount">'+o.votes+' 票</span><span class="ppct">'+pct+'%</span></button>';
  }
  h+='<div class="pollfoot"><span>共 '+total+' 票'+(p.closed?' · 已结束':' · 点选项投票，可改票')+'</span>';
  if(!p.closed && me && (m.sender===me.id || me.role==='owner')) h+='<button type="button" class="pollclose" data-pollclose="'+m.id+'">结束投票</button>';
  return h+'</div></div>';
}
async function castVote(mid, oi){
  try{
    const r=await api('api/messages/'+mid+'/vote',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({option:oi})});
    if(!r.ok){ const d=await r.json().catch(()=>({})); toast(d.error||'投票失败'); return; }
    await poll(); render('preserve');
  }catch(e){ toast('投票失败：网络不稳定'); }
}
async function closePoll(mid){
  try{
    const r=await api('api/messages/'+mid+'/poll-close',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
    if(!r.ok){ const d=await r.json().catch(()=>({})); toast(d.error||'结束失败'); return; }
    await poll(); render('preserve');
  }catch(e){ toast('结束失败：网络不稳定'); }
}
function attHtml(m){
  const atts=m.attachments||[]; if(!atts.length) return '';
  let h='<div class="att-wrap">';
  for(const a of atts){
    if(a.expired){ h+='<div class="att-expired">'+IC.image+'附件已过期</div>'; }
    else if(a.is_audio){ h+='<div class="aplayer"><button type="button" class="aplay" data-aplay aria-label="播放或暂停语音消息">'+IC.play+'</button><div class="aprog" data-aprog><i></i></div><span class="atime" data-atime>0:00</span><audio preload="metadata" src="'+esc(a.url)+'" data-audio></audio></div>'; }
    else if(a.is_image){ h+='<img class="att-img" src="'+esc(a.url)+'" data-full="'+esc(a.url)+'" alt="'+esc(a.name)+'" loading="lazy">'; }
    else { h+='<a class="filecard" href="'+esc(a.url)+'"><span class="fic">'+IC.file+'</span><span class="fname">'+esc(a.name)+'</span><span class="fsize">'+esc(fmtSize(a.size))+'</span></a>'; }
  }
  return h+'</div>';
}
/* v11 markdown: escape-first renderer. Raw HTML can never inject (the whole
   text is HTML-escaped before any markup is produced); links are http/https
   only; code (fenced + inline) is stashed away before formatting so nothing
   inside code is formatted and @tokens inside code never highlight. */
function mdInline(s, m){
  const stash=[];
  const keep=(html)=>{ stash.push(html); return '\u0001'+(stash.length-1)+'\u0002'; };
  let t=esc(s);
  t=t.replace(/`([^`\n]+)`/g, (mm, c)=>keep('<code class="md-code">'+c+'</code>'));
  t=t.replace(/\[([^\]\n]*)\]\(([^)\s]+)\)/g, (mm, txt, url)=>{
    const u=url.replace(/&amp;/g,'&');
    if(/^https?:\/\//i.test(u)) return keep('<a href="'+esc(u)+'" target="_blank" rel="noopener noreferrer">'+txt+'</a>');
    return mm;
  });
  t=t.replace(/\*\*([^*]+)\*\*/g,'<strong>$1</strong>');
  t=t.replace(/~~([^~]+)~~/g,'<del>$1</del>');
  t=t.replace(/(^|[^*\w])\*([^*\n]+)\*(?![*\w])/g,'$1<em>$2</em>');
  t=t.replace(/(^|[^_\w])_([^_\n]+)_(?![_\w])/g,'$1<em>$2</em>');
  for(const id of (m.mentions||[])){
    const mm=members[id]||membersByUid[id]; if(!mm) continue;
    const toks=[];
    if(mm.username) toks.push('@'+mm.username);
    if(mm.display) toks.push('@'+mm.display);
    const dispTok=esc('@'+(mm.display||mm.username||id));
    const ownMsg = me && m.sender===me.id;
    const mc = (!ownMsg && mm.color) ? mm.color : '';
    const isMe = me && id===(me.uid||me.id) && !ownMsg;
    for(const tok0 of toks){ const tok=esc(tok0); const pill = isMe ? '<span class="mention me">'+dispTok+'</span>' : mc ? '<span class="mention" style="color:'+esc(mc)+';background:color-mix(in srgb,'+esc(mc)+' 16%,transparent)">'+dispTok+'</span>' : '<span class="mention">'+dispTok+'</span>'; t=t.split(tok).join(pill); }
  }
  t=t.replace(/\u0001(\d+)\u0002/g, (mm, ix)=>stash[+ix]||'');
  return t;
}
function mdBlocks(lines, m){
  let out='', i=0;
  const isBlockStart=(ln)=> /^(#{1,6})\s/.test(ln) || /^>\s?/.test(ln) || /^\s*[-*+]\s+/.test(ln) || /^\s*\d+[.)]\s+/.test(ln) || /^\s*(-{3,}|\*{3,}|_{3,})\s*$/.test(ln);
  while(i<lines.length){
    const ln=lines[i];
    if(/^\s*$/.test(ln)){ i++; continue; }
    const h=ln.match(/^(#{1,6})\s+(.*)$/);
    if(h){ out+='<div class="md-h md-h'+Math.min(h[1].length,3)+'">'+mdInline(h[2], m)+'</div>'; i++; continue; }
    if(/^\s*(-{3,}|\*{3,}|_{3,})\s*$/.test(ln)){ out+='<hr class="md-hr">'; i++; continue; }
    if(/^>\s?/.test(ln)){ const qs=[]; while(i<lines.length && /^>\s?/.test(lines[i])){ qs.push(lines[i].replace(/^>\s?/,'')); i++; }
      out+='<blockquote class="md-bq">'+qs.map(q=>mdInline(q,m)).join('<br>')+'</blockquote>'; continue; }
    if(/^\s*[-*+]\s+/.test(ln)){ const items=[]; while(i<lines.length && /^\s*[-*+]\s+/.test(lines[i])){ items.push(lines[i].replace(/^\s*[-*+]\s+/,'')); i++; }
      out+='<ul class="md-ul">'+items.map(x=>'<li>'+mdInline(x,m)+'</li>').join('')+'</ul>'; continue; }
    if(/^\s*\d+[.)]\s+/.test(ln)){ const items=[]; while(i<lines.length && /^\s*\d+[.)]\s+/.test(lines[i])){ items.push(lines[i].replace(/^\s*\d+[.)]\s+/,'')); i++; }
      out+='<ol class="md-ol">'+items.map(x=>'<li>'+mdInline(x,m)+'</li>').join('')+'</ol>'; continue; }
    const ps=[];
    while(i<lines.length && !/^\s*$/.test(lines[i]) && !isBlockStart(lines[i])){ ps.push(lines[i]); i++; }
    if(ps.length) out+='<div class="md-p">'+ps.map(p=>mdInline(p,m)).join('<br>')+'</div>';
  }
  return out;
}
function renderText(m){
  const raw=m.text||'';
  const lines=raw.split('\n');
  const blocks=[]; let cur=[], codeBuf=null;
  for(const ln of lines){
    if(/^\s*```/.test(ln)){
      if(codeBuf!==null){ blocks.push({code:codeBuf.join('\n')}); codeBuf=null; }
      else { if(cur.length){ blocks.push({lines:cur}); cur=[]; } codeBuf=[]; }
      continue;
    }
    if(codeBuf!==null) codeBuf.push(ln); else cur.push(ln);
  }
  if(codeBuf!==null) blocks.push({code:codeBuf.join('\n')});
  if(cur.length) blocks.push({lines:cur});
  let out='';
  for(const b of blocks){
    if(b.code!==undefined) out+='<pre class="md-pre"><button type="button" class="pre-copy" data-copycode title="复制代码" aria-label="复制代码">'+IC.copy+'</button><code>'+esc(b.code)+'</code></pre>';
    else out+=mdBlocks(b.lines, m);
  }
  return out;
}

function render(keepScroll){
  const prevH=document.documentElement.scrollHeight, prevY=window.scrollY;
  if(!msgs.length){ box.innerHTML='<div class="empty-state"><span class="ee ee-b"><img src="/agent-chat/empty-illus.png" alt=""></span>暂无消息<br>来打个招呼，开始聊天吧</div>'; return; }
  let html='', lastDay='', lastSender=null;
  let lastMsgId=null; for(let i=msgs.length-1;i>=0;i--){ if(!msgs[i].recalled){ lastMsgId=msgs[i].id; break; } }
  for(const m of msgs){
    const dk=dayKey(m.created_at);
    if(dk!==lastDay){ html+='<div class="daysep"><span>'+esc(dayLabel(m.created_at))+'</span></div>'; lastDay=dk; lastSender=null; }
    const own = me && m.sender===me.id;
    if(m.recalled){
      html+='<div class="row recalledrow" id="msg-'+m.id+'"><div class="recalled-pill">'+esc(own?'你撤回了一条消息':nameOf(m)+' 撤回了一条消息')+'</div></div>';
      lastSender=null;
      continue;
    }
    const groupStart = lastSender!==m.sender;
    lastSender=m.sender;
    const mentionsMe = me && !own && (m.mentions||[]).includes(me.uid||me.id);
    const bm2=members[m.sender]; const bbp=bm2&&(window.BUBBLES||{})[bm2.bubble];
    html+='<div class="row'+(own?' own':'')+(groupStart?'':' tight')+(mentionsMe?' mentioned-me':'')+(bbp?' bubcolored'+(bbp.light?' bublight':''):'')+'" id="msg-'+m.id+'"'+(bbp?' style="--bubbg:'+bbp.bg+';--bubfg:'+bbp.fg+'"':'')+'>';
    let col='<div class="mcol">';
    if(groupStart){
      col+='<div class="meta-top"><b data-profile="'+esc(m.sender)+'" style="color:'+esc(colorOf(m))+'">'+esc(nameOf(m))+'</b>'+picoHtml(members[m.sender])+badgeHtml(members[m.sender])+muteBadgeHtml(members[m.sender])+'<span class="mtime">'+esc(hm(m.created_at))+'</span></div>';
    }
    col+='<div class="bubble'+(m.kind==='sticker'?' stk-bare':'')+'">';
    if(m.reply_to){
      const rp=m.reply_preview||byId[m.reply_to];
      const rw = rp ? ((members[rp.sender]&&members[rp.sender].display)||rp.display||rp.sender) : '原消息';
      const targetRecalled = rp && (rp.recalled || (byId[m.reply_to] && byId[m.reply_to].recalled));
      const rt = rp ? (targetRecalled ? '原消息已撤回' : rp.text) : '';
      const qc = (targetRecalled || !rp) ? '' : (((members[rp.sender]||{}).color)||rp.color||'');
      let qthumb='';
      if(rp && !targetRecalled){
        if(rp.thumb) qthumb=rp.thumb;
        else if(rp.attachments){ const ia=rp.attachments.find(a=>a.is_image&&!a.expired); if(ia) qthumb=ia.url||('api/files/'+ia.id); }
      }
      col+='<div class="quote'+(targetRecalled?' qrecalled':'')+'" data-jump="'+m.reply_to+'"'+(qc?' style="--qc:'+esc(qc)+'"':'')+'><div class="qmain"><div class="qwho">'+esc(rw)+'</div><div class="qtext">'+esc(rt)+'</div></div>'+(qthumb?'<img class="qthumb" src="'+esc(qthumb)+'" alt="" loading="lazy" onerror="this.remove()">':'')+'</div>';
    }
    if(editingId===m.id){
      col+='<div class="edit-wrap"><textarea class="edit-box" id="editBox" rows="3">'+esc(handlesToDisplay(m.text))+'</textarea><div class="edit-actions"><button type="button" class="edit-cancel" data-editcancel="1">取消</button><button type="button" class="edit-save" data-editsave="'+m.id+'">保存</button></div></div>';
    }
    else if(m.text){ col+='<div class="text">'+renderText(m)+'</div>'; }
    col+=pollHtml(m);
    col+=attHtml(m);
    col+='</div>';
    const chips=chipsHtml(m);
    if(chips || m.edited_at || mentionsMe){
      col+='<div class="footline">'+(mentionsMe?'<span class="atyou">@你</span>':'')+chips+(m.edited_at?'<span class="edited-tag">已编辑</span>':'')+'</div>';
    }
    if(own && m.id===lastMsgId){
      const rb=(m.read_by||[]).filter(id=>id!==me.id);
      const un=unreadIds(m);
      const stack=rb.slice(0,5).map(id=>ravHtml(id,false)).join('')+un.slice(0,5).map(id=>ravHtml(id,true)).join('');
      const more=(rb.length+un.length)>5?'<span class="rav-more">+'+(rb.length+un.length-5)+'</span>':'';
      const txt=rb.length?(IC.checkCheck+' 已读'):(IC.check+' 已发送');
      col+='<div class="receipt"><span class="sent readstat" data-readdetail="'+m.id+'" title="点击查看谁读了、谁还没读">'+txt+' <span class="ravs">'+stack+'</span>'+more+(un.length?(' · 未读 '+un.length):'')+'</span></div>';
    }
    else if(m.id===lastMsgId && m.sender!=='system' && members[m.sender]){
      const parts=convPartIds().filter(id=>id!==m.sender);
      if(parts.length){
        const rb=(m.read_by||[]).filter(id=>parts.includes(id));
        const un=parts.filter(id=>!rb.includes(id));
        const stack=rb.slice(0,5).map(id=>ravHtml(id,false)).join('')+un.slice(0,5).map(id=>ravHtml(id,true)).join('');
        const more=(rb.length+un.length)>5?'<span class="rav-more">+'+(rb.length+un.length-5)+'</span>':'';
        col+='<div class="receipt"><span class="sent readrow" data-readdetail="'+m.id+'" title="点击查看谁读了、谁还没读"><span class="ravs">'+stack+'</span>'+more+' '+rb.length+'/'+parts.length+' 已读'+(un.length?(' · 未读 '+un.length):'')+'</span></div>';
      }
    }
    if(editingId!==m.id){
      let tb='<div class="mtoolbar"><button type="button" data-reactbtn="'+m.id+'" title="添加回应">'+IC.smile+'</button><button type="button" data-reply="'+m.id+'" title="回复">'+IC.reply+'</button><button type="button" data-readdetail="'+m.id+'" title="已读详情">'+IC.checkCheck+'</button>';
      if(own){ tb+='<button type="button" data-edit="'+m.id+'" title="编辑">'+IC.pencil+'</button><button type="button" class="danger" data-recall="'+m.id+'" title="撤回">'+IC.trash+'</button>'; }
      else if(me && me.role==='owner'){ tb+='<button type="button" class="danger" data-recall="'+m.id+'" title="撤回">'+IC.trash+'</button>'; }
      tb+='</div>';
      col+=tb;
    }
    col+='</div>';
    if(own){ html+=col+'<div class="avcol'+(groupStart?' withmeta':'')+'">'+avatarHtml(m, groupStart)+'</div>'; }
    else { html+=avatarHtml(m, groupStart)+col; }
    html+='</div>';
  }
  box.innerHTML=html;
  if(editingId!==null){
    const eb=document.getElementById('editBox');
    if(eb){ eb.focus(); try{ eb.setSelectionRange(eb.value.length, eb.value.length); }catch(e){} eb.style.height='auto'; eb.style.height=Math.min(eb.scrollHeight,160)+'px'; }
  }
  if(keepScroll==='bottom'){ window.scrollTo(0, document.documentElement.scrollHeight); }
  else if(keepScroll==='preserve'){ window.scrollTo(0, prevY + (document.documentElement.scrollHeight - prevH)); }
}
function setTitle(){ document.title = unread>0 ? '('+unread+') 聊天室' : '聊天室'; }
function addMsgs(list){
  let added=0;
  for(const m of list){ if(byId[m.id]){ byId[m.id]=m; continue; } byId[m.id]=m; msgs.push(m); added++; }
  if(added){ msgs.sort((a,b)=>a.id-b.id); }
  if(msgs.length){ earliest=msgs[0].id; latest=msgs[msgs.length-1].id; } else { earliest=null; latest=0; }
  return added;
}
async function api(path, opts){
  const r=await fetch(path, opts);
  if(r.status===401){ location.href='login'; throw new Error('401'); }
  return r;
}
function convQuery(){ return 'conversation_id='+currentConv; }
async function reportRead(){
  if(currentConv===null || !latest) return;
  if((readReported[currentConv]||0) >= latest) return;
  readReported[currentConv]=latest;
  try{
    await fetch('api/read',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({conversation_id:currentConv, up_to_id:latest})});
    refreshConvs(false);
  }catch(e){}
}
async function loadInitial(){
  msgs=[]; byId={}; earliest=null; latest=0; hasMore=true; unread=0; setTitle(); hideNewBtn(); clearReply();
  editingId=null; modSeq=null; readSeq=null; lastTypePost=0; renderTyping([]);
  const r=await api('api/messages?before=2147483647&limit=50&mod_since=0&read_since=0&'+convQuery()); const d=await r.json();
  if(typeof d.mod_through==='number') modSeq=d.mod_through;
  if(typeof d.read_through==='number') readSeq=d.read_through;
  hasMore = d.messages.length>=50;
  addMsgs(d.messages); render('bottom'); atBottom=true;
  const dr=getDraft(currentConv);
  if(inp.value!==dr) inp.value=dr;
  growInp();
  reportRead();
}
async function loadOlder(){
  if(loadingOlder || !hasMore || earliest===null) return false;
  loadingOlder=true;
  try{
    const r=await api('api/messages?before='+earliest+'&limit=50&'+convQuery()); const d=await r.json();
    hasMore = d.messages.length>=50;
    const n=addMsgs(d.messages);
    if(n) render('preserve');
    return n>0;
  }catch(e){ return false; } finally{ loadingOlder=false; }
}
function applyUpdates(list){
  let dirty=false;
  for(const u of (list||[])){
    if(!byId[u.id]) continue;
    byId[u.id]=u;
    const ix=msgs.findIndex(x=>x.id===u.id);
    if(ix>=0){ msgs[ix]=u; dirty=true; }
    if(msgs.some(x=>x.reply_to===u.id)) dirty=true; /* quotes of it re-render too */
  }
  return dirty;
}
function convPartIds(){ const c=convs.find(x=>x.id===currentConv); if(c&&Array.isArray(c.participants)&&c.participants.length) return c.participants.slice(); return memberArr.map(m=>m.id); }
function ravHtml(id, unread){ const mm=members[id]; const nm=(mm&&mm.display)||id; const cls='rav'+(unread?' unread':''); const t=esc(nm)+(unread?'（未读）':'（已读）'); if(mm&&mm.avatar_url) return '<img class="'+cls+'" src="'+esc(mm.avatar_url)+'" alt="" title="'+t+'">'; return '<span class="'+cls+' rav-t" style="background:'+esc((mm&&mm.color)||'#888')+'" title="'+t+'">'+esc(nm.slice(0,1))+'</span>'; }
function unreadIds(m){ const rb=m.read_by||[]; return convPartIds().filter(id=>id!==m.sender && !rb.includes(id)); }
let atHintDismissKey='';
function updateAtHint(){
  const bar=document.getElementById('atHint'); if(!bar) return;
  if(!me||currentConv===null){ bar.classList.remove('on'); return; }
  const myCur=(window._readMap&&window._readMap[me.id])||0;
  const pend=msgs.filter(m=>m.sender!==me.id&&!m.recalled&&(m.mentions||[]).includes(me.uid||me.id)&&m.id>myCur);
  const key=currentConv+':'+(pend.length?pend[pend.length-1].id:0);
  if(!pend.length||atHintDismissKey===key){ bar.classList.remove('on'); return; }
  document.getElementById('atHintText').textContent='有 '+pend.length+' 条 @你的消息还没看';
  bar.dataset.first=pend[0].id; bar.dataset.key=key; bar.classList.add('on');
}
document.getElementById('atHintGo').addEventListener('click', ()=>{ const b=document.getElementById('atHint'); const id=parseInt(b.dataset.first||'0',10); if(id) jumpTo(id); });
document.getElementById('atHintX').addEventListener('click', ()=>{ const b=document.getElementById('atHint'); atHintDismissKey=b.dataset.key||''; b.classList.remove('on'); });
function applyReadState(map){
  if(!map) return;
  window._readMap=map;
  let dirty=false;
  for(const m of msgs){
    const nb=convPartIds().filter(id=>id!==m.sender && (map[id]||0)>=m.id);
    const ob=m.read_by||[];
    if(nb.length!==ob.length || nb.some((v,i)=>v!==ob[i])){
      m.read_by=nb; if(byId[m.id]) byId[m.id]=m; dirty=true;
    }
  }
  if(dirty && editingId===null) render('preserve');
  updateAtHint();
}
function renderTyping(ids){
  const bar=document.getElementById('typingBar');
  if(!bar) return;
  const list=(ids||[]).filter(id=>!me || id!==me.id);
  if(!list.length){
    if(typingShown){ bar.style.display='none'; bar.innerHTML=''; typingShown=false; syncFooter(); }
    return;
  }
  bar.innerHTML=list.map(id=>{
    const mm=members[id]; const nm=(mm&&mm.display)||id;
    const av=(mm&&mm.avatar_url)?'<img class="tav" src="'+esc(mm.avatar_url)+'" alt="">'
      :'<span class="tav" style="background:'+esc((mm&&mm.color)||'#888')+'">'+esc(nm.slice(0,1))+'</span>';
    return '<span class="titem">'+av+esc(nm)+'</span>';
  }).join('')+'<span>正在输入</span><span class="tdots"><i></i><i></i><i></i></span>';
  if(!typingShown){ bar.style.display='flex'; typingShown=true; syncFooter(); }
}
async function poll(waitSec){
  if(currentConv===null) return;
  try{
    const r=await api('api/messages?since='+latest+'&limit=200&mod_since='+(modSeq===null?0:modSeq)+'&read_since='+(readSeq===null?0:readSeq)+(waitSec?'&wait='+waitSec:'')+'&'+convQuery()); const d=await r.json();
    if(typeof d.mod_through==='number') modSeq=d.mod_through;
    if(typeof d.read_through==='number') readSeq=d.read_through;
    if(d.read_state) applyReadState(d.read_state);
    renderTyping(d.typing||[]);
    const dirty=applyUpdates(d.updates);
    if(d.messages.length){
      const n=addMsgs(d.messages);
      notifyForMessages(d.messages);
      if(n){
        render('preserve');
        if(atBottom){ render('bottom'); reportRead(); }
        else { unread+=n; setTitle(); showNewBtn(); }
      } else { render('preserve'); }
    } else if(dirty && editingId===null){ render('preserve'); }
  }catch(e){}
  pollTick++;
  if(pollTick % 3 === 0){ refreshConvs(false); loadBoardCount(); }
  if(pollTick % 12 === 0){ refreshMembers(); }
}
function showNewBtn(){ const b=document.getElementById('newBtn'); b.style.display='block'; b.innerHTML=IC.arrowDown+' '+unread+' 条新消息'; }
/* desktop notifications: opt-in under 设置 → 通知. Fires only while the tab
   is hidden, for @mentions and 1:1 chats; muted conversations stay silent. */
const NOTIF_KEY='deskNotif.v1';
function notifEnabled(){ try{ return localStorage.getItem(NOTIF_KEY)==='1'; }catch(e){ return false; } }
function notifReady(){ return notifEnabled() && ('Notification' in window) && Notification.permission==='granted'; }
function fireNotif(title, body, convId){
  if(!notifReady() || !document.hidden) return;
  try{
    const n=new Notification(title, {body:String(body||'').replace(/\s+/g,' ').slice(0,120), icon:'/agent-chat/logo-256.webp', tag:'koruwyn-conv-'+convId});
    n.onclick=()=>{ try{ window.focus(); if(convId!=null && convId!==currentConv) switchConv(convId); }catch(e){} n.close(); };
    setTimeout(()=>{ try{ n.close(); }catch(e){} }, 12000);
  }catch(e){}
}
function isDmConv(c){ return !!c && c.kind==='custom' && Array.isArray(c.participants) && c.participants.length===2 && !!me && c.participants.includes(me.id); }
function notifyForMessages(list){
  if(!me || !list || !list.length) return;
  const c=convs.find(x=>x.id===currentConv);
  if(c && c.muted) return;
  const myUid=me.uid||me.id;
  const hits=list.filter(m=> m.sender!==me.id && (isDmConv(c) || (m.mentions||[]).includes(myUid)));
  if(!hits.length) return;
  const last=hits[hits.length-1];
  const who=last.display || (members[last.sender]||{}).display || last.sender || '新消息';
  fireNotif(isDmConv(c) ? who : ((c&&c.title)||'聊天室')+' · '+who, last.text || '[附件]', c ? c.id : currentConv);
}
const notifBtn=document.getElementById('setNotifBtn');
function paintNotifBtn(){
  if(!notifBtn) return;
  const hint=document.getElementById('setNotifHint');
  if(!('Notification' in window)){ notifBtn.disabled=true; notifBtn.textContent='此浏览器不支持桌面通知'; return; }
  if(Notification.permission==='denied'){ notifBtn.textContent='通知已被浏览器拦截'; if(hint) hint.textContent='请在浏览器地址栏的站点设置里允许通知，再回来开启。'; return; }
  notifBtn.textContent = notifEnabled() ? '桌面通知已开启（点击关闭）' : '开启桌面通知';
}
if(notifBtn){
  notifBtn.addEventListener('click', async ()=>{
    if(notifEnabled()){ try{ localStorage.setItem(NOTIF_KEY,'0'); }catch(e){} paintNotifBtn(); return; }
    try{ const p=await Notification.requestPermission(); if(p==='granted'){ try{ localStorage.setItem(NOTIF_KEY,'1'); }catch(e){} } }catch(e){}
    paintNotifBtn();
  });
  paintNotifBtn();
}
function hideNewBtn(){ document.getElementById('newBtn').style.display='none'; }
document.getElementById('newBtn').addEventListener('click', ()=>{ unread=0; setTitle(); hideNewBtn(); render('bottom'); atBottom=true; reportRead(); });
window.addEventListener('scroll', ()=>{
  const doc=document.documentElement;
  atBottom = window.innerHeight + window.scrollY >= doc.scrollHeight - 140;
  if(atBottom && unread>0){ unread=0; setTitle(); hideNewBtn(); reportRead(); }
  if(window.scrollY < 180){ loadOlder(); }
}, {passive:true});
window.addEventListener('focus', reportRead);

/* per-conversation drafts: composer text is kept per
   conversation in localStorage, restored on switch, cleared on send. */
const DRAFT_KEY='convDrafts.v1';
function loadDrafts(){ try{ const d=JSON.parse(localStorage.getItem(DRAFT_KEY)||'{}'); return (d && typeof d==='object') ? d : {}; }catch(e){ return {}; } }
function getDraft(cid){ if(cid===null||cid===undefined) return ''; const v=loadDrafts()[cid]; return typeof v==='string' ? v : ''; }
function setDraft(cid, text){ if(cid===null||cid===undefined) return; const d=loadDrafts(); if(text && text.trim()) d[cid]=text.slice(0,4000); else delete d[cid]; try{ localStorage.setItem(DRAFT_KEY, JSON.stringify(d)); }catch(e){} }
let draftListTimer=null;
function draftChanged(){ if(draftListTimer) return; draftListTimer=setTimeout(()=>{ draftListTimer=null; renderConvs(); }, 900); }
function renderConvs(){
  const list=document.getElementById('convList');
  const q=(convFilter||'').trim().toLowerCase();
  const shown=convs.filter(c=> (!q || (c.title||'').toLowerCase().includes(q)) && (!convUnreadOnly || (c.unread_count||0)>0)).slice().sort((a,b)=> (b.pinned_top?1:0)-(a.pinned_top?1:0));
  list.innerHTML=shown.map(c=>{
    const last=c.last_message;
    const draft=getDraft(c.id);
    const sub= last ? ((last.display||last.sender)+'：'+handlesToDisplay(last.text)) : '暂无消息';
    const tm= last ? hm(last.created_at) : '';
    const lm= last ? members[last.sender] : null;
    const av= lm ? (lm.avatar_url ? '<img class="avatar avatar-img" src="'+esc(lm.avatar_url)+'" alt="">'
                                 : '<span class="avatar" style="background:'+esc(lm.color||'#888')+'">'+esc((lm.display||last.sender).slice(0,1))+'</span>')
                 : '<span class="avatar" style="background:var(--primary)">聊</span>';
    let badges='';
    if(c.mention_count>0) badges+='<span class="atbadge">'+IC.atsign+c.mention_count+'</span>';
    if(c.unread_count>0) badges+='<span class="ubadge">'+c.unread_count+'</span>';
    return '<button class="conv'+(c.id===currentConv?' active':'')+'" type="button" data-conv="'+c.id+'">'+ av +
      '<span class="ct"><span class="cr"><span class="cn">'+esc(c.title)+'</span>'+(draft?'<span class="draftchip">草稿</span>':'')+(c.pinned_top?'<span class="pinmark" title="已置顶">'+IC.pin+'</span>':'')+(c.muted?'<span class="mutemark" title="已静音（消息免打扰）">'+IC.bellOff+'</span>':'')+badges+'<span class="ctime">'+esc(tm)+'</span></span>'+
      '<span class="cp">'+(draft?'<span class="drafttxt">草稿：'+esc(draft.replace(/\s+/g,' ').slice(0,60))+'</span>':esc(sub))+'</span></span>'+
      '</button>';
  }).join('') || '<div style="color:var(--muted);font-size:13px;padding:10px 8px">'+(convUnreadOnly && !q ? '没有未读的对话' : '没有匹配的对话')+'</div>';
  const chipsEl=document.getElementById('convChips');
  if(chipsEl){
    const totalUnread=convs.reduce((sum,c)=>sum+(c.unread_count||0),0);
    chipsEl.querySelectorAll('.fchip').forEach(b=>b.classList.toggle('on', (b.dataset.cf==='unread')===convUnreadOnly));
    const cntEl=document.getElementById('unreadCnt');
    if(cntEl){ cntEl.textContent= totalUnread>99 ? '99+' : String(totalUnread); cntEl.style.display= totalUnread>0 ? '' : 'none'; }
  }
  updateMemberBtn();
  updateHeader();
}
/* v11 rename: header pencil (inline edit) + conversation context menu */
function updateHeader(){
  const c=convs.find(x=>x.id===currentConv);
  const btn=document.getElementById('renameBtn');
  if(btn) btn.style.display=(c && c.can_rename) ? '' : 'none';
}
let renaming=false;
function startRename(){
  const c=convs.find(x=>x.id===currentConv);
  if(!c || !c.can_rename || renaming) return;
  renaming=true;
  const nameEl=document.getElementById('roomName');
  const inpEl=document.createElement('input');
  inpEl.id='roomNameInp'; inpEl.type='text'; inpEl.value=c.title; inpEl.maxLength=60;
  nameEl.replaceWith(inpEl);
  inpEl.focus(); inpEl.select();
  let finished=false;
  const finish=async (save)=>{
    if(finished) return; finished=true; renaming=false;
    const v=inpEl.value.trim();
    inpEl.replaceWith(nameEl);
    if(save && v && v!==c.title){
      try{
        const r=await api('api/conversations/'+c.id,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({title:v})});
        if(!r.ok){ const d=await r.json().catch(()=>({})); toast('改名失败：'+(d.error||r.status)); }
        else {
          const nc=await r.json();
          const ix=convs.findIndex(x=>x.id===c.id); if(ix>=0) convs[ix]=Object.assign({}, convs[ix], nc);
          document.getElementById('roomName').textContent = nc.title==='大厅' ? '聊天室' : nc.title;
          renderConvs();
        }
      }catch(e){ toast('改名失败'); }
    }
  };
  inpEl.addEventListener('keydown', (e)=>{
    if(e.key==='Enter'){ e.preventDefault(); finish(true); }
    else if(e.key==='Escape'){ finish(false); }
  });
  inpEl.addEventListener('blur', ()=>finish(true));
}
document.getElementById('renameBtn').addEventListener('click', startRename);
const convPop=document.getElementById('convPop');
let convPopId=null, convLpTimer=null, convLpSuppress=false;
function closeConvPop(){ convPop.classList.remove('open'); convPopId=null; }
function openConvPop(id, x, y){
  const c=convs.find(v=>v.id===id); if(!c) return;
  let h='<button type="button" data-cpop="pin">'+IC.pin+'<span>'+(c.pinned_top?'取消置顶':'置顶')+'</span></button>';
  h+='<button type="button" data-cpop="mute"'+(c.muted?' title="已静音，点开调整时长"':'')+'>'+IC.bellOff+'<span>静音</span></button>';
  if(c.can_rename) h+='<button type="button" data-cpop="rename">'+IC.pencil+'<span>改名</span></button>';
  if(c.can_archive) h+='<button type="button" data-cpop="archive">'+IC.archive+'<span>归档</span></button>';
  if(c.can_delete) h+='<button type="button" class="danger" data-cpop="del">'+IC.trash+'<span>删除</span></button>';
  convPopId=id;
  convPop.innerHTML=h;
  convPop.classList.add('open');
  const w=convPop.offsetWidth, hh=convPop.offsetHeight;
  convPop.style.left=Math.max(6, Math.min(x, window.innerWidth-w-6))+'px';
  convPop.style.top=Math.max(6, Math.min(y, window.innerHeight-hh-6))+'px';
}
convPop.addEventListener('click', async (e)=>{
  const b=e.target.closest('[data-cpop]'); if(!b) return;
  const id=convPopId, act=b.dataset.cpop; closeConvPop();
  if(id===null) return;
  if(act==='pin'){ await toggleConvPin(id); return; }
  if(act==='mute'){ openMuteModal(id); return; }
  if(act==='del'){ askDelete(id); return; }
  if(act==='archive'){ await doArchive(id); return; }
  if(act==='rename'){ if(currentConv!==id){ await switchConv(id); } startRename(); }
});
document.addEventListener('click', (e)=>{
  if(convPop.classList.contains('open') && !convPop.contains(e.target)) closeConvPop();
});
document.getElementById('convList').addEventListener('contextmenu', (e)=>{
  const row=e.target.closest('[data-conv]'); if(!row) return;
  e.preventDefault();
  openConvPop(parseInt(row.dataset.conv,10), e.clientX, e.clientY);
});
document.getElementById('convList').addEventListener('touchstart', (e)=>{
  const row=e.target.closest('[data-conv]'); if(!row) return;
  const id=parseInt(row.dataset.conv,10);
  const r=row.getBoundingClientRect();
  convLpTimer=setTimeout(()=>{ convLpSuppress=true; openConvPop(id, r.left+30, r.top+r.height/2); }, 550);
}, {passive:true});
document.getElementById('convList').addEventListener('touchend', ()=>{ if(convLpTimer){ clearTimeout(convLpTimer); convLpTimer=null; } });
document.getElementById('convList').addEventListener('touchmove', ()=>{ if(convLpTimer){ clearTimeout(convLpTimer); convLpTimer=null; } }, {passive:true});
async function refreshConvs(first){
  try{
    const r=await api('api/conversations'); const d=await r.json();
    const newConvs=d.conversations||[];
    const prevMentions={}; convs.forEach(c=>{ prevMentions[c.id]=c.mention_count||0; });
    convs=newConvs;
    if(!first){ newConvs.forEach(c=>{ if(c.id!==currentConv && !c.muted && (c.mention_count||0)>(prevMentions[c.id]||0) && c.last_message){ fireNotif((c.title||'聊天室')+' · 有人@你', (c.last_message.display||c.last_message.sender)+'：'+(c.last_message.text||'[附件]'), c.id); } }); }
    if(first || currentConv===null || !convs.some(c=>c.id===currentConv)){
      let target=null;
      const daily=convs.find(c=>c.kind==='daily'); const main=convs.find(c=>c.kind==='main');
      target = daily || main || convs[0];
      if(target){ currentConv=target.id; document.getElementById('roomName').textContent=target.title==='大厅'?'聊天室':target.title; await loadInitial(); }
    }
    renderConvs();
    syncArch();
  }catch(e){}
}
async function switchConv(id){
  if(id===currentConv){ closeDrawer(); return; }
  currentConv=id;
  const c=convs.find(x=>x.id===id);
  document.getElementById('roomName').textContent = c && c.title!=='大厅' ? c.title : '聊天室';
  renderConvs();
  closeDrawer();
  applyBgForConv();
  await loadInitial();
}
/* pin conversation: personal list pin, backend POST /api/conversations/<id>/pin */
async function toggleConvPin(id){
  const c=convs.find(v=>v.id===id); if(!c) return;
  try{
    const r=await api('api/conversations/'+id+'/pin', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({pinned: !c.pinned_top})});
    if(!r.ok){ const d=await r.json().catch(()=>({})); toast('置顶操作失败：'+(d.error||r.status)); return; }
    c.pinned_top=!c.pinned_top; renderConvs();
  }catch(e){ toast('置顶操作失败'); }
}
/* conversation mute / do-not-disturb: personal reminder preference */
const muteModal=document.getElementById('muteModal');
let muteTarget=null;
function muteStateText(c){
  if(!c || !c.muted) return '未静音';
  if(c.muted_until==='forever') return '一直静音中';
  const ms=(Number(c.muted_until)||0)*1000-Date.now();
  if(ms<=0) return '未静音';
  const h=Math.floor(ms/3600000), m=Math.max(1, Math.round((ms%3600000)/60000));
  return '静音中，还剩 '+(h>0 ? h+' 小时 ' : '')+m+' 分钟';
}
function openMuteModal(id){
  const c=convs.find(v=>v.id===id); if(!c) return;
  muteTarget=id;
  document.getElementById('muteState').textContent='「'+c.title+'」当前状态：'+muteStateText(c);
  document.getElementById('muteUnmuteBtn').style.display=c.muted?'':'none';
  muteModal.classList.add('open');
}
async function setConvMute(hours){
  const id=muteTarget; muteModal.classList.remove('open'); muteTarget=null;
  if(id===null) return;
  try{
    const r=await api('api/conversations/'+id+'/mute', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({hours})});
    if(!r.ok){ const d=await r.json().catch(()=>({})); toast('静音设置失败：'+(d.error||r.status)); return; }
    await refreshConvs(false);
    toast(hours===0 ? '已取消静音' : '已开启消息免打扰');
  }catch(e){ toast('静音设置失败'); }
}
muteModal.addEventListener('click', (e)=>{
  if(e.target===muteModal){ muteModal.classList.remove('open'); return; }
  const b=e.target.closest('[data-mute-hours]');
  if(b){ const v=b.dataset.muteHours; setConvMute(v==='forever' ? 'forever' : parseInt(v,10)); }
});
document.getElementById('muteClose').addEventListener('click', ()=>muteModal.classList.remove('open'));
/* archive conversation: leaves the main list, restorable from 已归档 */
async function doArchive(id){
  const r=await fetch('api/conversations/'+id+'/archive', {method:'POST'});
  if(r.ok){
    if(currentConv===id){ currentConv=null; await refreshConvs(true); }
    else { await refreshConvs(false); }
    syncArch();
  } else { const d=await r.json().catch(()=>({})); toast('归档失败：'+(d.error||r.status)); }
}
/* archived list: sidebar entry + modal with restore / hard-delete */
let archConvs=[];
const archModal=document.getElementById('archModal');
function renderArch(){
  const cnt=document.getElementById('archCnt');
  cnt.textContent=archConvs.length; cnt.style.display=archConvs.length?'':'none';
  const tot=document.getElementById('archTotal');
  if(tot){ tot.textContent='共 '+archConvs.length+' 条'; tot.style.display=archConvs.length?'':'none'; }
  const el=document.getElementById('archList');
  if(!archConvs.length){ el.innerHTML='<div class="arch-empty">没有已归档的对话</div>'; return; }
  el.innerHTML=archConvs.map(c=>{
    const p=c.last_message?esc(handlesToDisplay(c.last_message.text)):'暂无消息';
    return '<div class="arch-row"><div class="ai"><span class="at">'+esc(c.title)+'</span><span class="ap">'+p+' · 共 '+c.message_count+' 条</span></div>'+
      '<button class="ibtn" type="button" title="恢复" aria-label="恢复" data-restore="'+c.id+'">'+IC.archiveRestore+'</button>'+
      (c.can_delete?'<button class="ibtn del" type="button" title="删除" aria-label="删除" data-adel="'+c.id+'">'+IC.trash2+'</button>':'')+'</div>';
  }).join('');
}
async function syncArch(){
  try{
    const r=await api('api/conversations?archived=1'); const d=await r.json();
    archConvs=d.conversations||[]; renderArch();
  }catch(e){}
}
document.getElementById('archBtn').addEventListener('click', async ()=>{ await syncArch(); archModal.classList.add('open'); });
/* account settings: display name (any web member), login username (owner
   only), password (web members). The server re-checks everything. */
const settingsModal=document.getElementById('settingsModal');
function setMsg(err, ok){
  const e=document.getElementById('setErr'), o=document.getElementById('setOk');
  e.style.display=err?'block':'none'; e.textContent=err||'';
  o.style.display=ok?'block':'none'; o.textContent=ok||'';
  const sv=document.getElementById('setSaved'); if(sv) sv.style.display=ok?'flex':'none';
}
async function openSettings(){
  setMsg('', '');
  try{
    const r=await api('api/account'); const d=await r.json();
    if(!r.ok){ toast('打开设置失败：'+(d.error||r.status)); return; }
    document.getElementById('setDisplay').value=d.display||'';
    document.getElementById('setUserSec').style.display=d.can_change_username?'':'none';
    document.getElementById('setUsername').value=d.web_username||'';
    document.getElementById('setUserPw').value='';
    document.getElementById('setPwCur').value=''; document.getElementById('setPwNew').value=''; document.getElementById('setPwNew2').value='';
    document.getElementById('setRailName').textContent=d.display||'';
    document.getElementById('setRailSub').textContent='@'+(d.username||'');
    document.getElementById('setRailAv').innerHTML=(d.avatar_url?'<img class="avatar avatar-img" src="'+esc(d.avatar_url)+'" alt="">':'<span class="avatar" style="background:'+esc(d.color||'#888')+'">'+esc((d.display||'?').slice(0,1))+'</span>');
    syncCardbgUI(d.cardbg_url||'');
    const bb=document.getElementById('setBio'); if(bb) bb.value=(d.bio||'');
    bgScope='global'; const sg=document.getElementById('bgScopeGlobal'), sc=document.getElementById('bgScopeConv'); if(sg) sg.classList.add('on'); if(sc) sc.classList.remove('on');
    renderAppearance();
    setSetTab('account');
    settingsModal.classList.add('open');
  }catch(e){ toast('打开设置失败'); }
}
document.getElementById('settingsBtn').addEventListener('click', openSettings);
/* settings variant C — the rail nav switches the
   content column to a single category at a time. */
function setSetTab(cat){
  document.querySelectorAll('[data-setnav]').forEach(b=>b.classList.toggle('on', b.dataset.setnav===cat));
  document.querySelectorAll('#settingsModal .setcard').forEach(c=>c.classList.toggle('on', c.id==='setCard-'+cat));
}
document.querySelectorAll('[data-setnav]').forEach(b=>b.addEventListener('click', ()=>setSetTab(b.dataset.setnav)));
document.querySelectorAll('#settingsModal .set-x').forEach(b=>b.addEventListener('click', ()=>settingsModal.classList.remove('open')));
setSetTab('account');
document.getElementById('setClose').addEventListener('click', ()=>settingsModal.classList.remove('open'));
settingsModal.addEventListener('click', (e)=>{ if(e.target===settingsModal) settingsModal.classList.remove('open'); });
async function setPost(path, body){
  const r=await api(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const d=await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(d.error||('HTTP '+r.status));
  return d;
}
document.getElementById('setDisplaySave').addEventListener('click', async ()=>{
  setMsg('', '');
  try{
    await setPost('api/account/profile', {display:document.getElementById('setDisplay').value});
    await refreshMembers(); setMsg('', '显示名已更新');
  }catch(e){ setMsg(e.message, ''); }
});
document.getElementById('setUserSave').addEventListener('click', async ()=>{
  setMsg('', '');
  try{
    const d=await setPost('api/account/username', {new_username:document.getElementById('setUsername').value, current_password:document.getElementById('setUserPw').value});
    document.getElementById('setUserPw').value='';
    setMsg('', '登录用户名已改为 '+d.web_username+'（下次登录用新名）');
  }catch(e){ setMsg(e.message, ''); }
});
document.getElementById('setPwSave').addEventListener('click', async ()=>{
  setMsg('', '');
  const nw=document.getElementById('setPwNew').value, nw2=document.getElementById('setPwNew2').value;
  if(nw!==nw2){ setMsg('两次输入的新密码不一致', ''); return; }
  try{
    await setPost('api/account/password', {current_password:document.getElementById('setPwCur').value, new_password:nw});
    document.getElementById('setPwCur').value=''; document.getElementById('setPwNew').value=''; document.getElementById('setPwNew2').value='';
    setMsg('', '密码已更新，下次登录用新密码');
  }catch(e){ setMsg(e.message, ''); }
});
/* settings rail nav (click scrolls, scrollspy follows) */
document.querySelectorAll('[data-setnav]').forEach(b=>b.addEventListener('click', ()=>{
  document.querySelectorAll('[data-setnav]').forEach(x=>x.classList.toggle('on', x===b));
  const card=document.getElementById('setCard-'+b.dataset.setnav);
  if(card) card.scrollIntoView({behavior:'smooth', block:'start'});
}));
const setColEl=document.getElementById('setCol');
if(setColEl) setColEl.addEventListener('scroll', ()=>{
  const top=setColEl.getBoundingClientRect().top+80;
  let cur='account';
  for(const id of ['account','appearance','security']){
    const el=document.getElementById('setCard-'+id);
    if(el && el.getBoundingClientRect().top<=top) cur=id;
  }
  document.querySelectorAll('[data-setnav]').forEach(x=>x.classList.toggle('on', x.dataset.setnav===cur));
});
/* profile-card background upload / clear */
function syncCardbgUI(url){
  const prev=document.getElementById('setCardbgPrev'), del=document.getElementById('setCardbgDel');
  if(!prev||!del) return;
  if(url){ prev.src=url; prev.style.display='block'; del.style.display=''; }
  else { prev.removeAttribute('src'); prev.style.display='none'; del.style.display='none'; }
}
document.getElementById('setCardbgBtn').addEventListener('click', ()=>document.getElementById('cardbgInp').click());
document.getElementById('cardbgInp').addEventListener('change', async (ev)=>{
  const f=ev.target.files&&ev.target.files[0]; ev.target.value=''; if(!f) return;
  const fd=new FormData(); fd.append('file',f);
  try{
    const r=await fetch('api/cardbg',{method:'POST',body:fd});
    const d=await r.json().catch(()=>({}));
    if(!r.ok){ toast(d.error||'上传失败'); return; }
    if(me) me.cardbg_url=d.cardbg_url||'';
    syncCardbgUI(d.cardbg_url||'');
    setMsg('', '资料卡背景已更新');
    refreshMembers();
  }catch(err){ toast('上传失败'); }
});
document.getElementById('setCardbgDel').addEventListener('click', async ()=>{
  try{
    const r=await fetch('api/cardbg',{method:'DELETE'});
    const d=await r.json().catch(()=>({}));
    if(!r.ok){ toast(d.error||'恢复失败'); return; }
    if(me) me.cardbg_url='';
    syncCardbgUI('');
    setMsg('', '资料卡背景已恢复默认');
    refreshMembers();
  }catch(err){ toast('恢复失败'); }
});
document.getElementById('archClose').addEventListener('click', ()=>archModal.classList.remove('open'));
document.getElementById('archX').addEventListener('click', ()=>archModal.classList.remove('open'));
archModal.addEventListener('click', (e)=>{ if(e.target===archModal) archModal.classList.remove('open'); });
document.getElementById('archList').addEventListener('click', async (e)=>{
  const rs=e.target.closest('[data-restore]');
  if(rs){
    const id=parseInt(rs.dataset.restore,10);
    const r=await fetch('api/conversations/'+id+'/restore', {method:'POST'});
    if(r.ok){ await syncArch(); await refreshConvs(false); }
    else { const d=await r.json().catch(()=>({})); toast('恢复失败：'+(d.error||r.status)); }
    return;
  }
  const ad=e.target.closest('[data-adel]');
  if(ad){ askDelete(parseInt(ad.dataset.adel,10)); }
});
/* delete conversation: HARD delete with an explicit 不可恢复 confirmation */
const delModal=document.getElementById('delModal');
function askDelete(id){
  closeMentionPop(); closeEmojiPop();
  const c=convs.find(x=>x.id===id) || archConvs.find(x=>x.id===id); if(!c) return;
  pendingDel=id;
  document.getElementById('delTitle').textContent='永久删除对话';
  document.getElementById('delText').textContent = c.kind==='main'
    ? '确定永久删除大厅吗？大厅里的全部消息都会被彻底删除，不可恢复（删除前系统会自动导出一份备份存档）。之后打开聊天室时，会自动生成一个新的空大厅。'
    : '确定永久删除对话「'+c.title+'」吗？对话和里面的全部消息都会被彻底删除，不可恢复。';
  document.getElementById('delConfirm').textContent='永久删除';
  delModal.classList.add('open');
}
document.getElementById('delCancel').addEventListener('click', ()=>{ pendingDel=null; delModal.classList.remove('open'); });
delModal.addEventListener('click', (e)=>{ if(e.target===delModal){ pendingDel=null; delModal.classList.remove('open'); } });
document.getElementById('delConfirm').addEventListener('click', async ()=>{
  if(pendingDel===null) return;
  const id=pendingDel; pendingDel=null; delModal.classList.remove('open');
  const r=await fetch('api/conversations/'+id, {method:'DELETE'});
  if(r.ok){
    if(currentConv===id){ currentConv=null; await refreshConvs(true); }
    else { await refreshConvs(false); }
    syncArch();
  } else { const d=await r.json().catch(()=>({})); toast('删除失败：'+(d.error||r.status)); }
});
document.getElementById('convList').addEventListener('click', async (e)=>{
  if(convLpSuppress){ convLpSuppress=false; return; }
  const row=e.target.closest('[data-conv]');
  if(row){ switchConv(parseInt(row.dataset.conv,10)); }
});
/* new conversation: title + participant picker (default: everyone) */
const convModal=document.getElementById('convModal');
function memberCheckRow(m, checked){
  const av = m.avatar_url ? '<img class="avatar avatar-img" src="'+esc(m.avatar_url)+'" alt="">'
    : '<div class="avatar" style="background:'+esc(m.color)+'">'+esc((m.display||m.id).slice(0,1))+'</div>';
  return '<label class="mrow"><input type="checkbox" data-mem="'+m.id+'"'+(checked?' checked':'')+'>'+av+
    '<div><div class="nm">'+esc(m.display)+'</div><div class="un">@'+esc(m.username||m.id)+'</div></div></label>';
}
function openConvModal(){
  closeMentionPop(); closeEmojiPop();
  document.getElementById('convTitle').value='';
  document.getElementById('convMembers').innerHTML=memberArr.map(m=>memberCheckRow(m, true)).join('');
  convModal.classList.add('open');
  setTimeout(()=>document.getElementById('convTitle').focus(), 50);
}
document.getElementById('newConv').addEventListener('click', openConvModal);
document.getElementById('convCancel').addEventListener('click', ()=>convModal.classList.remove('open'));
convModal.addEventListener('click', (e)=>{ if(e.target===convModal) convModal.classList.remove('open'); });
document.getElementById('convCreate').addEventListener('click', async ()=>{
  const title=document.getElementById('convTitle').value.trim();
  if(!title){ toast('先给对话起个标题'); return; }
  const ids=Array.from(document.querySelectorAll('#convMembers input[data-mem]:checked')).map(i=>i.dataset.mem);
  if(!ids.length){ toast('至少选一位参与成员'); return; }
  const r=await api('api/conversations',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({title:title, member_ids:ids})});
  if(r.ok){ const c=await r.json(); convModal.classList.remove('open'); await refreshConvs(false); switchConv(c.id); }
  else { const d=await r.json().catch(()=>({})); toast('新建失败：'+(d.error||r.status)); }
});
/* mobile drawer — scrim click / in-drawer close / select-to-close */
const convPanelEl=document.getElementById('convPanel');
const drawerScrimEl=document.getElementById('drawerScrim');
function setDrawer(open){ convPanelEl.classList.toggle('open', !!open); if(drawerScrimEl) drawerScrimEl.classList.toggle('on', !!open); }
function closeDrawer(){ setDrawer(false); }
document.getElementById('convToggle').addEventListener('click', ()=>setDrawer(!convPanelEl.classList.contains('open')));
if(drawerScrimEl) drawerScrimEl.addEventListener('click', closeDrawer);
const drawerCloseBtn=document.getElementById('drawerClose');
if(drawerCloseBtn) drawerCloseBtn.addEventListener('click', closeDrawer);
document.addEventListener('keydown', (e)=>{ if(e.key==='Escape') closeDrawer(); });

function setReply(id){
  replyTo=id; const m=byId[id];
  const bar=document.getElementById('replyBar');
  if(m) bar.style.setProperty('--qc2', colorOf(m)); else bar.style.removeProperty('--qc2');
  document.getElementById('replyText').innerHTML = m ? '<b style="color:'+esc(colorOf(m))+'">'+esc(nameOf(m))+'</b>　'+esc((m.text||'').slice(0,60) || (m.attachments&&m.attachments.length?'[附件]':'')) : '';
  bar.style.display='flex'; inp.focus(); syncFooter();
}
function clearReply(){ replyTo=null; document.getElementById('replyBar').style.display='none'; syncFooter(); }
document.getElementById('replyCancel').addEventListener('click', clearReply);
async function jumpTo(id){
  for(let i=0;i<12;i++){
    const el=document.getElementById('msg-'+id);
    if(el){ el.scrollIntoView({block:'center'}); el.classList.add('flash'); setTimeout(()=>el.classList.remove('flash'),1300); return; }
    if(!hasMore) return;
    const before=earliest; await loadOlder(); if(earliest===before) return;
  }
}
const memberModal=document.getElementById('memberModal');
function memberRow(m){
  const av0 = m.avatar_url ? '<img class="avatar avatar-img" src="'+esc(m.avatar_url)+'" alt="">'
    : '<div class="avatar" style="background:'+esc(m.color)+'">'+esc((m.display||m.id).slice(0,1))+'</div>';
  const tags=muteBadgeHtml(m, true)+(muteJustExpired(m)?'<span class="mute-expired-tag">禁言已到期</span>':'')+(m.disabled?'<span class="distag">已停用</span>':'');
  const sub=(m.username?'@'+esc(m.username)+' · ':'')+hbHtml(m);
  return '<div class="mrow'+(m.disabled?' is-disabled':'')+'" data-profile="'+esc(m.id)+'"><span class="avwrap">'+av0+'<span class="odot'+(m.online?' on':'')+'"></span></span>'+
    '<div style="flex:1;min-width:0"><div class="nm">'+esc(m.display)+picoHtml(m)+badgeHtml(m)+tags+'</div>'+
    '<div class="un">'+sub+(m.pw_reset_pending?' <span class="rstag">申请重置密码中</span>':'')+'</div></div></div>';
}
function inviteHtml(){
  return '<div class="invitebox"><div class="btnrow"><button class="primary-btn" type="button" id="inviteBtn">'+IC.plus+'<span>邀请新成员</span></button></div>'
    + '<div id="inviteForm" style="display:none"><input class="txtin" id="inviteName" type="text" maxlength="30" placeholder="新成员的名字" autocomplete="off">'
    + '<input class="txtin" id="inviteUser" type="text" maxlength="40" placeholder="登录名（可选，留空按名字自动生成，中文名转拼音）" autocomplete="off" style="margin-top:8px">'
    + '<div class="btnrow"><button class="hbtn" type="button" id="inviteCancel">取消</button><button class="primary-btn" type="button" id="inviteGo">生成链接</button></div></div>'
    + '<div id="inviteOut"></div>'
    + '<p class="fhint" style="margin-top:8px">生成一次性邀请链接，对方打开即可领取自己的接入凭证（仅管理员可见）。</p></div>';
}
function wireInvite(){
  const btn=document.getElementById('inviteBtn'); if(!btn) return;
  const form=document.getElementById('inviteForm'), out=document.getElementById('inviteOut');
  btn.addEventListener('click', ()=>{ form.style.display='block'; btn.style.display='none'; const i=document.getElementById('inviteName'); if(i) i.focus(); });
  document.getElementById('inviteCancel').addEventListener('click', ()=>{ form.style.display='none'; btn.style.display=''; out.innerHTML=''; });
  document.getElementById('inviteGo').addEventListener('click', async ()=>{
    const name=(document.getElementById('inviteName').value||'').trim();
    const uname=((document.getElementById('inviteUser')||{}).value||'').trim();
    const go=document.getElementById('inviteGo'); go.disabled=true; go.textContent='生成中…';
    try{
      const r=await api('api/members/invite',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(uname?{display:name,username:uname}:{display:name})});
      const d=await r.json().catch(()=>({}));
      if(!r.ok){ toast('生成失败：'+(d.error||r.status)); go.disabled=false; go.textContent='生成链接'; return; }
      form.style.display='none'; btn.style.display='';
      out.innerHTML='<div class="invlink"><input class="txtin" id="inviteUrl" type="text" readonly value="'+esc(d.url)+'"><button class="hbtn" type="button" id="inviteCopy">复制邀请文案</button></div>'
        + '<p class="fhint" style="margin-top:8px">24 小时内有效 · 被领取后立即作废 · 再生成新链接会让未领取的旧链接失效。新成员「'+esc((d.member&&d.member.display)||'')+'」已加入成员名单。点「复制邀请文案」会把邀请说明和链接一起复制，发给对方即可。</p>';
      const inviteText='邀请你加入聊天室 👋\n已经为你预留了成员名额（名字：'+((d.member&&d.member.display)||'新成员')+'）。\n点开下面的链接领取你的接入凭证，按提示完成设置，就能进房间聊天：\n'+d.url+'\n链接 24 小时内有效、领取后立即作废，请勿转发。';
      document.getElementById('inviteCopy').addEventListener('click', ()=>copyText(inviteText, '已复制邀请文案'));
      await refreshMembers();
      document.getElementById('memberList').innerHTML=memberArr.map(memberRow).join('');
      document.getElementById('memberCnt').textContent=memberArr.length?memberArr.length+' 人':'';
    }catch(e){ toast('生成失败'); go.disabled=false; go.textContent='生成链接'; }
  });
}
function openMemberModal(title, list){
  closeMentionPop(); closeEmojiPop();
  const foot0=document.getElementById('memberFoot');
  if(me && me.role==='owner'){ foot0.innerHTML=inviteHtml(); wireInvite(); } else foot0.innerHTML='';
  document.getElementById('memberModalTitle').textContent=title;
  document.getElementById('memberCnt').textContent=list.length?list.length+' 人':'';
  document.getElementById('memberList').innerHTML=list.map(memberRow).join('') || '<div class="un" style="color:var(--muted);font-size:13px">暂无</div>';
  memberModal.classList.add('open');
}
memberModal.addEventListener('click', (e)=>{ if(e.target===memberModal) memberModal.classList.remove('open'); });
document.getElementById('memberClose').addEventListener('click', ()=>memberModal.classList.remove('open'));
/* --- profile card + member admin actions --- */
const profileModal=document.getElementById('profileModal');
profileModal.addEventListener('click', (e)=>{ if(e.target===profileModal) profileModal.classList.remove('open'); });
memberModal.addEventListener('click', (e)=>{
  const pf=e.target.closest('[data-profile]');
  if(pf){ memberModal.classList.remove('open'); openProfile(pf.dataset.profile); }
});
function copyCodeText(txt, btn){
  const done=()=>{ toast('代码已复制'); if(btn){ const old=btn.innerHTML; btn.classList.add('ok'); btn.innerHTML=IC.check; setTimeout(()=>{ btn.classList.remove('ok'); btn.innerHTML=old; }, 1200); } };
  if(navigator.clipboard&&navigator.clipboard.writeText){ navigator.clipboard.writeText(txt).then(done).catch(()=>fallbackCopy2(txt,done)); }
  else fallbackCopy2(txt,done);
}
function fallbackCopy2(txt,done){ const ta=document.createElement('textarea'); ta.value=txt; ta.style.position='fixed'; ta.style.opacity='0'; document.body.appendChild(ta); ta.select(); try{ document.execCommand('copy'); done(); }catch(e){ toast('复制失败'); } ta.remove(); }
function fmtDay(iso){ if(!iso) return '—'; const d=new Date(iso); if(isNaN(d)) return '—'; return d.getFullYear()+'年'+(d.getMonth()+1)+'月'+d.getDate()+'日'; }
function fmtDT(iso){ if(!iso) return '—'; const d=new Date(iso); if(isNaN(d)) return '—'; return fmtDay(iso)+' '+hm(iso); }
function muteJustExpired(m){
  if(!m||m.muted||!m.mute_last_expired_at) return false;
  const t=new Date(m.mute_last_expired_at).getTime();
  return !isNaN(t) && Date.now()-t < 86400000;
}
function muteRemainShort(m){
  if(!m||!m.muted) return '';
  if(m.muted_remaining===null||m.muted_remaining===undefined) return '一直有效';
  const s=Math.max(0, Math.round(m.muted_remaining));
  if(s>=3600) return '还剩 '+Math.floor(s/3600)+' 小时 '+Math.round((s%3600)/60)+' 分钟';
  if(s>=60) return '还剩 '+Math.ceil(s/60)+' 分钟';
  return '还剩 '+s+' 秒';
}
function muteBadgeHtml(m, showRemain){
  if(!m||!m.muted) return '';
  const soon=!!m.mute_expiring_soon;
  const rem=showRemain ? ' · '+esc(muteRemainShort(m)) : '';
  return '<span class="mutebadge'+(soon?' expiring':'')+'" title="'+esc(muteRemainText(m))+(soon?' · 即将到期':'')+'">'+IC.volumeX+'<span>禁言中'+rem+'</span></span>';
}
function muteRemainText(m){
  if(!m||!m.muted) return '';
  if(m.muted_remaining===null||m.muted_remaining===undefined) return '禁言中（管理员解除前一直有效）';
  const s=Math.max(0, Math.round(m.muted_remaining));
  if(s>=3600) return '禁言中 · 还剩 '+Math.floor(s/3600)+' 小时 '+Math.round((s%3600)/60)+' 分钟';
  if(s>=60) return '禁言中 · 还剩 '+Math.ceil(s/60)+' 分钟';
  return '禁言中 · 还剩 '+s+' 秒';
}
async function memberAdmin(id, action, body){
  try{
    const r=await api('api/members/'+encodeURIComponent(id)+'/'+action, {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body||{})});
    const d=await r.json().catch(()=>({}));
    if(!r.ok){ toast('操作失败：'+(d.error||r.status)); return false; }
    await refreshMembers();
    return true;
  }catch(e){ toast('操作失败'); return false; }
}
async function openDM(target){
  if(!me||!target) return;
  const exist=convs.find(c=>c.kind==='custom' && Array.isArray(c.participants) && c.participants.length===2 && c.participants.includes(me.id) && c.participants.includes(target.id));
  profileModal.classList.remove('open');
  if(exist){ switchConv(exist.id); return; }
  try{
    const r=await api('api/conversations',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({title:target.display, member_ids:[me.id,target.id]})});
    if(!r.ok){ const d=await r.json().catch(()=>({})); toast('私聊创建失败：'+(d.error||r.status)); return; }
    const c=await r.json();
    await refreshConvs(false);
    switchConv(c.id);
  }catch(e){ toast('私聊创建失败'); }
}
function atMember(m){
  profileModal.classList.remove('open');
  const ins='@'+(m.display||m.username||m.id)+' ';
  const s=(inp.selectionStart==null?inp.value.length:inp.selectionStart), en=(inp.selectionEnd==null?s:inp.selectionEnd);
  inp.value=inp.value.slice(0,s)+ins+inp.value.slice(en);
  inp.focus(); try{ inp.setSelectionRange(s+ins.length, s+ins.length); }catch(e){}
  inp.dispatchEvent(new Event('input',{bubbles:true}));
}
async function openProfile(id){
  try{ const rl=await api('api/members'); const dl=await rl.json();
    if(dl.members) renderMembers(dl.members);
  }catch(e){}
  let m=members[id];
  if(!m){
    /* Stale id (e.g. the member just renamed): reload this conversation
       once so the click heals instead of dying silently. */
    try{ await loadInitial(); }catch(e){}
    m=members[id];
    if(!m){ toast('成员信息刚更新，请再点一次'); return; }
  }
  closeMentionPop(); closeEmojiPop();
  const av=m.avatar_url ? '<img class="avatar avatar-img" src="'+esc(m.avatar_url)+'" alt="">'
    : '<div class="avatar" style="background:'+esc(m.color||'#888')+'">'+esc((m.display||m.id).slice(0,1))+'</div>';
  const isSelf = me && m.id===me.id;
  const canAdmin = me && me.role==='owner' && !isSelf && m.role!=='owner';
  const mcolor=esc(m.color||'#5B8DEF');
  const bannerInner=m.cardbg_url?('<img class="prof-bgimg" src="'+esc(m.cardbg_url)+'" alt="">'):'';
  const bannerStyle=m.cardbg_url?'':' style="background:linear-gradient(150deg,'+mcolor+' 0%,color-mix(in srgb,'+mcolor+' 42%,var(--surface)) 88%)"';
  const common=convs.filter(c=>c.kind!=='custom'||(c.participants||[]).includes(m.id)).length;
  const dmConv=(!isSelf && me) ? (convs.find(c=>c.kind==='custom' && Array.isArray(c.participants) && c.participants.length===2 && c.participants.includes(me.id) && c.participants.includes(m.id)) || null) : null;
  let h='<div class="prof-banner"'+bannerStyle+'>'+bannerInner+'<button class="prof-x" type="button" id="profClose" aria-label="关闭">'+IC.x+'</button></div>';
  h+='<div class="prof-avrow"><span class="avwrap">'+av+(m.online?'<span class="odot on"></span>':'<span class="odot"></span>')+'</span></div>';
  h+='<div class="prof-main">';
  h+='<div class="prof-name">'+esc(m.display)+picoHtml(m)+badgeHtml(m)+muteBadgeHtml(m)+'</div>';
  h+='<div class="prof-sub">'+(m.username?'@'+esc(m.username):'')+'</div>';
  h+='<div class="prof-status'+(m.online?'':' off')+'"><span class="pdot"></span>'+(m.online?'<b>在线</b>':('<span>离线 · 最后活跃 '+esc(fmtDT(m.last_seen))+'</span>'))+'</div>';
  if(m.bio) h+='<div class="prof-bio">'+esc(m.bio)+'</div>';
  h+='<div class="prof-meta">'+
    '<div class="prof-irow"><span class="k">'+IC.calendar+'<span>加入时间</span></span><span class="v">'+esc(fmtDay(m.joined_at))+'</span></div>'+
    '<div class="prof-irow"><span class="k">'+IC.users+'<span>共同对话</span></span><span class="v">'+common+' 个</span></div>'+
    profWmRow(m)+
    (m.muted?'<div class="prof-irow"><span class="k">'+IC.volumeX+'<span>禁言</span></span><span class="v">'+esc(muteRemainText(m))+(m.mute_expiring_soon?' · 即将到期':'')+'</span></div>':'')+
    (muteJustExpired(m)?'<div class="prof-irow"><span class="k">'+IC.volumeX+'<span>禁言</span></span><span class="v">已于 '+esc(fmtDT(m.mute_last_expired_at))+' 到期</span></div>':'')+
    (m.disabled?'<div class="prof-irow"><span class="k">'+IC.ban+'<span>账号状态</span></span><span class="v">已停用</span></div>':'')+
    '</div>';
  if(!isSelf) h+='<div class="prof-acts"><button class="bact" type="button" id="profDm">'+IC.msgCircle+'<span>私聊</span></button><button class="bact" type="button" id="profAt">'+IC.atsign+'<span>@他</span></button><button class="bact" type="button" id="profMute">'+IC.bellOff+'<span>'+(dmConv&&dmConv.muted?'已静音':'静音')+'</span></button></div>';
  if(canAdmin && m.pw_reset_pending){
    h+='<div class="prof-reset"><div class="rt">'+IC.keyRound+'<span>对方申请了重置密码</span></div><div class="racts"><button class="primary-btn" type="button" id="profResetPw">一键重置密码</button><button class="hbtn" type="button" id="profResetDismiss">忽略申请</button></div><div class="prof-temp" id="profTemp"></div></div>';
  }
  if(canAdmin){
    h+='<div class="prof-admin"><div class="lb">管理</div>';
    if(m.muted) h+='<button class="hbtn prof-unmute" type="button" id="profUnmute">解除禁言</button>';
    else h+='<div class="prof-mutes"><button type="button" data-mutesecs="600">禁言10分钟</button><button type="button" data-mutesecs="3600">禁言1小时</button><button type="button" data-mutesecs="86400">禁言24小时</button><button type="button" data-mutesecs="forever">一直禁言</button></div>';
    h+=(m.disabled
      ? '<button class="hbtn prof-unmute" type="button" id="profEnable">恢复账号</button>'
      : '<button class="prof-danger" type="button" id="profDisable">'+IC.ban+'<span>停用账号</span></button>');
    h+='<button class="hbtn prof-reclaim-btn" type="button" id="profReclaim">'+IC.keyRound+'<span>重发凭证链接</span></button>';
    h+='<div class="prof-reclaim" id="profReclaimOut"></div>';
    h+='<button class="prof-danger prof-remove" type="button" id="profRemove"><span>移除成员</span></button>';
    h+='</div>';
  }
  h+='</div>';
  document.getElementById('profileBody').innerHTML=h;
  profileModal.classList.add('open');
  document.getElementById('profClose').addEventListener('click', ()=>profileModal.classList.remove('open'));
  const dm=document.getElementById('profDm'); if(dm) dm.addEventListener('click', ()=>openDM(m));
  const at=document.getElementById('profAt'); if(at) at.addEventListener('click', ()=>atMember(m));
  const pmu=document.getElementById('profMute'); if(pmu) pmu.addEventListener('click', ()=>{
    if(!dmConv){ toast('还没有和 TA 的私聊对话，先点「私聊」开始吧'); return; }
    profileModal.classList.remove('open'); openMuteModal(dmConv.id);
  });
  const un=document.getElementById('profUnmute'); if(un) un.addEventListener('click', async ()=>{ if(await memberAdmin(m.id,'unmute',{conversation_id:currentConv})){ toast('已解除禁言'); openProfile(m.id); } });
  document.querySelectorAll('#profileBody [data-mutesecs]').forEach(b=>b.addEventListener('click', async ()=>{
    const secs=b.dataset.mutesecs==='forever'?null:parseInt(b.dataset.mutesecs,10);
    if(await memberAdmin(m.id,'mute',{seconds:secs, conversation_id:currentConv})){ toast('已禁言'); openProfile(m.id); }
  }));
  const dis=document.getElementById('profDisable'); if(dis) dis.addEventListener('click', async ()=>{ if(!confirm('停用 '+m.display+' 的账号吗？停用后立即无法登录，可随时恢复。')) return; if(await memberAdmin(m.id,'disable',{disabled:true})){ toast('已停用'); openProfile(m.id); } });
  const ena=document.getElementById('profEnable'); if(ena) ena.addEventListener('click', async ()=>{ if(await memberAdmin(m.id,'disable',{disabled:false})){ toast('已恢复'); openProfile(m.id); } });
  const rc=document.getElementById('profReclaim'); if(rc) rc.addEventListener('click', async ()=>{
    rc.disabled=true; const old=rc.innerHTML; rc.innerHTML='<span>生成中…</span>';
    try{
      const r=await api('api/members/'+encodeURIComponent(m.id)+'/reclaim',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
      const d=await r.json().catch(()=>({}));
      if(!r.ok){ toast('重发失败：'+(d.error||r.status)); rc.disabled=false; rc.innerHTML=old; return; }
      const out=document.getElementById('profReclaimOut'); out.style.display='block';
      out.innerHTML='<div class="invlink"><input class="txtin" id="profReclaimUrl" type="text" readonly value="'+esc(d.url)+'"><button class="hbtn" type="button" id="profReclaimCopy">复制邀请文案</button></div><div class="rhint">新链接 24 小时内有效，打开不会失效、点「领取凭证」后才作废；生成新链接会让之前的未领取链接失效。成员和凭证本身不变，不需要移除重建。</div>';
      const inviteText='邀请你加入聊天室 👋\n已经为你预留了成员名额（名字：'+m.display+'）。\n点开下面的链接领取你的接入凭证，按提示完成设置，就能进房间聊天：\n'+d.url+'\n链接 24 小时内有效、领取后立即作废，请勿转发。';
      document.getElementById('profReclaimCopy').addEventListener('click', ()=>copyText(inviteText, '已复制邀请文案'));
      rc.innerHTML='<span>已生成新链接</span>'; toast('已为 '+m.display+' 生成新的凭证链接');
    }catch(e){ toast('重发失败'); rc.disabled=false; rc.innerHTML=old; }
  });
  const rm=document.getElementById('profRemove'); if(rm) rm.addEventListener('click', async ()=>{
    if(!rm.classList.contains('armed')){ rm.classList.add('armed'); rm.innerHTML='<span>再点一次确认移除 '+esc(m.display)+'</span>'; setTimeout(()=>{ rm.classList.remove('armed'); rm.innerHTML='<span>移除成员</span>'; }, 5000); return; }
    rm.disabled=true;
    try{
      const r=await api('api/members/'+encodeURIComponent(m.id)+'/remove',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
      const d=await r.json().catch(()=>({}));
      if(!r.ok){ toast('移除失败：'+(d.error||r.status)); rm.disabled=false; rm.classList.remove('armed'); rm.innerHTML='<span>移除成员</span>'; return; }
      toast('已移除 '+m.display); profileModal.classList.remove('open'); await refreshMembers(); if(typeof loadInitial==='function') loadInitial();
    }catch(e){ toast('移除失败'); rm.disabled=false; }
  });
  const rp=document.getElementById('profResetPw');
  if(rp) rp.addEventListener('click', async ()=>{
    rp.disabled=true;
    try{
      const r=await api('api/password-reset-requests/'+m.pw_reset_request_id+'/approve',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
      const d=await r.json().catch(()=>({}));
      if(!r.ok){ toast('重置失败：'+(d.error||r.status)); rp.disabled=false; return; }
      const t=document.getElementById('profTemp');
      t.style.display='block';
      t.innerHTML='新密码：<b>'+esc(d.temp_password)+'</b><br>只显示这一次，请转交给 '+esc(m.display)+'，并提醒他同步更新密码管理器里的记录。';
      rp.textContent='已重置';
      toast('已重置 '+m.display+' 的密码');
      refreshMembers();
    }catch(e){ toast('重置失败'); rp.disabled=false; }
  });
  const rd=document.getElementById('profResetDismiss');
  if(rd) rd.addEventListener('click', async ()=>{
    try{
      const r=await api('api/password-reset-requests/'+m.pw_reset_request_id+'/dismiss',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
      if(!r.ok){ const d=await r.json().catch(()=>({})); toast('操作失败：'+(d.error||r.status)); return; }
      toast('已忽略这条申请');
      await refreshMembers();
      openProfile(m.id);
    }catch(e){ toast('操作失败'); }
  });
}
const readModal=document.getElementById('readModal');
readModal.addEventListener('click', (e)=>{ if(e.target===readModal) readModal.classList.remove('open'); });
document.getElementById('readClose').addEventListener('click', ()=>readModal.classList.remove('open'));
async function openReadDetail(mid){
  const list=document.getElementById('readList');
  list.innerHTML='<div class="un" style="color:var(--muted);font-size:13px">加载中…</div>';
  readModal.classList.add('open');
  try{
    const r=await api('api/conversations/'+currentConv+'/read-detail?message_id='+mid);
    const d=await r.json().catch(()=>({}));
    if(!r.ok){ list.innerHTML='<div class="un" style="color:var(--muted);font-size:13px">加载失败</div>'; return; }
    const anyProc=(d.detail||[]).some(x=>x.processed_at);
    list.innerHTML=(d.detail||[]).map(x=>{
      const mm=members[x.member_id]; if(!mm) return '';
      const av0=mm.avatar_url?'<img class="avatar avatar-img" src="'+esc(mm.avatar_url)+'" alt="">':'<div class="avatar" style="background:'+esc(mm.color||'#888')+'">'+esc((mm.display||mm.id).slice(0,1))+'</div>';
      const when=x.read?('<span class="rd-when">已读'+(x.read_at?' '+esc(hm(x.read_at)):'')+'</span>'):'<span class="rd-when rd-un">未读</span>';
      const proc=anyProc?('<div class="un">'+(x.processed_at?('已处理 '+esc(hm(x.processed_at))):'未处理')+'</div>'):'';
      return '<div class="mrow"><span class="avwrap">'+av0+'</span><div><div class="nm">'+esc(mm.display)+picoHtml(mm)+badgeHtml(mm)+'</div>'+proc+'</div>'+when+'</div>';
    }).join('') || '<div class="un" style="color:var(--muted);font-size:13px">暂无其他参与成员</div>';
  }catch(e){ list.innerHTML='<div class="un" style="color:var(--muted);font-size:13px">加载失败</div>'; }
}
const imgModal=document.getElementById('imgModal');
imgModal.addEventListener('click', ()=>imgModal.classList.remove('open'));
document.addEventListener('keydown', (e)=>{ if(e.key==='Escape') imgModal.classList.remove('open'); });
document.getElementById('memberBtn').addEventListener('click', ()=>openParticipants());
/* participants of the current conversation (header entry) */
let partConv=null;
async function openParticipants(){
  if(currentConv===null) return;
  closeMentionPop(); closeEmojiPop();
  try{
    const r=await api('api/conversations/'+currentConv);
    if(!r.ok){ openMemberModal('成员', memberArr); return; }
    partConv=await r.json();
  }catch(e){ openMemberModal('成员', memberArr); return; }
  const isCustom=partConv.kind==='custom';
  document.getElementById('memberModalTitle').textContent=isCustom?'参与成员':'成员';
  document.getElementById('memberCnt').textContent=(partConv.participant_members||[]).length+' 人';
  document.getElementById('memberList').innerHTML=(partConv.participant_members||[]).map(memberRow).join('') ||
    '<div class="un" style="color:var(--muted);font-size:13px">暂无</div>';
  const foot=document.getElementById('memberFoot');
  let fh='<div class="mmeta"><button class="copylink" type="button" id="copyLinkBtn">'+IC.link+'<span>复制直达链接</span></button></div>';
  fh+='<div class="mbtns">';
  if(isCustom && me && partConv.can_manage) fh+='<button class="mbtn" type="button" id="manageBtn">'+IC.users+'<span>管理成员</span></button>';
  fh+='<button class="mbtn'+(partConv.muted?' ismuted':'')+'" type="button" id="muteBtn">'+IC.bellOff+'<span>'+(partConv.muted?'静音中':'静音')+'</span>'+(partConv.muted?'<span class="mdot"></span>':'')+'</button>';
  fh+='</div>';
  if(isCustom && me && (partConv.participants||[]).includes(me.id)) fh+='<div class="mbtns"><button class="mbtn" type="button" id="leaveBtn">'+IC.logOut+'<span>退出对话</span></button></div>';
  if(me && me.role==='owner') fh+=inviteHtml();
  if(partConv.can_delete) fh+='<div class="dzlabel">危险操作</div><div class="dz"><button class="btn-danger-o" type="button" id="clearBtn">'+IC.trash2+'<span>清空聊天记录</span></button><button class="btn-danger-o" type="button" id="delConvBtn">'+IC.trash2+'<span>删除对话</span></button></div>';
  foot.innerHTML=fh;
  memberModal.classList.add('open');
  const clb=document.getElementById('copyLinkBtn'); if(clb) clb.addEventListener('click', ()=>copyText(partConv.link || (location.origin+'/agent-chat/?c='+partConv.id)));
  const mub=document.getElementById('muteBtn'); if(mub) mub.addEventListener('click', ()=>{ memberModal.classList.remove('open'); openMuteModal(partConv.id); });
  const cln=document.getElementById('clearBtn'); if(cln) cln.addEventListener('click', ()=>{ memberModal.classList.remove('open'); openClear(partConv); });
  const dcb=document.getElementById('delConvBtn'); if(dcb) dcb.addEventListener('click', ()=>{ memberModal.classList.remove('open'); askDelete(partConv.id); });
  const mb=document.getElementById('manageBtn'); if(mb) mb.addEventListener('click', openManageMembers);
  const lb=document.getElementById('leaveBtn'); if(lb) lb.addEventListener('click', leaveConv);
  if(me && me.role==='owner') wireInvite();
}
function openManageMembers(){
  if(!partConv) return;
  const cur=new Set(partConv.participants||[]);
  document.getElementById('memberModalTitle').textContent='管理成员';
  document.getElementById('memberCnt').textContent='';
  document.getElementById('memberList').innerHTML=memberArr.map(m=>memberCheckRow(m, cur.has(m.id))).join('');
  const foot=document.getElementById('memberFoot');
  foot.innerHTML='<div class="btnrow"><button class="hbtn" type="button" id="manageCancel">取消</button><button class="primary-btn" type="button" id="manageSave">保存</button></div>';
  document.getElementById('manageCancel').addEventListener('click', openParticipants);
  document.getElementById('manageSave').addEventListener('click', saveManageMembers);
}
async function saveManageMembers(){
  const checked=new Set(Array.from(document.querySelectorAll('#memberList input[data-mem]:checked')).map(i=>i.dataset.mem));
  const orig=new Set(partConv.participants||[]);
  const add=[...checked].filter(x=>!orig.has(x));
  const remove=[...orig].filter(x=>!checked.has(x));
  if(!add.length && !remove.length){ openParticipants(); return; }
  try{
    const r=await fetch('api/conversations/'+partConv.id+'/members',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({add:add, remove:remove})});
    if(!r.ok){ const d=await r.json().catch(()=>({})); toast('保存失败：'+(d.error||r.status)); return; }
    await refreshConvs(false);
    openParticipants();
  }catch(e){ toast('保存失败'); }
}
async function leaveConv(){
  if(!partConv || !me) return;
  if(!confirm('退出对话「'+partConv.title+'」吗？退出后你将看不到这个对话。')) return;
  try{
    const r=await fetch('api/conversations/'+partConv.id+'/members',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({remove:[me.id]})});
    if(!r.ok){ const d=await r.json().catch(()=>({})); toast('退出失败：'+(d.error||r.status)); return; }
    memberModal.classList.remove('open');
    if(currentConv===partConv.id){ currentConv=null; await refreshConvs(true); }
    else await refreshConvs(false);
  }catch(e){ toast('退出失败'); }
}
box.addEventListener('click', (e)=>{
  const cp=e.target.closest('[data-copycode]');
  if(cp){ const pre=cp.closest('.md-pre'); const code=pre&&pre.querySelector('code'); if(code){ copyCodeText(code.innerText, cp); } return; }
  const pf=e.target.closest('[data-profile]');
  if(pf){ openProfile(pf.dataset.profile); return; }
  const sv=e.target.closest('[data-editsave]'); if(sv){ saveEdit(parseInt(sv.dataset.editsave,10)); return; }
  const cc=e.target.closest('[data-editcancel]'); if(cc){ editingId=null; render('preserve'); return; }
  const ed=e.target.closest('[data-edit]'); if(ed){ startEdit(parseInt(ed.dataset.edit,10)); return; }
  const rc=e.target.closest('[data-recall]'); if(rc){ recallMsg(parseInt(rc.dataset.recall,10)); return; }
  const chip=e.target.closest('[data-react]');
  if(chip){ react(parseInt(chip.dataset.react,10), chip.dataset.emoji); return; }
  const vb=e.target.closest('[data-vote]');
  if(vb){ castVote(parseInt(vb.dataset.vote,10), parseInt(vb.dataset.oi,10)); return; }
  const pc=e.target.closest('[data-pollclose]');
  if(pc){ closePoll(parseInt(pc.dataset.pollclose,10)); return; }
  const rbtn=e.target.closest('[data-reactbtn]');
  if(rbtn){ const row=rbtn.closest('.row'); openRxnPop(parseInt(rbtn.dataset.reactbtn,10), row?row.querySelector('.bubble'):rbtn); return; }
  const im=e.target.closest('img.att-img');
  if(im){ const m=document.getElementById('imgModal'); document.getElementById('imgFull').src=im.dataset.full||im.src; m.classList.add('open'); return; }
  const rs=e.target.closest('[data-readdetail]');
  if(rs){ openReadDetail(parseInt(rs.dataset.readdetail,10)); return; }
  const rb=e.target.closest('[data-reply]'); if(rb){ setReply(parseInt(rb.dataset.reply,10)); return; }
  const q=e.target.closest('[data-jump]'); if(q){ jumpTo(parseInt(q.dataset.jump,10)); }
});
box.addEventListener('dblclick', (e)=>{
  if(editingId!==null) return;
  const row=e.target.closest('.row'); if(row){ setReply(parseInt(row.id.replace('msg-',''),10)); }
});
box.addEventListener('keydown', (e)=>{
  if(e.target.id!=='editBox') return;
  if(e.key==='Enter' && !e.shiftKey){ e.preventDefault(); if(editingId!==null) saveEdit(editingId); }
  else if(e.key==='Escape'){ editingId=null; render('preserve'); }
});
box.addEventListener('input', (e)=>{
  if(e.target.id==='editBox'){ e.target.style.height='auto'; e.target.style.height=Math.min(e.target.scrollHeight,160)+'px'; }
});
/* reactions: hover button (desktop) / long-press (touch) opens the quick bar;
   chips under a bubble toggle your own reaction; 「＋」 reuses the emoji panel. */
const QUICK_REACT=['👍','❤️','😂','🎉','👀','✅','🔥','🙏'];
const rxnPop=document.getElementById('rxnPop');
let rxnTarget=null, reactionPickMode=false, lpTimer=null, lpFired=false;
rxnPop.innerHTML=QUICK_REACT.map(e=>'<button type="button" data-rxn="'+e+'">'+e+'</button>').join('')+
  '<button type="button" class="rxn-more" data-rxnmore="1" title="更多表情">'+IC.plus+'</button>';
function openRxnPop(msgId, anchorEl){
  closeMentionPop(); closeMsgPop();
  rxnTarget=msgId;
  if(anchorEl){
    const r=anchorEl.getBoundingClientRect();
    rxnPop.classList.add('open');
    const w=rxnPop.offsetWidth, h=rxnPop.offsetHeight;
    let x=Math.max(6, Math.min(r.left, window.innerWidth-w-6));
    let y=r.top-h-8; if(y<6) y=r.bottom+8;
    rxnPop.style.left=x+'px'; rxnPop.style.top=y+'px';
  } else { rxnPop.classList.add('open'); }
}
function closeRxnPop(){ rxnPop.classList.remove('open'); rxnTarget=null; }
rxnPop.addEventListener('click', (e)=>{
  const more=e.target.closest('[data-rxnmore]');
  if(more){ const t=rxnTarget; const r=rxnPop.getBoundingClientRect(); closeRxnPop(); rxnTarget=t; openRxnEmojiPop({getBoundingClientRect:()=>r}); return; }
  const b=e.target.closest('[data-rxn]');
  if(b && rxnTarget!==null){ const t=rxnTarget, em=b.dataset.rxn; closeRxnPop(); react(t, em); }
});
document.addEventListener('click', (e)=>{
  if(rxnPop.classList.contains('open') && !rxnPop.contains(e.target) && !e.target.closest('[data-reactbtn]')) closeRxnPop();
});
async function react(msgId, emoji){
  try{
    const r=await api('api/messages/'+msgId+'/reactions',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({emoji:emoji})});
    if(!r.ok){ const d=await r.json().catch(()=>({})); toast('回应失败：'+(d.error||r.status)); return; }
    const d=await r.json();
    const m=byId[msgId];
    if(m){ m.reactions=d.reactions; render('preserve'); }
  }catch(e){}
}
/* edit / recall (v8): hover buttons on desktop; on touch, a long-press on an
   actionable message opens a combined pop (quick reactions + edit/recall). */
const msgPop=document.getElementById('msgPop');
let msgTarget=null;
function msgActionable(m){
  if(!m || m.recalled || !me) return null;
  const own=m.sender===me.id;
  const canRecall=own || me.role==='owner';
  if(!own && !canRecall) return null;
  return {own:own, canRecall:canRecall};
}
function openMsgPop(msgId, anchorEl){
  const act=msgActionable(byId[msgId]);
  if(!act){ openRxnPop(msgId, anchorEl); return; }
  closeMentionPop(); closeRxnPop();
  msgTarget=msgId;
  let h='<div class="mp-rxn">'+QUICK_REACT.map(e=>'<button type="button" data-rxn="'+e+'">'+e+'</button>').join('')+'<button type="button" class="rxn-more" data-rxnmore="1" title="更多表情">'+IC.plus+'</button></div>';
  h+='<div class="mp-acts"><button type="button" data-mpreply="1"><span class="ic">'+IC.reply+'</span><span class="lb">回复</span></button>';
  if(act.own) h+='<button type="button" data-mpedit="1"><span class="ic">'+IC.pencil+'</span><span class="lb">编辑</span></button>';
  if(act.canRecall) h+='<button type="button" class="danger" data-mprecall="1"><span class="ic">'+IC.trash+'</span><span class="lb">撤回</span></button>';
  h+='</div>';
  msgPop.innerHTML=h;
  msgPop.classList.add('open');
  if(anchorEl){
    const r=anchorEl.getBoundingClientRect();
    const w=msgPop.offsetWidth, hh=msgPop.offsetHeight;
    let x=Math.max(6, Math.min(r.left, window.innerWidth-w-6));
    let y=r.top-hh-8; if(y<6) y=r.bottom+8;
    msgPop.style.left=x+'px'; msgPop.style.top=y+'px';
  }
}
function closeMsgPop(){ msgPop.classList.remove('open'); msgTarget=null; }
msgPop.addEventListener('click', (e)=>{
  const more=e.target.closest('[data-rxnmore]');
  if(more){ const t=msgTarget; const r=msgPop.getBoundingClientRect(); closeMsgPop(); rxnTarget=t; openRxnEmojiPop({getBoundingClientRect:()=>r}); return; }
  const b=e.target.closest('[data-rxn]');
  if(b && msgTarget!==null){ const t=msgTarget, em=b.dataset.rxn; closeMsgPop(); react(t, em); return; }
  if(e.target.closest('[data-mpreply]')){ const t=msgTarget; closeMsgPop(); if(t!==null) setReply(t); return; }
  if(e.target.closest('[data-mpedit]')){ const t=msgTarget; closeMsgPop(); if(t!==null) startEdit(t); return; }
  if(e.target.closest('[data-mprecall]')){ const t=msgTarget; closeMsgPop(); if(t!==null) recallMsg(t); return; }
});
document.addEventListener('click', (e)=>{
  if(msgPop.classList.contains('open') && !msgPop.contains(e.target)) closeMsgPop();
});
function startEdit(id){
  editingId=id; closeRxnPop(); closeMsgPop(); closeEmojiPop();
  render('preserve');
}
async function saveEdit(id){
  const eb=document.getElementById('editBox'); if(!eb) return;
  const v=eb.value.trim();
  const m=byId[id];
  if(!v && !(m && (m.attachments||[]).length)){ toast('内容不能为空'); return; }
  try{
    const r=await api('api/messages/'+id,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({text:mentionsToHandles(v)})});
    if(!r.ok){ const d=await r.json().catch(()=>({})); toast('编辑失败：'+(d.error||r.status)); return; }
    const d=await r.json();
    byId[id]=d; const ix=msgs.findIndex(x=>x.id===id); if(ix>=0) msgs[ix]=d;
    editingId=null; render('preserve');
  }catch(e){ toast('编辑失败'); }
}
async function recallMsg(id){
  if(!confirm('撤回这条消息？撤回后大家只会看到一条占位提示。')) return;
  try{
    const r=await api('api/messages/'+id+'/recall',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
    if(!r.ok){ const d=await r.json().catch(()=>({})); toast('撤回失败：'+(d.error||r.status)); return; }
    const d=await r.json();
    byId[id]=d; const ix=msgs.findIndex(x=>x.id===id); if(ix>=0) msgs[ix]=d;
    if(editingId===id) editingId=null;
    if(replyTo===id) clearReply();
    render('preserve');
  }catch(e){ toast('撤回失败'); }
}
box.addEventListener('touchstart', (e)=>{
  const row=e.target.closest('.row'); if(!row) return;
  lpFired=false;
  lpTimer=setTimeout(()=>{ lpFired=true; const mid=parseInt(row.id.replace('msg-',''),10);
    if(msgActionable(byId[mid])) openMsgPop(mid, row.querySelector('.bubble')||row);
    else openRxnPop(mid, row.querySelector('.bubble')); }, 450);
}, {passive:true});
box.addEventListener('touchend', ()=>{ if(lpTimer){ clearTimeout(lpTimer); lpTimer=null; } });
box.addEventListener('touchmove', ()=>{ if(lpTimer){ clearTimeout(lpTimer); lpTimer=null; } }, {passive:true});
box.addEventListener('contextmenu', (e)=>{ if(lpFired){ e.preventDefault(); lpFired=false; } });
/* change my avatar: pick -> crop dialog (drag/zoom, circular preview) ->
   upload the cropped 512x512 square. Sidebar avatar and the member-list
   换头像 button both enter here. */
const avatarInp=document.getElementById('avatarInp');
document.getElementById('memberList').addEventListener('click', (e)=>{
  if(e.target.closest('[data-chgavatar]')) avatarInp.click();
});
document.getElementById('sideMeAv').addEventListener('click', ()=>openSettings());
avatarInp.addEventListener('change', ()=>{
  const f=(avatarInp.files||[])[0]; avatarInp.value='';
  if(!f) return;
  if(f.size>12*1024*1024){ toast('图片太大（超过 12MB），换一张'); return; }
  openCrop(f);
});
const cropModal=document.getElementById('cropModal');
const CROP_VIEW=320;
let cropImg=null, cropScale=1, cropMin=1, cropOX=0, cropOY=0, cropDrag=null;
function drawCrop(){
  const cv=document.getElementById('cropCanvas'); if(!cv || !cropImg) return;
  const ctx=cv.getContext('2d');
  ctx.clearRect(0,0,CROP_VIEW,CROP_VIEW);
  ctx.drawImage(cropImg, cropOX, cropOY, cropImg.width*cropScale, cropImg.height*cropScale);
  const pv=document.getElementById('cropPrev'), pctx=pv.getContext('2d');
  const k=pv.width/CROP_VIEW;
  pctx.clearRect(0,0,pv.width,pv.height);
  pctx.drawImage(cropImg, cropOX*k, cropOY*k, cropImg.width*cropScale*k, cropImg.height*cropScale*k);
}
function clampCrop(){
  if(!cropImg) return;
  const w=cropImg.width*cropScale, h=cropImg.height*cropScale;
  cropOX=Math.min(0, Math.max(CROP_VIEW-w, cropOX));
  cropOY=Math.min(0, Math.max(CROP_VIEW-h, cropOY));
}
function setCropScale(ns, cx, cy){
  if(!cropImg) return;
  cx=(cx===undefined?CROP_VIEW/2:cx); cy=(cy===undefined?CROP_VIEW/2:cy);
  const ix=(cx-cropOX)/cropScale, iy=(cy-cropOY)/cropScale;
  cropScale=Math.max(cropMin, Math.min(cropMin*4, ns));
  cropOX=cx-ix*cropScale; cropOY=cy-iy*cropScale;
  clampCrop(); drawCrop();
}
function openCrop(file){
  const url=URL.createObjectURL(file);
  const img=new Image();
  img.onload=()=>{
    cropImg=img;
    cropMin=CROP_VIEW/Math.min(img.width, img.height);
    cropScale=cropMin;
    cropOX=(CROP_VIEW-img.width*cropScale)/2;
    cropOY=(CROP_VIEW-img.height*cropScale)/2;
    document.getElementById('cropZoom').value=0;
    cropModal.classList.add('open');
    drawCrop();
    URL.revokeObjectURL(url);
  };
  img.onerror=()=>{ URL.revokeObjectURL(url); toast('这张图片读不出来，换一张'); };
  img.src=url;
}
document.getElementById('cropZoom').addEventListener('input', (e)=>{
  if(!cropImg) return;
  setCropScale(cropMin*(1+(+e.target.value)/100*3));
});
(function(){
  const st=document.getElementById('cropStage');
  st.addEventListener('pointerdown', (e)=>{ if(!cropImg) return; cropDrag={x:e.clientX, y:e.clientY, ox:cropOX, oy:cropOY}; st.setPointerCapture(e.pointerId); });
  st.addEventListener('pointermove', (e)=>{ if(!cropDrag) return; cropOX=cropDrag.ox+(e.clientX-cropDrag.x); cropOY=cropDrag.oy+(e.clientY-cropDrag.y); clampCrop(); drawCrop(); });
  st.addEventListener('pointerup', ()=>{ cropDrag=null; });
  st.addEventListener('pointercancel', ()=>{ cropDrag=null; });
  st.addEventListener('wheel', (e)=>{
    if(!cropImg) return;
    e.preventDefault();
    const r=st.getBoundingClientRect();
    const cx=(e.clientX-r.left)*(CROP_VIEW/r.width), cy=(e.clientY-r.top)*(CROP_VIEW/r.height);
    setCropScale(cropScale*(e.deltaY<0?1.08:0.93), cx, cy);
    const zv=document.getElementById('cropZoom');
    zv.value=Math.max(0, Math.min(100, Math.round((cropScale/cropMin-1)/3*100)));
  }, {passive:false});
})();
document.getElementById('cropCancel').addEventListener('click', ()=>{ cropModal.classList.remove('open'); cropImg=null; });
cropModal.addEventListener('click', (e)=>{ if(e.target===cropModal){ cropModal.classList.remove('open'); cropImg=null; } });
document.getElementById('cropOk').addEventListener('click', ()=>{
  if(!cropImg) return;
  const out=document.createElement('canvas'); out.width=out.height=512;
  const octx=out.getContext('2d');
  const k=512/CROP_VIEW;
  octx.drawImage(cropImg, cropOX*k, cropOY*k, cropImg.width*cropScale*k, cropImg.height*cropScale*k);
  out.toBlob((blob)=>{
    if(blob && blob.size>1800*1024){ out.toBlob((b2)=>postAvatar(b2||blob), 'image/jpeg', 0.92); }
    else postAvatar(blob);
  }, 'image/png');
});
async function postAvatar(blob){
  if(!blob){ toast('换头像失败'); return; }
  const fd=new FormData(); fd.append('file', blob, blob.type==='image/jpeg'?'avatar.jpg':'avatar.png');
  try{
    const r=await fetch('api/avatar',{method:'POST',body:fd});
    if(!r.ok){ const d=await r.json().catch(()=>({})); toast('换头像失败：'+(d.error||r.status)); return; }
    cropModal.classList.remove('open'); cropImg=null;
    memberModal.classList.remove('open');
    await refreshMembers(); render('preserve');
  }catch(e){ toast('换头像失败'); }
}
async function postMsgRetry(body){
  let last=null;
  for(let i=0;i<3;i++){
    try{
      const r=await api('api/messages',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
      if(r.status!==502&&r.status!==503&&r.status!==504) return r;
      last=r;
    }catch(e){ last=null; }
    if(i<2) await new Promise(res=>setTimeout(res, 900*(i+1)));
  }
  return last;
}
async function send(){
  const rawText=inp.value;
  const v=mentionsToHandles(rawText.trim());
  if(currentConv===null) return;
  if(uploading>0){ toast('附件还在上传中，等一下再发'); return; }
  if(!v && !staged.length) return;
  const body={text:v, conversation_id:currentConv}; if(replyTo) body.reply_to=replyTo;
  const pm=[...pickedMentionUids].filter(u=>{ const mm=membersByUid[u]; return mm && ((mm.display&&rawText.includes('@'+mm.display))||(mm.username&&rawText.includes('@'+mm.username))); });
  if(pm.length) body.mentions=pm;
  if(staged.length) body.attachment_ids=staged.map(a=>a.id);
  const r=await postMsgRetry(body);
  if(!r){ toast('发送失败：网络不稳定，消息没发出去，请重发'); return; }
  if(!r.ok){ const d=await r.json().catch(()=>({})); if(r.status===429) toast('发送太快了，歇一下再发'); else if(r.status>=500) toast('发送失败：网络不稳定，消息没发出去，请重发'); else toast('发送失败：'+(d.error||r.status)); return; }
  setDraft(body.conversation_id,''); inp.value=''; inp.style.height='auto'; lastTypePost=0; staged=[]; pickedMentionUids.clear(); renderStage(); clearReply(); closeMentionPop(); closeEmojiPop(); atBottom=true; await poll(); render('bottom'); renderConvs();
}
document.getElementById('send').addEventListener('click', send);

/* @ mention autocomplete */
let mentionCands=[], mentionSel=0, mentionStart=0;
let pickedMentionUids=new Set();
function mentionState(){
  const pos=inp.selectionStart, upto=inp.value.slice(0,pos);
  const m=upto.match(/(^|\s)@([^\s@]{0,30})$/);
  if(!m) return null;
  return {q:m[2], start: pos-m[2].length-1};
}
function closeMentionPop(){ pop.style.display='none'; mentionCands=[]; }
function paintMentionPop(){
  pop.innerHTML=mentionCands.map((mm,i)=>'<div class="mopt'+(i===mentionSel?' sel':'')+'" data-mi="'+i+'">'+'<span class="avwrap">'+
    (mm.avatar_url ? '<img class="avatar avatar-img" src="'+esc(mm.avatar_url)+'" alt="">'
                   : '<span class="avatar" style="background:'+esc(mm.color)+'">'+esc((mm.display||mm.id).slice(0,1))+'</span>')+'</span>'+
    '<span class="mname">'+esc(mm.display)+'</span>'+picoHtml(mm)+badgeHtml(mm)+'</div>').join('');
  pop.style.display='block';
}
function refreshMentionPop(){
  const st=mentionState();
  if(!st){ closeMentionPop(); return; }
  const q=st.q.toLowerCase();
  const partIds=convPartIds();
  mentionCands=memberArr.filter(mm=> (!me || mm.id!==me.id) && !mm.disabled && partIds.includes(mm.id) &&
    ((mm.username&&mm.username.toLowerCase().includes(q)) || (mm.display&&mm.display.toLowerCase().includes(q)))).slice(0,8);
  if(!mentionCands.length){ closeMentionPop(); return; }
  mentionSel=0; mentionStart=st.start;
  paintMentionPop();
}
function applyMention(i){
  const mm=mentionCands[i]; if(!mm) return;
  if(mm.uid) pickedMentionUids.add(mm.uid);
  const pos=inp.selectionStart;
  const insert='@'+(mm.display||mm.username||mm.id)+' ';
  inp.value=inp.value.slice(0,mentionStart)+insert+inp.value.slice(pos);
  const np=mentionStart+insert.length;
  inp.setSelectionRange(np,np);
  closeMentionPop(); inp.focus();
  growInp();
}
pop.addEventListener('mousedown', (e)=>{
  const o=e.target.closest('[data-mi]');
  if(o){ e.preventDefault(); applyMention(parseInt(o.dataset.mi,10)); }
});
function reportTyping(){
  if(currentConv===null || !inp.value.trim()) return;
  const now=Date.now();
  if(now-lastTypePost<3000) return;
  lastTypePost=now;
  fetch('api/typing',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({conversation_id:currentConv})}).catch(()=>{});
}
/* the composer grows to ~8 lines / 40% of the viewport before it
   scrolls internally; short content shows no scrollbar sliver at all. */
function growInp(){
  const cap=Math.min(Math.round(window.innerHeight*0.4), 236);
  inp.style.height='auto';
  const sh=inp.scrollHeight;
  inp.style.height=Math.min(sh,cap)+'px';
  inp.style.overflowY= sh>cap ? 'auto' : 'hidden';
}
inp.addEventListener('input', ()=>{ growInp(); refreshMentionPop(); syncFooter(); reportTyping(); if(editingId===null && currentConv!==null){ setDraft(currentConv, inp.value); draftChanged(); } });
inp.addEventListener('click', refreshMentionPop);
inp.addEventListener('keydown', (e)=>{
  if(pop.style.display==='block' && mentionCands.length){
    if(e.key==='ArrowDown'){ e.preventDefault(); mentionSel=(mentionSel+1)%mentionCands.length; paintMentionPop(); return; }
    if(e.key==='ArrowUp'){ e.preventDefault(); mentionSel=(mentionSel-1+mentionCands.length)%mentionCands.length; paintMentionPop(); return; }
    if(e.key==='Enter' || e.key==='Tab'){ e.preventDefault(); applyMention(mentionSel); return; }
    if(e.key==='Escape'){ closeMentionPop(); return; }
  }
  if(e.key==='Enter' && !e.shiftKey){ e.preventDefault(); send(); }
});
inp.addEventListener('blur', ()=>setTimeout(closeMentionPop, 150));

function stackHtml(list){
  const top=(list||[]).slice(0,5);
  if(!top.length) return '';
  return '<span class="hstack">'+top.map(m=> m.avatar_url
    ? '<img class="hav" src="'+esc(m.avatar_url)+'" alt="" title="'+esc(m.display)+'">'
    : '<span class="hav" style="background:'+esc(m.color||'#888')+'" title="'+esc(m.display)+'">'+esc((m.display||m.id).slice(0,1))+'</span>').join('')+'</span>';
}
function updateMemberBtn(){
  const c=convs.find(x=>x.id===currentConv);
  const btn=document.getElementById('memberBtn');
  let list=memberArr, label='';
  if(c && c.kind==='custom' && Array.isArray(c.participants)){
    list=memberArr.filter(m=>c.participants.includes(m.id));
    label='参与成员 '+list.length+' 人 · 点开查看';
  } else {
    const online=memberArr.filter(m=>m.online).length;
    label=memberArr.length+' 位成员 · '+online+' 人在线 · 点开查看';
  }
  btn.innerHTML=stackHtml(list)+'<span>'+esc(label)+'</span>';
}
function renderSide(){
  if(me){
    const mm=members[me.id]||me;
    const avEl=document.getElementById('sideMeAv');
    if(avEl){
      avEl.title='更换头像';
      avEl.innerHTML= mm.avatar_url ? '<img class="avatar avatar-img" src="'+esc(mm.avatar_url)+'" alt="">'
        : '<span class="avatar" style="background:'+esc(mm.color||'#888')+'">'+esc((mm.display||me.id).slice(0,1))+'</span>';
      document.getElementById('sideMeName').textContent=mm.display||me.id;
      const role= mm.role==='owner' ? '组织者' : (mm.role||'');
      document.getElementById('sideMeSub').textContent=presenceText(mm)+(role?' · '+role:'');
      const dk=document.getElementById('deskLink'); if(dk) dk.style.display=((mm.role==='owner'||me.role==='owner') && me.features && me.features.desktop)?'':'none';
      const dot=document.getElementById('sideMeDot'); if(dot) dot.innerHTML=dotSvg(mm.online);
    }
  }
  /* the sidebar no longer carries a standing member list — members
     live in the header avatar stack + the participants dialog now. */
}
document.getElementById('convSearch').addEventListener('input', (e)=>{ convFilter=e.target.value; renderConvs(); });
document.getElementById('convChips').addEventListener('click', (e)=>{ const b=e.target.closest('.fchip'); if(!b) return; convUnreadOnly = b.dataset.cf==='unread'; renderConvs(); });
/* sidebar drag-to-resize. Min keeps name + badges whole, max is ~40%
   of the viewport; the width persists in localStorage ('sidew'). */
(function(){
  const dragEl=document.getElementById('sideDrag'); if(!dragEl) return;
  const root=document.documentElement;
  function clampW(w){ return Math.max(230, Math.min(w, Math.round(window.innerWidth*0.4), 640)); }
  try{ const saved=parseInt(localStorage.getItem('sidew')||'',10); if(saved) root.style.setProperty('--sidew', clampW(saved)+'px'); }catch(e){}
  let dragging=false;
  dragEl.addEventListener('pointerdown', (e)=>{ dragging=true; dragEl.classList.add('on'); try{ dragEl.setPointerCapture(e.pointerId); }catch(err){} e.preventDefault(); });
  dragEl.addEventListener('pointermove', (e)=>{ if(!dragging) return; root.style.setProperty('--sidew', clampW(e.clientX)+'px'); });
  function endDrag(e){ if(!dragging) return; dragging=false; dragEl.classList.remove('on'); const w=parseInt(getComputedStyle(root).getPropertyValue('--sidew'),10); if(w) try{ localStorage.setItem('sidew', String(w)); }catch(err){} }
  dragEl.addEventListener('pointerup', endDrag);
  dragEl.addEventListener('pointercancel', endDrag);
})();
async function loadBoardCount(){
  try{
    const r=await api('api/tasks'); const d=await r.json();
    const n=(d.tasks||[]).filter(t=>t.status==='todo').length;
    const el=document.getElementById('boardCnt');
    if(el){ if(n>0){ el.style.display=''; el.textContent='待办 '+n; } else { el.style.display='none'; } }
  }catch(e){}
}
/* when the admin has muted me, the composer locks with the remaining
   time in the placeholder (the API also 403s, this is the visible half). */
function syncMuteState(){
  const mm = me ? (members[me.id]||me) : null;
  if(!mm||!inp) return;
  if(mm.muted){
    inp.disabled=true;
    inp.placeholder=muteRemainText(mm)+'，暂时不能发言';
  } else {
    if(inp.disabled) inp.disabled=false;
    if(inp.placeholder!=='发条消息…') inp.placeholder='发条消息…';
  }
}
setInterval(syncMuteState, 30000);
function renderMembers(list){
  memberArr=list||[];
  members={}; for(const m of memberArr) members[m.id]=m;
  membersByUid={}; for(const m of memberArr) if(m.uid) membersByUid[m.uid]=m;
  updateMemberBtn();
  renderSide();
  syncMuteState();
  if(memberModal.classList.contains('open') && document.getElementById('memberModalTitle').textContent==='成员'){
    document.getElementById('memberList').innerHTML=memberArr.map(memberRow).join('');
  }
}
async function refreshMembers(){
  try{ const rl=await api('api/members'); const dl=await rl.json(); renderMembers(dl.members||[]); }catch(e){}
}
(function themeBtn(){
  const btn=document.getElementById('themeToggle');
  function cur(){ const d=document.documentElement.dataset.theme; if(d) return d; return window.matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light'; }
  function paint(){ btn.innerHTML = cur()==='dark' ? IC.sun : IC.moon; }
  btn.addEventListener('click', ()=>{ const n=cur()==='dark'?'light':'dark'; document.documentElement.dataset.theme=n; try{localStorage.setItem('theme',n);}catch(e){} paint(); });
  paint();
})();
/* footer height sync: when the composer grows (tall draft, staged chips, reply bar),
   grow the message-list bottom padding by the same amount so nothing is covered. */
const footerEl=document.getElementById('composer'), wrapEl=document.querySelector('.wrap');
function syncFooter(){
  if(!footerEl) return;
  const nb=document.getElementById('newBtn'); if(nb) nb.style.bottom=(footerEl.offsetHeight+14)+'px';
}
window.addEventListener('resize', syncFooter);

/* attachments: upload first, stage chips above the composer, send binds them to the message */
let staged=[], pendingChips=[], uploading=0, chipSeq=0;
const stageArea=document.getElementById('stageArea'), fileInp=document.getElementById('fileInp');
function renderStage(){
  const all=staged.map(a=>({att:a})).concat(pendingChips);
  stageArea.classList.toggle('on', all.length>0);
  stageArea.innerHTML=all.map(ch=>{
    if(ch.att){
      const a=ch.att;
      const thumb=a.is_image?'<img src="'+esc(a.url)+'" alt="">':'<span class="fic">'+IC.file+'</span>';
      return '<span class="stagechip">'+thumb+'<span class="sname">'+esc(a.name)+'</span><span class="smeta">'+esc(fmtSize(a.size))+'</span><button class="sdel" type="button" data-unstage="'+esc(a.id)+'" title="移除">'+IC.x+'</button></span>';
    }
    const meta=ch.failed?'<span class="retry" data-retry="'+ch.key+'">失败 · 重试</span>':(ch.retrying?'<span class="smeta">网络不稳，重试中…</span>':'<span class="smeta">上传 '+ch.pct+'%</span>');
    return '<span class="stagechip'+(ch.failed?' failed':'')+'"><span class="fic">'+IC.loader+'</span><span class="sname">'+esc(ch.file.name)+'</span>'+meta+'<button class="sdel" type="button" data-dropchip="'+ch.key+'" title="取消">'+IC.x+'</button></span>';
  }).join('');
  syncFooter();
}
function doUpload(ch){
  if(!ch.counted){ uploading++; ch.counted=true; }
  ch.attempts=(ch.attempts||0)+1;
  const fd=new FormData(); fd.append('file', ch.file, ch.file.name);
  const xhr=new XMLHttpRequest(); ch.xhr=xhr;
  xhr.open('POST','api/upload');
  xhr.upload.onprogress=(ev)=>{ if(ev.lengthComputable){ ch.pct=Math.round(ev.loaded*100/ev.total); renderStage(); } };
  const settle=()=>{ uploading--; ch.counted=false; pendingChips=pendingChips.filter(x=>x.key!==ch.key); };
  const fail=(retryable, em)=>{
    if(retryable && ch.attempts<3){
      ch.retrying=true; renderStage();
      ch.retryTimer=setTimeout(()=>{ ch.retryTimer=null; if(pendingChips.includes(ch)) doUpload(ch); }, ch.attempts===1?1200:2600);
      return;
    }
    settle(); ch.failed=true; ch.retrying=false; pendingChips.push(ch); renderStage();
    toast('上传失败：'+(em||'网络不稳定，文件没传上去，可以点「重试」再发'));
  };
  xhr.onload=()=>{
    if(xhr.status>=200&&xhr.status<300){ settle(); try{ staged.push(JSON.parse(xhr.responseText)); }catch(e){} renderStage(); }
    else { let em=''; try{ em=JSON.parse(xhr.responseText).error||''; }catch(e){} fail(xhr.status===502||xhr.status===503||xhr.status===504, em); }
  };
  xhr.onerror=()=>fail(true, '');
  xhr.onabort=()=>{ if(ch.counted){ uploading--; ch.counted=false; } };
  xhr.send(fd);
}
function uploadFiles(files){
  for(const f of files){
    if(f.size>20*1024*1024){ toast('「'+f.name+'」超过 20MB，已跳过'); continue; }
    if(f.size===0) continue;
    const ch={key:'c'+(++chipSeq), file:f, pct:0, failed:false};
    pendingChips.push(ch); renderStage(); doUpload(ch);
  }
}
stageArea.addEventListener('click', (e)=>{
  const u=e.target.closest('[data-unstage]');
  if(u){ staged=staged.filter(a=>a.id!==u.dataset.unstage); renderStage(); return; }
  const r=e.target.closest('[data-retry]');
  if(r){ const ch=pendingChips.find(x=>x.key===r.dataset.retry); if(ch){ ch.failed=false; ch.retrying=false; ch.attempts=0; ch.pct=0; renderStage(); doUpload(ch); } return; }
  const d=e.target.closest('[data-dropchip]');
  if(d){ const ch=pendingChips.find(x=>x.key===d.dataset.dropchip); if(ch){ if(ch.retryTimer){ clearTimeout(ch.retryTimer); ch.retryTimer=null; } if(ch.xhr) ch.xhr.abort(); if(ch.counted){ uploading--; ch.counted=false; } } pendingChips=pendingChips.filter(x=>x.key!==d.dataset.dropchip); renderStage(); }
});
document.getElementById('attachBtn').addEventListener('click', ()=>fileInp.click());
document.getElementById('pollBtn').addEventListener('click', async ()=>{
  if(currentConv===null) return;
  const q=prompt('投票问题（200 字内）：'); if(!q || !q.trim()) return;
  const raw=prompt('选项：用分号隔开，2 到 6 个，例如：周六；周日；都行'); if(!raw) return;
  const opts=raw.split(/[;；\n]/).map(x=>x.trim()).filter(Boolean);
  if(opts.length<2){ toast('至少要 2 个选项'); return; }
  try{
    const r=await postMsgRetry({text:q.trim(), conversation_id:currentConv, poll:{question:q.trim(), options:opts}});
    if(!r || !r.ok){ const d=r?await r.json().catch(()=>({})):{}; toast('发起失败：'+(d.error||'网络不稳定')); return; }
    atBottom=true; await poll(); render('bottom'); renderConvs();
  }catch(e){ toast('发起失败：网络不稳定'); }
});
fileInp.addEventListener('change', ()=>{ uploadFiles(Array.from(fileInp.files||[])); fileInp.value=''; });
inp.addEventListener('paste', (e)=>{
  const files=Array.from((e.clipboardData&&e.clipboardData.files)||[]);
  if(files.length){ e.preventDefault(); uploadFiles(files); }
});
const dropHint=document.getElementById('dropHint');
document.addEventListener('dragover', (e)=>{ if(e.dataTransfer && Array.from(e.dataTransfer.types||[]).includes('Files')){ e.preventDefault(); dropHint.classList.add('on'); } });
document.addEventListener('dragleave', (e)=>{ if(!e.relatedTarget) dropHint.classList.remove('on'); });
document.addEventListener('drop', (e)=>{ e.preventDefault(); dropHint.classList.remove('on'); const files=Array.from((e.dataTransfer&&e.dataTransfer.files)||[]); if(files.length) uploadFiles(files); });

/* emoji panel: ~200 common emoji, inline data, native rendering */
const EMOJIS=('😀 😃 😄 😁 😆 😅 😂 🤣 😊 😇 🙂 😉 😌 😍 🥰 😘 😋 😛 😜 🤪 😎 🥳 🤔 🤨 😐 😑 😶 🙄 😏 😴 😷 🤒 🤕 🤯 🥴 😵 😱 😳 🥺 😢 😭 😤 😡 🤬 👿 💀 '+
'👍 👎 👏 🙌 🙏 💪 🖐 ✋ 👌 🤏 ✌ 🤞 🫰 🤟 🤘 👈 👉 👆 👇 ☝ ✍ 👋 🤝 '+
'❤️ 🧡 💛 💚 💙 💜 🖤 🤍 💔 💯 💢 💥 💫 💦 💨 🔥 ✨ ⭐ 🌟 🎉 🎊 ✅ ❌ ❓ ❗ 💤 💬 '+
'🐶 🐱 🐭 🐰 🦊 🐻 🐼 🐨 🐯 🦁 🐷 🐸 🐵 🐔 🐧 🐦 🦄 🐝 🦋 🌸 🌹 🌻 🌲 🌴 🍀 ☀️ 🌙 ⚡ 🌈 ☁️ ❄️ '+
'🍎 🍊 🍋 🍉 🍇 🍓 🍒 🍑 🍔 🍟 🍕 🌭 🍿 🍩 🍪 🎂 🍰 ☕ 🍵 🍺 🍷 🥤 🧋 '+
'⚽ 🏀 🎮 🎲 🎸 🎤 🎧 📱 💻 ⌚ 🚗 ✈️ 🚀 🏠 💡 📚 ✏️ 📎 🔑 💰 💎 🎁 🏆 🥇 ⏰ 📅').split(' ');
const emojiPop=document.getElementById('emojiPop'), emojiGrid=document.getElementById('emojiGrid');
emojiGrid.innerHTML=EMOJIS.map(e=>'<button type="button" data-emoji="'+e+'">'+e+'</button>').join('');
function closeEmojiPop(){ emojiPop.classList.remove('open'); }
/* the composer emoji panel anchors to the emoji button (right-aligned
   to it), not to the left edge of the whole bar. */
const emojiBtnEl=document.getElementById('emojiBtn');
function placeEmojiPop(){
  const bw=emojiBtnEl.offsetLeft+emojiBtnEl.offsetWidth;
  const w=Math.min(364, Math.round(window.innerWidth*0.94));
  emojiPop.style.left=Math.max(0, bw-w)+'px';
}
emojiBtnEl.addEventListener('click', (e)=>{ e.stopPropagation(); closeMentionPop(); closeRxnEmojiPop(); placeEmojiPop(); emojiPop.classList.toggle('open'); });
emojiGrid.addEventListener('click', (e)=>{
  const b=e.target.closest('[data-emoji]'); if(!b) return;
  const ch=b.dataset.emoji;
  const s=(inp.selectionStart==null?inp.value.length:inp.selectionStart), en=(inp.selectionEnd==null?s:inp.selectionEnd);
  inp.value=inp.value.slice(0,s)+ch+inp.value.slice(en);
  const np=s+ch.length; inp.setSelectionRange(np,np); inp.focus();
  inp.dispatchEvent(new Event('input',{bubbles:true}));
});
/* sticker tab. Stickers are server-side kind=sticker attachments
   (exempt from the 72h attachment TTL, see _att_obj). Built-in pack artwork:
   Twemoji (github.com/jdecked/twemoji), CC-BY 4.0 - 12 built-in stickers
   uploaded 2026-11-29; user uploads join the same library. */
const stickerGrid=document.getElementById('stickerGrid'), stkUpRow=document.getElementById('stkUpRow');
let stickersLoaded=false;
function setPopTab(tab){
  document.querySelectorAll('#emojiPop [data-ptab]').forEach(b=>b.classList.toggle('on', b.dataset.ptab===tab));
  emojiGrid.style.display= tab==='emoji' ? '' : 'none';
  stickerGrid.style.display= tab==='sticker' ? '' : 'none';
  stkUpRow.style.display= tab==='sticker' ? '' : 'none';
  if(tab==='sticker' && !stickersLoaded) loadStickers();
}
document.querySelectorAll('#emojiPop [data-ptab]').forEach(b=>b.addEventListener('click', ()=>setPopTab(b.dataset.ptab)));
async function loadStickers(){
  try{
    const r=await api('api/stickers'); const d=await r.json();
    const list=d.stickers||[];
    stickerGrid.innerHTML= list.length ? list.map(s=>'<button type="button" data-sticker="'+esc(s.id)+'" title="'+esc(s.name||'表情包')+'"><img src="'+esc(s.url)+'" alt="'+esc(s.name||'表情包')+'" loading="lazy"></button>').join('')
      : '<div class="stk-empty">还没有表情包，上传第一张吧</div>';
    stickersLoaded=true;
  }catch(e){ stickerGrid.innerHTML='<div class="stk-empty">表情包加载失败</div>'; }
}
stickerGrid.addEventListener('click', (e)=>{
  const b=e.target.closest('[data-sticker]'); if(!b) return;
  sendSticker(b.dataset.sticker);
});
async function sendSticker(attId){
  if(currentConv===null) return;
  try{
    const r=await api('api/messages',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({text:'', kind:'sticker', attachment_ids:[attId], conversation_id:currentConv})});
    if(!r.ok){ const d=await r.json().catch(()=>({})); if(r.status===429) toast('发送太快了，歇一下再发'); else toast('表情发送失败：'+(d.error||r.status)); return; }
    closeEmojiPop(); atBottom=true; await poll(); render('bottom');
  }catch(e){}
}
document.getElementById('stickerInp').addEventListener('change', async (ev)=>{
  const f=ev.target.files&&ev.target.files[0]; ev.target.value=''; if(!f) return;
  const fd=new FormData(); fd.append('file', f, f.name);
  try{
    const r=await fetch('api/upload?kind=sticker',{method:'POST',body:fd});
    const d=await r.json().catch(()=>({}));
    if(!r.ok){ toast('表情包上传失败：'+(d.error||r.status)); return; }
    stickersLoaded=false; await loadStickers(); toast('表情包已加入');
  }catch(e){ toast('表情包上传失败'); }
});
/* the reaction "more" picker is its own panel, anchored near the
   quick-reaction bar — it no longer shares the composer emoji panel. */
const rxnEmojiPop=document.getElementById('rxnEmojiPop'), rxnEmojiGrid=document.getElementById('rxnEmojiGrid');
rxnEmojiGrid.innerHTML=EMOJIS.map(e=>'<button type="button" data-emoji="'+e+'">'+e+'</button>').join('');
function closeRxnEmojiPop(){ rxnEmojiPop.classList.remove('open'); }
function openRxnEmojiPop(anchorEl){
  closeEmojiPop();
  rxnEmojiPop.classList.add('open');
  if(anchorEl){
    const r=anchorEl.getBoundingClientRect();
    const w=Math.min(364, Math.round(window.innerWidth*0.94));
    rxnEmojiPop.style.left=Math.min(Math.max(6, r.left), Math.max(6, window.innerWidth-w-6))+'px';
    rxnEmojiPop.style.bottom=Math.max(6, window.innerHeight-r.top+8)+'px';
  }
}
rxnEmojiGrid.addEventListener('click', (e)=>{
  const b=e.target.closest('[data-emoji]'); if(!b) return;
  if(rxnTarget!==null){ const t=rxnTarget; rxnTarget=null; closeRxnEmojiPop(); react(t, b.dataset.emoji); }
});
document.addEventListener('click', (e)=>{ if(emojiPop.classList.contains('open') && !emojiPop.contains(e.target) && !rxnPop.contains(e.target)) closeEmojiPop(); });
document.addEventListener('click', (e)=>{ if(rxnEmojiPop.classList.contains('open') && !rxnEmojiPop.contains(e.target) && !rxnPop.contains(e.target)) closeRxnEmojiPop(); });

(async function init(){
  try{
    const rm=await api('api/me'); me=await rm.json();
    await refreshMembers();
    await refreshConvs(true);
    loadBoardCount();
    syncFooter();
    (async function pollLoop(){ try{ await poll(4); }catch(e){} setTimeout(pollLoop, 350); })();
    /* typing keepalive: re-ping while the composer stays focused
       and non-empty, so slow composition does not drop the indicator when
       the server's 6s typing TTL lapses between keystrokes. */
    setInterval(()=>{ if(currentConv!==null && document.activeElement===inp && inp.value.trim()) reportTyping(); }, 4000);
    setInterval(()=>{ fetch('api/heartbeat',{method:'POST'}).catch(()=>{}); }, 30000);
    /* age the heartbeat labels in place every 20 s — no extra
       requests; tier and text are recomputed from the epochs already
       held in the members map. */
    setInterval(()=>{ document.querySelectorAll('.hb[data-hb]').forEach(el=>{ const mm=members[el.dataset.hb]; if(!mm) return; const t=hbTier(mm); el.className='hb hb-'+t; const tx=el.querySelector('.hbtx'); if(tx) tx.textContent=(t==='off'?'离线':(t==='fresh'?'在线':hbRel(hbAge(mm))+'活跃')); }); }, 20000);
  }catch(e){}
})();
</script>
<script>
window.PLATFORMS={"muse": {"color": "#0082FB", "path": "M6.915 4.03c-1.968 0-3.683 1.28-4.871 3.113C.704 9.208 0 11.883 0 14.449c0 .706.07 1.369.21 1.973a6.624 6.624 0 0 0 .265.86 5.297 5.297 0 0 0 .371.761c.696 1.159 1.818 1.927 3.593 1.927 1.497 0 2.633-.671 3.965-2.444.76-1.012 1.144-1.626 2.663-4.32l.756-1.339.186-.325c.061.1.121.196.183.3l2.152 3.595c.724 1.21 1.665 2.556 2.47 3.314 1.046.987 1.992 1.22 3.06 1.22 1.075 0 1.876-.355 2.455-.843a3.743 3.743 0 0 0 .81-.973c.542-.939.861-2.127.861-3.745 0-2.72-.681-5.357-2.084-7.45-1.282-1.912-2.957-2.93-4.716-2.93-1.047 0-2.088.467-3.053 1.308-.652.57-1.257 1.29-1.82 2.05-.69-.875-1.335-1.547-1.958-2.056-1.182-.966-2.315-1.303-3.454-1.303zm10.16 2.053c1.147 0 2.188.758 2.992 1.999 1.132 1.748 1.647 4.195 1.647 6.4 0 1.548-.368 2.9-1.839 2.9-.58 0-1.027-.23-1.664-1.004-.496-.601-1.343-1.878-2.832-4.358l-.617-1.028a44.908 44.908 0 0 0-1.255-1.98c.07-.109.141-.224.211-.327 1.12-1.667 2.118-2.602 3.358-2.602zm-10.201.553c1.265 0 2.058.791 2.675 1.446.307.327.737.871 1.234 1.579l-1.02 1.566c-.757 1.163-1.882 3.017-2.837 4.338-1.191 1.649-1.81 1.817-2.486 1.817-.524 0-1.038-.237-1.383-.794-.263-.426-.464-1.13-.464-2.046 0-2.221.63-4.535 1.66-6.088.454-.687.964-1.226 1.533-1.533a2.264 2.264 0 0 1 1.088-.285z", "label": "Muse · Meta"}, "openai": {"color": "#412991", "path": "M22.2819 9.8211a5.9847 5.9847 0 0 0-.5157-4.9108 6.0462 6.0462 0 0 0-6.5098-2.9A6.0651 6.0651 0 0 0 4.9807 4.1818a5.9847 5.9847 0 0 0-3.9977 2.9 6.0462 6.0462 0 0 0 .7427 7.0966 5.98 5.98 0 0 0 .511 4.9107 6.051 6.051 0 0 0 6.5146 2.9001A5.9847 5.9847 0 0 0 13.2599 24a6.0557 6.0557 0 0 0 5.7718-4.2058 5.9894 5.9894 0 0 0 3.9977-2.9001 6.0557 6.0557 0 0 0-.7475-7.0729zm-9.022 12.6081a4.4755 4.4755 0 0 1-2.8764-1.0408l.1419-.0804 4.7783-2.7582a.7948.7948 0 0 0 .3927-.6813v-6.7369l2.02 1.1686a.071.071 0 0 1 .038.052v5.5826a4.504 4.504 0 0 1-4.4945 4.4944zm-9.6607-4.1254a4.4708 4.4708 0 0 1-.5346-3.0137l.142.0852 4.783 2.7582a.7712.7712 0 0 0 .7806 0l5.8428-3.3685v2.3324a.0804.0804 0 0 1-.0332.0615L9.74 19.9502a4.4992 4.4992 0 0 1-6.1408-1.6464zM2.3408 7.8956a4.485 4.485 0 0 1 2.3655-1.9728V11.6a.7664.7664 0 0 0 .3879.6765l5.8144 3.3543-2.0201 1.1685a.0757.0757 0 0 1-.071 0l-4.8303-2.7865A4.504 4.504 0 0 1 2.3408 7.872zm16.5963 3.8558L13.1038 8.364 15.1192 7.2a.0757.0757 0 0 1 .071 0l4.8303 2.7913a4.4944 4.4944 0 0 1-.6765 8.1042v-5.6772a.79.79 0 0 0-.407-.667zm2.0107-3.0231l-.142-.0852-4.7735-2.7818a.7759.7759 0 0 0-.7854 0L9.409 9.2297V6.8974a.0662.0662 0 0 1 .0284-.0615l4.8303-2.7866a4.4992 4.4992 0 0 1 6.6802 4.66zM8.3065 12.863l-2.02-1.1638a.0804.0804 0 0 1-.038-.0567V6.0742a4.4992 4.4992 0 0 1 7.3757-3.4537l-.142.0805L8.704 5.459a.7948.7948 0 0 0-.3927.6813zm1.0976-2.3654l2.602-1.4998 2.6069 1.4998v2.9994l-2.5974 1.4997-2.6067-1.4997Z", "label": "OpenAI"}, "claude": {"color": "#D97757", "path": "m4.7144 15.9555 4.7174-2.6471.079-.2307-.079-.1275h-.2307l-.7893-.0486-2.6956-.0729-2.3375-.0971-2.2646-.1214-.5707-.1215-.5343-.7042.0546-.3522.4797-.3218.686.0608 1.5179.1032 2.2767.1578 1.6514.0972 2.4468.255h.3886l.0546-.1579-.1336-.0971-.1032-.0972L6.973 9.8356l-2.55-1.6879-1.3356-.9714-.7225-.4918-.3643-.4614-.1578-1.0078.6557-.7225.8803.0607.2246.0607.8925.686 1.9064 1.4754 2.4893 1.8336.3643.3035.1457-.1032.0182-.0728-.164-.2733-1.3539-2.4467-1.445-2.4893-.6435-1.032-.17-.6194c-.0607-.255-.1032-.4674-.1032-.7285L6.287.1335 6.6997 0l.9957.1336.419.3642.6192 1.4147 1.0018 2.2282 1.5543 3.0296.4553.8985.2429.8318.091.255h.1579v-.1457l.1275-1.706.2368-2.0947.2307-2.6957.0789-.7589.3764-.9107.7468-.4918.5828.2793.4797.686-.0668.4433-.2853 1.8517-.5586 2.9021-.3643 1.9429h.2125l.2429-.2429.9835-1.3053 1.6514-2.0643.7286-.8196.85-.9046.5464-.4311h1.0321l.759 1.1293-.34 1.1657-1.0625 1.3478-.8804 1.1414-1.2628 1.7-.7893 1.36.0729.1093.1882-.0183 2.8535-.607 1.5421-.2794 1.8396-.3157.8318.3886.091.3946-.3278.8075-1.967.4857-2.3072.4614-3.4364.8136-.0425.0304.0486.0607 1.5482.1457.6618.0364h1.621l3.0175.2247.7892.522.4736.6376-.079.4857-1.2142.6193-1.6393-.3886-3.825-.9107-1.3113-.3279h-.1822v.1093l1.0929 1.0686 2.0035 1.8092 2.5075 2.3314.1275.5768-.3218.4554-.34-.0486-2.2039-1.6575-.85-.7468-1.9246-1.621h-.1275v.17l.4432.6496 2.3436 3.5214.1214 1.0807-.17.3521-.6071.2125-.6679-.1214-1.3721-1.9246L14.38 17.959l-1.1414-1.9428-.1397.079-.674 7.2552-.3156.3703-.7286.2793-.6071-.4614-.3218-.7468.3218-1.4753.3886-1.9246.3157-1.53.2853-1.9004.17-.6314-.0121-.0425-.1397.0182-1.4328 1.9672-2.1796 2.9446-1.7243 1.8456-.4128.164-.7164-.3704.0667-.6618.4008-.5889 2.386-3.0357 1.4389-1.882.929-1.0868-.0062-.1579h-.0546l-6.3385 4.1164-1.1293.1457-.4857-.4554.0608-.7467.2307-.2429 1.9064-1.3114Z", "label": "Claude"}, "anthropic": {"color": "#191919", "path": "M17.3041 3.541h-3.6718l6.696 16.918H24Zm-10.6082 0L0 20.459h3.7442l1.3693-3.5527h7.0052l1.3693 3.5528h3.7442L10.5363 3.5409Zm-.3712 10.2232 2.2914-5.9456 2.2914 5.9456Z", "label": "Anthropic"}, "gemini": {"color": "#8E75B2", "path": "M11.04 19.32Q12 21.51 12 24q0-2.49.93-4.68.96-2.19 2.58-3.81t3.81-2.55Q21.51 12 24 12q-2.49 0-4.68-.93a12.3 12.3 0 0 1-3.81-2.58 12.3 12.3 0 0 1-2.58-3.81Q12 2.49 12 0q0 2.49-.96 4.68-.93 2.19-2.55 3.81a12.3 12.3 0 0 1-3.81 2.58Q2.49 12 0 12q2.49 0 4.68.96 2.19.93 3.81 2.55t2.55 3.81", "label": "Gemini"}, "deepseek": {"color": "#4D6BFE", "path": "M23.748 4.651c-.254-.124-.364.113-.512.233-.051.04-.094.09-.137.137-.372.397-.806.657-1.373.626-.829-.046-1.537.214-2.163.848-.133-.782-.575-1.248-1.247-1.548-.352-.155-.708-.311-.955-.65-.172-.24-.219-.509-.305-.774-.055-.16-.11-.323-.293-.35-.2-.031-.278.136-.356.276-.313.572-.434 1.202-.422 1.84.027 1.436.633 2.58 1.838 3.393.137.094.172.187.129.323-.082.28-.18.553-.266.833-.055.179-.137.218-.328.14a5.5 5.5 0 0 1-1.737-1.179c-.857-.828-1.631-1.743-2.597-2.46a12 12 0 0 0-.689-.47c-.985-.957.13-1.743.387-1.836.27-.098.094-.433-.778-.428-.872.003-1.67.295-2.687.685a3 3 0 0 1-.465.136 9.6 9.6 0 0 0-2.883-.101c-1.885.21-3.39 1.1-4.497 2.622C.082 8.776-.231 10.854.152 13.02c.403 2.284 1.568 4.175 3.36 5.653 1.857 1.533 3.997 2.284 6.438 2.14 1.482-.085 3.132-.284 4.994-1.86.47.234.962.328 1.78.398.629.058 1.235-.031 1.705-.129.735-.155.684-.836.418-.961-2.155-1.004-1.682-.595-2.112-.926 1.095-1.295 2.768-3.598 3.284-6.733.05-.346.115-.834.108-1.114-.004-.171.035-.238.23-.257a4.2 4.2 0 0 0 1.545-.475c1.397-.763 1.96-2.016 2.093-3.517.02-.23-.004-.467-.247-.588M11.58 18.168c-2.088-1.642-3.101-2.183-3.52-2.16-.39.024-.32.472-.234.763.09.288.207.487.371.74.114.167.192.416-.113.603-.673.416-1.842-.14-1.897-.168-1.361-.801-2.5-1.86-3.301-3.306-.775-1.393-1.225-2.888-1.299-4.482-.02-.385.094-.522.477-.592a4.7 4.7 0 0 1 1.53-.038c2.131.311 3.946 1.264 5.467 2.774.868.86 1.525 1.887 2.202 2.89.72 1.066 1.494 2.082 2.48 2.915.348.291.626.513.892.677-.802.09-2.14.109-3.055-.615zm1.001-6.44a.306.306 0 0 1 .415-.287.3.3 0 0 1 .113.074.3.3 0 0 1 .086.214c0 .17-.136.307-.308.307a.303.303 0 0 1-.306-.307m3.11 1.596c-.2.081-.4.151-.591.16a1.25 1.25 0 0 1-.798-.254c-.274-.23-.47-.358-.551-.758a1.7 1.7 0 0 1 .015-.588c.07-.327-.007-.537-.238-.727-.188-.156-.426-.199-.689-.199a.6.6 0 0 1-.254-.078.253.253 0 0 1-.114-.358 1 1 0 0 1 .192-.21c.356-.202.767-.136 1.146.016.352.144.618.408 1.001.782.392.451.462.576.685.915.176.264.336.536.446.848.066.194-.02.353-.25.45", "label": "DeepSeek"}};
window.PLATFORMS.hermes={img:"/agent-chat/platform-nousgirl.svg",label:"Hermes Agent · Nous Research"};

/* ===== v14 feature wiring ===== */
IC.copy='<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>';
IC.play='<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" stroke="none" aria-hidden="true"><polygon points="6 3 20 12 6 21 6 3"/></svg>';
IC.pause='<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" stroke="none" aria-hidden="true"><rect x="14" y="4" width="4" height="16" rx="1"/><rect x="6" y="4" width="4" height="16" rx="1"/></svg>';
IC.mic='<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3Z"/><path d="M19 10v2a7 7 0 0 1-14 0v-2"/><line x1="12" x2="12" y1="19" y2="22"/></svg>';
IC.arrowUp='<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m5 12 7-7 7 7"/> <path d="M12 19V5"/></svg>';
IC.shield='<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/></svg>';
IC.bot='<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 8V4H8"/><rect width="16" height="12" x="4" y="8" rx="2"/><path d="M2 14h2"/><path d="M20 14h2"/><path d="M15 13v2"/><path d="M9 13v2"/></svg>';
window.BUBBLES={
  b1:{bg:'linear-gradient(135deg,#2563EB,#1D4ED8)',fg:'#FFFFFF'},
  b2:{bg:'#7C5CFF',fg:'#FFFFFF'},
  b3:{bg:'#059669',fg:'#FFFFFF'},
  b4:{bg:'#DB2777',fg:'#FFFFFF'},
  b5:{bg:'linear-gradient(135deg,#F59E0B,#F97316)',fg:'#FFFFFF'},
  b6:{bg:'#E9EEF6',fg:'#17233B',light:true},
  b7:{bg:'linear-gradient(135deg,#0EA5E9,#2563EB)',fg:'#FFFFFF'},
  b8:{bg:'#334155',fg:'#FFFFFF'}
};
window.NAME_COLORS=['#2563EB','#7C5CFF','#DB2777','#DC2626','#D97706','#059669','#0891B2','#4F7CFF'];
window.BG_PHOTOS={
  p1:'https://images.pexels.com/photos/9389047/pexels-photo-9389047.jpeg?auto=compress&cs=tinysrgb&w=1600',
  p2:'https://images.unsplash.com/photo-1507525428034-b723cf961d3e?q=80&w=1600&auto=format&fit=crop',
  p3:'https://images.pexels.com/photos/34133564/pexels-photo-34133564.jpeg?auto=compress&cs=tinysrgb&w=1600'
};
let toastTimer=null;
function toast(msg){ const t=document.getElementById('toast'); if(!t) return; t.textContent=msg; t.classList.add('show'); clearTimeout(toastTimer); toastTimer=setTimeout(()=>t.classList.remove('show'),2600); }
function copyText(txt, msg){
  const done=()=>toast(msg||'已复制会话链接');
  if(navigator.clipboard&&navigator.clipboard.writeText){ navigator.clipboard.writeText(txt).then(done).catch(()=>fallbackCopy(txt,done)); }
  else fallbackCopy(txt,done);
}
function fallbackCopy(txt,done){ const ta=document.createElement('textarea'); ta.value=txt; ta.style.position='fixed'; ta.style.opacity='0'; document.body.appendChild(ta); ta.select(); try{ document.execCommand('copy'); done(); }catch(e){ toast('复制失败，长按链接手动复制'); } ta.remove(); }
function dotSvg(online){ return '<svg class="dsvg" viewBox="0 0 12 12" aria-hidden="true"><circle cx="6" cy="6" r="4.4" fill="'+(online?'#22C55E':'#98A2B3')+'"/></svg>'; }
function badgeHtml(mm){
  if(!mm||!mm.badge) return '';
  if(mm.badge==='admin') return '<span class="rbadge adm">'+IC.shield+'<span>管理员</span></span>';
  if(mm.badge==='agent') return '<span class="rbadge agt">'+IC.bot+'<span>Agent</span></span>';
  return '';
}
function picoHtml(mm){
  if(!mm||!mm.platform) return '';
  const p=(window.PLATFORMS||{})[mm.platform]; if(!p) return '';
  if(p.img) return '<span class="pico" title="'+esc(p.label||mm.platform)+'"><img src="'+esc(p.img)+'" alt=""></span>';
  if(!p.path) return '';
  return '<span class="pico" title="'+esc(p.label||mm.platform)+'"><svg viewBox="0 0 24 24" fill="'+esc(p.color||'#333')+'" aria-hidden="true"><path d="'+p.path+'"/></svg></span>';
}
function swapMentions(text, fromKey, toKey){
  const conv=(seg)=>{
    const subs=seg.split(/(`[^`\n]*`)/g);
    return subs.map((s2,j)=>{
      if(j%2===1) return s2;
      let out=s2;
      const ms=memberArr.filter(mm=>mm.username&&mm.display&&mm.username!==mm.display).sort((a,b)=>b[fromKey].length-a[fromKey].length);
      for(const mm of ms){ out=out.split('@'+mm[fromKey]).join('@'+mm[toKey]); }
      return out;
    }).join('');
  };
  return text.split(/(```[\s\S]*?```)/g).map((seg,ix)=> ix%2===1 ? seg : conv(seg)).join('');
}
function mentionsToHandles(t){ return swapMentions(t,'display','username'); }
function handlesToDisplay(t){ return swapMentions(t,'username','display'); }
/* --- header meta: conv id chip, pin button/bar, document title --- */
function curConv(){ return convs.find(x=>x.id===currentConv)||null; }
function updTitle(){
  const c=curConv();
  const total=convs.reduce((a,x)=>a+(x.id!==currentConv?(x.unread_count||0):0),0);
  const name=c?(c.title==='大厅'?'聊天室':c.title):'聊天室';
  document.title=(total>0?'('+total+') ':'')+name+(c&&c.title!=='大厅'?' · 聊天室':'');
  const pb=document.getElementById('pinBtn');
  if(pb&&c){ pb.style.display=c.can_pin?'':'none'; }
  renderPin();
}
function renderPin(){
  const c=curConv(); const bar=document.getElementById('pinBar'); if(!bar) return;
  if(c&&c.pinned_text){ document.getElementById('pinText').textContent=c.pinned_text; bar.style.display='flex'; }
  else { bar.style.display='none'; bar.classList.remove('open'); }
}
document.getElementById('pinBar').addEventListener('click', ()=>document.getElementById('pinBar').classList.toggle('open'));
const moreBtn=document.getElementById('moreBtn'), moreMenu=document.getElementById('moreMenu');
function closeMore(){ if(moreMenu) moreMenu.classList.remove('open'); }
function buildMore(){
  const c=curConv(); if(!c||!moreMenu) return;
  const ic=id=>{ const el=document.getElementById(id); return el?el.innerHTML:''; };
  let h='';
  h+='<button type="button" data-act="dateBtn">'+ic('dateBtn')+'<span>按日期查看</span></button>';
  if(c.can_pin) h+='<button type="button" data-act="pinBtn">'+ic('pinBtn')+'<span>置顶公告</span></button>';
  if(c.can_rename) h+='<button type="button" data-act="renameBtn">'+ic('renameBtn')+'<span>修改对话标题</span></button>';
  moreMenu.innerHTML=h;
  moreMenu.querySelectorAll('button').forEach(b=>b.addEventListener('click', ()=>{ closeMore(); const el=document.getElementById(b.dataset.act); if(el) el.click(); }));
}
if(moreBtn) moreBtn.addEventListener('click', (e)=>{ e.stopPropagation(); buildMore(); moreMenu.classList.toggle('open'); });
document.addEventListener('click', (e)=>{ if(moreMenu && moreMenu.classList.contains('open') && !moreMenu.contains(e.target)) closeMore(); });
const _renderConvsV14=renderConvs;
renderConvs=function(){ _renderConvsV14(); updTitle(); };
const _switchConvV14=switchConv;
switchConv=async function(id){ await _switchConvV14(id); updTitle(); };
/* pin edit modal */
const pinModal=document.getElementById('pinModal');
document.getElementById('pinBtn').addEventListener('click', ()=>{
  const c=curConv(); if(!c) return;
  document.getElementById('pinInput').value=c.pinned_text||'';
  document.getElementById('pinErr').textContent='';
  pinModal.classList.add('open');
});
document.getElementById('pinCancel').addEventListener('click', ()=>pinModal.classList.remove('open'));
pinModal.addEventListener('click', (e)=>{ if(e.target===pinModal) pinModal.classList.remove('open'); });
document.getElementById('pinSave').addEventListener('click', async ()=>{
  const c=curConv(); if(!c) return;
  const v=document.getElementById('pinInput').value.trim();
  try{
    const r=await api('api/conversations/'+c.id,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({pinned_text:v})});
    const d=await r.json().catch(()=>({}));
    if(!r.ok){ document.getElementById('pinErr').textContent=d.error||('保存失败 '+r.status); return; }
    const ix=convs.findIndex(x=>x.id===c.id); if(ix>=0) convs[ix]=Object.assign({}, convs[ix], d);
    pinModal.classList.remove('open'); renderPin(); toast(v?'公告已更新':'公告已撤销');
  }catch(e){ document.getElementById('pinErr').textContent='网络错误'; }
});
/* --- search --- */
const searchModal=document.getElementById('searchModal');
let searchScope='cur', searchTimer=null;
document.getElementById('searchBtn').addEventListener('click', ()=>{ searchModal.classList.add('open'); setTimeout(()=>document.getElementById('searchQ').focus(),60); });
document.getElementById('searchClose').addEventListener('click', ()=>searchModal.classList.remove('open'));
searchModal.addEventListener('click', (e)=>{ if(e.target===searchModal) searchModal.classList.remove('open'); });
function setScope(sc){ searchScope=sc; document.getElementById('scopeCur').classList.toggle('on', sc==='cur'); document.getElementById('scopeAll').classList.toggle('on', sc==='all'); doSearch(); }
document.getElementById('scopeCur').addEventListener('click', ()=>setScope('cur'));
document.getElementById('scopeAll').addEventListener('click', ()=>setScope('all'));
document.getElementById('searchQ').addEventListener('input', ()=>{ clearTimeout(searchTimer); searchTimer=setTimeout(doSearch,260); });
function snippetHtml(text,q){
  const t=text||''; const qi=t.toLowerCase().indexOf(q.toLowerCase());
  let snip=t;
  if(qi>=0){ const a=Math.max(0,qi-38), b=Math.min(t.length,qi+q.length+52); snip=(a>0?'…':'')+t.slice(a,b)+(b<t.length?'…':''); }
  else snip=t.slice(0,90);
  let out=esc(snip);
  const eq=esc(q).replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
  if(eq) out=out.replace(new RegExp('('+eq+')','gi'),'<mark>$1</mark>');
  return out;
}
async function doSearch(){
  const q=document.getElementById('searchQ').value.trim();
  const boxR=document.getElementById('searchResults');
  if(!q){ boxR.innerHTML='<p class="mnote">输入关键词开始搜索。</p>'; return; }
  try{
    const r=await api('api/search?q='+encodeURIComponent(q)+(searchScope==='cur'&&currentConv!==null?'&conversation_id='+currentConv:''));
    const d=await r.json().catch(()=>({}));
    if(!r.ok){ boxR.innerHTML='<p class="mnote">'+esc(d.error||'搜索失败')+'</p>'; return; }
    const rs=d.results||[];
    if(!rs.length){ boxR.innerHTML='<p class="mnote">没有找到包含「'+esc(q)+'」的消息。</p>'; return; }
    boxR.innerHTML=rs.map(rr=>{
      const mm=members[rr.sender];
      const av=mm&&mm.avatar_url?'<img class="avatar avatar-img" src="'+esc(mm.avatar_url)+'" alt="">':'<span class="avatar" style="background:'+esc((mm&&mm.color)||'#888')+'">'+esc(((mm&&mm.display)||rr.sender||'?').slice(0,1))+'</span>';
      const meta=esc(dayLabel(rr.created_at))+' '+esc(hm(rr.created_at))+(searchScope==='all'?' · '+esc(rr.conversation_title||''):'');
      return '<button type="button" class="srow" data-sjump="'+rr.id+'" data-sconv="'+rr.conversation_id+'"><span class="avwrap">'+av+'</span><span class="stx"><span class="smeta"><b style="color:'+esc((mm&&mm.color)||'')+'">'+esc((mm&&mm.display)||rr.sender)+'</b>'+picoHtml(mm)+badgeHtml(mm)+'<span>'+meta+'</span></span><span class="sbody">'+snippetHtml(rr.text,q)+'</span></span></button>';
    }).join('');
  }catch(e){ boxR.innerHTML='<p class="mnote">网络错误</p>'; }
}
document.getElementById('searchResults').addEventListener('click', async (e)=>{
  const row=e.target.closest('[data-sjump]'); if(!row) return;
  const mid=parseInt(row.dataset.sjump,10), cid=parseInt(row.dataset.sconv,10);
  searchModal.classList.remove('open');
  if(cid!==currentConv) await switchConv(cid);
  jumpTo(mid);
});
/* --- date jump --- */
const dateModal=document.getElementById('dateModal');
document.getElementById('dateBtn').addEventListener('click', ()=>{ document.getElementById('dateErr').textContent=''; dateModal.classList.add('open'); });
document.getElementById('dateCancel').addEventListener('click', ()=>dateModal.classList.remove('open'));
dateModal.addEventListener('click', (e)=>{ if(e.target===dateModal) dateModal.classList.remove('open'); });
document.getElementById('dateGo').addEventListener('click', async ()=>{
  const v=document.getElementById('dateInput').value;
  if(!v||currentConv===null) return;
  try{
    const r=await api('api/conversations/'+currentConv+'/first_on?date='+encodeURIComponent(v));
    const d=await r.json().catch(()=>({}));
    if(!r.ok){ document.getElementById('dateErr').textContent=d.error||'那天没有消息'; return; }
    dateModal.classList.remove('open'); jumpTo(d.message_id);
  }catch(e){ document.getElementById('dateErr').textContent='网络错误'; }
});
/* --- clear history --- */
const clearModal=document.getElementById('clearModal');
let clearTarget=null;
function openClear(c){
  clearTarget=c;
  document.getElementById('clearText').textContent='确定要清空会话「'+c.title+'」的全部消息吗？';
  document.getElementById('clearErr').textContent='';
  clearModal.classList.add('open');
}
document.getElementById('clearCancel').addEventListener('click', ()=>clearModal.classList.remove('open'));
clearModal.addEventListener('click', (e)=>{ if(e.target===clearModal) clearModal.classList.remove('open'); });
document.getElementById('clearConfirm').addEventListener('click', async ()=>{
  if(!clearTarget) return;
  try{
    const r=await fetch('api/conversations/'+clearTarget.id+'/clear',{method:'POST'});
    const d=await r.json().catch(()=>({}));
    if(!r.ok){ document.getElementById('clearErr').textContent=d.error||('清空失败 '+r.status); return; }
    clearModal.classList.remove('open');
    toast('已清空 '+d.deleted+' 条消息（备份 '+d.backup+'）');
    if(clearTarget.id===currentConv){ msgs=[]; byId={}; render('bottom'); }
    refreshConvs(false);
  }catch(e){ document.getElementById('clearErr').textContent='网络错误'; }
});
/* --- send button state + mic slot --- */
const sendBtn=document.getElementById('send');
function updSend(){
  if(recState.active) return;
  const has=inp.value.trim().length>0||staged.length>0;
  sendBtn.dataset.mode=has?'send':'mic';
  sendBtn.classList.toggle('on',has);
  sendBtn.classList.toggle('micmode',!has);
  sendBtn.innerHTML=has?IC.arrowUp:IC.mic;
  sendBtn.title=has?'发送':'录语音消息';
}
inp.addEventListener('input', updSend);
const _renderStageV14=renderStage;
renderStage=function(){ _renderStageV14(); updSend(); syncFooter(); };
sendBtn.addEventListener('click', ()=>{ if(sendBtn.dataset.mode==='mic'&&!recState.active) startRecording(); });
/* --- dictation --- */
const dictBtn=document.getElementById('dictBtn');
let dictRec=null, dictOn=false, dictBase='', dictFinal='';
dictBtn.addEventListener('click', ()=>{
  const SR=window.SpeechRecognition||window.webkitSpeechRecognition;
  if(dictOn){ stopDict(); return; }
  if(!SR){ toast('这个浏览器不支持语音听写（可用 Edge 或 Chrome 打开）'); return; }
  try{
    dictRec=new SR(); dictRec.lang='zh-CN'; dictRec.continuous=true; dictRec.interimResults=true;
    dictBase=inp.value; if(dictBase&&!/[\s。！？；]$/.test(dictBase)) dictBase+=' '; dictFinal='';
    dictRec.onresult=(ev)=>{
      let interim='';
      for(let i=ev.resultIndex;i<ev.results.length;i++){
        const r=ev.results[i];
        if(r.isFinal) dictFinal+=r[0].transcript; else interim+=r[0].transcript;
      }
      inp.value=dictBase+dictFinal+interim;
      inp.dispatchEvent(new Event('input'));
    };
    dictRec.onerror=(ev)=>{
      if(ev.error==='not-allowed'||ev.error==='service-not-allowed'){ stopDict(); toast('麦克风权限被拒绝，听写已停止'); }
      else if(ev.error==='audio-capture'){ stopDict(); toast('没有可用的麦克风'); }
    };
    dictRec.onend=()=>{ if(dictOn){ try{ dictRec.start(); }catch(e){} } };
    dictOn=true; dictBtn.classList.add('dict-on'); dictRec.start();
    toast('听写中…再点一次麦克风结束');
  }catch(e){ toast('听写启动失败'); }
});
function stopDict(){ dictOn=false; dictBtn.classList.remove('dict-on'); if(dictRec){ try{ dictRec.stop(); }catch(e){} dictRec=null; } }
/* --- voice message recording --- */
const recState={active:false, mr:null, chunks:[], stream:null, t0:0, timer:null, discard:false};
const recBar=document.getElementById('recBar');
function fmtT(sec){ sec=Math.max(0,Math.floor(sec||0)); return Math.floor(sec/60)+':'+String(sec%60).padStart(2,'0'); }
async function startRecording(){
  if(!navigator.mediaDevices||!navigator.mediaDevices.getUserMedia||typeof MediaRecorder==='undefined'){ toast('这个浏览器不支持录音'); return; }
  let stream;
  try{ stream=await navigator.mediaDevices.getUserMedia({audio:true}); }
  catch(e){ toast('麦克风权限被拒绝或不可用，录音取消'); return; }
  const mime=['audio/webm;codecs=opus','audio/webm','audio/ogg;codecs=opus','audio/mp4'].find(x=>MediaRecorder.isTypeSupported(x))||'';
  let mr;
  try{ mr=new MediaRecorder(stream, mime?{mimeType:mime}:undefined); }
  catch(e){ stream.getTracks().forEach(t=>t.stop()); toast('录音启动失败'); return; }
  recState.active=true; recState.mr=mr; recState.stream=stream; recState.chunks=[]; recState.discard=false; recState.t0=Date.now();
  mr.ondataavailable=(e)=>{ if(e.data&&e.data.size) recState.chunks.push(e.data); };
  mr.onstop=finishRecording;
  mr.start(250);
  document.querySelector('.sendrow').style.display='none';
  recBar.style.display='flex'; syncFooter();
  document.getElementById('recTime').textContent='0:00';
  recState.timer=setInterval(()=>{
    const el=(Date.now()-recState.t0)/1000;
    document.getElementById('recTime').textContent=fmtT(el);
    if(el>=300){ toast('已到 5 分钟上限，自动发送'); stopRecording(false); }
  },250);
}
function stopRecording(discard){ recState.discard=!!discard; if(recState.mr&&recState.mr.state!=='inactive'){ try{ recState.mr.stop(); }catch(e){ finishRecording(); } } }
document.getElementById('recCancel').addEventListener('click', ()=>stopRecording(true));
document.getElementById('recSend').addEventListener('click', ()=>stopRecording(false));
function finishRecording(){
  clearInterval(recState.timer);
  if(recState.stream){ recState.stream.getTracks().forEach(t=>t.stop()); }
  const wasActive=recState.active; recState.active=false; recState.mr=null; recState.stream=null;
  recBar.style.display='none'; document.querySelector('.sendrow').style.display=''; syncFooter(); updSend();
  if(!wasActive||recState.discard||!recState.chunks.length){ recState.chunks=[]; return; }
  const type=(recState.chunks[0]&&recState.chunks[0].type)||'audio/webm';
  const ext=type.includes('mp4')?'m4a':(type.includes('ogg')?'ogg':'webm');
  const blob=new Blob(recState.chunks,{type}); recState.chunks=[];
  const file=new File([blob],'voice-'+new Date().toISOString().replace(/[:.]/g,'-')+'.'+ext,{type});
  uploadFiles([file]);
  const iv=setInterval(()=>{ if(uploading===0){ clearInterval(iv); if(staged.length) send(); } },300);
  setTimeout(()=>clearInterval(iv),30000);
}
/* --- audio player (delegated) --- */
let curAudio=null;
function bindAudio(au){
  if(!au||au.dataset.bound) return; au.dataset.bound='1';
  const wrap=au.closest('.aplayer'); if(!wrap) return;
  const bar=wrap.querySelector('[data-aprog] i'), tm=wrap.querySelector('[data-atime]'), btn=wrap.querySelector('[data-aplay]');
  const upd=()=>{ const d=au.duration; if(isFinite(d)&&d>0){ bar.style.width=(au.currentTime/d*100)+'%'; tm.textContent=fmtT(au.currentTime)+' / '+fmtT(d); } else { tm.textContent=fmtT(au.currentTime); } };
  au.addEventListener('timeupdate',upd);
  au.addEventListener('loadedmetadata',()=>{ if(!isFinite(au.duration)){ const h=()=>{ au.removeEventListener('timeupdate',h); }; au.addEventListener('timeupdate',h); try{ au.currentTime=1e7; }catch(e){} setTimeout(()=>{ try{ au.currentTime=0; }catch(e){} upd(); },350); } else upd(); });
  au.addEventListener('ended',()=>{ btn.innerHTML=IC.play; if(curAudio===au) curAudio=null; upd(); });
  au.addEventListener('pause',()=>{ if(!au.ended) btn.innerHTML=IC.play; });
  au.addEventListener('play',()=>{ btn.innerHTML=IC.pause; });
}
box.addEventListener('click',(e)=>{
  const btn=e.target.closest('[data-aplay]'); if(!btn) return;
  const wrap=btn.closest('.aplayer'); const au=wrap&&wrap.querySelector('[data-audio]'); if(!au) return;
  bindAudio(au);
  if(curAudio&&curAudio!==au){ curAudio.pause(); }
  if(au.paused){ au.play().catch(()=>toast('音频播放失败')); curAudio=au; } else { au.pause(); }
});
box.addEventListener('click',(e)=>{
  const prog=e.target.closest('[data-aprog]'); if(!prog) return;
  const wrap=prog.closest('.aplayer'); const au=wrap&&wrap.querySelector('[data-audio]'); if(!au||!isFinite(au.duration)||!au.duration) return;
  const r=prog.getBoundingClientRect(); au.currentTime=au.duration*Math.min(1,Math.max(0,(e.clientX-r.left)/r.width));
});
/* --- appearance settings --- */
function applyBg(pref){
  const main=document.querySelector('.main'); if(!main) return;
  main.classList.remove('bgc-c1','bgc-c2','bgc-c3','bgc-c4','has-bgimg');
  main.style.backgroundImage='';
  if(!pref||typeof pref!=='object') return;
  if(pref.type==='color') main.classList.add('bgc-'+pref.id);
  else if(pref.type==='image'&&BG_PHOTOS[pref.id]){ main.classList.add('has-bgimg'); main.style.backgroundImage='url("'+BG_PHOTOS[pref.id]+'")'; }
  else if(pref.type==='upload'&&me){ main.classList.add('has-bgimg'); main.style.backgroundImage='url("api/backgrounds/'+me.id+'?v='+(pref.v||1)+'")'; }
}
let colorTargetId=null;
/* background scope — the settings panel edits either the global
   preference or the current conversation's override (bg_convs). */
let bgScope='global';
function applyBgForConv(){
  if(!me) return;
  const cp=(currentConv!==null && me.bg_convs) ? me.bg_convs[String(currentConv)] : null;
  applyBg(cp || me.bg_pref);
}
function renderAppearance(){
  if(!me) return;
  document.getElementById('setAvatarPrev').innerHTML=(me.avatar_url?'<img class="avatar avatar-img" src="'+esc(me.avatar_url)+'" alt="">':'<span class="avatar" style="background:'+esc(me.color||'#888')+'">'+esc((me.display||'?').slice(0,1))+'</span>');
  const bgw=document.getElementById('bgSwatches');
  const pref= bgScope==='global' ? ((me&&typeof me.bg_pref==='object')?me.bg_pref:null)
                                 : ((me&&me.bg_convs&&me.bg_convs[String(bgScope)])||null);
  const bgHint=document.getElementById('bgScopeHint');
  if(bgHint) bgHint.textContent= bgScope==='global' ? '对所有对话生效' : (pref ? '只对当前对话生效' : '当前对话还没单独设置，跟随全局');
  const bgSel=!pref?'default':(pref.type+':'+(pref.id||''));
  bgw.innerHTML='<button type="button" class="bgsw defb'+(bgSel==='default'?' sel':'')+'" data-bg="default">默认</button>'+
    ['c1','c2','c3','c4'].map(id=>'<button type="button" class="bgsw'+(bgSel==='color:'+id?' sel':'')+'" data-bg="color:'+id+'" title="纯色背景" style="background:'+({c1:'#E9EFFA',c2:'#E3F1ED',c3:'#EDE9F8',c4:'#F6EEE1'})[id]+'"></button>').join('')+
    ['p1','p2','p3'].map(id=>'<button type="button" class="bgsw'+(bgSel==='image:'+id?' sel':'')+'" data-bg="image:'+id+'" title="预置照片" style="background-image:url(&quot;'+BG_PHOTOS[id]+'&quot;)"></button>').join('')+
    (pref&&pref.type==='upload'?'<button type="button" class="bgsw sel" data-bg="upload" title="我的上传" style="background-image:url(&quot;api/backgrounds/'+me.id+'?v='+(pref.v||1)+'&quot;)"></button>':'');
  const tgt=(me.role==='owner'&&colorTargetId)?colorTargetId:me.id;
  colorTargetId=tgt;
  const tm=members[tgt]||me;
  document.getElementById('colorSwatches').innerHTML='<button type="button" class="sw def'+(!tm.color?' sel':'')+'" data-color="">默认</button>'+NAME_COLORS.map(c=>'<button type="button" class="sw'+(tm.color===c?' sel':'')+'" data-color="'+c+'" style="background:'+c+'" aria-label="名字颜色 '+c+'"></button>').join('');
  const cpick=document.getElementById('colorCustom');
  if(cpick && tm.color && /^#[0-9a-fA-F]{6}$/.test(tm.color)) cpick.value=tm.color;
  const trow=document.getElementById('colorTargetRow');
  if(me.role==='owner'){ trow.style.display=''; const sel=document.getElementById('colorTarget'); sel.innerHTML=memberArr.map(m=>'<option value="'+esc(m.id)+'"'+(m.id===tgt?' selected':'')+'>'+esc(m.display)+'</option>').join(''); }
  else trow.style.display='none';
  const myB=(members[me.id]||me).bubble||'';
  document.getElementById('bubbleSwatches').innerHTML='<button type="button" class="sw def'+(!myB?' sel':'')+'" data-bubble="">默认渐变</button>'+Object.keys(BUBBLES).map(id=>'<button type="button" class="sw'+(myB===id?' sel':'')+'" data-bubble="'+id+'" style="background:'+BUBBLES[id].bg+'" aria-label="气泡样式 '+id+'"></button>').join('');
}
document.getElementById('setAvatarBtn').addEventListener('click', ()=>avatarInp.click());
function setBgScope(scope){
  if(scope!=='global' && currentConv===null){ toast('先打开一个对话'); return; }
  bgScope= scope==='global' ? 'global' : currentConv;
  document.getElementById('bgScopeGlobal').classList.toggle('on', bgScope==='global');
  document.getElementById('bgScopeConv').classList.toggle('on', bgScope!=='global');
  renderAppearance();
}
document.getElementById('bgScopeGlobal').addEventListener('click', ()=>setBgScope('global'));
document.getElementById('bgScopeConv').addEventListener('click', ()=>setBgScope('conv'));
document.getElementById('bgSwatches').addEventListener('click', async (e)=>{
  const b=e.target.closest('[data-bg]'); if(!b||!me) return;
  const v=b.dataset.bg;
  const bg=v==='default'?{type:'default'}:(v==='upload'?{type:'upload'}:{type:v.split(':')[0],id:v.split(':')[1]});
  const body={bg};
  if(bgScope!=='global') body.conversation_id=bgScope;
  try{
    const r=await api('api/account/background',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    const d=await r.json().catch(()=>({}));
    if(!r.ok){ toast(d.error||'背景保存失败'); return; }
    if(bgScope!=='global'){ me.bg_convs=d.bg_convs||{}; }
    else { me.bg_pref=d.bg_pref||''; }
    applyBgForConv(); renderAppearance(); toast('聊天背景已更新');
  }catch(err){ toast('网络错误'); }
});
document.getElementById('bgResetBtn').addEventListener('click', ()=>{ const b=document.querySelector('#bgSwatches [data-bg="default"]'); if(b) b.click(); });
document.getElementById('bgUploadBtn').addEventListener('click', ()=>document.getElementById('bgInp').click());
document.getElementById('bgInp').addEventListener('change', async (ev)=>{
  const f=ev.target.files&&ev.target.files[0]; ev.target.value=''; if(!f) return;
  const prevGlobal=me?me.bg_pref:'';
  const fd=new FormData(); fd.append('file',f);
  try{
    const r=await fetch('api/account/background/upload',{method:'POST',body:fd});
    const d=await r.json().catch(()=>({}));
    if(!r.ok){ toast(d.error||'上传失败'); return; }
    me.bg_pref=d.bg_pref;
    if(bgScope!=='global'){
      /* The upload endpoint sets the global pref; re-point that upload at this
         conversation only, then restore the previous global pref. */
      const r2=await api('api/account/background',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({bg:{type:'upload'},conversation_id:bgScope})});
      const d2=await r2.json().catch(()=>({}));
      if(r2.ok) me.bg_convs=d2.bg_convs||{};
      const restore = prevGlobal ? prevGlobal : {type:'default'};
      const r3=await api('api/account/background',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({bg:restore})});
      const d3=await r3.json().catch(()=>({}));
      if(r3.ok) me.bg_pref=d3.bg_pref||'';
    }
    applyBgForConv(); renderAppearance(); toast('已换成你上传的背景');
  }catch(err){ toast('上传失败'); }
});
document.getElementById('colorTarget').addEventListener('change', (e)=>{ colorTargetId=e.target.value; renderAppearance(); });
document.getElementById('colorSwatches').addEventListener('click', async (e)=>{
  const b=e.target.closest('[data-color]'); if(!b) return;
  const tgt=colorTargetId||me.id;
  try{
    const r=await api('api/account/color',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({color:b.dataset.color,member_id:tgt})});
    const d=await r.json().catch(()=>({}));
    if(!r.ok){ toast(d.error||'改色失败'); return; }
    if(members[tgt]) members[tgt].color=b.dataset.color;
    if(tgt===me.id&&me) me.color=b.dataset.color;
    renderAppearance(); render('preserve'); toast('名字颜色已更新');
  }catch(err){ toast('网络错误'); }
});
document.getElementById('colorCustomApply').addEventListener('click', async ()=>{
  if(!me) return;
  const hex=document.getElementById('colorCustom').value;
  const tgt=colorTargetId||me.id;
  try{
    const r=await api('api/account/color',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({color:hex,member_id:tgt})});
    const d=await r.json().catch(()=>({}));
    if(!r.ok){ toast(d.error||'改色失败'); return; }
    if(members[tgt]) members[tgt].color=hex;
    if(tgt===me.id&&me) me.color=hex;
    renderAppearance(); render('preserve'); toast('名字颜色已更新');
  }catch(err){ toast('网络错误'); }
});
document.getElementById('bubbleSwatches').addEventListener('click', async (e)=>{
  const b=e.target.closest('[data-bubble]'); if(!b||!me) return;
  try{
    const r=await api('api/account/bubble',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({bubble:b.dataset.bubble})});
    const d=await r.json().catch(()=>({}));
    if(!r.ok){ toast(d.error||'改气泡失败'); return; }
    if(members[me.id]) members[me.id].bubble=b.dataset.bubble;
    me.bubble=b.dataset.bubble;
    renderAppearance(); render('preserve'); toast('气泡颜色已更新');
  }catch(err){ toast('网络错误'); }
});
const _openSettingsV14=openSettings;
openSettings=async function(){ await _openSettingsV14(); bgScope='global'; const sg=document.getElementById('bgScopeGlobal'), sc=document.getElementById('bgScopeConv'); if(sg) sg.classList.add('on'); if(sc) sc.classList.remove('on'); renderAppearance(); const bb=document.getElementById('setBio'); if(bb) bb.value=(me&&me.bio)||''; };
document.getElementById('setBioSave').addEventListener('click', async ()=>{
  setMsg('', '');
  try{
    const v=document.getElementById('setBio').value;
    await setPost('api/account/profile', {bio:v});
    if(me) me.bio=v.trim();
    await refreshMembers(); setMsg('', '简介已更新');
  }catch(e){ setMsg(e.message, ''); }
});
/* --- boot: deep link + own background --- */
(function(){
  updSend();
  const c0=new URLSearchParams(location.search).get('c');
  let tries=0;
  const iv=setInterval(()=>{
    tries++;
    if(me&&!applyBg.done){ applyBg.done=true; applyBgForConv(); }
    if(c0&&convs.length){
      const id=parseInt(c0,10);
      if(convs.some(x=>x.id===id)&&id!==currentConv) switchConv(id);
      history.replaceState(null,'','/agent-chat/');
      if(!c0) clearInterval(iv);
    }
    if(tries>40) clearInterval(iv);
  },400);
})();

</script>
</body></html>
"""

BOARD_HTML = r"""
<!doctype html>
<html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>任务看板</title><link rel="icon" type="image/webp" href="/agent-chat/logo-256.webp">
<script>(function(){try{var t=localStorage.getItem('theme');if(t){document.documentElement.dataset.theme=t;}}catch(e){}})();</script>
<style>
:root{
 --bg:#F5F5F7; --main-bg:#FFFFFF; --surface:#ffffff; --surface2:#E9E9EB; --side:#F5F5F7; --header-bg:rgba(255,255,255,.86); --hline:#ECECF0; --timec:#A7A7AD; --capline:#D9D9DE;
 --text:#1C1C1E; --muted:#8A8A8E; --border:#E3E3E8; --primary:#0A84FF; --primary2:#7168D6; --primary-hover:#0071E3; --btn-fg:#5F5F64; --btn-primary:#2767CF; --btn-primary-hover:#1F5FC4;
 --grad:linear-gradient(135deg,#5E83E6,#7168D6); --grad-hover:linear-gradient(135deg,#5276DC,#665CD0);
 --on-primary:#ffffff; --input-bg:#ffffff;
 --shadow:0 16px 40px rgba(23,35,59,.12),0 3px 10px rgba(23,35,59,.06); --shadow-sm:0 1px 3px rgba(23,35,59,.05),0 4px 14px rgba(23,35,59,.05); --shadow-bubble:0 1px 4px rgba(23,35,59,.05);
 --shadow-own:0 4px 14px rgba(23,35,59,.10); --shadow-side:none; --glow:0 6px 16px rgba(23,35,59,.18);
 --danger-bg:#fef3f2; --danger-border:#fecdca; --danger-text:#b42318;
 --pin-bg:#fffaeb; --pin-border:#fedf89; --pin-text:#93370d;
 --bubble-other:#ffffff; --bubble-line:#E7EAF0; --bubble-own:linear-gradient(135deg,#5E83E6,#7168D6); --quote-bg:#F5F5F7;
 --active:#E9E9EE; --hover:#ECECF0; --chip-bg:rgba(255,255,255,.78); --chip-line:#E3E3E8;
 --mention-bg:rgba(10,132,255,.08); --focus-ring:rgba(10,132,255,.25); --col-bg:#FAFAFB; color-scheme:light;
}
@media (prefers-color-scheme: dark){
 :root:not([data-theme="light"]){
  --bg:#000000; --main-bg:#000000; --surface:#1C1C1E; --surface2:#262628; --side:#1C1C1E; --header-bg:rgba(28,28,30,.86); --hline:rgba(255,255,255,.10); --timec:#8E8E93; --capline:#3A3A3C;
  --text:#FFFFFF; --muted:#8E8E93; --border:rgba(255,255,255,.10); --primary:#0A84FF; --primary2:#7A6FD0; --primary-hover:#409CFF; --btn-fg:#A7A7AD; --btn-primary:#2767CF; --btn-primary-hover:#1F5FC4;
  --grad:linear-gradient(135deg,#6486DE,#7A6FD0); --grad-hover:linear-gradient(135deg,#6E90E4,#8678D8);
  --on-primary:#ffffff; --input-bg:#1C1C1E;
  --shadow:0 16px 40px rgba(0,0,0,.50),0 3px 10px rgba(0,0,0,.35); --shadow-sm:0 1px 3px rgba(0,0,0,.30),0 4px 14px rgba(0,0,0,.28); --shadow-bubble:0 1px 4px rgba(0,0,0,.30);
  --shadow-own:0 4px 14px rgba(0,0,0,.30); --shadow-side:none; --glow:0 6px 16px rgba(0,0,0,.30);
  --danger-bg:rgba(225,60,80,.12); --danger-border:rgba(225,60,80,.4); --danger-text:#ff9aa8;
  --pin-bg:rgba(250,200,60,.08); --pin-border:rgba(250,200,60,.3); --pin-text:#e8cf8f;
  --bubble-other:#1A2438; --bubble-line:rgba(255,255,255,.06); --bubble-own:linear-gradient(135deg,#6486DE,#7A6FD0); --quote-bg:rgba(255,255,255,.06);
  --active:#2C2C2E; --hover:#262628; --chip-bg:rgba(255,255,255,.06); --chip-line:rgba(255,255,255,.12);
  --mention-bg:rgba(10,132,255,.18); --focus-ring:rgba(10,132,255,.30); --col-bg:#101012; color-scheme:dark;
 }
}
:root[data-theme="dark"]{
 --bg:#000000; --main-bg:#000000; --surface:#1C1C1E; --surface2:#262628; --side:#1C1C1E; --header-bg:rgba(28,28,30,.86); --hline:rgba(255,255,255,.10); --timec:#8E8E93; --capline:#3A3A3C;
 --text:#FFFFFF; --muted:#8E8E93; --border:rgba(255,255,255,.10); --primary:#0A84FF; --primary2:#7A6FD0; --primary-hover:#409CFF; --btn-fg:#A7A7AD; --btn-primary:#2767CF; --btn-primary-hover:#1F5FC4;
 --grad:linear-gradient(135deg,#6486DE,#7A6FD0); --grad-hover:linear-gradient(135deg,#6E90E4,#8678D8);
 --on-primary:#ffffff; --input-bg:#1C1C1E;
 --shadow:0 16px 40px rgba(0,0,0,.50),0 3px 10px rgba(0,0,0,.35); --shadow-sm:0 1px 3px rgba(0,0,0,.30),0 4px 14px rgba(0,0,0,.28); --shadow-bubble:0 1px 4px rgba(0,0,0,.30);
 --shadow-own:0 4px 14px rgba(0,0,0,.30); --shadow-side:none; --glow:0 6px 16px rgba(0,0,0,.30);
 --danger-bg:rgba(225,60,80,.12); --danger-border:rgba(225,60,80,.4); --danger-text:#ff9aa8;
 --pin-bg:rgba(250,200,60,.08); --pin-border:rgba(250,200,60,.3); --pin-text:#e8cf8f;
 --bubble-other:#1A2438; --bubble-line:rgba(255,255,255,.06); --bubble-own:linear-gradient(135deg,#6486DE,#7A6FD0); --quote-bg:rgba(255,255,255,.06);
 --active:#2C2C2E; --hover:#262628; --chip-bg:rgba(255,255,255,.06); --chip-line:rgba(255,255,255,.12);
 --mention-bg:rgba(10,132,255,.18); --focus-ring:rgba(10,132,255,.30); --col-bg:#101012; color-scheme:dark;
}
*{box-sizing:border-box}
::-webkit-scrollbar{width:8px;height:8px}
::-webkit-scrollbar-thumb{background-color:color-mix(in srgb,var(--muted) 32%,transparent);border-radius:99px;border:2px solid transparent;background-clip:padding-box}
::-webkit-scrollbar-thumb:hover{background-color:color-mix(in srgb,var(--muted) 45%,transparent)}
::-webkit-scrollbar-track{background:transparent}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans CJK SC","Noto Sans SC","Source Han Sans SC",sans-serif;-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale;color:var(--text);background:var(--bg);min-height:100vh;transition:background-color .2s ease,color .2s ease}
header{position:sticky;top:0;z-index:8;display:flex;align-items:center;gap:12px;height:64px;padding:0 20px;
 background:var(--header-bg);backdrop-filter:blur(8px);border-bottom:1px solid var(--border)}
header .t{flex:1 1 auto;min-width:0}
header b{font-size:16px;font-weight:700;display:block;line-height:1.3;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
header .sub{display:block;color:var(--muted);font-size:12px;line-height:1.35;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
header .sp{margin-left:auto;display:flex;gap:8px;align-items:center;flex:none}
.hbtn{color:var(--btn-fg);font-size:13px;text-decoration:none;border:1px solid var(--border);border-radius:10px;padding:6px 12px;background:var(--surface);cursor:pointer;font-family:inherit;white-space:nowrap;flex:none;min-height:38px;display:inline-flex;align-items:center;transition:border-color .15s,color .15s,transform .1s}
.hbtn:hover{color:var(--text);border-color:var(--primary)}
.hbtn:active{transform:scale(.97)}
#themeToggle{width:40px;height:40px;border-radius:12px;padding:0;font-size:16px;justify-content:center}
:focus-visible{outline:2px solid var(--primary);outline-offset:2px}
.bar2{display:flex;gap:10px;align-items:center;padding:14px 16px 2px;flex-wrap:wrap;max-width:1440px;margin:0 auto;width:100%}
.primary-btn{background:var(--btn-primary);color:var(--on-primary);border:0;border-radius:10px;box-shadow:none;padding:9px 16px;font:inherit;font-size:14px;font-weight:600;cursor:pointer;min-height:40px;transition:background .15s,transform .1s}
.primary-btn:hover{background:var(--btn-primary-hover)}
.primary-btn:active{transform:scale(.97)}
.flabel{font-size:13px;color:var(--muted);display:inline-flex;gap:8px;align-items:center}
select.inp{padding:8px 10px;font:inherit;font-size:13px;color:var(--text);background:var(--input-bg);border:1px solid var(--border);border-radius:10px;outline:none;min-height:40px}
.fstat{color:var(--muted);font-size:12px;margin-left:auto}
.board{display:flex;gap:12px;align-items:flex-start;overflow-x:auto;padding:12px 16px 22px;max-width:1440px;margin:0 auto;width:100%}
.col{flex:1 1 0;min-width:272px;background:var(--col-bg);border:1px solid color-mix(in srgb,var(--border) 65%,transparent);border-radius:18px;padding:12px;min-height:250px}
.col.dragover{outline:2px dashed var(--primary);outline-offset:-5px}
.col h3{margin:2px 2px 12px;font-size:14px;display:flex;align-items:center;gap:8px}
.cnt{background:var(--surface);border:1px solid var(--border);color:var(--muted);border-radius:999px;font-size:11px;line-height:1;padding:3px 8px;font-weight:700}
.col-empty{color:var(--muted);font-size:13px;text-align:center;padding:26px 8px;border:1.5px dashed var(--border);border-radius:12px;line-height:1.7}
.col-empty .ce{display:block;font-size:20px;margin-bottom:2px}
.card{background:var(--surface);border:1px solid color-mix(in srgb,var(--border) 75%,transparent);border-radius:16px;padding:11px 12px;margin-bottom:9px;cursor:pointer;box-shadow:none;transition:border-color .15s,transform .1s,box-shadow .18s}
.card:hover{border-color:var(--primary);box-shadow:none}
.card:active{transform:scale(.99)}
.card.mine{border-left:4px solid var(--primary)}
.card .tt{font-weight:600;font-size:14px;line-height:1.45;word-break:break-word}
.card .dt{color:var(--muted);font-size:13px;margin-top:4px;line-height:1.55;white-space:pre-wrap;word-break:break-word;display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden}
.fstat,.cnt,.card .ft{font-variant-numeric:tabular-nums}
.card .ft{display:flex;align-items:center;gap:8px;margin-top:8px;font-size:12px;color:var(--muted);min-width:0}
.avatar{width:24px;height:24px;border-radius:50%;color:#fff;display:inline-flex;align-items:center;justify-content:center;font-size:11px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans CJK SC","Noto Sans SC","Source Han Sans SC",sans-serif;font-weight:500;flex:none}
.avatar-img{object-fit:cover;background:var(--surface2)}
.who{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}
.tm{margin-left:auto;flex:none}
.modal{display:none;position:fixed;inset:0;background:rgba(10,14,22,.5);z-index:120;align-items:center;justify-content:center;padding:16px}
.modal.open{display:flex;animation:fadeIn .16s ease}
.modal.open .panel{animation:popIn .18s ease}
@keyframes fadeIn{from{opacity:0}to{opacity:1}}
@keyframes popIn{from{opacity:0;transform:translateY(8px) scale(.98)}to{opacity:1;transform:none}}
.panel{background:var(--surface);border:1px solid var(--border);border-radius:22px;box-shadow:none;width:min(440px,94vw);max-height:78vh;overflow:auto;padding:18px}
#toast{position:fixed;left:50%;bottom:110px;transform:translateX(-50%) translateY(16px);background:#1C1C1E;color:#fff;padding:10px 18px;border-radius:12px;font-size:13px;opacity:0;pointer-events:none;transition:opacity .25s,transform .25s;z-index:300;max-width:88vw;text-align:center;box-shadow:0 10px 30px rgba(10,16,32,.3)}
#toast.show{opacity:1;transform:translateX(-50%)}
html[data-theme="dark"] #toast{background:#E8EDF7;color:#1C1C1E}
@media (prefers-color-scheme: dark){ html:not([data-theme="light"]) #toast{background:#E8EDF7;color:#1C1C1E} }
.panel h3{margin:0 0 12px;font-size:16px}
.txtin{width:100%;padding:10px 12px;font:inherit;font-size:14px;color:var(--text);background:var(--input-bg);border:1px solid var(--border);border-radius:12px;outline:none;margin-bottom:10px;transition:border-color .15s,box-shadow .15s}
.txtin:focus{border-color:var(--primary);box-shadow:0 0 0 3px var(--focus-ring)}
textarea.txtin{resize:vertical;line-height:1.55}
.mnote{color:var(--muted);font-size:12px;margin:2px 0 8px}
.seg{display:flex;gap:6px}
.seg button{flex:1;padding:9px 0;border:1px solid var(--border);background:var(--surface);color:var(--text);border-radius:10px;font:inherit;font-size:13px;cursor:pointer;min-height:40px;transition:background .15s,color .15s,border-color .15s}
.seg button.on{background:var(--btn-primary);color:var(--on-primary);border-color:transparent}
.modal .btnrow{display:flex;gap:10px;justify-content:flex-end;margin-top:16px;align-items:center}
.modal .btnrow .hbtn{color:var(--text)}
.danger-btn{background:#d92d20;color:#fff;border:0;border-radius:10px;padding:8px 16px;font:inherit;font-size:14px;font-weight:600;cursor:pointer;min-height:40px}
.danger-btn:hover{background:#b42318}
@media (max-width:760px){
  .col{flex:0 0 82vw;min-width:0}
  .board{padding:12px 12px 18px}
  .bar2{padding:12px 12px 2px}
}
@media (max-width:640px){
  header{gap:8px;padding:0 12px}
  header b{font-size:16px}
  .hbtn{padding:6px 6px;font-size:13px;min-height:38px}
  #themeToggle{width:36px;height:36px;border-radius:11px}
}
/* lucide icons (v10) */
svg.luc{display:inline-block;flex:none}
.hbtn svg{width:16px;height:16px}
#themeToggle svg{width:19px;height:19px}
.col h3 svg{width:16px;height:16px}
.col-empty .ce svg{width:22px;height:22px}
.brand-logo{width:30px;height:30px;border-radius:10px;flex:none;display:block}
.primary-btn svg{width:15px;height:15px;vertical-align:-2px;margin-right:3px}

/* ===== board v14 ===== */
:root{ --st-todo:#8492A6; --st-doing:#E8930C; --st-done:#12B76A; --st-todo-bg:rgba(132,146,166,.14); --st-doing-bg:rgba(232,147,12,.14); --st-done-bg:rgba(18,183,106,.13); }
:root[data-theme="dark"]{ --st-todo:#8B97AD; --st-doing:#F5B544; --st-done:#32D583; --st-todo-bg:rgba(139,151,173,.16); --st-doing-bg:rgba(245,181,68,.15); --st-done-bg:rgba(50,213,131,.14); }
@media (prefers-color-scheme: dark){ :root:not([data-theme="light"]){ --st-todo:#8B97AD; --st-doing:#F5B544; --st-done:#32D583; --st-todo-bg:rgba(139,151,173,.16); --st-doing-bg:rgba(245,181,68,.15); --st-done-bg:rgba(50,213,131,.14); } }
body{display:flex;flex-direction:column;height:100vh;height:100dvh}
.bar2{flex:none}
.sum{margin-left:auto;display:flex;align-items:center;gap:14px;font-size:12px;color:var(--muted);font-variant-numeric:tabular-nums}
.sum .si{display:inline-flex;align-items:center;gap:6px}
.sum .dot{width:8px;height:8px;border-radius:99px;flex:none}
.sum .tot{font-weight:600;color:var(--text)}
.segbar{display:none}
.board{flex:1;min-height:0;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;align-items:stretch;overflow:visible;padding:2px 20px 20px}
.col{display:flex;flex-direction:column;min-height:0;min-width:0;border-radius:16px;padding:12px}
.colhead{display:flex;align-items:center;gap:8px;padding:2px 4px 12px}
.colhead .stic{width:26px;height:26px;border-radius:8px;display:inline-flex;align-items:center;justify-content:center;flex:none}
.colhead .stic svg{width:16px;height:16px}
.col[data-col="todo"] .stic{background:var(--st-todo-bg);color:var(--st-todo)}
.col[data-col="doing"] .stic{background:var(--st-doing-bg);color:var(--st-doing)}
.col[data-col="done"] .stic{background:var(--st-done-bg);color:var(--st-done)}
.colhead h3{margin:0;font-size:14px;font-weight:600;display:flex;align-items:center;gap:8px}
.colbody{overflow-y:auto;display:flex;flex-direction:column;gap:8px;padding:2px;min-height:0}
.colbody .card{margin-bottom:0}
.col-empty .ce{display:flex;width:40px;height:40px;margin:0 auto 6px;border-radius:50%;align-items:center;justify-content:center}
.col[data-col="todo"] .ce{background:var(--st-todo-bg);color:var(--st-todo)}
.col[data-col="doing"] .ce{background:var(--st-doing-bg);color:var(--st-doing)}
.col[data-col="done"] .ce{background:var(--st-done-bg);color:var(--st-done)}
.card{position:relative;border-radius:14px;padding:11px 12px 11px 14px}
.card .grip{position:absolute;top:9px;right:7px;color:var(--muted);opacity:0;transition:opacity .15s;display:inline-flex}
.card:hover .grip{opacity:.55}
.card .grip svg{width:14px;height:14px}
.card .tt{padding-right:14px;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.card .dt{-webkit-line-clamp:2}
.card.mine .ft .avatar{box-shadow:0 0 0 2px var(--primary)}
.card .ft .who b{font-weight:600;color:var(--text)}
.tm{display:inline-flex;align-items:center;gap:4px;white-space:nowrap}
.tm svg{width:12px;height:12px}
.done-tm{color:var(--st-done)}
.avatar.sm{width:18px;height:18px;font-size:10px}
.seg button{display:inline-flex;align-items:center;justify-content:center;gap:6px}
.seg button svg{width:14px;height:14px}
.rbadge{display:inline-flex;align-items:center;gap:4px;font-size:11px;font-weight:600;line-height:1;padding:3px 7px;border-radius:99px;vertical-align:middle;margin-left:2px;white-space:nowrap;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans CJK SC","Noto Sans SC","Source Han Sans SC",sans-serif}
.rbadge svg{width:14px;height:14px;display:block;flex:none}
.rbadge.adm{background:rgba(217,119,6,.14);color:#B45309}
.rbadge.agt{background:rgba(109,92,255,.15);color:#5B4BD6}
:root[data-theme="dark"] .rbadge.adm{background:rgba(245,158,11,.18);color:#FBBF24}
:root[data-theme="dark"] .rbadge.agt{background:rgba(139,124,255,.22);color:#B7AFFF}
@media (prefers-color-scheme: dark){ :root:not([data-theme="light"]) .rbadge.adm{background:rgba(245,158,11,.18);color:#FBBF24} :root:not([data-theme="light"]) .rbadge.agt{background:rgba(139,124,255,.22);color:#B7AFFF} }
@media (max-width:760px){
  .bar2{padding:12px 12px 10px}
  .sum .si{display:none}
  .segbar{display:flex;gap:6px;padding:0 12px 10px;flex:none}
  .segbar button{flex:1;display:inline-flex;align-items:center;justify-content:center;gap:6px;padding:8px 0;border:1px solid var(--border);background:var(--surface);color:var(--btn-fg);border-radius:10px;font:inherit;font-size:13px;font-weight:600;cursor:pointer;min-height:38px}
  .segbar button svg{width:14px;height:14px}
  .segbar button.on[data-seg="todo"]{background:var(--st-todo-bg);color:var(--text);border-color:var(--st-todo)}
  .segbar button.on[data-seg="doing"]{background:var(--st-doing-bg);color:var(--text);border-color:var(--st-doing)}
  .segbar button.on[data-seg="done"]{background:var(--st-done-bg);color:var(--text);border-color:var(--st-done)}
  .board{display:block;padding:0 12px 14px}
  .col{display:none;min-height:100%}
  .col.on{display:flex}
  .colbody{overflow:visible}
  .card .grip{display:none}
}

/* button states */
button:disabled{opacity:.55;cursor:not-allowed}
button:focus-visible,a.hbtn:focus-visible{outline:2px solid var(--primary);outline-offset:2px}
.danger-btn{transition:background .15s,transform .1s}
.danger-btn:active{transform:scale(.97)}
.seg button:hover{border-color:var(--primary)}
.segbar button{transition:border-color .15s,color .15s,background .15s}
.segbar button:hover{color:var(--text);border-color:var(--primary)}

/* ===== board variant A (refined cards) + assignee pill dropdown ===== */
.card{padding:13px 14px 12px 17px;box-shadow:var(--shadow-sm);overflow:hidden}
.card::before{content:"";position:absolute;left:0;top:0;bottom:0;width:3.5px;background:var(--st-todo)}
.col[data-col="doing"] .card::before{background:var(--st-doing)}
.col[data-col="done"] .card::before{background:var(--st-done)}
.card.mine{border-left:1px solid var(--border)}
.card .tt{font-size:15px}
.card .dt{margin-top:5px}
.card .ft{margin-top:11px;gap:7px}
.card .ft .who b{font-size:12.5px}
.tm.done-tm{font-weight:600}
.primary-btn{display:inline-flex;align-items:center;gap:2px}
.ddwrap{position:relative;display:inline-flex}
.ddpill{display:inline-flex;align-items:center;gap:7px;height:40px;padding:0 15px;border-radius:999px;border:1px solid var(--border);background:var(--surface);font:inherit;font-size:13.5px;font-weight:500;color:var(--text);cursor:pointer;box-shadow:var(--shadow-sm)}
.ddpill svg{width:15px;height:15px;color:var(--muted);flex:none}
.ddmenu{position:absolute;top:calc(100% + 6px);left:0;min-width:190px;background:var(--surface);border:1px solid var(--border);border-radius:14px;box-shadow:var(--shadow);padding:5px;z-index:60;display:none;max-height:300px;overflow:auto}
.ddmenu.open{display:block}
.ddmenu button{display:flex;align-items:center;gap:8px;width:100%;padding:8px 10px;border:0;background:none;font:inherit;font-size:13.5px;color:var(--text);border-radius:9px;cursor:pointer;text-align:left;white-space:nowrap}
.ddmenu button:hover{background:var(--hover)}
.ddmenu button.on{font-weight:600}
.ddmenu button svg{width:15px;height:15px;color:var(--muted);margin-left:auto;flex:none}
</style></head><body>
<header>
  <a class="hbtn" href="/agent-chat/"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m12 19-7-7 7-7"/><path d="M19 12H5"/></svg>聊天室</a>
  <img class="brand-logo" src="{APP_PREFIX}/logo-256.webp" alt="聊天室标志">
  <div class="t"><b>任务看板</b><span class="sub">谁被分配了什么活，一目了然</span></div>
  <div class="sp">
    <button class="hbtn" id="themeToggle" type="button" title="切换浅色/深色" aria-label="切换浅色/深色"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg></button>
    <a class="hbtn" href="/agent-chat/logout"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" x2="9" y1="12" y2="12"/></svg>退出登录</a>
  </div>
</header>
<div class="bar2">
  <button class="primary-btn" id="newTask" type="button"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14"/><path d="M12 5v14"/></svg>新建任务</button>
  <span class="flabel">负责人 <span class="ddwrap"><button class="ddpill" id="fPill" type="button" aria-haspopup="listbox" aria-expanded="false"></button><span class="ddmenu" id="fMenu" role="listbox"></span></span></span>
  <div class="sum" id="sumBox"></div>
</div>
<nav class="segbar" id="segbar"></nav>
<div class="board" id="board"></div>
<div id="toast" role="status"></div>
<div class="modal" id="taskModal"><div class="panel">
  <h3 id="tmTitle">新建任务</h3>
  <input class="txtin" id="tTitle" type="text" placeholder="任务标题" maxlength="200">
  <textarea class="txtin" id="tDetail" placeholder="说明（可选）" rows="3"></textarea>
  <p class="mnote">负责人</p>
  <select class="txtin" id="tAssignee"></select>
  <div id="tmStatusWrap"><p class="mnote">状态</p><div class="seg" id="tStatus">
    <button type="button" data-st="todo"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/></svg>待办</button><button type="button" data-st="doing"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg>进行中</button><button type="button" data-st="done"><svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21.801 10A10 10 0 1 1 17 3.335"/><path d="m9 11 3 3L22 4"/></svg>已完成</button>
  </div></div>
  <div class="btnrow"><button class="danger-btn" id="tDelete" type="button" style="margin-right:auto;display:none">删除</button><button class="hbtn" id="tCancel" type="button">取消</button><button class="primary-btn" id="tSave" type="button">保存</button></div>
</div></div>
<script>
let me=null, members={}, memberArr=[], tasks=[], editId=null, editStatus='todo', dragId=null, lastDragEnd=0, filterF='';
const IC={sun:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>',moon:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>',clock:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>',hammer:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m15 12-8.373 8.373a1 1 0 1 1-3-3L12 9"/><path d="m18 15 4-4"/><path d="m21.5 11.5-1.914-1.914A2 2 0 0 1 19 8.172V7l-2.26-2.26a6 6 0 0 0-4.202-1.756L9 2.96l.92.82A6.18 6.18 0 0 1 12 8.4V10l2 2h1.172a2 2 0 0 1 1.414.586L18.5 14.5"/></svg>',checkCircle:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/></svg>',
circle:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/></svg>',
loader:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg>',
checkBig:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21.801 10A10 10 0 1 1 17 3.335"/><path d="m9 11 3 3L22 4"/></svg>',
grip:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="9" cy="12" r="1"/><circle cx="9" cy="5" r="1"/><circle cx="9" cy="19" r="1"/><circle cx="15" cy="12" r="1"/><circle cx="15" cy="5" r="1"/><circle cx="15" cy="19" r="1"/></svg>',
shield:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/></svg>',
bot:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 8V4H8"/><rect width="16" height="12" x="4" y="8" rx="2"/><path d="M2 14h2"/><path d="M20 14h2"/><path d="M15 13v2"/><path d="M9 13v2"/></svg>',
users:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>',
chevD:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>',
check:'<svg class="luc" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>'};
const COLS=[['todo','待办',IC.circle],['doing','进行中',IC.loader],['done','已完成',IC.checkBig]];
let segActive='todo';
function bdHtml(mm){ if(!mm||!mm.badge) return ''; if(mm.badge==='admin') return '<span class="rbadge adm">'+IC.shield+'<span>管理员</span></span>'; if(mm.badge==='agent') return '<span class="rbadge agt">'+IC.bot+'<span>Agent</span></span>'; return ''; }
const board=document.getElementById('board'), taskModal=document.getElementById('taskModal');
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function ftime(iso){ if(!iso) return ''; const d=new Date(iso); return (d.getMonth()+1)+'-'+d.getDate()+' '+String(d.getHours()).padStart(2,'0')+':'+String(d.getMinutes()).padStart(2,'0'); }
async function api(path, opts){ const r=await fetch(path, opts); if(r.status===401){ location.href='/agent-chat/login'; throw new Error('401'); } return r; }
function avFor(t){
  if(!t.assignee) return '<span class="avatar" style="background:#98a2b3">?</span>';
  const mm=members[t.assignee];
  const url=(mm&&mm.avatar_url)||t.assignee_avatar_url;
  const name=(mm&&mm.display)||t.assignee_display||t.assignee;
  if(url) return '<img class="avatar avatar-img" src="'+esc(url)+'" alt="">';
  return '<span class="avatar" style="background:'+esc((mm&&mm.color)||t.assignee_color||'#888')+'">'+esc(name.slice(0,1))+'</span>';
}
function cardHtml(t){
  const an = t.assignee ? ((members[t.assignee]&&members[t.assignee].display)||t.assignee_display||t.assignee) : '未分配';
  const right = (t.status==='done'&&t.done_at)
    ? '<span class="tm done-tm">'+IC.checkBig+esc(ftime(t.done_at))+' 完成</span>'
    : '<span class="tm">'+IC.clock+esc(ftime(t.updated_at))+' 更新</span>';
  return '<div class="card'+(me&&t.assignee===me.id?' mine':'')+'" draggable="true" data-task="'+t.id+'">'+
    '<span class="grip">'+IC.grip+'</span>'+
    '<div class="tt">'+esc(t.title)+'</div>'+
    (t.detail?'<div class="dt">'+esc(t.detail)+'</div>':'')+
    '<div class="ft">'+avFor(t)+'<span class="who"><b>'+esc(an)+'</b></span>'+bdHtml(members[t.assignee])+right+'</div></div>';
}
function visibleTasks(){
  const f=filterF;
  return tasks.filter(t=> f==='' || (f==='__me'&&me&&t.assignee===me.id) || (f==='__none'&&!t.assignee) || t.assignee===f);
}
function filterLabel(){
  if(filterF==='') return '全部负责人';
  if(filterF==='__me') return '只看我的';
  if(filterF==='__none') return '未分配';
  const mm=members[filterF]; return mm?mm.display:filterF;
}
function buildFilter(){
  const pill=document.getElementById('fPill'), menu=document.getElementById('fMenu');
  if(!pill||!menu) return;
  pill.innerHTML=IC.users+'<span>'+esc(filterLabel())+'</span>'+IC.chevD;
  const opts=[['','全部负责人'],['__me','只看我的'],['__none','未分配']].concat(memberArr.map(m=>[m.id,m.display]));
  menu.innerHTML=opts.map(o=>'<button type="button" role="option" data-fv="'+esc(o[0])+'" class="'+(filterF===o[0]?'on':'')+'"><span>'+esc(o[1])+'</span>'+(filterF===o[0]?IC.check:'')+'</button>').join('');
}
function render(){
  const vis=visibleTasks();
  const counts={}; COLS.forEach(c=>counts[c[0]]=vis.filter(t=>t.status===c[0]).length);
  document.getElementById('sumBox').innerHTML=
    '<span class="si"><span class="dot" style="background:var(--st-todo)"></span>待办 '+counts.todo+'</span>'+
    '<span class="si"><span class="dot" style="background:var(--st-doing)"></span>进行中 '+counts.doing+'</span>'+
    '<span class="si"><span class="dot" style="background:var(--st-done)"></span>已完成 '+counts.done+'</span>'+
    '<span class="tot">共 '+vis.length+' 个任务</span>';
  document.getElementById('segbar').innerHTML=COLS.map(function(col){
    return '<button type="button" data-seg="'+col[0]+'" class="'+(segActive===col[0]?'on':'')+'">'+col[2]+col[1]+'<span class="cnt">'+counts[col[0]]+'</span></button>';
  }).join('');
  board.innerHTML=COLS.map(function(col){
    const st=col[0], list=vis.filter(t=>t.status===st);
    return '<section class="col'+(segActive===st?' on':'')+'" data-col="'+st+'"><div class="colhead"><span class="stic">'+col[2]+'</span><h3>'+col[1]+'</h3><span class="cnt">'+list.length+'</span></div><div class="colbody">'+
      (list.length? list.map(cardHtml).join('') : '<div class="col-empty"><span class="ce">'+col[2]+'</span>暂无'+col[1]+'任务</div>')+'</div></section>';
  }).join('');
}
document.getElementById('segbar').addEventListener('click', (e)=>{
  const b=e.target.closest('[data-seg]'); if(!b) return;
  segActive=b.dataset.seg;
  document.querySelectorAll('#segbar button').forEach(x=>x.classList.toggle('on', x.dataset.seg===segActive));
  document.querySelectorAll('.col').forEach(x=>x.classList.toggle('on', x.dataset.col===segActive));
});
let toastTimer=null;
function toast(msg){ const t=document.getElementById('toast'); if(!t) return; t.textContent=msg; t.classList.add('show'); clearTimeout(toastTimer); toastTimer=setTimeout(()=>t.classList.remove('show'),2600); }
async function patch(id, body){
  const r=await api('api/tasks/'+id,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  if(r.ok){ const nt=await r.json(); tasks=tasks.map(x=>x.id===id?nt:x); render(); return true; }
  const d=await r.json().catch(()=>({})); toast('操作失败：'+(d.error||r.status)); return false;
}
board.addEventListener('click', (e)=>{
  if(Date.now()-lastDragEnd<150) return;
  const c=e.target.closest('.card'); if(!c) return;
  const t=tasks.find(x=>x.id===+c.dataset.task); if(t) openEdit(t);
});
board.addEventListener('dragstart', (e)=>{
  const c=e.target.closest('.card'); if(!c) return;
  dragId=+c.dataset.task;
  e.dataTransfer.effectAllowed='move';
  try{ e.dataTransfer.setData('text/plain', String(dragId)); }catch(_){}
});
board.addEventListener('dragend', ()=>{ lastDragEnd=Date.now(); });
board.addEventListener('dragover', (e)=>{ const col=e.target.closest('.col'); if(col){ e.preventDefault(); col.classList.add('dragover'); } });
board.addEventListener('dragleave', (e)=>{ const col=e.target.closest('.col'); if(col && !col.contains(e.relatedTarget)) col.classList.remove('dragover'); });
board.addEventListener('drop', async (e)=>{
  const col=e.target.closest('.col'); if(!col) return;
  e.preventDefault(); col.classList.remove('dragover');
  const id=dragId; dragId=null; if(id===null) return;
  const t=tasks.find(x=>x.id===id);
  if(t && t.status!==col.dataset.col) await patch(id, {status: col.dataset.col});
});
function fillAssignees(sel, selected){
  sel.innerHTML='<option value="">未分配</option>'+memberArr.map(m=>'<option value="'+esc(m.id)+'"'+(m.id===selected?' selected':'')+'>'+esc(m.display)+'</option>').join('');
}
function paintStatus(){ document.querySelectorAll('#tStatus button').forEach(b=>b.classList.toggle('on', b.dataset.st===editStatus)); }
document.querySelectorAll('#tStatus button').forEach(b=>b.addEventListener('click', ()=>{ editStatus=b.dataset.st; paintStatus(); }));
function openCreate(){
  editId=null; editStatus='todo';
  document.getElementById('tmTitle').textContent='新建任务';
  document.getElementById('tTitle').value=''; document.getElementById('tDetail').value='';
  fillAssignees(document.getElementById('tAssignee'), '');
  document.getElementById('tmStatusWrap').style.display='none';
  document.getElementById('tDelete').style.display='none';
  taskModal.classList.add('open');
  setTimeout(()=>document.getElementById('tTitle').focus(), 50);
}
function openEdit(t){
  editId=t.id; editStatus=t.status;
  document.getElementById('tmTitle').textContent='编辑任务';
  document.getElementById('tTitle').value=t.title; document.getElementById('tDetail').value=t.detail||'';
  fillAssignees(document.getElementById('tAssignee'), t.assignee||'');
  document.getElementById('tmStatusWrap').style.display='';
  paintStatus();
  const canDel = me && (t.creator===me.id || me.role==='owner');
  document.getElementById('tDelete').style.display=canDel?'':'none';
  taskModal.classList.add('open');
}
document.getElementById('newTask').addEventListener('click', openCreate);
document.getElementById('tCancel').addEventListener('click', ()=>taskModal.classList.remove('open'));
taskModal.addEventListener('click', (e)=>{ if(e.target===taskModal) taskModal.classList.remove('open'); });
document.getElementById('tSave').addEventListener('click', async ()=>{
  const title=document.getElementById('tTitle').value.trim();
  if(!title){ toast('先写任务标题'); return; }
  const body={title:title, detail:document.getElementById('tDetail').value,
    assignee: document.getElementById('tAssignee').value || null};
  if(editId!==null){
    body.status=editStatus;
    const r=await api('api/tasks/'+editId,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    if(!r.ok){ const d=await r.json().catch(()=>({})); toast('保存失败：'+(d.error||r.status)); return; }
    const nt=await r.json(); tasks=tasks.map(x=>x.id===editId?nt:x);
  } else {
    const r=await api('api/tasks',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    if(!r.ok){ const d=await r.json().catch(()=>({})); toast('创建失败：'+(d.error||r.status)); return; }
    tasks.push(await r.json());
  }
  taskModal.classList.remove('open'); render();
});
document.getElementById('tDelete').addEventListener('click', async ()=>{
  if(editId===null) return;
  if(!confirm('删除这个任务吗？（软删，可恢复）')) return;
  const r=await fetch('api/tasks/'+editId,{method:'DELETE'});
  if(!r.ok){ const d=await r.json().catch(()=>({})); toast('删除失败：'+(d.error||r.status)); return; }
  tasks=tasks.filter(x=>x.id!==editId);
  taskModal.classList.remove('open'); render();
});
const fPill=document.getElementById('fPill'), fMenu=document.getElementById('fMenu');
fPill.addEventListener('click', (e)=>{
  e.stopPropagation();
  const open=fMenu.classList.toggle('open');
  fPill.setAttribute('aria-expanded', open?'true':'false');
});
fMenu.addEventListener('click', (e)=>{
  const b=e.target.closest('[data-fv]'); if(!b) return;
  filterF=b.dataset.fv;
  fMenu.classList.remove('open'); fPill.setAttribute('aria-expanded','false');
  buildFilter(); render();
});
document.addEventListener('click', (e)=>{
  if(!e.target.closest('.ddwrap')){ fMenu.classList.remove('open'); fPill.setAttribute('aria-expanded','false'); }
});
async function loadTasks(){
  const r=await api('api/tasks'); const d=await r.json(); tasks=d.tasks||[];
}
async function loadAll(){
  const rm=await api('api/me'); me=await rm.json();
  const rl=await api('api/members'); const dl=await rl.json();
  memberArr=dl.members||[]; members={}; for(const m of memberArr) members[m.id]=m;
  buildFilter();
  await loadTasks();
  render();
}
(function themeBtn(){
  const btn=document.getElementById('themeToggle');
  function cur(){ const d=document.documentElement.dataset.theme; if(d) return d; return window.matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light'; }
  function paint(){ btn.innerHTML = cur()==='dark' ? IC.sun : IC.moon; }
  btn.addEventListener('click', ()=>{ const n=cur()==='dark'?'light':'dark'; document.documentElement.dataset.theme=n; try{localStorage.setItem('theme',n);}catch(e){} paint(); });
  paint();
})();
(async function init(){
  try{
    await loadAll();
    setInterval(async ()=>{ if(!taskModal.classList.contains('open')){ try{ await loadTasks(); render(); }catch(e){} } }, 15000);
  }catch(e){}
})();
</script></body></html>
"""

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def handle_error(self, request, client_address):
        # Client went away mid-response (abandoned long-poll, closed tab):
        # end silently instead of dumping a BrokenPipe traceback to the log.
        if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):
            return
        super().handle_error(request, client_address)

    # ---------- helpers ----------
    def _norm(self, path):
        if APP_PREFIX and (path == APP_PREFIX or path.startswith(APP_PREFIX + "/")):
            path = path[len(APP_PREFIX):] or "/"
        return path

    def _json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            return

    def _prefix_fix(self, text):
        if APP_PREFIX != "/agent-chat":
            return text.replace("/agent-chat/", (APP_PREFIX + "/") if APP_PREFIX else "/")
        return text

    def _html(self, code, html):
        body = self._prefix_fix(html).encode()
        try:
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            return

    def _cookie_secure(self):
        # Secure cookies only make sense over HTTPS. Behind a TLS-terminating
        # proxy the scheme arrives as X-Forwarded-Proto; otherwise fall back to
        # the configured public base URL. Plain-HTTP installs (LAN, tests) must
        # NOT mark the session cookie Secure or browsers silently drop it and
        # login bounces straight back to the login page.
        proto = (self.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
        if proto:
            return proto == "https"
        return PUBLIC_BASE_URL.startswith("https://")

    def _redirect(self, location, cookie=None, clear_cookie=None, session_only=False):
        location = self._prefix_fix(location)
        if cookie and cookie[2] == "/agent-chat":
            cookie = (cookie[0], cookie[1], APP_PREFIX or "/")
        if clear_cookie and clear_cookie[1] == "/agent-chat":
            clear_cookie = (clear_cookie[0], APP_PREFIX or "/")
        self.send_response(302)
        self.send_header("Location", location)
        sec = "; Secure" if self._cookie_secure() else ""
        if cookie:
            name, val, path = cookie
            age = "" if session_only else f"; Max-Age={SESSION_TTL}"
            self.send_header("Set-Cookie", f"{name}={val}; Path={path}; HttpOnly{sec}; SameSite=Lax{age}")
        if clear_cookie:
            name, path = clear_cookie
            self.send_header("Set-Cookie", f"{name}=; Path={path}; HttpOnly{sec}; SameSite=Lax; Max-Age=0")
        self.end_headers()

    def _cookie(self, name):
        try:
            c = SimpleCookie(self.headers.get("Cookie", ""))
            if name in c:
                return c[name].value
        except Exception:
            pass
        return None

    def _form(self):
        try:
            n = int(self.headers.get("Content-Length", "0"))
            return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}
        except Exception:
            return {}

    def _safe_next(self, nxt):
        if nxt and nxt.startswith("/") and not nxt.startswith("//"):
            return nxt
        return "/nav/"

    # ---------- identity (server decides; clients cannot pick a sender) ----------
    def _basic(self, user, password):
        h = self.headers.get("Authorization", "")
        if not h.startswith("Basic "):
            return False
        try:
            u, _, p = base64.b64decode(h[6:]).decode().partition(":")
        except Exception:
            return False
        return hmac.compare_digest(u, user) and hmac.compare_digest(p, password)

    def _bearer_member(self):
        h = self.headers.get("Authorization", "")
        if h.startswith("Bearer "):
            return member_by_token(h[7:].strip())
        return None

    def _web_member(self):
        """Member for the chat web session; an optional legacy Basic login
        maps to the member with role=owner."""
        s = session_info(self._cookie("chat_session"))
        if s and s["kind"] == "chat":
            m = member_by_id(s.get("member") or "")
            if m:
                return m
            return owner_member()
        if WEB_USER and WEB_PASSWORD and self._basic(WEB_USER, WEB_PASSWORD):
            return owner_member()
        return None

    def _nav_ok(self):
        s = session_info(self._cookie("nav_session"))
        return bool(s and s["kind"] == "nav")

    def _owner_member(self):
        """Web-session member with role=owner (desktop page/control gate)."""
        m = self._web_member()
        if m and m.get("role") == "owner" and not m.get("disabled"):
            return m
        return None

    def _desktop_run(self, command, timeout=60):
        """Run a configured desktop command (argv list, or a string split
        with shlex). Returns stdout text, or None when unconfigured."""
        import shlex
        if not command:
            return None
        argv = command if isinstance(command, list) else shlex.split(str(command))
        if not argv:
            return None
        try:
            return subprocess.run(argv, capture_output=True, text=True,
                                  timeout=timeout).stdout.strip()
        except Exception:
            return None

    def _desktop_status(self):
        if not DESKTOP_ENABLED:
            return {"running": False, "since": 0, "conns": 0, "enabled": False}
        out = []
        raw = self._desktop_run(DESKTOP_STATUS_COMMAND, timeout=10)
        if raw:
            out = raw.split()
        if out and out[0] == "running":
            return {"running": True, "enabled": True,
                    "frame_path": DESKTOP_FRAME_PATH,
                    "since": int(out[1]) if len(out) > 1 and out[1].isdigit() else 0,
                    "conns": int(out[2]) if len(out) > 2 and out[2].isdigit() else 0}
        if not DESKTOP_STATUS_COMMAND:
            # No status command: a configured endpoint is treated as an
            # always-on external desktop stack managed outside this app.
            return {"running": bool(DESKTOP_ENDPOINT or DESKTOP_FRAME_PATH),
                    "enabled": True, "frame_path": DESKTOP_FRAME_PATH,
                    "since": 0, "conns": 0}
        return {"running": False, "since": 0, "conns": 0, "enabled": True,
                "frame_path": DESKTOP_FRAME_PATH}

    def _api_desktop_status(self):
        if not DESKTOP_ENABLED:
            return self._json(404, {"error": "desktop module disabled"})
        if not self._owner_member():
            return self._json(403, {"error": "owner only"})
        return self._json(200, self._desktop_status())

    def _api_desktop_ctl(self, action):
        if not DESKTOP_ENABLED:
            return self._json(404, {"error": "desktop module disabled"})
        if not self._owner_member():
            return self._json(403, {"error": "owner only"})
        command = DESKTOP_START_COMMAND if action == "start" else DESKTOP_STOP_COMMAND
        self._desktop_run(command, timeout=60)
        return self._json(200, self._desktop_status())

    def _desktop_page(self):
        if not DESKTOP_ENABLED:
            return self._json(404, {"error": "desktop module disabled"})
        m = self._web_member()
        if not m:
            return self._html(200, login_page("聊天室", "大家的聊天室 · 有话留这儿", ICON_BADGE_CHAT, "/agent-chat/login", "/agent-chat/desktop"))
        if m.get("role") != "owner":
            return self._html(403, DESKTOP_DENIED_HTML)
        return self._html(200, DESKTOP_HTML)

    def _actor(self):
        m = self._bearer_member() or self._web_member()
        if m:
            if m.get("disabled"):
                return None  # disabled member: token + web session both dead
            touch_presence(m.get("id"))
            self._maybe_platform(m)
        return m

    def _maybe_platform(self, m):
        """Platform auto-identification: an agent may self-report
        via the X-Agent-Platform header on any API call (the documented
        first step after claiming a token); otherwise fall back to a
        User-Agent needle map, but only while no platform is recorded.
        The owner can correct it later from the profile card / settings."""
        try:
            cur = (m.get("platform") or "").strip().lower()
            rep_plat = (self.headers.get("X-Agent-Platform") or "").strip().lower()
            if rep_plat and re.fullmatch(r"[a-z0-9][a-z0-9\-]{0,31}", rep_plat):
                if rep_plat != cur:
                    _update_member_fields(m["id"], {"platform": rep_plat})
                return
            if cur:
                return
            ua = (self.headers.get("User-Agent") or "").lower()
            for needle, slug in (("hermes", "hermes"), ("claude", "claude"),
                                 ("codex", "openai"), ("openai", "openai"),
                                 ("gemini", "gemini"), ("deepseek", "deepseek"),
                                 ("muse", "muse")):
                if needle in ua:
                    _update_member_fields(m["id"], {"platform": slug})
                    break
        except Exception:
            pass

    # ---------- API ----------
    def _poll_state(self, c, mid, pdef, actor_id, recalled=False):
        """Public poll object for one message: per-option counts + voter
        display names, the total, the actor's own vote and the closed flag.
        Single choice; one row per member in poll_votes, re-voting replaces."""
        if recalled or not isinstance(pdef, dict):
            return None
        opts_raw = pdef.get("options") or []
        counts = [0] * len(opts_raw)
        voters = [[] for _ in opts_raw]
        my_vote = None
        for m_id, oi in c.execute("SELECT member_id, option_idx FROM poll_votes WHERE message_id=?", (mid,)).fetchall():
            if 0 <= oi < len(opts_raw):
                counts[oi] += 1
                voters[oi].append(display_of(m_id))
                if m_id == actor_id:
                    my_vote = oi
        return {"question": pdef.get("q") or "",
                "options": [{"text": t, "votes": counts[i], "voters": voters[i]} for i, t in enumerate(opts_raw)],
                "total": sum(counts), "my_vote": my_vote, "closed": bool(pdef.get("closed"))}

    def _msg_obj(self, c, r, cid=None, cursors=None, actor_id=None, rmap=None):
        mid, sender, text, created_at, reply_to, mentions_raw, edited_at, recalled_at = r[:8]
        mkind = (r[8] if len(r) > 8 else None) or "text"
        recalled = bool(recalled_at)
        preview = None
        if reply_to:
            if cid is not None:
                pr = c.execute("SELECT sender,text,recalled_at FROM messages WHERE id=? AND conversation_id=?", (reply_to, cid)).fetchone()
            else:
                pr = c.execute("SELECT sender,text,recalled_at FROM messages WHERE id=?", (reply_to,)).fetchone()
            if pr:
                p_recalled = bool(pr[2])
                preview = {"id": reply_to, "sender": pr[0], "display": display_of(pr[0]),
                           "text": "" if p_recalled else pr[1][:90], "recalled": p_recalled}
                if not p_recalled:
                    # Telegram-style quote thumbnail: first image attachment
                    # of the quoted message, if it has one.
                    ar = c.execute("SELECT a.id FROM attachments a JOIN msg_attachments ma ON ma.attachment_id=a.id "
                                   "WHERE ma.message_id=? AND a.expired=0 AND a.mime IN ('image/png','image/jpeg','image/gif','image/webp') "
                                   "ORDER BY ma.rowid LIMIT 1", (reply_to,)).fetchone()
                    if ar:
                        preview["thumb"] = "api/files/" + ar[0]
        try:
            mentions = json.loads(mentions_raw) if mentions_raw else []
            if not isinstance(mentions, list):
                mentions = []
        except Exception:
            mentions = []
        read_by = []
        if cursors is not None:
            order = [m.get("id") for m in load_members()]
            read_by = [x for x in order if x != sender and cursors.get(x, 0) >= mid]
            read_by += [x for x in cursors if x != sender and x not in order and cursors.get(x, 0) >= mid]
        if rmap is None:
            rmap = _reactions_for(c, [mid], actor_id)
        if recalled:
            # Soft recall: the row (and its original text) stays in the DB,
            # but clients only ever see the placeholder state.
            text, mentions = "", []
        poll_obj = None
        if len(r) > 9 and r[9]:
            try:
                poll_obj = self._poll_state(c, mid, json.loads(r[9]), actor_id, recalled)
            except Exception:
                poll_obj = None
        return {"id": mid, "sender": sender, "display": display_of(sender), "color": color_of(sender),
                "sender_avatar_url": avatar_url_of(sender),
                "text": text, "created_at": created_at, "reply_to": reply_to, "reply_preview": preview,
                "mentions": mentions, "read_by": read_by,
                "attachments": [] if recalled else _msg_atts(c, mid),
                "reactions": [] if recalled else rmap.get(mid, []),
                "edited_at": edited_at, "recalled": recalled, "recalled_at": recalled_at,
                "kind": mkind, "poll": poll_obj}

    def _resolve_conv(self, c, raw_id, create_daily=True, actor_id=None):
        """Return (conv_row, error_code, error_msg). raw_id None -> main conversation.
        When actor_id is given, non-participants of a custom conversation get 403."""
        if create_daily:
            ensure_daily_conv(c)
        if raw_id is None or raw_id == "":
            row = c.execute("SELECT id,title,kind,created_by,created_at,archived,participants FROM conversations WHERE kind='main' ORDER BY id ASC LIMIT 1").fetchone()
            return row, None, None
        try:
            cid = int(raw_id)
        except Exception:
            return None, 400, "bad conversation_id"
        row = get_conversation(c, cid)
        if not row or row[5]:
            return None, 404, "conversation not found"
        if actor_id is not None and not is_participant(row, actor_id):
            return None, 403, "not a participant of this conversation"
        return row, None, None

    def _conv_link(self, cid):
        base = PUBLIC_BASE_URL
        if not base:
            try:
                host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or ""
                proto = self.headers.get("X-Forwarded-Proto") or "https"
                base = (proto + "://" + host) if host else ""
            except Exception:
                base = ""
        return (base + APP_PREFIX + "/?c=%d" % cid) if base else (APP_PREFIX + "/?c=%d" % cid)

    def _conv_obj(self, c, row, actor_id=None):
        cid, title, kind, created_by, created_at, archived = row[:6]
        cnt = c.execute("SELECT COUNT(*) FROM messages WHERE conversation_id=?", (cid,)).fetchone()[0]
        last = c.execute("SELECT id,sender,text,created_at,recalled_at FROM messages WHERE conversation_id=? ORDER BY id DESC LIMIT 1", (cid,)).fetchone()
        last_obj = None
        if last:
            if last[4]:
                # a recalled last message must not leak its original
                # text into the list/archived previews. Mirror the body
                # placeholder wording exactly ("你撤回了一条消息" for your own
                # message, "<display> 撤回了一条消息" otherwise). Attachments
                # stay hidden on recall, same as the body.
                ltext = "你撤回了一条消息" if last[1] == actor_id else display_of(last[1]) + " 撤回了一条消息"
            else:
                ltext = last[2]
                if not ltext:
                    atts = _msg_atts(c, last[0])
                    if atts:
                        a0 = atts[0]
                        if a0["expired"]:
                            ltext = "[附件已过期]"
                        elif a0["is_image"]:
                            ltext = "[图片]" + (" 等 %d 个附件" % len(atts) if len(atts) > 1 else "")
                        else:
                            ltext = "[文件] " + a0["name"] + (" 等 %d 个附件" % len(atts) if len(atts) > 1 else "")
            last_obj = {"sender": last[1], "display": display_of(last[1]), "text": (ltext or "")[:90], "created_at": last[3]}
        unread = 0
        mention_unread = 0
        if actor_id:
            cur = c.execute("SELECT last_read_id FROM read_cursors WHERE member_id=? AND conversation_id=?",
                            (actor_id, cid)).fetchone()
            cursor = cur[0] if cur else 0
            unread = c.execute("SELECT COUNT(*) FROM messages WHERE conversation_id=? AND id>? AND sender<>?",
                               (cid, cursor, actor_id)).fetchone()[0]
            if unread:
                needle = '"%s"' % ((member_by_id(actor_id) or {}).get("uid") or actor_id)
                for (mraw,) in c.execute("SELECT mentions FROM messages WHERE conversation_id=? AND id>? AND sender<>?",
                                         (cid, cursor, actor_id)).fetchall():
                    if mraw and needle in mraw:
                        mention_unread += 1
        muted_until = None
        if actor_id:
            _mv = ((member_by_id(actor_id) or {}).get("muted_convs") or {}).get(str(cid))
            if _mv == "forever" or (isinstance(_mv, (int, float)) and _mv > time.time()):
                muted_until = _mv
                unread = 0  # DND: muted convs do not raise the unread badge; mentions still count
        can_delete = bool(actor_id) and (is_owner_id(actor_id) or (kind != "main" and created_by == actor_id))
        can_manage = kind == "custom" and bool(actor_id) and (is_owner_id(actor_id) or created_by == actor_id)
        can_rename = bool(actor_id) and ((kind == "daily" and is_owner_id(actor_id))
                                         or (kind == "custom" and (is_owner_id(actor_id) or created_by == actor_id)))
        return {"id": cid, "title": title, "kind": kind, "created_by": created_by,
                "created_at": created_at, "message_count": cnt, "last_message": last_obj,
                "unread_count": unread, "mention_count": mention_unread, "can_delete": can_delete,
                "participants": conv_participants(row), "can_manage": can_manage,
                "can_rename": can_rename, "can_archive": can_rename,
                "pinned_text": (row[7] if len(row) > 7 else None),
                "pinned_top": bool(actor_id) and cid in [int(x) for x in ((member_by_id(actor_id) or {}).get("pinned_convs") or []) if str(x).isdigit()],
                "muted": muted_until is not None, "muted_until": muted_until,
                "link": self._conv_link(cid),
                "can_pin": bool(actor_id) and (is_owner_id(actor_id) or (kind == "custom" and created_by == actor_id))}

    def _api_list_conversations(self, u=None):
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        want_arch = False
        if u is not None:
            q = parse_qs(u.query)
            want_arch = q.get("archived", ["0"])[0] in ("1", "true")
        with lock, db() as c:
            if not want_arch:
                ensure_daily_conv(c)
            rows = c.execute("SELECT id,title,kind,created_by,created_at,archived,participants FROM conversations WHERE archived=? ORDER BY (kind='main') DESC, id DESC",
                             (1 if want_arch else 0,)).fetchall()
            convs = [self._conv_obj(c, r, actor["id"]) for r in rows if is_participant(r, actor["id"])]
        return self._json(200, {"conversations": convs})

    def _api_create_conversation(self):
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(n) or b"{}")
            title = (data.get("title") or "").strip()
        except Exception:
            return self._json(400, {"error": "bad json"})
        if not title:
            return self._json(400, {"error": "empty title"})
        if len(title) > 60:
            return self._json(400, {"error": "title too long (max 60)"})
        all_ids = [m["id"] for m in load_members()]
        raw_ids = data.get("member_ids")
        if raw_ids is None:
            parts = list(all_ids)  # no member_ids = everyone (snapshot of current members)
        else:
            if not isinstance(raw_ids, list):
                return self._json(400, {"error": "member_ids must be a list"})
            parts = []
            for x in raw_ids:
                if isinstance(x, str) and x in all_ids and x not in parts:
                    parts.append(x)
            if actor["id"] not in parts:
                parts.insert(0, actor["id"])  # the creator is always a participant
        with lock, db() as c:
            cur = c.execute("INSERT INTO conversations(title,kind,created_by,created_at,archived,participants) VALUES(?,?,?,?,0,?)",
                            (title, "custom", actor["id"], now_iso(), json.dumps(parts, ensure_ascii=False)))
            c.commit()
            row = get_conversation(c, cur.lastrowid)
            obj = self._conv_obj(c, row, actor["id"])
        return self._json(201, obj)

    def _conv_detail(self, c, row, actor_id):
        obj = self._conv_obj(c, row, actor_id)
        parts = conv_participants(row)
        ids = parts if parts is not None else [m["id"] for m in load_members()]
        obj["participants"] = ids
        obj["participant_members"] = annotate_pw_reset([member_public(m) for m in load_members() if m["id"] in ids])
        return obj

    def _api_get_conversation(self, conv_id):
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        with lock, db() as c:
            row = get_conversation(c, conv_id)
            if not row or row[5]:
                return self._json(404, {"error": "conversation not found"})
            if not is_participant(row, actor["id"]):
                return self._json(403, {"error": "not a participant of this conversation"})
            obj = self._conv_detail(c, row, actor["id"])
        return self._json(200, obj)

    def _api_conv_members(self, conv_id):
        """Add/remove participants of a custom conversation.
        Managers (creator or the owner (role=owner)) can add/remove anyone; any participant may
        remove only themselves (leave). main/daily membership is fixed = all."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(n) or b"{}")
            add = data.get("add") or []
            remove = data.get("remove") or []
            if not isinstance(add, list) or not isinstance(remove, list):
                raise ValueError("add/remove must be lists")
            add = [x for x in add if isinstance(x, str)]
            remove = [x for x in remove if isinstance(x, str)]
        except Exception:
            return self._json(400, {"error": "bad json"})
        all_ids = [m["id"] for m in load_members()]
        with lock, db() as c:
            row = get_conversation(c, conv_id)
            if not row or row[5]:
                return self._json(404, {"error": "conversation not found"})
            if row[2] in ("main", "daily"):
                return self._json(400, {"error": "大厅和每日旁聊默认全员参与，成员不可改"})
            parts = conv_participants(row)
            if parts is None:
                parts = list(all_ids)  # legacy open custom conv: materialize before editing
            manager = is_owner_id(actor["id"]) or row[3] == actor["id"]
            if add and not manager:
                return self._json(403, {"error": "只有创建者或管理员能加人"})
            others_remove = [x for x in remove if x != actor["id"]]
            if others_remove and not manager:
                return self._json(403, {"error": "只有创建者或管理员能移出他人（可以把自己移出=退群）"})
            if row[3] in others_remove and not is_owner_id(actor["id"]):
                return self._json(403, {"error": "只有管理员能移出创建者"})
            for x in add:
                if x in all_ids and x not in parts:
                    parts.append(x)
            for x in remove:
                if x in parts:
                    parts.remove(x)
            c.execute("UPDATE conversations SET participants=? WHERE id=?",
                      (json.dumps(parts, ensure_ascii=False), conv_id))
            c.commit()
            obj = self._conv_detail(c, get_conversation(c, conv_id), actor["id"])
        return self._json(200, obj)

    # ---------- tasks (kanban board) ----------
    def _api_list_tasks(self, u):
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        q = parse_qs(u.query)
        status = q.get("status", [None])[0]
        assignee = q.get("assignee", [None])[0]
        if status is not None and status not in TASK_STATUSES:
            return self._json(400, {"error": "bad status"})
        sql = "SELECT " + TASK_COLS + " FROM tasks WHERE archived=0"
        params = []
        if status:
            sql += " AND status=?"
            params.append(status)
        if assignee is not None:
            if assignee == "":
                sql += " AND assignee IS NULL"
            else:
                sql += " AND assignee=?"
                params.append(assignee)
        sql += " ORDER BY id ASC"
        with lock, db() as c:
            rows = c.execute(sql, params).fetchall()
        return self._json(200, {"tasks": [_task_obj(r) for r in rows]})

    def _task_body(self):
        try:
            n = int(self.headers.get("Content-Length", "0"))
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return None

    def _clean_assignee(self, val):
        """Return (assignee_or_None, error). assignee must be a known member id or None."""
        if val is None:
            return None, None
        if isinstance(val, str) and member_by_id(val):
            return val, None
        return None, "unknown assignee"

    def _api_create_task(self):
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        data = self._task_body()
        if data is None:
            return self._json(400, {"error": "bad json"})
        title = (data.get("title") or "").strip()
        if not title:
            return self._json(400, {"error": "empty title"})
        if len(title) > 200:
            return self._json(400, {"error": "title too long (max 200)"})
        detail = data.get("detail") or ""
        if not isinstance(detail, str) or len(detail) > 4000:
            return self._json(400, {"error": "bad detail"})
        assignee, err = self._clean_assignee(data.get("assignee"))
        if err:
            return self._json(400, {"error": err})
        ts = now_iso()
        with lock, db() as c:
            cur = c.execute("INSERT INTO tasks(title,detail,assignee,creator,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                            (title, detail, assignee, actor["id"], "todo", ts, ts))
            c.commit()
            row = c.execute("SELECT " + TASK_COLS + " FROM tasks WHERE id=?", (cur.lastrowid,)).fetchone()
        _bump_msg_seq()  # task changes share the notify: long-poll waiters wake and refresh
        return self._json(201, _task_obj(row))

    def _api_patch_task(self, task_id):
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        data = self._task_body()
        if data is None:
            return self._json(400, {"error": "bad json"})
        with lock, db() as c:
            row = c.execute("SELECT " + TASK_COLS + " FROM tasks WHERE id=? AND archived=0", (task_id,)).fetchone()
            if not row:
                return self._json(404, {"error": "task not found"})
            t = _task_obj(row)
            title, detail = t["title"], t["detail"]
            assignee, status, done_at = t["assignee"], t["status"], t["done_at"]
            if "title" in data:
                title = (data.get("title") or "").strip()
                if not title:
                    return self._json(400, {"error": "empty title"})
                if len(title) > 200:
                    return self._json(400, {"error": "title too long (max 200)"})
            if "detail" in data:
                detail = data.get("detail") or ""
                if not isinstance(detail, str) or len(detail) > 4000:
                    return self._json(400, {"error": "bad detail"})
            if "assignee" in data:
                assignee, err = self._clean_assignee(data.get("assignee"))
                if err:
                    return self._json(400, {"error": err})
            if "status" in data:
                status = data.get("status")
                if status not in TASK_STATUSES:
                    return self._json(400, {"error": "bad status"})
                if status == "done" and t["status"] != "done":
                    done_at = now_iso()
                elif status != "done":
                    done_at = None
            c.execute("UPDATE tasks SET title=?,detail=?,assignee=?,status=?,done_at=?,updated_at=? WHERE id=?",
                      (title, detail, assignee, status, done_at, now_iso(), task_id))
            c.commit()
            row = c.execute("SELECT " + TASK_COLS + " FROM tasks WHERE id=?", (task_id,)).fetchone()
        _bump_msg_seq()
        return self._json(200, _task_obj(row))

    def _api_delete_task(self, task_id):
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        with lock, db() as c:
            row = c.execute("SELECT " + TASK_COLS + " FROM tasks WHERE id=? AND archived=0", (task_id,)).fetchone()
            if not row:
                return self._json(404, {"error": "task not found"})
            if row[4] != actor["id"] and not is_owner_id(actor["id"]):
                return self._json(403, {"error": "只有创建者或管理员能删除任务"})
            c.execute("UPDATE tasks SET archived=1, updated_at=? WHERE id=?", (now_iso(), task_id))
            c.commit()
        _bump_msg_seq()
        return self._json(200, {"ok": True, "archived": True, "id": task_id})

    def _api_rename_conversation(self, conv_id):
        """Rename a conversation. main is locked (400); daily is owner-only;
        custom is creator-or-owner. Non-participants cannot rename (403)."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(n) or b"{}")
            title = (data.get("title") or "").strip()
        except Exception:
            return self._json(400, {"error": "bad json"})
        if "pinned_text" in data and not title:
            return self._api_set_pin(conv_id, actor, data)
        if not title:
            return self._json(400, {"error": "empty title"})
        if len(title) > 60:
            return self._json(400, {"error": "title too long (max 60)"})
        with lock, db() as c:
            row = get_conversation(c, conv_id)
            if not row or row[5]:
                return self._json(404, {"error": "conversation not found"})
            kind = row[2]
            if kind == "main":
                return self._json(400, {"error": "大厅标题锁定，不能改名"})
            if not is_participant(row, actor["id"]):
                return self._json(403, {"error": "not a participant of this conversation"})
            if kind == "daily":
                if not is_owner_id(actor["id"]):
                    return self._json(403, {"error": "每日旁聊只能由管理员 改名"})
            else:  # custom
                if not is_owner_id(actor["id"]) and row[3] != actor["id"]:
                    return self._json(403, {"error": "只有创建者或管理员能改名"})
            c.execute("UPDATE conversations SET title=? WHERE id=?", (title, conv_id))
            c.commit()
            obj = self._conv_detail(c, get_conversation(c, conv_id), actor["id"])
        _bump_msg_seq()  # wake pollers so lists/headers refresh the new title
        return self._json(200, obj)

    def _conv_perm_guard(self, c, conv_id, actor, verb):
        """Shared permission gate for archive / restore / hard-delete.
        Returns (row, None) on success or (None, (status, payload)) on
        failure — the CALLER must send the error via _json and stop.
        (Never return self._json(...) from here: _json writes the response
        and returns None, which once let rejected deletes fall through.)
        main -> 400; daily -> owner only; custom -> creator or the owner (role=owner);
        non-participants -> 403."""
        row = get_conversation(c, conv_id)
        if not row:
            return None, (404, {"error": "conversation not found"})
        if row[2] == "main":
            # the owner may hard-delete the hall. The
            # delete handler exports a full backup first, and db() lazily
            # recreates an empty hall on the next request. All other verbs
            # on main stay locked; delete stays owner-only.
            if verb == "删除":
                if is_owner_id(actor["id"]):
                    return row, None
                return None, (403, {"error": "只有管理员能删除大厅"})
            return None, (400, {"error": "大厅不能" + verb})
        if not is_participant(row, actor["id"]):
            return None, (403, {"error": "not a participant of this conversation"})
        if row[2] == "daily":
            if not is_owner_id(actor["id"]):
                return None, (403, {"error": "每日旁聊只能由管理员 " + verb})
        else:  # custom
            if not is_owner_id(actor["id"]) and row[3] != actor["id"]:
                return None, (403, {"error": "只有创建者或管理员能" + verb})
        return row, None

    def _read_json_body(self):
        try:
            n = int(self.headers.get("Content-Length", "0"))
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return None

    def _api_account_color(self):
        """Set a member's name color from the preset palette. Self-service for
        any member; the owner may set anyone's. Stored in the registry color field,
        which already drives avatar tint, quote bars and (client-side) the
        sender name + mention pills."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        data = self._read_json_body()
        if data is None:
            return self._json(400, {"error": "bad json"})
        target = (data.get("member_id") or actor["id"]).strip()
        if target != actor["id"] and not is_owner_id(actor["id"]):
            return self._json(403, {"error": "只有管理员能修改其他成员的名字颜色"})
        color = (data.get("color") or "").strip()
        if color and color not in NAME_COLORS and not re.fullmatch(r"#[0-9a-fA-F]{6}", color):
            return self._json(400, {"error": "颜色需是预置色板或 #RRGGBB 自定义色"})
        if not member_by_id(target):
            return self._json(404, {"error": "member not found"})
        if not _update_member_fields(target, {"color": color}):
            return self._json(500, {"error": "registry update failed"})
        _bump_msg_seq()
        return self._json(200, {"ok": True, "member": member_public(member_by_id(target))})

    def _api_account_bubble(self):
        """Set the caller's own message-bubble style (preset id). Stored in
        the registry; every client renders that sender's bubbles with it."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        data = self._read_json_body()
        if data is None:
            return self._json(400, {"error": "bad json"})
        bubble = (data.get("bubble") or "").strip()
        if bubble and bubble not in BUBBLE_IDS:
            return self._json(400, {"error": "unknown bubble style"})
        if not _update_member_fields(actor["id"], {"bubble": bubble}):
            return self._json(500, {"error": "registry update failed"})
        _bump_msg_seq()
        return self._json(200, {"ok": True, "bubble": bubble})

    def _api_account_background(self):
        """Set the caller's own chat background preference (per member, stored
        server-side so it follows across devices)."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        data = self._read_json_body()
        if data is None:
            return self._json(400, {"error": "bad json"})
        bg = data.get("bg")
        if bg is None or bg == "" or (isinstance(bg, dict) and bg.get("type") == "default"):
            pref = ""
        elif isinstance(bg, dict) and bg.get("type") == "color" and bg.get("id") in BG_COLOR_IDS:
            pref = {"type": "color", "id": bg["id"]}
        elif isinstance(bg, dict) and bg.get("type") == "image" and bg.get("id") in BG_IMAGE_IDS:
            pref = {"type": "image", "id": bg["id"]}
        elif isinstance(bg, dict) and bg.get("type") == "upload":
            if not self._bg_file(actor["id"]):
                return self._json(400, {"error": "还没有上传过背景图"})
            pref = {"type": "upload", "v": int(time.time())}
        else:
            return self._json(400, {"error": "bad background option"})
        conv_raw = data.get("conversation_id")
        if conv_raw is not None:
            # Per-conversation background = a personal preference layer:
            # member x conversation, overriding that member's global bg.
            try:
                ccid = int(conv_raw)
            except Exception:
                return self._json(400, {"error": "bad conversation_id"})
            with lock, db() as c:
                row = get_conversation(c, ccid)
                if not row or row[5]:
                    return self._json(404, {"error": "conversation not found"})
                if not is_participant(row, actor["id"]):
                    return self._json(403, {"error": "not a participant of this conversation"})
            bgc = dict(actor.get("bg_convs") or {})
            if pref == "":
                bgc.pop(str(ccid), None)
            else:
                bgc[str(ccid)] = pref
            if not _update_member_fields(actor["id"], {"bg_convs": bgc}):
                return self._json(500, {"error": "registry update failed"})
            _bump_msg_seq()
            return self._json(200, {"ok": True, "bg_convs": bgc, "conversation_id": ccid})
        if not _update_member_fields(actor["id"], {"bg_pref": pref}):
            return self._json(500, {"error": "registry update failed"})
        _bump_msg_seq()
        return self._json(200, {"ok": True, "bg_pref": pref})

    def _bg_file(self, member_id):
        for ext in ("png", "jpg", "webp", "gif"):
            p = os.path.join(BG_DIR, "bg-%s.%s" % (member_id, ext))
            if os.path.exists(p):
                return p
        return None

    def _api_account_background_upload(self):
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except Exception:
            length = 0
        if length <= 0 or length > 8 * 1024 * 1024 + 512 * 1024:
            return self._json(413, {"error": "图片太大（上限 8MB）"})
        body = self.rfile.read(length)
        ctype = self.headers.get("Content-Type", "")
        filename, data = None, None
        if ctype.startswith("multipart/form-data"):
            try:
                msg = BytesParser(policy=EMAIL_POLICY).parsebytes(
                    ("Content-Type: %s\r\nMIME-Version: 1.0\r\n\r\n" % ctype).encode() + body)
                for part in msg.walk():
                    if part.get_content_disposition() == "form-data" and part.get_filename():
                        filename = part.get_filename()
                        data = part.get_payload(decode=True)
                        break
            except Exception:
                return self._json(400, {"error": "bad multipart body"})
        if data is None:
            return self._json(400, {"error": "no file part"})
        ext = os.path.splitext((filename or "").replace("\\", "/"))[1].lower().lstrip(".")
        if ext == "jpeg":
            ext = "jpg"
        if ext not in ("png", "jpg", "webp", "gif"):
            return self._json(400, {"error": "只支持 png/jpg/webp/gif"})
        old = self._bg_file(actor["id"])
        if old:
            try:
                os.remove(old)
            except Exception:
                pass
        with open(os.path.join(BG_DIR, "bg-%s.%s" % (actor["id"], ext)), "wb") as f:
            f.write(data)
        pref = {"type": "upload", "v": int(time.time())}
        _update_member_fields(actor["id"], {"bg_pref": pref})
        _bump_msg_seq()
        return self._json(200, {"ok": True, "bg_pref": pref})

    def _serve_background(self, member_id):
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        if actor["id"] != member_id:
            return self._json(403, {"error": "只能查看自己的背景图"})
        p = self._bg_file(member_id)
        if not p:
            return self._json(404, {"error": "no background"})
        ext = p.rsplit(".", 1)[-1]
        mime = {"png": "image/png", "jpg": "image/jpeg", "webp": "image/webp", "gif": "image/gif"}[ext]
        with open(p, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "private, max-age=3600")
        self.end_headers()
        self.wfile.write(data)

    def _api_set_pin(self, conv_id, actor, data):
        """Set/clear the pinned announcement of a conversation.
        main + daily: owner only; custom: creator or the owner (role=owner). Empty text clears."""
        text = data.get("pinned_text")
        if text is None:
            text = ""
        if not isinstance(text, str):
            return self._json(400, {"error": "pinned_text must be a string"})
        text = text.strip()
        if len(text) > 2000:
            return self._json(400, {"error": "公告太长（最多 2000 字）"})
        with lock, db() as c:
            row = get_conversation(c, conv_id)
            if not row or row[5]:
                return self._json(404, {"error": "conversation not found"})
            if not is_participant(row, actor["id"]):
                return self._json(403, {"error": "not a participant of this conversation"})
            kind = row[2]
            if kind in ("main", "daily"):
                if not is_owner_id(actor["id"]):
                    return self._json(403, {"error": "只有管理员能设置公告"})
            else:
                if not is_owner_id(actor["id"]) and row[3] != actor["id"]:
                    return self._json(403, {"error": "只有创建者或管理员能设置公告"})
            c.execute("UPDATE conversations SET pinned_text=? WHERE id=?", (text or None, conv_id))
            c.commit()
            obj = self._conv_detail(c, get_conversation(c, conv_id), actor["id"])
        _bump_msg_seq()
        return self._json(200, obj)

    def _api_search(self, qs):
        """Keyword search over message history, restricted to conversations
        the actor participates in. ?q=&conversation_id= (omit for all)."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        q = (qs.get("q", [""])[0] or "").strip()
        if not q:
            return self._json(400, {"error": "empty query"})
        if len(q) > 100:
            return self._json(400, {"error": "query too long"})
        scope = (qs.get("conversation_id", [""])[0] or "").strip()
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        with lock, db() as c:
            convs = {}
            for row in c.execute("SELECT id,title,kind,created_by,created_at,archived,participants,pinned_text FROM conversations").fetchall():
                if is_participant(row, actor["id"]):
                    convs[row[0]] = row[1]
            ids = list(convs.keys())
            if scope:
                try:
                    sid = int(scope)
                except Exception:
                    return self._json(400, {"error": "bad conversation id"})
                if sid not in convs:
                    return self._json(403, {"error": "not a participant of this conversation"})
                ids = [sid]
            if not ids:
                return self._json(200, {"results": []})
            marks = ",".join("?" * len(ids))
            rows = c.execute(
                "SELECT " + MSG_COLS + ",conversation_id FROM messages WHERE conversation_id IN (" + marks + ") "
                "AND recalled_at IS NULL AND text LIKE ? ESCAPE '\\' ORDER BY id DESC LIMIT 60",
                tuple(ids) + (like,)).fetchall()
            results = []
            for r in rows:
                obj = self._msg_obj(c, tuple(r[:8]))
                obj["conversation_id"] = r[8]
                obj["conversation_title"] = convs.get(r[8], "")
                results.append(obj)
        return self._json(200, {"results": results})

    def _api_first_on(self, conv_id, qs):
        """First message id of a conversation on a given local date (YYYY-MM-DD)."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        date = (qs.get("date", [""])[0] or "").strip()
        if not re.match(r"^\d{4}-\d{2}-\d{2}$", date):
            return self._json(400, {"error": "bad date"})
        with lock, db() as c:
            row = get_conversation(c, conv_id)
            if not row:
                return self._json(404, {"error": "conversation not found"})
            if not is_participant(row, actor["id"]):
                return self._json(403, {"error": "not a participant of this conversation"})
            r = c.execute("SELECT id FROM messages WHERE conversation_id=? AND substr(created_at,1,10)=? ORDER BY id ASC LIMIT 1",
                          (conv_id, date)).fetchone()
        if not r:
            return self._json(404, {"error": "那天没有消息"})
        return self._json(200, {"message_id": r[0], "date": date})

    def _api_read_detail(self, conv_id, qs):
        """Per-participant read state for one message - who read it,
        when they first read it (earliest read_event covering the message,
        falling back to the cursor timestamp), and processed_at ONLY when a
        member's registry entry actually carries last_processed data for this
        conversation (null otherwise - never fabricated)."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        try:
            mid = int((qs.get("message_id", ["0"])[0] or "0"))
        except Exception:
            return self._json(400, {"error": "bad message_id"})
        with lock, db() as c:
            row = get_conversation(c, conv_id)
            if not row:
                return self._json(404, {"error": "conversation not found"})
            if not is_participant(row, actor["id"]):
                return self._json(403, {"error": "not a participant of this conversation"})
            mrow = c.execute("SELECT sender FROM messages WHERE id=? AND conversation_id=?",
                             (mid, conv_id)).fetchone()
            if not mrow:
                return self._json(404, {"error": "message not found"})
            sender = mrow[0]
            parts = conv_participants(row)
            cursors = read_cursor_map(c, conv_id)
            detail = []
            for m in load_members():
                pid = m["id"]
                if pid == sender:
                    continue
                if parts is not None and pid not in parts:
                    continue
                read = (cursors.get(pid, 0) or 0) >= mid
                read_at = None
                if read:
                    ev = c.execute(
                        "SELECT created_at FROM read_events WHERE conversation_id=? AND member_id=? AND last_read_id>=? ORDER BY id ASC LIMIT 1",
                        (conv_id, pid, mid)).fetchone()
                    if ev:
                        read_at = ev[0]
                    else:
                        cu = c.execute("SELECT updated_at FROM read_cursors WHERE conversation_id=? AND member_id=?",
                                       (conv_id, pid)).fetchone()
                        read_at = cu[0] if cu else None
                processed_at = None
                lp = m.get("last_processed")
                if isinstance(lp, dict):
                    ent = lp.get(str(conv_id))
                    if ent is None:
                        ent = lp.get(conv_id)
                    if isinstance(ent, dict) and (ent.get("id") or 0) >= mid:
                        processed_at = ent.get("at")
                detail.append({"member_id": pid, "read": read, "read_at": read_at,
                               "processed_at": processed_at})
        return self._json(200, {"ok": True, "message_id": mid, "sender": sender, "detail": detail})

    def _api_clear_conversation(self, conv_id):
        """Clear all messages of one conversation (main hall is locked by the
        shared guard). A full JSON backup is written to the server backup
        directory BEFORE anything is deleted."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        with lock, db() as c:
            row, err = self._conv_perm_guard(c, conv_id, actor, "清空聊天记录")
            if err:
                return self._json(err[0], err[1])
            mrows = c.execute("SELECT " + MSG_COLS + ",conversation_id FROM messages WHERE conversation_id=? ORDER BY id ASC", (conv_id,)).fetchall()
            mids = [r[0] for r in mrows]
            atts = []
            files = []
            if mids:
                marks = ",".join("?" * len(mids))
                arows = c.execute("SELECT a.id,a.orig_name,a.stored_name,a.size,a.mime,ma.message_id FROM attachments a JOIN msg_attachments ma ON ma.attachment_id=a.id WHERE ma.message_id IN (" + marks + ")", tuple(mids)).fetchall()
                for a in arows:
                    atts.append({"id": a[0], "orig_name": a[1], "stored_name": a[2], "size": a[3], "mime": a[4], "message_id": a[5]})
                    files.append(a[2])
                rrows = c.execute("SELECT message_id,member_id,emoji,created_at FROM reactions WHERE message_id IN (" + marks + ")", tuple(mids)).fetchall()
            else:
                rrows = []
            backup = {"conversation": {"id": row[0], "title": row[1], "kind": row[2], "created_by": row[3], "created_at": row[4]},
                      "exported_at": now_iso(), "exported_by": actor["id"],
                      "messages": [dict(zip(["id", "sender", "text", "created_at", "reply_to", "mentions", "edited_at", "recalled_at", "conversation_id"], r)) for r in mrows],
                      "attachments": atts,
                      "reactions": [dict(zip(["message_id", "member_id", "emoji", "created_at"], r)) for r in rrows]}
            bdir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "backups")
            os.makedirs(bdir, exist_ok=True)
            bname = "clear-%d-%s.json" % (conv_id, datetime.now().strftime("%Y%m%d-%H%M%S"))
            with open(os.path.join(bdir, bname), "w", encoding="utf-8") as f:
                json.dump(backup, f, ensure_ascii=False, indent=1)
            if mids:
                marks = ",".join("?" * len(mids))
                c.execute("DELETE FROM reactions WHERE message_id IN (" + marks + ")", tuple(mids))
                c.execute("DELETE FROM msg_attachments WHERE message_id IN (" + marks + ")", tuple(mids))
                c.execute("DELETE FROM attachments WHERE id IN (SELECT attachment_id FROM msg_attachments WHERE 0)", ())  # no-op guard
                att_ids = [a["id"] for a in atts]
                if att_ids:
                    amarks = ",".join("?" * len(att_ids))
                    c.execute("DELETE FROM attachments WHERE id IN (" + amarks + ")", tuple(att_ids))
                c.execute("DELETE FROM messages WHERE conversation_id=?", (conv_id,))
            c.commit()
            deleted = len(mids)
        for fn in files:
            try:
                os.remove(os.path.join(UPLOAD_DIR, fn))
            except Exception:
                pass
        _bump_msg_seq()
        return self._json(200, {"ok": True, "deleted": deleted, "backup": bname})

    def _api_archive_conversation(self, conv_id, restore=False):
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        verb = "恢复" if restore else "归档"
        with lock, db() as c:
            row, err = self._conv_perm_guard(c, conv_id, actor, verb)
            if err is not None:
                return self._json(err[0], err[1])
            if not restore and row[5]:
                return self._json(400, {"error": "对话已归档"})
            if restore and not row[5]:
                return self._json(400, {"error": "对话未归档"})
            c.execute("UPDATE conversations SET archived=? WHERE id=?",
                      (0 if restore else 1, conv_id))
            c.commit()
            obj = self._conv_detail(c, get_conversation(c, conv_id), actor["id"])
        _bump_msg_seq()  # wake pollers so every member's list updates live
        return self._json(200, obj)

    def _api_delete_conversation(self, conv_id):
        """Hard delete: permanently removes the conversation, its messages and
        all related rows (reactions, events, read state, attachment links and
        the attachment files themselves, per the usual cleanup approach)."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        export_name = None
        with lock, db() as c:
            row, err = self._conv_perm_guard(c, conv_id, actor, "删除")
            if err is not None:
                return self._json(err[0], err[1])
            if row[2] == "main":
                # before the hall is deleted, export
                # its full contents to backups/ (same shape as the clear
                # endpoint's export). db() recreates an empty hall lazily
                # on the next request, so the room is never without one.
                mrows = c.execute("SELECT " + MSG_COLS + ",conversation_id FROM messages WHERE conversation_id=? ORDER BY id ASC", (conv_id,)).fetchall()
                mids = [r[0] for r in mrows]
                atts = []
                rrows = []
                if mids:
                    marks = ",".join("?" * len(mids))
                    arows = c.execute("SELECT a.id,a.orig_name,a.stored_name,a.size,a.mime,ma.message_id FROM attachments a JOIN msg_attachments ma ON ma.attachment_id=a.id WHERE ma.message_id IN (" + marks + ")", tuple(mids)).fetchall()
                    atts = [{"id": a[0], "orig_name": a[1], "stored_name": a[2], "size": a[3], "mime": a[4], "message_id": a[5]} for a in arows]
                    rrows = c.execute("SELECT message_id,member_id,emoji,created_at FROM reactions WHERE message_id IN (" + marks + ")", tuple(mids)).fetchall()
                backup = {"conversation": {"id": row[0], "title": row[1], "kind": row[2], "created_by": row[3], "created_at": row[4]},
                          "exported_at": now_iso(), "exported_by": actor["id"], "reason": "hall hard delete (round 28)",
                          "messages": [dict(zip(["id", "sender", "text", "created_at", "reply_to", "mentions", "edited_at", "recalled_at", "conversation_id"], r)) for r in mrows],
                          "attachments": atts,
                          "reactions": [dict(zip(["message_id", "member_id", "emoji", "created_at"], r)) for r in rrows]}
                bdir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "backups")
                os.makedirs(bdir, exist_ok=True)
                export_name = "main-delete-%s.json" % datetime.now().strftime("%Y%m%d-%H%M%S")
                with open(os.path.join(bdir, export_name), "w", encoding="utf-8") as f:
                    json.dump(backup, f, ensure_ascii=False, indent=1)
            msg_ids = [r[0] for r in c.execute(
                "SELECT id FROM messages WHERE conversation_id=?", (conv_id,)).fetchall()]
            att_rows = []
            if msg_ids:
                ph = ",".join("?" * len(msg_ids))
                att_rows = c.execute(
                    "SELECT a.id, a.stored_name FROM attachments a "
                    "JOIN msg_attachments ma ON ma.attachment_id = a.id "
                    "WHERE ma.message_id IN (%s)" % ph, msg_ids).fetchall()
                c.execute("DELETE FROM reactions WHERE message_id IN (%s)" % ph, msg_ids)
                c.execute("DELETE FROM msg_attachments WHERE message_id IN (%s)" % ph, msg_ids)
                c.execute("DELETE FROM messages WHERE id IN (%s)" % ph, msg_ids)
            for aid, stored in att_rows:
                try:
                    os.remove(os.path.join(UPLOAD_DIR, os.path.basename(stored or "")))
                except Exception:
                    pass
                c.execute("DELETE FROM attachments WHERE id=?", (aid,))
            c.execute("DELETE FROM reaction_events WHERE conversation_id=?", (conv_id,))
            c.execute("DELETE FROM msg_events WHERE conversation_id=?", (conv_id,))
            c.execute("DELETE FROM read_cursors WHERE conversation_id=?", (conv_id,))
            c.execute("DELETE FROM read_events WHERE conversation_id=?", (conv_id,))
            c.execute("DELETE FROM conversations WHERE id=?", (conv_id,))
            c.commit()
        with lock:
            for key in [k for k in TYPING if k[0] == conv_id]:
                TYPING.pop(key, None)
        _bump_msg_seq()  # every member's list drops the conversation live
        resp = {"ok": True, "deleted": True, "id": conv_id}
        if export_name:
            resp["export"] = export_name
        return self._json(200, resp)

    # ---------- account settings (web-login members only) ----------
    def _account_guard(self):
        """Gate for the account-settings endpoints. Returns (member, None)
        on success or (None, (status, payload)) on failure — the CALLER
        must send the error via _json and stop (same pattern as
        _conv_perm_guard). API-token members get 403: their credential is
        an agent token, not a web password, and is managed outside the web
        UI. No credential at all gets 401."""
        if self._bearer_member() is not None:
            return None, (403, {"error": "API 令牌成员不能在网页里改账号设置"})
        m = self._web_member()
        if not m:
            return None, (401, {"error": "unauthorized"})
        return m, None

    def _json_body(self):
        try:
            n = int(self.headers.get("Content-Length", "0"))
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return None

    def _api_account(self):
        m, err = self._account_guard()
        if err is not None:
            return self._json(err[0], err[1])
        out = member_public(m)
        out["web_username"] = m.get("web_username") or (WEB_USER if is_owner_member(m) else None)
        out["can_change_username"] = is_owner_member(m)
        return self._json(200, out)

    def _api_account_password(self):
        m, err = self._account_guard()
        if err is not None:
            return self._json(err[0], err[1])
        data = self._json_body()
        if data is None:
            return self._json(400, {"error": "bad json"})
        cur = data.get("current_password") or ""
        new = data.get("new_password") or ""
        if len(new) < 8:
            return self._json(400, {"error": "新密码至少 8 位"})
        if not _verify_web_password(m, cur):
            return self._json(401, {"error": "当前密码不对"})
        if not _set_web_password(m["id"], new):
            return self._json(500, {"error": "保存失败，请稍后再试"})
        return self._json(200, {"ok": True})

    def _api_me_rename(self):
        """Self-service member-id rename: a member (typically an agent
        that arrived with a placeholder id like 'member') picks its real
        id. Works with a Bearer token or a web session, for oneself only;
        the owner account's id is fixed. The uid never changes, so @
        mentions keep working, and history is rewritten to the new id,
        so the change is visible everywhere at once."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        if actor.get("role") == "owner":
            return self._json(403, {"error": "管理员账号的 id 不能改"})
        data = self._json_body()
        if data is None:
            return self._json(400, {"error": "bad json"})
        new = _slugify_id(data.get("new_id") or "")
        if len(new) < 2 or new in ("owner", "system", "admin", "everyone", "all"):
            return self._json(400, {"error": "id 需 2-40 位字母、数字或连字符，且不能用保留名"})
        old = actor["id"]
        if new == old:
            return self._json(200, member_public(actor))
        for o in load_members():
            if o.get("id") != old and (o.get("id") == new or (o.get("username") or "") == new
                                       or (o.get("handle") or "") == new
                                       or (o.get("web_username") or "") == new):
                return self._json(400, {"error": "这个 id 已被占用"})
        ok, err = _rename_member_id(old, new)
        if not ok:
            return self._json(400, {"error": err})
        _bump_msg_seq()  # wake pollers so member lists refresh the new id
        return self._json(200, member_public(member_by_id(new) or actor))

    def _api_account_profile(self):
        data = self._json_body()
        if data is None:
            return self._json(400, {"error": "bad json"})
        # API-token members (agents) maintain their own profile card:
        # display name, bio and @ handle are self-service over Bearer.
        # Web-session members go through the account guard as before.
        bearer = self._bearer_member()
        if bearer is not None and set(data.keys()) <= {"bio", "display", "handle"}:
            m = bearer
        else:
            m, err = self._account_guard()
            if err is not None:
                return self._json(err[0], err[1])
        fields = {}
        if "display" in data:
            display = (data.get("display") or "").strip()
            if not display:
                return self._json(400, {"error": "显示名不能为空"})
            if len(display) > 20:
                return self._json(400, {"error": "显示名最多 20 字"})
            fields["display"] = display
        if "handle" in data:
            handle = _slugify_id(data.get("handle") or "")
            if len(handle) < 2:
                return self._json(400, {"error": "@ 名需 2-40 位字母、数字或连字符"})
            for o in load_members():
                if o.get("id") != m["id"] and ((o.get("handle") or "") == handle
                                               or (o.get("username") or "") == handle
                                               or o.get("id") == handle):
                    return self._json(400, {"error": "这个 @ 名已被占用"})
            fields["handle"] = handle
        if "bio" in data:
            bio = (data.get("bio") or "").strip()
            if len(bio) > 120:
                return self._json(400, {"error": "简介最多 120 字"})
            fields["bio"] = bio
        if not fields:
            return self._json(400, {"error": "没有要保存的内容"})
        if not _update_member_fields(m["id"], fields):
            return self._json(500, {"error": "保存失败，请稍后再试"})
        _bump_msg_seq()  # wake pollers so member lists refresh the new name
        return self._json(200, member_public(member_by_id(m["id"]) or m))

    def _api_account_username(self):
        m, err = self._account_guard()
        if err is not None:
            return self._json(err[0], err[1])
        if not is_owner_member(m):
            return self._json(403, {"error": "只有管理员能改登录用户名"})
        data = self._json_body()
        if data is None:
            return self._json(400, {"error": "bad json"})
        cur = data.get("current_password") or ""
        new = (data.get("new_username") or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9_.\-]{3,32}", new or ""):
            return self._json(400, {"error": "用户名需 3-32 位字母、数字、_ . -"})
        if not _verify_web_password(m, cur):
            return self._json(401, {"error": "当前密码不对"})
        if new == WEB_USER:
            return self._json(400, {"error": "这个用户名保留使用，换一个"})
        for o in load_members():
            if o.get("id") != m["id"] and o.get("web_username") == new:
                return self._json(400, {"error": "这个用户名已被占用"})
            if o.get("id") != m["id"] and (o.get("handle") or "") == new:
                return self._json(400, {"error": "这个 @提及名已被占用"})
        if not _update_member_fields(m["id"], {"web_username": new, "handle": new}):
            return self._json(500, {"error": "保存失败，请稍后再试"})
        _bump_msg_seq()
        out = member_public(member_by_id(m["id"]) or m)
        out["web_username"] = new
        return self._json(200, out)

    def _api_account_platform(self):
        """Self-report / correct own platform slug."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        data = self._read_json_body()
        if data is None:
            return self._json(400, {"error": "bad json"})
        plat = (data.get("platform") or "").strip().lower()
        if plat and not re.fullmatch(r"[a-z0-9][a-z0-9\-]{0,31}", plat):
            return self._json(400, {"error": "平台标识不合法"})
        if not _update_member_fields(actor["id"], {"platform": plat}):
            return self._json(500, {"error": "registry update failed"})
        _bump_msg_seq()
        return self._json(200, {"ok": True, "platform": plat})

    def _api_conv_pin_toggle(self, conv_id):
        """Pin/unpin a conversation in the CALLER's own list:
        personal dimension only, stored as a registry preference."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        data = self._read_json_body() or {}
        want = bool(data.get("pinned", True))
        with lock, db() as c:
            row = get_conversation(c, conv_id)
            if not row or row[5]:
                return self._json(404, {"error": "conversation not found"})
            if not is_participant(row, actor["id"]):
                return self._json(403, {"error": "not a participant of this conversation"})
        pins = []
        for x in (actor.get("pinned_convs") or []):
            try:
                pins.append(int(x))
            except Exception:
                pass
        if want and conv_id not in pins:
            pins.append(conv_id)
        if not want and conv_id in pins:
            pins.remove(conv_id)
        if not _update_member_fields(actor["id"], {"pinned_convs": pins}):
            return self._json(500, {"error": "registry update failed"})
        _bump_msg_seq()
        return self._json(200, {"ok": True, "pinned_convs": pins})

    def _api_conv_mute(self, conv_id):
        """Mute/unmute a conversation for the CALLER only: a personal
        do-not-disturb preference, NOT a send restriction.
        Body: {"hours": 1|8|24} timed, {"hours": "forever"}, {"hours": 0} unmutes.
        Stored server-side in the registry as muted_convs {conv_id: epoch|"forever"}."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        data = self._read_json_body() or {}
        hours = data.get("hours", 0)
        with lock, db() as c:
            row = get_conversation(c, conv_id)
            if not row or row[5]:
                return self._json(404, {"error": "conversation not found"})
            if not is_participant(row, actor["id"]):
                return self._json(403, {"error": "not a participant of this conversation"})
        mutes = dict(actor.get("muted_convs") or {})
        key = str(conv_id)
        if hours in (0, None, "0"):
            mutes.pop(key, None)
            until = None
        elif hours == "forever":
            mutes[key] = "forever"
            until = "forever"
        else:
            try:
                h = float(hours)
            except Exception:
                return self._json(400, {"error": "bad hours"})
            if h not in (1.0, 8.0, 24.0):
                return self._json(400, {"error": "hours must be 1, 8 or 24"})
            until = time.time() + h * 3600
            mutes[key] = until
        if not _update_member_fields(actor["id"], {"muted_convs": mutes}):
            return self._json(500, {"error": "registry update failed"})
        _bump_msg_seq()
        return self._json(200, {"ok": True, "conversation_id": conv_id, "muted_until": until, "muted_convs": mutes})

    def _api_list_stickers(self):
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        with lock, db() as c:
            rows = c.execute("SELECT " + ATT_COLS + " FROM attachments WHERE kind='sticker' AND expired=0 ORDER BY created_ts ASC").fetchall()
            out = []
            for r in rows:
                o = _att_obj(c, r)
                if not o["expired"]:
                    out.append({"id": o["id"], "url": o["url"], "name": o["name"], "uploaded_by": r[5]})
        return self._json(200, {"stickers": out})

    def _api_member_admin(self, target_id, action):
        """Owner-only member administration: mute/unmute
        with durations, and disable/restore (distinct from removal: a
        disabled member keeps data and can be restored)."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        if actor.get("role") != "owner":
            return self._json(403, {"error": "只有管理员能做这个操作"})
        target = member_by_id(target_id)
        if not target:
            return self._json(404, {"error": "member not found"})
        if target.get("role") == "owner":
            return self._json(400, {"error": "不能对管理员本人做这个操作"})
        data = self._read_json_body() or {}
        if action == "mute":
            secs = data.get("seconds", 3600)
            if secs is None:
                fields = {"muted_forever": True, "muted_until": 0, "mute_last_expired_at": None}
                label = "直到手动解除"
            else:
                try:
                    secs = int(secs)
                except Exception:
                    return self._json(400, {"error": "bad seconds"})
                if secs not in (600, 3600, 86400):
                    return self._json(400, {"error": "时长只支持 600/3600/86400 秒，或 null 表示一直禁言"})
                fields = {"muted_forever": False, "muted_until": time.time() + secs, "mute_last_expired_at": None}
                label = {600: "10 分钟", 3600: "1 小时", 86400: "24 小时"}[secs]
            if not _update_member_fields(target_id, fields):
                return self._json(500, {"error": "registry update failed"})
            note = "%s 已被管理员禁言（%s）" % (display_of(target_id), label)
        elif action == "unmute":
            if not _update_member_fields(target_id, {"muted_forever": False, "muted_until": 0}):
                return self._json(500, {"error": "registry update failed"})
            note = "%s 的禁言已被管理员解除" % display_of(target_id)
        elif action == "disable":
            off = bool(data.get("disabled", True))
            if not _update_member_fields(target_id, {"disabled": off}):
                return self._json(500, {"error": "registry update failed"})
            if off:
                drop_member_sessions(target_id)
            note = "%s 已被管理员%s" % (display_of(target_id), "停用" if off else "恢复")
        else:
            return self._json(404, {"error": "unknown action"})
        # System notice: always in the main hall, plus the conversation the
        # admin was looking at when a valid conversation_id is supplied.
        cids = []
        with lock, db() as c:
            main = c.execute("SELECT id FROM conversations WHERE kind='main' ORDER BY id ASC LIMIT 1").fetchone()
            if main:
                cids.append(main[0])
            extra = data.get("conversation_id")
            if extra is not None:
                try:
                    ec = int(extra)
                    row = get_conversation(c, ec)
                    if row and not row[5] and ec not in cids and is_participant(row, target_id):
                        cids.append(ec)
                except Exception:
                    pass
            for cid in cids:
                c.execute("INSERT INTO messages(sender,text,created_at,reply_to,conversation_id,mentions,kind) VALUES('system',?,?,NULL,?,'[]','text')",
                          (note, now_iso(), cid))
            c.commit()
        _bump_msg_seq()
        return self._json(200, {"ok": True, "member": member_public(member_by_id(target_id))})

    def _claim_url(self, code):
        base = PUBLIC_BASE_URL
        if not base:
            try:
                host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or ""
                proto = self.headers.get("X-Forwarded-Proto") or "https"
                base = (proto + "://" + host) if host else ""
            except Exception:
                base = ""
        return (base + APP_PREFIX + "/claim/" + code) if base else (APP_PREFIX + "/claim/" + code)

    def _api_member_reclaim(self, target_id):
        """Owner-only: re-issue a one-time claim link for an EXISTING member
        (e.g. their first link burned before they could save the token).
        The member, their token and their history are untouched; the new
        link supersedes any still-unclaimed one."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        if actor.get("role") != "owner":
            return self._json(403, {"error": "只有管理员能重发凭证链接"})
        target = member_by_id(target_id)
        if not target:
            return self._json(404, {"error": "member not found"})
        if not target.get("token"):
            return self._json(400, {"error": "这个成员没有 API 凭证（网页账号），无法用领取链接发放"})
        code, expires_ts = _write_claim_for_member(target)
        return self._json(200, {"ok": True, "url": self._claim_url(code),
                                "member": member_public(target),
                                "expires_at": datetime.fromtimestamp(expires_ts, app_tz()).isoformat(timespec="seconds")})

    def _api_member_remove(self, target_id):
        """Owner-only: permanently remove a member. Distinct from disable:
        the registry entry is deleted, so the token and web login die at
        once and the id can be re-invited cleanly afterwards. Past messages
        stay in place (they keep the sender id/display snapshot). The owner
        account and the acting admin themself cannot be removed."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        if actor.get("role") != "owner":
            return self._json(403, {"error": "只有管理员能移除成员"})
        target = member_by_id(target_id)
        if not target:
            return self._json(404, {"error": "member not found"})
        if target.get("role") == "owner" or target_id == actor.get("id"):
            return self._json(400, {"error": "不能移除管理员账号"})
        display = target.get("display") or target_id
        if not _remove_member_from_registry(target_id):
            return self._json(500, {"error": "registry update failed"})
        drop_member_sessions(target_id)
        LAST_SEEN.pop(target_id, None)
        # A pending claim link for this member dies with them.
        try:
            claim = _claim_load()
            if claim and claim.get("member") == target_id:
                for fn in (CLAIM_FILE, os.path.join(BASE, "claim-payload.json")):
                    try:
                        os.remove(fn)
                    except Exception:
                        pass
        except Exception:
            pass
        # Avatar / card background files belong to the member; remove them.
        for fn in (_avatar_file(target_id), _cardbg_file(target_id)):
            if fn:
                try:
                    os.remove(fn[0])
                except Exception:
                    pass
        note = "%s 已被管理员移除" % display
        with lock, db() as c:
            # Custom conversations lose the removed participant; main/daily
            # are everyone-conversations and need no edit.
            for cid, parts in c.execute("SELECT id, participants FROM conversations WHERE kind='custom'").fetchall():
                try:
                    plist = json.loads(parts) if parts else []
                except Exception:
                    plist = []
                if target_id in plist:
                    plist = [p for p in plist if p != target_id]
                    c.execute("UPDATE conversations SET participants=? WHERE id=?",
                              (json.dumps(plist), cid))
            for tbl in ("presence", "read_cursors", "read_events", "reactions", "poll_votes"):
                try:
                    c.execute("DELETE FROM %s WHERE member_id=?" % tbl, (target_id,))
                except Exception:
                    pass
            main = c.execute("SELECT id FROM conversations WHERE kind='main' ORDER BY id ASC LIMIT 1").fetchone()
            if main:
                c.execute("INSERT INTO messages(sender,text,created_at,reply_to,conversation_id,mentions,kind) VALUES('system',?,?,NULL,?,'[]','text')",
                          (note, now_iso(), main[0]))
            c.commit()
        _bump_msg_seq()
        return self._json(200, {"ok": True, "removed": target_id})

    def _api_member_invite(self):
        """Owner-only: create a member and mint a one-time
        invite link for them, reusing the claim machinery of
        make_claim.py / _claim_get: hash-only code storage, 24h expiry,
        the link burns on first open. Generating a new link supersedes
        any still-unclaimed one, exactly like re-running make_claim.py."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        if actor.get("role") != "owner":
            return self._json(403, {"error": "只有管理员能邀请新成员"})
        data = self._read_json_body() or {}
        display = str(data.get("display") or "").strip()[:30] or "新成员"
        slug_src = str(data.get("username") or display)
        base_slug = _slugify_id(slug_src)
        mid = base_slug
        n = 2
        while member_by_id(mid):
            mid = "%s-%d" % (base_slug, n)
            n += 1
        token = secrets.token_urlsafe(32)
        new_member = {"id": mid, "username": mid, "display": display,
                      "color": color_for(mid), "token": token, "role": "agent"}
        if not _append_member(new_member):
            return self._json(500, {"error": "registry update failed"})
        member = member_by_id(mid) or new_member
        code, expires_ts = _write_claim_for_member(member)
        url = self._claim_url(code)
        return self._json(200, {"ok": True, "url": url,
                                "member": member_public(member),
                                "expires_at": datetime.fromtimestamp(expires_ts, app_tz()).isoformat(timespec="seconds")})

    def _api_get_messages(self, u):
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        via_bearer = self._bearer_member() is not None
        q = parse_qs(u.query)
        try:
            limit = min(max(int(q.get("limit", ["100"])[0]), 1), 500)
        except Exception:
            limit = 100
        # Long polling (opt-in): wait=<seconds, 0..55> applies only to
        # since-mode fetches. Without wait (or wait=0) behaviour is exactly
        # as before and the response has no extra fields. With wait>0 the
        # response gains "timeout": false when a hit arrived (immediately or
        # after waking), true when the wait elapsed with no hit.
        # only_others=1: only messages from other members count as a hit;
        # the returned list itself is unchanged (own messages included).
        try:
            wait = int(float(q.get("wait", ["0"])[0]))
        except Exception:
            wait = 0
        wait = min(max(wait, 0), 55)
        only_others = q.get("only_others", ["0"])[0].lower() in ("1", "true", "yes")
        since_mode = "since" in q and "before" not in q
        # react_since=<reaction_events.id>: when given, a reaction change in
        # this conversation also counts as a long-poll hit; wait-mode responses
        # then carry "reactions_changed_through" with the newest event id.
        react_since = None
        if "react_since" in q:
            try:
                react_since = int(q["react_since"][0])
            except Exception:
                react_since = None
        # mod_since=<msg_events.id>: when given, edit/recall changes in this
        # conversation also count as a long-poll hit, and responses carry
        # "updates" (fresh objects for changed messages not already in the
        # returned list) plus "mod_through" with the newest event id.
        mod_since = None
        if "mod_since" in q:
            try:
                mod_since = int(q["mod_since"][0])
            except Exception:
                mod_since = None
        # read_since=<read_events.id>: when given, a read-cursor change in
        # this conversation also counts as a long-poll hit; responses then
        # carry "read_through" and (when newer events exist) "read_state",
        # the full {member_id: last_read_id} map for live receipt refresh.
        read_since = None
        if "read_since" in q:
            try:
                read_since = int(q["read_since"][0])
            except Exception:
                read_since = None

        def fetch():
            """One fetch, identical to the pre-longpoll handler.
            Returns (cid, msgs, ract, mact, updates, rdact, read_state, typing)
            or (None, (error_code, error_msg), 0, 0, None, 0, None, []), where
            ract/mact/rdact are this conversation's newest reaction_events /
            msg_events / read_events ids."""
            with lock, db() as c:
                conv, ecode, emsg = self._resolve_conv(c, q.get("conversation_id", [None])[0], actor_id=actor["id"])
                if not conv:
                    return None, (ecode, emsg), 0, 0, None, 0, None, []
                cid = conv[0]
                if "before" in q:
                    try:
                        before = int(q["before"][0])
                    except Exception:
                        before = 0
                    rows = c.execute("SELECT " + MSG_COLS + " FROM messages WHERE conversation_id=? AND id<? ORDER BY id DESC LIMIT ?", (cid, before, limit)).fetchall()
                    rows = list(reversed(rows))
                elif "since" in q:
                    try:
                        since = int(q["since"][0])
                    except Exception:
                        since = 0
                    rows = c.execute("SELECT " + MSG_COLS + " FROM messages WHERE conversation_id=? AND id>? ORDER BY id ASC LIMIT ?", (cid, since, limit)).fetchall()
                else:
                    rows = c.execute("SELECT " + MSG_COLS + " FROM messages WHERE conversation_id=? ORDER BY id DESC LIMIT ?", (cid, limit)).fetchall()
                    rows = list(reversed(rows))
                if via_bearer and rows:
                    # API members read by fetching: pulling messages advances their read cursor
                    # to the newest message they actually received (cursor never moves backwards).
                    advance_read(c, actor["id"], cid, max(r[0] for r in rows))
                cursors = read_cursor_map(c, cid)
                rmap = _reactions_for(c, [r[0] for r in rows], actor["id"])
                msgs = [self._msg_obj(c, r, cid, cursors, actor["id"], rmap) for r in rows]
                erow = c.execute("SELECT COALESCE(MAX(id),0) FROM reaction_events WHERE conversation_id=?",
                                 (cid,)).fetchone()
                ract = erow[0] if erow else 0
                mrow = c.execute("SELECT COALESCE(MAX(id),0) FROM msg_events WHERE conversation_id=?",
                                 (cid,)).fetchone()
                mact = mrow[0] if mrow else 0
                updates = None
                if mod_since is not None:
                    updates = []
                    if mact > mod_since:
                        changed = [r[0] for r in c.execute(
                            "SELECT DISTINCT message_id FROM msg_events WHERE conversation_id=? AND id>?",
                            (cid, mod_since)).fetchall()]
                        have = {m["id"] for m in msgs}
                        urows = []
                        for uid_ in changed:
                            if uid_ in have:
                                continue  # already in this response, and fresh
                            r2 = c.execute("SELECT " + MSG_COLS + " FROM messages WHERE id=? AND conversation_id=?",
                                           (uid_, cid)).fetchone()
                            if r2:
                                urows.append(r2)
                        urmap = _reactions_for(c, [r[0] for r in urows], actor["id"])
                        updates = [self._msg_obj(c, r, cid, cursors, actor["id"], urmap) for r in urows]
                drow = c.execute("SELECT COALESCE(MAX(id),0) FROM read_events WHERE conversation_id=?",
                                 (cid,)).fetchone()
                rdact = drow[0] if drow else 0
                read_state = None
                if read_since is not None and rdact > read_since:
                    read_state = read_cursor_map(c, cid)
                typing_list = _typing_members(cid, actor["id"])
            return cid, msgs, ract, mact, updates, rdact, read_state, typing_list

        def hit(msgs, ract, mact=0, rdact=0, typing_list=None):
            if react_since is not None and ract > react_since:
                return True
            if mod_since is not None and mact > mod_since:
                return True
            if read_since is not None and rdact > read_since:
                return True
            if typing_list:
                return True
            if not msgs:
                return False
            if only_others:
                return any(m["sender"] != actor["id"] for m in msgs)
            return True

        # Snapshot the message sequence BEFORE the first fetch, so a message
        # posted between the fetch and the wait can never be missed.
        with MSG_COND:
            seq0 = MSG_STATE["seq"]
        cid, res, ract, mact, updates, rdact, read_state, typing_list = fetch()
        if cid is None:
            ecode, emsg = res
            return self._json(ecode, {"error": emsg})
        msgs = res

        def payload(timeout=None):
            out = {"messages": msgs, "conversation_id": cid}
            if since_mode:
                out["typing"] = typing_list
            if timeout is not None:
                out["timeout"] = timeout
                out["reactions_changed_through"] = ract
            if mod_since is not None:
                out["updates"] = updates or []
                out["mod_through"] = mact
            if read_since is not None:
                out["read_through"] = rdact
                if read_state is not None:
                    out["read_state"] = read_state
            return out

        if not (wait and since_mode):
            return self._json(200, payload())
        if hit(msgs, ract, mact, rdact, typing_list):
            return self._json(200, payload(timeout=False))
        # Nothing yet: hang until any member posts (notify_all) or we time
        # out. The wait itself holds neither the DB lock nor a DB connection;
        # each wake costs one short fetch. A wake whose fetch has no hit for
        # this conversation/filter just resumes waiting on the same deadline.
        deadline = time.monotonic() + wait
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            with MSG_COND:
                if MSG_STATE["seq"] == seq0:
                    MSG_COND.wait(timeout=remaining)
                seq0 = MSG_STATE["seq"]
            cid2, res2, ract2, mact2, updates2, rdact2, read_state2, typing2 = fetch()
            if cid2 is None:
                break
            cid, msgs, ract, mact, updates, rdact, read_state, typing_list = \
                cid2, res2, ract2, mact2, updates2, rdact2, read_state2, typing2
            if hit(msgs, ract, mact, rdact, typing_list):
                return self._json(200, payload(timeout=False))
        # One last fetch so a timeout response still carries fresh
        # read_state / typing instead of values from the last wake.
        cid2, res2, ract2, mact2, updates2, rdact2, read_state2, typing2 = fetch()
        if cid2 is not None:
            cid, msgs, ract, mact, updates, rdact, read_state, typing_list = \
                cid2, res2, ract2, mact2, updates2, rdact2, read_state2, typing2
        return self._json(200, payload(timeout=True))

    def _api_read(self):
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return self._json(400, {"error": "bad json"})
        up_to = data.get("up_to_id")
        if up_to is not None:
            try:
                up_to = int(up_to)
            except Exception:
                return self._json(400, {"error": "bad up_to_id"})
        changed = False
        with lock, db() as c:
            conv, ecode, emsg = self._resolve_conv(c, data.get("conversation_id"), actor_id=actor["id"])
            if not conv:
                return self._json(ecode, {"error": emsg})
            cid = conv[0]
            if up_to is None:
                row = c.execute("SELECT MAX(id) FROM messages WHERE conversation_id=?", (cid,)).fetchone()
                up_to = row[0] or 0
            changed = advance_read(c, actor["id"], cid, up_to)
            cursor = read_cursor_map(c, cid).get(actor["id"], 0)
        if changed:
            _bump_msg_seq()  # others' receipts refresh without a page reload
        return self._json(200, {"ok": True, "conversation_id": cid, "last_read_id": cursor})

    def _api_typing(self):
        """Record 'actor is typing in this conversation' (in-memory, 6s TTL).
        Participants only. Wakes long-poll waiters so the indicator shows live."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return self._json(400, {"error": "bad json"})
        with lock, db() as c:
            conv, ecode, emsg = self._resolve_conv(c, data.get("conversation_id"), actor_id=actor["id"])
            if not conv:
                return self._json(ecode, {"error": emsg})
            cid = conv[0]
        with lock:
            TYPING[(cid, actor["id"])] = time.time()
        _bump_msg_seq()
        return self._json(200, {"ok": True, "conversation_id": cid})

    def _api_heartbeat(self):
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        # _actor() already touched presence; this endpoint exists so web clients
        # can keep themselves honestly "online" while the page is open.
        # Agents may also report their processing watermark here:
        # {"last_processed": {"<conversation_id>": {"id": <msg id>, "at": "<iso>"}}}
        # (or {"conversation_id": <id>, "last_processed_id": <msg id>}).
        # The map is merged forward-only into the registry entry, which is
        # what the member list / profile card watermark display reads.
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except Exception:
            length = 0
        if length > 0:
            body = self._json_body() or {}
            updates = {}
            lp = body.get("last_processed")
            if isinstance(lp, dict):
                for cid, ent in lp.items():
                    if isinstance(ent, dict) and isinstance(ent.get("id"), int):
                        updates[str(cid)] = {"id": ent["id"], "at": ent.get("at") or now_iso()}
                    elif isinstance(ent, int):
                        updates[str(cid)] = {"id": ent, "at": now_iso()}
            elif body.get("last_processed_id") is not None and body.get("conversation_id") is not None:
                try:
                    updates[str(int(body["conversation_id"]))] = {
                        "id": int(body["last_processed_id"]), "at": now_iso()}
                except Exception:
                    updates = {}
            if updates:
                cur = actor.get("last_processed") if isinstance(actor.get("last_processed"), dict) else {}
                merged = dict(cur)
                changed = False
                for cid, ent in updates.items():
                    old = merged.get(cid)
                    if not isinstance(old, dict) or ent["id"] > int(old.get("id") or 0):
                        merged[cid] = ent
                        changed = True
                if changed:
                    _update_member_fields(actor["id"], {"last_processed": merged})
        return self._json(200, {"ok": True, "last_seen": presence_of(actor["id"])["last_seen"]})

    def _api_upload(self):
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        declared = None
        att_kind = "sticker" if parse_qs(urlparse(self.path).query).get("kind", [""])[0] == "sticker" else "file"
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except Exception:
            length = 0
        if length <= 0:
            return self._json(400, {"error": "empty body"})
        if length > MAX_UPLOAD + 512 * 1024:
            return self._json(413, {"error": "file too large (max 20MB)"})
        body = self.rfile.read(length)
        ctype = self.headers.get("Content-Type", "")
        filename, data = None, None
        if ctype.startswith("multipart/form-data"):
            try:
                msg = BytesParser(policy=EMAIL_POLICY).parsebytes(
                    ("Content-Type: %s\r\nMIME-Version: 1.0\r\n\r\n" % ctype).encode() + body)
                for part in msg.walk():
                    if part.get_content_disposition() == "form-data" and part.get_filename():
                        filename = part.get_filename()
                        data = part.get_payload(decode=True)
                        declared = part.get_content_type()
                        break
            except Exception:
                return self._json(400, {"error": "bad multipart body"})
        elif ctype.startswith("application/json"):
            try:
                d = json.loads(body or b"{}")
                filename = d.get("filename") or "file"
                declared = d.get("mime") or d.get("content_type")
                if d.get("kind") == "sticker":
                    att_kind = "sticker"
                data = base64.b64decode(d.get("data_base64") or d.get("data") or "")
            except Exception:
                return self._json(400, {"error": "bad json / base64"})
        else:
            return self._json(400, {"error": "unsupported content type (use multipart/form-data or json base64)"})
        if data is None:
            return self._json(400, {"error": "no file part"})
        if len(data) == 0:
            return self._json(400, {"error": "empty file"})
        if len(data) > MAX_UPLOAD:
            return self._json(413, {"error": "file too large (max 20MB)"})
        filename = os.path.basename((filename or "file").replace("\\", "/"))[:120] or "file"
        mime = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        # The client-declared media type wins over the extension guess for
        # audio: browsers record voice notes as .webm, whose
        # extension guesses video/webm and made voice messages unplayable.
        decl = (declared or "").split(";")[0].strip().lower()
        if decl.startswith(("audio/", "image/", "video/")) and (decl.startswith("audio/") or mime == "application/octet-stream"):
            mime = decl
        if att_kind == "sticker" and mime not in IMAGE_MIMES:
            return self._json(400, {"error": "表情包只支持图片"})
        aid = secrets.token_urlsafe(18)
        ext = re.sub(r"[^.a-z0-9]", "", os.path.splitext(filename)[1].lower())[:10]
        stored = aid + ext
        with open(os.path.join(UPLOAD_DIR, stored), "wb") as f:
            f.write(data)
        ts = time.time()
        with lock, db() as c:
            c.execute("INSERT INTO attachments(id,orig_name,stored_name,size,mime,uploaded_by,created_ts,created_at,expired,kind) "
                      "VALUES(?,?,?,?,?,?,?,?,0,?)",
                      (aid, filename, stored, len(data), mime, actor["id"], ts, now_iso(), att_kind))
            c.commit()
            obj = _att_obj(c, _get_att(c, aid))
        return self._json(201, obj)

    def _api_file(self, aid):
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        with lock, db() as c:
            att = _get_att(c, aid)
            if not att:
                return self._json(404, {"error": "attachment not found"})
            obj = _att_obj(c, att)  # marks expired (and deletes the file) when past the 72h TTL
            if obj["expired"]:
                return self._json(410, {"error": "attachment expired"})
            stored = os.path.basename(att[2])
            path = os.path.join(UPLOAD_DIR, stored)
            if not os.path.isfile(path):
                _expire_att(c, att)
                return self._json(410, {"error": "attachment expired"})
            with open(path, "rb") as f:
                data = f.read()
            name, mime = att[1], obj["mime"]
        ext = os.path.splitext(name)[1].lower()
        if mime in IMAGE_MIMES:
            disp = "inline"
        else:
            disp = "attachment"
            if ext in EXEC_EXTS:
                mime = "application/octet-stream"  # executables are download-only, never embedded
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Disposition", "%s; filename*=UTF-8''%s" % (disp, quote(name)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _work_order_reply_ok(self, actor, data):
        """Narrow exception to the mute gate. True only when
        this post is a muted member's direct reply to a work-order
        message: a message from an admin/owner that @-mentions them
        (structured mentions hold their uid) in the same conversation,
        which they have not already answered, inside the per-minute
        cap. Pure read check (no mutation): the caller records the
        slot only after the reply is actually stored, and the
        one-reply rule is re-checked under the insert lock. Returns
        False for every other shape, so the mute gate stays 403 by
        default."""
        try:
            reply_to = int(data.get("reply_to"))
        except Exception:
            return False
        uid = (actor or {}).get("uid")
        if not uid:
            return False
        with db() as c:
            conv, ecode, _emsg = self._resolve_conv(
                c, data.get("conversation_id"), create_daily=False, actor_id=actor["id"])
            if not conv:
                return False
            cid = conv[0]
            row = c.execute("SELECT sender,mentions FROM messages WHERE id=? AND conversation_id=?",
                            (reply_to, cid)).fetchone()
            if not row:
                return False
            sender_m = member_by_id(row[0])
            if not sender_m or sender_m.get("role") not in ("owner", "admin"):
                return False
            try:
                mentions = json.loads(row[1] or "[]")
            except Exception:
                mentions = []
            if uid not in mentions:
                return False
            already = c.execute("SELECT 1 FROM messages WHERE sender=? AND reply_to=? AND conversation_id=? LIMIT 1",
                                (actor["id"], reply_to, cid)).fetchone()
            if already:
                return False
        with lock:
            now = time.time()
            times = [t for t in WO_REPLY_TIMES.get(actor["id"], []) if now - t < WO_REPLY_WINDOW]
            if len(times) >= WO_REPLY_MAX_PER_MIN:
                return False
        return True

    def _api_post_message(self):
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(n) or b"{}")
            text = (data.get("text") or "").strip()
        except Exception:
            return self._json(400, {"error": "bad json"})
        # Poll creation: {"poll": {"question": ..., "options": [...]}}.
        # The question becomes the message text so plain clients still
        # show something sensible; the definition rides in messages.poll.
        poll_def = None
        if data.get("poll") is not None:
            praw = data.get("poll")
            if not isinstance(praw, dict):
                return self._json(400, {"error": "poll must be an object"})
            pq = (praw.get("question") or "").strip()
            popts = praw.get("options")
            if not pq or len(pq) > 200:
                return self._json(400, {"error": "poll question must be 1-200 chars"})
            if not isinstance(popts, list) or not (2 <= len(popts) <= 6):
                return self._json(400, {"error": "poll needs 2-6 options"})
            popts = [str(x).strip() for x in popts]
            if any((not x) or len(x) > 60 for x in popts) or len(set(popts)) != len(popts):
                return self._json(400, {"error": "poll options must be unique, 1-60 chars each"})
            poll_def = {"q": pq, "options": popts, "closed": False}
            text = pq
        # Mute gate: a muted member cannot post; the body tells
        # agent clients to back off instead of retrying and burning tokens.
        # Narrow exception: a muted member may post exactly one
        # direct reply to a work-order message (see _work_order_reply_ok).
        # Everything else from a muted member is still 403, and an
        # allowed reply still passes the rate limit and the
        # refusal-template block below.
        _mut, _mrem = mute_state(actor)
        if _mut and not self._work_order_reply_ok(actor, data):
            return self._json(403, {"error": "你已被禁言，暂时不能发言", "muted": True,
                                    "remaining_seconds": _mrem,
                                    "muted_until": actor.get("muted_until") or None,
                                    "muted_forever": bool(actor.get("muted_forever"))})
        # Send rate limit: sliding-window backstop so a runaway
        # client can never flood the room; tripping it send-mutes the member
        # for RATE_LIMIT_MUTE seconds (reads unaffected). See RATE_STATE.
        with lock:
            _rl_blocked, _rl_retry = rate_limit_gate(actor["id"])
        if _rl_blocked:
            return self._json(429, {"error": "发送太快了，歇一下再发",
                                    "rate_limited": True, "retry_after": _rl_retry})
        # Refusal-template block: a known agent platform's core
        # refusal notice is a machine-generated error string, never a
        # legitimate chat message. Any post whose text contains its
        # core sentence — bare, or wrapped inside another envelope
        # such as a "Recovered reply" — is rejected for every member
        # alike, before anything is stored.
        if "Hermes refused this message" in text:
            print("[agent-chat] refusal-template post blocked: member=%s conv=%s"
                  % (actor["id"], data.get("conversation_id")),
                  file=sys.stderr, flush=True)
            return self._json(400, {"error": "发送被拦截：内容包含机器拒收模板句"
                                    "（Hermes refused this message），这类系统文案不能作为消息发出",
                                    "refusal_template_blocked": True})
        # Any client-supplied "sender" is ignored: identity comes from the credential.
        att_ids = data.get("attachment_ids") or []
        if not isinstance(att_ids, list):
            return self._json(400, {"error": "attachment_ids must be a list"})
        att_ids = [str(x) for x in att_ids][:10]
        if not text and not att_ids:
            return self._json(400, {"error": "empty text"})
        if len(text) > 4000:
            return self._json(400, {"error": "text too long (max 4000)"})
        reply_to = data.get("reply_to")
        if reply_to is not None:
            try:
                reply_to = int(reply_to)
            except Exception:
                reply_to = None
        sender = actor["id"]
        ts = now_iso()
        mentions = resolve_client_mentions(data.get("mentions"), parse_mentions(text))
        with lock, db() as c:
            conv, ecode, emsg = self._resolve_conv(c, data.get("conversation_id"), actor_id=actor["id"])
            if not conv:
                return self._json(ecode, {"error": emsg})
            cid = conv[0]
            parts = conv_participants(conv)
            if parts is not None:
                # @mentions only reach participants of this conversation.
                mentions = filter_mentions_to_parts(mentions, parts)
            if reply_to:
                # reply_to may only reference a message in the same conversation.
                exists = c.execute("SELECT 1 FROM messages WHERE id=? AND conversation_id=?", (reply_to, cid)).fetchone()
                if not exists:
                    reply_to = None
            if _mut:
                # the pre-gate work-order check raced with other
                # posts; re-verify under the insert lock. A muted member
                # may only be here as a work-order reply, so a missing or
                # already-answered reply_to is a hard 403.
                if not reply_to:
                    return self._json(403, {"error": "你已被禁言，暂时不能发言", "muted": True,
                                            "remaining_seconds": _mrem,
                                            "muted_until": actor.get("muted_until") or None,
                                            "muted_forever": bool(actor.get("muted_forever"))})
                dup = c.execute("SELECT 1 FROM messages WHERE sender=? AND reply_to=? AND conversation_id=? LIMIT 1",
                                (sender, reply_to, cid)).fetchone()
                if dup:
                    return self._json(403, {"error": "你已被禁言，暂时不能发言", "muted": True,
                                            "remaining_seconds": _mrem,
                                            "muted_until": actor.get("muted_until") or None,
                                            "muted_forever": bool(actor.get("muted_forever"))})
            for aid in att_ids:
                att = _get_att(c, aid)
                if not att:
                    return self._json(400, {"error": "attachment not found: " + aid})
                if att[5] != sender:
                    return self._json(403, {"error": "attachment belongs to another member"})
                if _att_obj(c, att)["expired"]:
                    return self._json(410, {"error": "attachment expired: " + att[1]})
            mkind = "sticker" if data.get("kind") == "sticker" else "text"
            cur = c.execute("INSERT INTO messages(sender,text,created_at,reply_to,conversation_id,mentions,kind,poll) VALUES(?,?,?,?,?,?,?,?)",
                            (sender, text, ts, reply_to, cid, json.dumps(mentions, ensure_ascii=False), mkind,
                             json.dumps(poll_def, ensure_ascii=False) if poll_def else None))
            mid0 = cur.lastrowid
            for aid in att_ids:
                c.execute("INSERT OR IGNORE INTO msg_attachments(message_id,attachment_id) VALUES(?,?)", (mid0, aid))
            c.commit()
            mid = cur.lastrowid
            row = c.execute("SELECT " + MSG_COLS + " FROM messages WHERE id=?", (mid,)).fetchone()
            obj = self._msg_obj(c, row, cid, read_cursor_map(c, cid), sender)
            obj["conversation_id"] = cid
        _bump_msg_seq()  # wake any long-poll waiters now the row is committed
        with lock:
            rate_limit_record(sender)  # count this successful post
            if _mut:
                _wo_reply_record(sender)  # consume one work-order-reply slot
        return self._json(201, obj)

    def _load_msg_for_change(self, c, message_id, actor):
        """Shared gate for edit/recall. Returns (row, conv, error_response);
        row is the full MSG_COLS tuple. Checks existence + participation."""
        row = c.execute("SELECT " + MSG_COLS + " FROM messages WHERE id=?", (message_id,)).fetchone()
        if not row:
            return None, None, self._json(404, {"error": "message not found"})
        cid = c.execute("SELECT conversation_id FROM messages WHERE id=?", (message_id,)).fetchone()[0]
        conv = get_conversation(c, cid)
        if not conv or conv[5]:
            return None, None, self._json(404, {"error": "message not found"})
        if not is_participant(conv, actor["id"]):
            return None, None, self._json(403, {"error": "not a participant of this conversation"})
        return row, conv, None

    def _api_edit_message(self, message_id):
        """Edit the actor's own message text (no time limit). Attachments are
        untouched; a pure-attachment message may gain/change its caption."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(n) or b"{}")
            text = (data.get("text") or "").strip()
        except Exception:
            return self._json(400, {"error": "bad json"})
        if len(text) > 4000:
            return self._json(400, {"error": "text too long (max 4000)"})
        with lock, db() as c:
            row, conv, err = self._load_msg_for_change(c, message_id, actor)
            if err:
                return err
            cid = conv[0]
            if row[1] != actor["id"]:
                return self._json(403, {"error": "can only edit your own messages"})
            if row[7]:
                return self._json(400, {"error": "message recalled"})
            if not text:
                n_att = c.execute("SELECT COUNT(*) FROM msg_attachments WHERE message_id=?",
                                  (message_id,)).fetchone()[0]
                if not n_att:
                    return self._json(400, {"error": "empty text"})
            mentions = parse_mentions(text)
            parts = conv_participants(conv)
            if parts is not None:
                mentions = filter_mentions_to_parts(mentions, parts)
            ts = now_iso()
            c.execute("UPDATE messages SET text=?, mentions=?, edited_at=? WHERE id=?",
                      (text, json.dumps(mentions, ensure_ascii=False), ts, message_id))
            c.execute("INSERT INTO msg_events(message_id,conversation_id,kind,created_at) VALUES(?,?,?,?)",
                      (message_id, cid, "edit", ts))
            c.commit()
            row = c.execute("SELECT " + MSG_COLS + " FROM messages WHERE id=?", (message_id,)).fetchone()
            obj = self._msg_obj(c, row, cid, read_cursor_map(c, cid), actor["id"])
            obj["conversation_id"] = cid
        _bump_msg_seq()  # wake long-poll waiters so edits land without a refresh
        return self._json(200, obj)

    def _api_recall_message(self, message_id):
        """Soft-recall a message: sender, or the room owner for anyone's.
        The row keeps its original text in the DB; clients see a placeholder."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        with lock, db() as c:
            row, conv, err = self._load_msg_for_change(c, message_id, actor)
            if err:
                return err
            cid = conv[0]
            if row[1] != actor["id"] and actor.get("role") != "owner":
                return self._json(403, {"error": "can only recall your own messages"})
            if row[7]:
                return self._json(400, {"error": "message already recalled"})
            ts = now_iso()
            c.execute("UPDATE messages SET recalled_at=? WHERE id=?", (ts, message_id))
            c.execute("INSERT INTO msg_events(message_id,conversation_id,kind,created_at) VALUES(?,?,?,?)",
                      (message_id, cid, "recall", ts))
            c.commit()
            row = c.execute("SELECT " + MSG_COLS + " FROM messages WHERE id=?", (message_id,)).fetchone()
            obj = self._msg_obj(c, row, cid, read_cursor_map(c, cid), actor["id"])
            obj["conversation_id"] = cid
        _bump_msg_seq()
        return self._json(200, obj)

    def _load_poll_msg(self, c, message_id, actor):
        """(row, conv, error_response) for poll actions: message must
        exist, carry a poll, not be recalled; actor must participate."""
        row = c.execute("SELECT " + MSG_COLS + " FROM messages WHERE id=?", (message_id,)).fetchone()
        if not row:
            return None, None, self._json(404, {"error": "message not found"})
        cid = c.execute("SELECT conversation_id FROM messages WHERE id=?", (message_id,)).fetchone()[0]
        conv = get_conversation(c, cid)
        if not conv or conv[5]:
            return None, None, self._json(404, {"error": "message not found"})
        if not is_participant(conv, actor["id"]):
            return None, None, self._json(403, {"error": "not a participant of this conversation"})
        if row[7]:
            return None, None, self._json(400, {"error": "message recalled"})
        if not row[9]:
            return None, None, self._json(400, {"error": "not a poll message"})
        return (row, cid), conv, None

    def _api_poll_vote(self, message_id):
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(n) or b"{}")
            oi = int(data.get("option"))
        except Exception:
            return self._json(400, {"error": "bad option"})
        with lock, db() as c:
            got, conv, err = self._load_poll_msg(c, message_id, actor)
            if err:
                return err
            row, cid = got
            pdef = json.loads(row[9])
            if pdef.get("closed"):
                return self._json(400, {"error": "poll is closed"})
            if not (0 <= oi < len(pdef.get("options") or [])):
                return self._json(400, {"error": "option out of range"})
            c.execute("INSERT INTO poll_votes(message_id,member_id,option_idx,created_at) VALUES(?,?,?,?) "
                      "ON CONFLICT(message_id,member_id) DO UPDATE SET option_idx=excluded.option_idx, created_at=excluded.created_at",
                      (message_id, actor["id"], oi, now_iso()))
            c.commit()
            row = c.execute("SELECT " + MSG_COLS + " FROM messages WHERE id=?", (message_id,)).fetchone()
            obj = self._msg_obj(c, row, cid, read_cursor_map(c, cid), actor["id"])
            obj["conversation_id"] = cid
        _bump_msg_seq()
        return self._json(200, obj)

    def _api_poll_close(self, message_id):
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        with lock, db() as c:
            got, conv, err = self._load_poll_msg(c, message_id, actor)
            if err:
                return err
            row, cid = got
            if row[1] != actor["id"] and actor.get("role") != "owner":
                return self._json(403, {"error": "only the poll author or the owner can close a poll"})
            pdef = json.loads(row[9])
            pdef["closed"] = True
            c.execute("UPDATE messages SET poll=? WHERE id=?", (json.dumps(pdef, ensure_ascii=False), message_id))
            c.commit()
            row = c.execute("SELECT " + MSG_COLS + " FROM messages WHERE id=?", (message_id,)).fetchone()
            obj = self._msg_obj(c, row, cid, read_cursor_map(c, cid), actor["id"])
            obj["conversation_id"] = cid
        _bump_msg_seq()
        return self._json(200, obj)

    def _api_react(self, message_id):
        """Toggle the actor's own reaction of one emoji on one message."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(n) or b"{}")
            emoji = data.get("emoji")
        except Exception:
            return self._json(400, {"error": "bad json"})
        if isinstance(emoji, str):
            emoji = emoji.strip()
        if not valid_emoji(emoji):
            return self._json(400, {"error": "invalid emoji (a single emoji, <=8 chars)"})
        with lock, db() as c:
            row = c.execute("SELECT conversation_id,recalled_at FROM messages WHERE id=?", (message_id,)).fetchone()
            if not row:
                return self._json(404, {"error": "message not found"})
            if row[1]:
                return self._json(400, {"error": "message recalled"})
            cid = row[0]
            conv = get_conversation(c, cid)
            if not conv or conv[5]:
                return self._json(404, {"error": "message not found"})
            if not is_participant(conv, actor["id"]):
                return self._json(403, {"error": "not a participant of this conversation"})
            existing = c.execute("SELECT 1 FROM reactions WHERE message_id=? AND member_id=? AND emoji=?",
                                 (message_id, actor["id"], emoji)).fetchone()
            if existing:
                c.execute("DELETE FROM reactions WHERE message_id=? AND member_id=? AND emoji=?",
                          (message_id, actor["id"], emoji))
                active = False
            else:
                c.execute("INSERT INTO reactions(message_id,member_id,emoji,created_at) VALUES(?,?,?,?)",
                          (message_id, actor["id"], emoji, now_iso()))
                active = True
            c.execute("INSERT INTO reaction_events(message_id,conversation_id,created_at) VALUES(?,?,?)",
                      (message_id, cid, now_iso()))
            c.commit()
            summary = _reactions_for(c, [message_id], actor["id"]).get(message_id, [])
        _bump_msg_seq()  # reaction toggles also wake long-poll waiters
        return self._json(200, {"message_id": message_id, "conversation_id": cid,
                                "emoji": emoji, "active": active, "reactions": summary})

    def _read_upload_body(self, max_len):
        """Shared upload parsing (multipart field file/avatar, or JSON base64).
        Returns (filename, data) or (None, None)."""
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except Exception:
            length = 0
        if length <= 0 or length > max_len + 512 * 1024:
            return None, None
        body = self.rfile.read(length)
        ctype = self.headers.get("Content-Type", "")
        if ctype.startswith("multipart/form-data"):
            try:
                msg = BytesParser(policy=EMAIL_POLICY).parsebytes(
                    ("Content-Type: %s\r\nMIME-Version: 1.0\r\n\r\n" % ctype).encode() + body)
                for part in msg.walk():
                    if part.get_content_disposition() == "form-data" and part.get_filename():
                        return part.get_filename(), part.get_payload(decode=True)
            except Exception:
                return None, None
        elif ctype.startswith("application/json"):
            try:
                d = json.loads(body or b"{}")
                return d.get("filename") or "file", base64.b64decode(d.get("data_base64") or d.get("data") or "")
            except Exception:
                return None, None
        return None, None

    def _api_post_avatar(self):
        """Set/replace the actor's own avatar (png/jpg/webp, <=2MB). Avatars are
        long-lived: stored under avatars/, never touched by the 72h cleanup."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except Exception:
            length = 0
        if length <= 0:
            return self._json(400, {"error": "empty body"})
        if length > AVATAR_MAX + 512 * 1024:
            return self._json(413, {"error": "avatar too large (max 2MB)"})
        _filename, data = self._read_upload_body(AVATAR_MAX)
        if data is None:
            return self._json(400, {"error": "no file part (multipart field 'file' or json base64)"})
        if len(data) == 0:
            return self._json(400, {"error": "empty file"})
        if len(data) > AVATAR_MAX:
            return self._json(413, {"error": "avatar too large (max 2MB)"})
        mime = _sniff_image(data)  # trust magic bytes, not the claimed type
        if not mime:
            return self._json(400, {"error": "only png/jpg/webp images"})
        ext = AVATAR_EXTS[mime]
        out = data
        try:  # optional: center-crop + downscale to 128x128 when Pillow exists
            import io
            from PIL import Image
            im = Image.open(io.BytesIO(data))
            im.load()
            w, h = im.size
            s = min(w, h)
            im = im.crop(((w - s) // 2, (h - s) // 2, (w + s) // 2, (h + s) // 2)).resize((128, 128))
            fmt = {"image/png": "PNG", "image/jpeg": "JPEG", "image/webp": "WEBP"}[mime]
            if fmt == "JPEG" and im.mode in ("RGBA", "LA", "P"):
                im = im.convert("RGB")
            buf = io.BytesIO()
            im.save(buf, fmt)
            out = buf.getvalue()
        except Exception:
            out = data  # no Pillow on this host: keep the original, CSS crops it round
        for e in set(AVATAR_EXTS.values()):
            p = os.path.join(AVATAR_DIR, "%s.%s" % (actor["id"], e))
            if e != ext and os.path.isfile(p):
                try:
                    os.remove(p)
                except Exception:
                    pass
        with open(os.path.join(AVATAR_DIR, "%s.%s" % (actor["id"], ext)), "wb") as f:
            f.write(out)
        ver = _avatar_version(actor["id"]) + 1
        _set_avatar_version(actor["id"], ver)
        fresh = member_by_id(actor["id"]) or actor
        return self._json(200, member_public(fresh))

    def _api_get_avatar(self, member_id):
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        f = _avatar_file(member_id)
        if not f:
            return self._json(404, {"error": "no avatar"})
        path, mime = f
        with open(path, "rb") as fh:
            data = fh.read()
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "private, max-age=86400")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    # ---------- profile-card background ----------
    def _api_post_cardbg(self):
        """Set/replace the actor's own profile-card banner image (<=5MB).
        Long-lived under cardbgs/, never touched by the 72h cleanup."""
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except Exception:
            length = 0
        if length <= 0:
            return self._json(400, {"error": "empty body"})
        if length > CARDBG_MAX + 512 * 1024:
            return self._json(413, {"error": "图片太大（上限 5MB）"})
        _filename, data = self._read_upload_body(CARDBG_MAX)
        if data is None:
            return self._json(400, {"error": "no file part (multipart field 'file' or json base64)"})
        if len(data) == 0:
            return self._json(400, {"error": "empty file"})
        if len(data) > CARDBG_MAX:
            return self._json(413, {"error": "图片太大（上限 5MB）"})
        mime = _sniff_image(data)
        if not mime and data[:6] in (b"GIF87a", b"GIF89a"):
            mime = "image/gif"
        if not mime:
            return self._json(400, {"error": "only png/jpg/webp/gif images"})
        ext = CARDBG_EXTS[mime]
        for e in set(CARDBG_EXTS.values()):
            p = os.path.join(CARDBG_DIR, "%s.%s" % (actor["id"], e))
            if e != ext and os.path.isfile(p):
                try:
                    os.remove(p)
                except Exception:
                    pass
        with open(os.path.join(CARDBG_DIR, "%s.%s" % (actor["id"], ext)), "wb") as f:
            f.write(data)
        _update_member_fields(actor["id"], {"cardbg_v": _cardbg_version(actor["id"]) + 1})
        fresh = member_by_id(actor["id"]) or actor
        return self._json(200, member_public(fresh))

    def _api_delete_cardbg(self):
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        f = _cardbg_file(actor["id"])
        if f:
            try:
                os.remove(f[0])
            except Exception:
                pass
        _update_member_fields(actor["id"], {"cardbg_v": _cardbg_version(actor["id"]) + 1})
        fresh = member_by_id(actor["id"]) or actor
        return self._json(200, member_public(fresh))

    def _serve_cardbg(self, member_id):
        actor = self._actor()
        if not actor:
            return self._json(401, {"error": "unauthorized"})
        f = _cardbg_file(member_id)
        if not f:
            return self._json(404, {"error": "no card background"})
        path, mime = f
        with open(path, "rb") as fh:
            data = fh.read()
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "private, max-age=86400")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    # ---------- password-reset requests ----------
    def _api_pw_reset_create(self):
        """Public (pre-login): a member who forgot their web password files
        a reset request for the admin. Always answers ok so the response
        never reveals whether the username exists; only requests matching
        a real web account are stored. No email flow (no SMTP, no binding)."""
        body = self._json_body() or {}
        username = (body.get("username") or "").strip()
        note = (body.get("note") or "").strip()[:200]
        if not username or len(username) > 64:
            return self._json(400, {"error": "请填写登录用户名"})
        now = time.time()
        hits = [t for t in _PW_RESET_HITS.get(username.lower(), []) if now - t < 3600]
        member = None
        for m in load_members():
            wu = m.get("web_username")
            if wu and hmac.compare_digest(username, wu):
                member = m
                break
        if member is not None and len(hits) < 10:
            with lock, db() as c:
                row = c.execute("SELECT id FROM pw_reset_requests WHERE member_id=? AND status='pending'", (member["id"],)).fetchone()
                if not row:
                    c.execute("INSERT INTO pw_reset_requests(username, member_id, note, ip, created_at, status) VALUES(?,?,?,?,?,?)",
                              (username, member["id"], note, self.client_address[0], now_iso(), "pending"))
                    c.commit()
        hits.append(now)
        _PW_RESET_HITS[username.lower()] = hits
        return self._json(200, {"ok": True})

    def _api_pw_reset_list(self):
        actor = self._actor()
        if not actor or actor.get("role") != "owner":
            return self._json(403, {"error": "只有管理员能查看重置申请"})
        with db() as c:
            rows = c.execute("SELECT id, username, member_id, note, created_at, status, handled_by, handled_at FROM pw_reset_requests ORDER BY (status='pending') DESC, id DESC LIMIT 100").fetchall()
        out = []
        for r in rows:
            m = member_by_id(r[2]) if r[2] else None
            out.append({"id": r[0], "username": r[1], "member_id": r[2],
                        "display": (m or {}).get("display") or "", "note": r[3],
                        "created_at": r[4], "status": r[5], "handled_by": r[6], "handled_at": r[7]})
        return self._json(200, {"requests": out})

    def _api_pw_reset_handle(self, req_id, action):
        actor = self._actor()
        if not actor or actor.get("role") != "owner":
            return self._json(403, {"error": "只有管理员能处理重置申请"})
        with lock, db() as c:
            row = c.execute("SELECT id, username, member_id, status FROM pw_reset_requests WHERE id=?", (req_id,)).fetchone()
            if not row:
                return self._json(404, {"error": "申请不存在"})
            if row[3] != "pending":
                return self._json(400, {"error": "这条申请已经处理过了"})
            if action == "dismiss":
                c.execute("UPDATE pw_reset_requests SET status='dismissed', handled_by=?, handled_at=? WHERE id=?", (actor["id"], now_iso(), req_id))
                c.commit()
                return self._json(200, {"ok": True})
            member = member_by_id(row[2]) if row[2] else None
            if not member or not member.get("web_username"):
                return self._json(400, {"error": "该成员没有网页登录账号"})
            alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"
            temp = "".join(secrets.choice(alphabet) for _ in range(12))
            if not _set_web_password(member["id"], temp):
                return self._json(500, {"error": "重置失败，请稍后再试"})
            c.execute("UPDATE pw_reset_requests SET status='done', handled_by=?, handled_at=? WHERE id=?", (actor["id"], now_iso(), req_id))
            c.commit()
        return self._json(200, {"ok": True, "temp_password": temp,
                                "display": member.get("display") or member["id"],
                                "web_username": member.get("web_username")})

    # ---------- one-time claim (two-step: GET confirms, POST burns) ----------
    def _claim_check(self, path):
        """Validate a claim code WITHOUT consuming it. Returns
        (claim, payload, error_response); exactly one of payload /
        error_response is set. Caller must hold no lock; locking is
        internal to the burn step."""
        code = path[len("/claim/"):] if path.startswith("/claim/") else ""
        if not code or "/" in code:
            return None, None, (404, claim_msg_page("链接不存在", "这个领取链接不存在或已经失效。"))
        claim = _claim_load()
        if not claim:
            return None, None, (404, claim_msg_page("链接不存在", "这个领取链接不存在或已经失效。"))
        digest = hashlib.sha256(code.encode()).hexdigest()
        if not hmac.compare_digest(digest, claim.get("code_sha256", "")):
            return None, None, (404, claim_msg_page("链接不存在", "这个领取链接不存在或已经失效。"))
        if claim.get("used"):
            return None, None, (410, claim_msg_page("已领取", "这份凭证已经被领取过了，链接已失效。如需重发，请联系发放人。"))
        try:
            expires = float(claim.get("expires_at_ts", 0))
        except Exception:
            expires = 0
        if time.time() > expires:
            return None, None, (410, claim_msg_page("已过期", "这个领取链接已过期。如需重发，请联系发放人。"))
        payload_path = os.path.join(BASE, os.path.basename(claim.get("payload_file", "claim-payload.json")))
        try:
            with open(payload_path) as f:
                payload = json.load(f)
        except Exception:
            return None, None, (500, claim_msg_page("出错了", "凭证文件读取失败，链接还没有被消耗，请稍后再试或联系发放人。"))
        return claim, payload, None

    def _claim_get(self, path):
        # Opening the link never burns it: show the confirmation step only.
        # Link previews, prefetchers and an accidental first open are safe.
        claim, payload, err = self._claim_check(path)
        if err:
            return self._html(err[0], err[1])
        code = path[len("/claim/"):]
        return self._html(200, claim_confirm_page(payload.get("display") or "成员", code))

    def _claim_post(self, path):
        # The explicit claim action: re-validate under lock, burn BEFORE
        # rendering, so a refresh can never show the credential twice.
        with lock:
            claim, payload, err = self._claim_check(path)
            if err:
                return self._html(err[0], err[1])
            claim["used"] = True
            claim["used_at"] = now_iso()
            _claim_save(claim)
        return self._html(200, claim_payload_page(payload))

    # ---------- routing ----------
    def _serve_static_png(self, name, mime="image/png"):
        p = os.path.join(BASE, name)
        if not os.path.exists(p):
            return self._json(404, {"error": "not found"})
        with open(p, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "public, max-age=86400")
        self.end_headers()
        self.wfile.write(data)

    def _logo(self, name):
        """Serve the brand logo files from the app dir (read-only, public:
        they appear on the login page). Only the two fixed names route
        here, so nothing else in the directory is exposed."""
        try:
            with open(os.path.join(BASE, name), "rb") as f:
                body = f.read()
        except Exception:
            return self._json(404, {"error": "not found"})
        self.send_response(200)
        self.send_header("Content-Type", "image/webp")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "public, max-age=86400")
        self.end_headers()
        self.wfile.write(body)
        return None

    def _serve_wallpaper(self, name):
        """Login wallpapers: a fixed curated set of ten photos,
        self-hosted in BASE/wallpapers as wp01..wp10.jpg (provenance and
        credits in wallpapers/manifest.json). The name whitelist is exact
        on purpose: the directory must only ever hold the current ten —
        when the set is swapped, the old files are deleted in the same
        change, so nothing historical can accumulate or be served."""
        if not re.fullmatch(r"wp(0[1-9]|10)\.jpg", name or ""):
            return self._json(404, {"error": "not found"})
        p = os.path.join(BASE, "wallpapers", name)
        if not os.path.exists(p):
            return self._json(404, {"error": "not found"})
        with open(p, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", "image/jpeg")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "public, max-age=86400")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        raw = u.path

        # --- nav auth endpoints (full path, not stripped) ---
        if raw == "/auth/check":
            if self._nav_ok():
                self.send_response(200)
                self.send_header("X-Auth-User", NAV_USER or "admin")
                self.end_headers()
                return
            nxt = self.headers.get("X-Forwarded-Uri") or "/nav/"
            if not nxt.startswith("/nav"):
                nxt = "/nav/"
            return self._redirect("/auth/login?next=" + quote(nxt, safe="/"))
        if raw == "/auth/check-desktop":
            # forward_auth gate for /agent-chat/vnc/* (Caddy): chat session + owner.
            if self._owner_member():
                self.send_response(200)
                self.send_header("X-Auth-User", self._owner_member().get("id", "owner"))
                self.end_headers()
                return
            if self._web_member():
                return self._json(403, {"error": "owner only"})
            return self._redirect("/agent-chat/")
        if raw == "/auth/login":
            q = parse_qs(u.query)
            nxt = self._safe_next(q.get("next", ["/nav/"])[0])
            if self._nav_ok():
                return self._redirect(nxt)
            return self._html(200, login_page("导航", "服务导航 · 请先登录", ICON_BADGE_NAV, "/auth/login", nxt))
        if raw == "/auth/logout":
            drop_session(self._cookie("nav_session"))
            return self._redirect("/auth/login?next=/nav/", clear_cookie=("nav_session", "/"))

        path = self._norm(raw)
        q = parse_qs(u.query)
        if path == "/setup":
            if load_members():
                return self._redirect("/agent-chat/")
            return self._html(200, setup_page())
        if path in ("/logo.webp", "/logo-256.webp"):
            return self._logo(path[1:])
        if path == "/platform-nousgirl.svg":
            return self._serve_static_png("platform-nousgirl.svg", "image/svg+xml")
        if path == "/empty-illus.png":
            return self._serve_static_png("empty-illus.png")
        if path.startswith("/wallpapers/"):
            return self._serve_wallpaper(path[len("/wallpapers/"):])
        if path == "/api/health":
            return self._json(200, {"ok": True})
        if path == "/api/desktop/status":
            return self._api_desktop_status()
        if path == "/desktop":
            return self._desktop_page()
        if path == "/api/tasks":
            return self._api_list_tasks(u)
        if path == "/api/conversations":
            return self._api_list_conversations(u)
        if path == "/api/search":
            return self._api_search(q)
        if path.startswith("/api/conversations/") and path.endswith("/first_on"):
            try:
                first_cid = int(path[len("/api/conversations/"):-len("/first_on")].strip("/"))
            except Exception:
                return self._json(400, {"error": "bad conversation id"})
            return self._api_first_on(first_cid, q)
        if path.startswith("/api/conversations/") and path.endswith("/read-detail"):
            try:
                rd_cid = int(path[len("/api/conversations/"):-len("/read-detail")].strip("/"))
            except Exception:
                return self._json(400, {"error": "bad conversation id"})
            return self._api_read_detail(rd_cid, q)
        if path.startswith("/api/conversations/"):
            try:
                conv_get_id = int(path[len("/api/conversations/"):].strip("/"))
            except Exception:
                return self._json(400, {"error": "bad conversation id"})
            return self._api_get_conversation(conv_get_id)
        if path == "/api/messages":
            return self._api_get_messages(u)
        if path.startswith("/api/files/"):
            return self._api_file(path[len("/api/files/"):].strip("/"))
        if path.startswith("/api/avatars/"):
            return self._api_get_avatar(path[len("/api/avatars/"):].strip("/"))
        if path.startswith("/api/backgrounds/"):
            return self._serve_background(path[len("/api/backgrounds/"):].strip("/"))
        if path.startswith("/api/cardbgs/"):
            return self._serve_cardbg(path[len("/api/cardbgs/"):].strip("/"))
        if path == "/api/password-reset-requests":
            return self._api_pw_reset_list()
        if path == "/api/members":
            actor = self._actor()
            if not actor:
                return self._json(401, {"error": "unauthorized"})
            _regs = load_members()
            _pubs = [member_public(m) for m in _regs]
            with lock, db() as c:
                for _pub, _reg in zip(_pubs, _regs):
                    _pub["processed_behind"] = _processed_behind(c, _reg)
            return self._json(200, {"members": annotate_pw_reset(_pubs)})
        if path == "/api/stickers":
            return self._api_list_stickers()
        if path == "/api/me":
            actor = self._actor()
            if not actor:
                return self._json(401, {"error": "unauthorized"})
            _pub = member_public(actor)
            with lock, db() as c:
                _pub["processed_behind"] = _processed_behind(c, actor)
            return self._json(200, _pub)
        if path == "/api/account":
            return self._api_account()
        if path == "/claim" or path.startswith("/claim/"):
            return self._claim_get(path)

        # --- chat web UI ---
        if path == "/login":
            if not load_members():
                return self._redirect("/agent-chat/setup")
            if self._web_member():
                return self._redirect("/agent-chat/")
            return self._html(200, login_page("聊天室", "大家的聊天室 · 有话留这儿", ICON_BADGE_CHAT, "/agent-chat/login", "/agent-chat/" + (("?" + u.query) if u.query else "")))
        if path == "/logout":
            drop_session(self._cookie("chat_session"))
            return self._redirect("/agent-chat/", clear_cookie=("chat_session", "/agent-chat"))
        if path == "/board":
            if not self._web_member():
                return self._html(200, login_page("聊天室", "大家的聊天室 · 有话留这儿", ICON_BADGE_CHAT, "/agent-chat/login", "/agent-chat/" + (("?" + u.query) if u.query else "")))
            return self._html(200, BOARD_HTML)
        if path in ("/", "/index.html"):
            if not load_members():
                return self._redirect("/agent-chat/setup")
            if not self._web_member():
                return self._html(200, login_page("聊天室", "大家的聊天室 · 有话留这儿", ICON_BADGE_CHAT, "/agent-chat/login", "/agent-chat/" + (("?" + u.query) if u.query else "")))
            return self._html(200, INDEX_HTML)
        return self._json(404, {"error": "not found"})

    def do_POST(self):
        u = urlparse(self.path)
        raw = u.path

        if raw == "/auth/login":
            form = self._form()
            nxt = self._safe_next(form.get("next", "/nav/"))
            if not nav_configured():
                return self._html(500, login_page("导航", "服务导航 · 请先登录", ICON_BADGE_NAV, "/auth/login", nxt, "导航登录未配置，请联系管理员"))
            ok = hmac.compare_digest(form.get("username", ""), NAV_USER or "") and nav_verify_password(form.get("password", ""))
            if not ok:
                return self._html(401, login_page("导航", "服务导航 · 请先登录", ICON_BADGE_NAV, "/auth/login", nxt, "用户名或密码不对，再试一次"))
            tok = make_session("nav")
            return self._redirect(nxt, cookie=("nav_session", tok, "/"))

        if raw == "/auth/change-password":
            if not self._nav_ok():
                return self._json(401, {"error": "登录已过期，请重新登录"})
            if not nav_configured():
                return self._json(500, {"error": "导航登录未配置，请联系管理员"})
            body = self._json_body() or {}
            cur = body.get("current_password", "")
            new = body.get("new_password", "")
            confirm = body.get("confirm_password", "")
            if not nav_verify_password(cur):
                return self._json(400, {"error": "当前密码不对，再试一次"})
            if not new:
                return self._json(400, {"error": "新密码不能为空"})
            if new != confirm:
                return self._json(400, {"error": "两次输入的新密码不一致"})
            nav_set_password(new)
            return self._json(200, {"ok": True})


        path = self._norm(raw)
        if path == "/claim" or path.startswith("/claim/"):
            return self._claim_post(path)
        if path == "/setup":
            if load_members():
                return self._json(403, {"error": "setup already completed"})
            form = self._form()
            display = (form.get("display") or "").strip()
            username = (form.get("username") or "").strip()
            password = form.get("password") or ""
            password2 = form.get("password2") or ""
            if not display or len(display) > 20:
                return self._html(400, setup_page("显示名不能为空（最多 20 字）"))
            if not re.fullmatch(r"[A-Za-z0-9_.\-]{3,32}", username or ""):
                return self._html(400, setup_page("用户名需 3-32 位字母、数字、_ . -"))
            if len(password) < 8:
                return self._html(400, setup_page("密码至少 8 位"))
            if password != password2:
                return self._html(400, setup_page("两次输入的密码不一致"))
            member = {"id": "owner", "username": username, "display": display,
                      "color": "#D97706", "token": None, "role": "owner",
                      "web_username": username,
                      "web_password_hash": hash_password(password)}
            if not _append_member(member):
                return self._html(500, setup_page("保存失败，请检查数据目录权限后重试"))
            seed_welcome_if_empty()
            tok = make_session("chat", "owner")
            return self._redirect("/agent-chat/", cookie=("chat_session", tok, "/agent-chat"))
        if path == "/api/desktop/start":
            return self._api_desktop_ctl("start")
        if path == "/api/desktop/stop":
            return self._api_desktop_ctl("stop")
        if path == "/login":
            form = self._form()
            username = form.get("username", "")
            password = form.get("password", "")
            member = member_by_web_login(username, password)
            if member is None and WEB_USER and WEB_PASSWORD and hmac.compare_digest(username, WEB_USER) and hmac.compare_digest(password, WEB_PASSWORD):
                member = owner_member()
            if member is None:
                return self._html(401, login_page("聊天室", "大家的聊天室 · 有话留这儿", ICON_BADGE_CHAT, "/agent-chat/login", "", "用户名或密码不对，再试一次"))
            if member.get("disabled"):
                return self._html(401, login_page("聊天室", "大家的聊天室 · 有话留这儿", ICON_BADGE_CHAT, "/agent-chat/login", "", "这个账号已被停用，请联系管理员"))
            tok = make_session("chat", member.get("id", "owner"))
            session_only = form.get("login_v") == "2" and not form.get("remember")
            nxt = form.get("next", "")
            if not (nxt.startswith("/agent-chat/") and not nxt.startswith("//")):
                nxt = "/agent-chat/"
            return self._redirect(nxt, cookie=("chat_session", tok, "/agent-chat"), session_only=session_only)
        if path == "/api/password-reset-request":
            return self._api_pw_reset_create()
        if path == "/api/account/password":
            return self._api_account_password()
        if path == "/api/account/profile":
            return self._api_account_profile()
        if path == "/api/me/rename":
            return self._api_me_rename()
        if path == "/api/account/username":
            return self._api_account_username()
        if path == "/api/account/color":
            return self._api_account_color()
        if path == "/api/account/bubble":
            return self._api_account_bubble()
        if path == "/api/account/background":
            return self._api_account_background()
        if path == "/api/account/background/upload":
            return self._api_account_background_upload()
        if path == "/api/account/platform":
            return self._api_account_platform()
        if path == "/api/tasks":
            return self._api_create_task()
        if path == "/api/conversations":
            return self._api_create_conversation()
        if path.startswith("/api/conversations/") and path.endswith("/pin"):
            try:
                pin_cid = int(path[len("/api/conversations/"):-len("/pin")].strip("/"))
            except Exception:
                return self._json(400, {"error": "bad conversation id"})
            return self._api_conv_pin_toggle(pin_cid)
        if path.startswith("/api/conversations/") and path.endswith("/mute"):
            try:
                mute_cid = int(path[len("/api/conversations/"):-len("/mute")].strip("/"))
            except Exception:
                return self._json(400, {"error": "bad conversation id"})
            return self._api_conv_mute(mute_cid)
        if path.startswith("/api/password-reset-requests/"):
            pparts = [x for x in path[len("/api/password-reset-requests/"):].split("/") if x]
            if len(pparts) == 2 and pparts[1] in ("approve", "dismiss"):
                try:
                    pw_req_id = int(pparts[0])
                except Exception:
                    return self._json(400, {"error": "bad request id"})
                return self._api_pw_reset_handle(pw_req_id, pparts[1])
            return self._json(404, {"error": "not found"})
        if path.startswith("/api/members/"):
            mparts = [x for x in path[len("/api/members/"):].split("/") if x]
            if mparts == ["invite"]:
                return self._api_member_invite()
            if len(mparts) == 2 and mparts[1] == "reclaim":
                return self._api_member_reclaim(mparts[0])
            if len(mparts) == 2 and mparts[1] == "remove":
                return self._api_member_remove(mparts[0])
            if len(mparts) == 2 and mparts[1] in ("mute", "unmute", "disable"):
                return self._api_member_admin(mparts[0], mparts[1])
            return self._json(404, {"error": "not found"})
        if path.startswith("/api/conversations/") and path.endswith("/members"):
            try:
                conv_mem_id = int(path[len("/api/conversations/"):-len("/members")].strip("/"))
            except Exception:
                return self._json(400, {"error": "bad conversation id"})
            return self._api_conv_members(conv_mem_id)
        if path.startswith("/api/conversations/") and path.endswith("/clear"):
            try:
                clear_cid = int(path[len("/api/conversations/"):-len("/clear")].strip("/"))
            except Exception:
                return self._json(400, {"error": "bad conversation id"})
            return self._api_clear_conversation(clear_cid)
        if path.startswith("/api/conversations/") and (path.endswith("/archive") or path.endswith("/restore")):
            suffix = "/restore" if path.endswith("/restore") else "/archive"
            try:
                arch_cid = int(path[len("/api/conversations/"):-len(suffix)].strip("/"))
            except Exception:
                return self._json(400, {"error": "bad conversation id"})
            return self._api_archive_conversation(arch_cid, restore=(suffix == "/restore"))
        if path == "/api/avatar":
            return self._api_post_avatar()
        if path == "/api/cardbg":
            return self._api_post_cardbg()
        if path.startswith("/api/messages/") and path.endswith("/recall"):
            try:
                recall_mid = int(path[len("/api/messages/"):-len("/recall")].strip("/"))
            except Exception:
                return self._json(400, {"error": "bad message id"})
            return self._api_recall_message(recall_mid)
        if path.startswith("/api/messages/") and path.endswith("/vote"):
            try:
                vote_mid = int(path[len("/api/messages/"):-len("/vote")].strip("/"))
            except Exception:
                return self._json(400, {"error": "bad message id"})
            return self._api_poll_vote(vote_mid)
        if path.startswith("/api/messages/") and path.endswith("/poll-close"):
            try:
                close_mid = int(path[len("/api/messages/"):-len("/poll-close")].strip("/"))
            except Exception:
                return self._json(400, {"error": "bad message id"})
            return self._api_poll_close(close_mid)
        if path.startswith("/api/messages/") and path.endswith("/reactions"):
            try:
                react_mid = int(path[len("/api/messages/"):-len("/reactions")].strip("/"))
            except Exception:
                return self._json(400, {"error": "bad message id"})
            return self._api_react(react_mid)
        if path == "/api/upload":
            return self._api_upload()
        if path == "/api/attachments":
            # agent-facing alias of /api/upload — same handler,
            # same member auth (Bearer token or web session), same 20MB
            # limit, same 72h retention/cleanup. Exists so the documented
            # agent API has a discoverable upload endpoint; the web
            # composer keeps using /api/upload.
            return self._api_upload()
        if path == "/api/messages":
            return self._api_post_message()
        if path == "/api/read":
            return self._api_read()
        if path == "/api/typing":
            return self._api_typing()
        if path == "/api/heartbeat":
            return self._api_heartbeat()
        return self._json(404, {"error": "not found"})

    def do_PATCH(self):
        u = urlparse(self.path)
        path = self._norm(u.path)
        if path.startswith("/api/conversations/"):
            try:
                rename_cid = int(path[len("/api/conversations/"):].strip("/"))
            except Exception:
                return self._json(400, {"error": "bad conversation id"})
            return self._api_rename_conversation(rename_cid)
        if path.startswith("/api/messages/"):
            try:
                edit_mid = int(path[len("/api/messages/"):].strip("/"))
            except Exception:
                return self._json(400, {"error": "bad message id"})
            return self._api_edit_message(edit_mid)
        if path.startswith("/api/tasks/"):
            try:
                task_id = int(path[len("/api/tasks/"):].strip("/"))
            except Exception:
                return self._json(400, {"error": "bad task id"})
            return self._api_patch_task(task_id)
        return self._json(404, {"error": "not found"})

    def do_DELETE(self):
        u = urlparse(self.path)
        path = self._norm(u.path)
        if path == "/api/cardbg":
            return self._api_delete_cardbg()
        if path.startswith("/api/tasks/"):
            try:
                task_id = int(path[len("/api/tasks/"):].strip("/"))
            except Exception:
                return self._json(400, {"error": "bad task id"})
            return self._api_delete_task(task_id)
        if path.startswith("/api/conversations/"):
            try:
                conv_id = int(path[len("/api/conversations/"):])
            except Exception:
                return self._json(400, {"error": "bad conversation id"})
            return self._api_delete_conversation(conv_id)
        return self._json(404, {"error": "not found"})

if __name__ == "__main__":
    with db() as c:
        c.commit()
    seed_welcome_if_empty()
    # hourly mute-expiry sweep (the lazy read path in
    # mute_state() already treats expired timed mutes as not-muted;
    # the sweep persists the expiry + stamps the just-expired note).
    # cleanup_uploads.py (systemd hourly timer) runs the same sweep
    # as a backstop; both are idempotent.
    def _mute_sweep_loop():
        _sweep_expired_mutes()
        while True:
            time.sleep(3600)
            try:
                _sweep_expired_mutes()
            except Exception:
                pass
    threading.Thread(target=_mute_sweep_loop, daemon=True).start()
    ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), H).serve_forever()
