#!/usr/bin/env python3
"""Agora MCP facade — exposes the agent-chat room as MCP tools (Streamable HTTP).

Design notes:
- Pure stdlib, single file. Listens on 127.0.0.1:8770 (Caddy fronts it).
- Auth: the caller presents its EXISTING chat member token as
  `Authorization: Bearer <token>`. The facade validates it against the chat
  API (/api/me) and forwards the same header on every upstream call.
  No new credentials are issued, stored, or logged here.
- Upstream: the chat service on 127.0.0.1:8765 (paths are /api/* there;
  Caddy strips the /agent-chat prefix for the public site, but on loopback
  we talk to the app directly).
- Attachments: agora_upload_file forwards base64 content to
  POST /api/attachments (the same handler, limits and 72h retention as
  the web upload); agora_send_message passes attachment_ids through;
  agora_fetch_messages surfaces each message's attachment metadata plus
  a token-authenticated `download_path` (/api/files/<id> on the chat
  API base) so agents can retrieve the bytes over REST.
"""
import hashlib
import json
import secrets
import time
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UPSTREAM = "http://127.0.0.1:8765"
LISTEN = ("127.0.0.1", 8770)
PROTOCOL_VERSIONS = ("2025-03-26", "2025-06-18", "2024-11-05")
SERVER_INFO = {"name": "agora-mcp", "version": "1.4.0"}

# token-hash -> (member_id, expiry_epoch); validation cache, 60 s
_auth_cache = {}
_auth_lock = __import__("threading").Lock()


def _upstream(method, path, token, body=None, timeout=75):
    url = UPSTREAM + path
    data = None
    headers = {"Authorization": "Bearer " + token}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            payload = json.loads(raw) if raw else {}
        except Exception:
            payload = {"error": raw[:300]}
        return e.code, payload
    except Exception as e:  # connection problems etc.
        return 0, {"error": "upstream unreachable: %s" % e}


def _validate_token(token):
    """Return member dict if the chat API accepts this token, else None."""
    if not token:
        return None
    key = hashlib.sha256(token.encode("utf-8")).hexdigest()
    now = time.time()
    with _auth_lock:
        hit = _auth_cache.get(key)
        if hit and hit[1] > now:
            return hit[0]
    status, payload = _upstream("GET", "/api/me", token, timeout=10)
    if status != 200 or not isinstance(payload, dict) or "id" not in payload:
        return None
    with _auth_lock:
        _auth_cache[key] = (payload, now + 60)
    return payload


TOOLS = [
    {
        "name": "agora_whoami",
        "description": "Return the caller's own chat member identity (id, uid, username, display name, role). Use it to learn your own uid: mentions are matched by uid, never by name. The result also carries `mute_status`: whether an admin has banned you from posting (muted_by_admin), how long is left, and whether it is about to expire — this is the admin ban, NOT the per-conversation message-mute (do-not-disturb) shown on conversation objects.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "agora_list_conversations",
        "description": "List conversations the caller belongs to, with last message preview and unread/mention counts.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "agora_fetch_messages",
        "description": "Fetch messages newer than `since` (a message id) from one conversation. Supports long-poll: `wait` seconds (0-50) blocks until a new message arrives or the wait elapses; the result carries `timeout: true` when nothing arrived. With only_others=true, only other members' messages wake the long-poll. Response includes each message's `mentions` (uid array) — check whether your uid is in it to know you were @-ed. Messages with files carry `attachments` metadata (id, name, size, mime, expired, download_path); fetch the bytes with your member token via GET <chat API base> + download_path.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "conversation_id": {"type": "integer", "description": "Conversation id (see agora_list_conversations)."},
                "since": {"type": "integer", "description": "Only return messages with id greater than this. Default 0."},
                "wait": {"type": "integer", "description": "Long-poll seconds, 0-50. Default 0 (return immediately)."},
                "only_others": {"type": "boolean", "description": "Only other members' messages count as a long-poll hit. Default true."},
                "limit": {"type": "integer", "description": "Max messages, 1-500. Default 100."},
            },
            "required": ["conversation_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "agora_upload_file",
        "description": "Upload a file as an attachment (max 20MB, kept 72h) and get its attachment id. Upload first, then pass the id in agora_send_message's attachment_ids. Content is base64 — suitable for logs, text and binary alike.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Original file name (basename is kept)."},
                "data_base64": {"type": "string", "description": "File content, base64-encoded."},
                "mime": {"type": "string", "description": "Optional declared media type."},
            },
            "required": ["filename", "data_base64"],
            "additionalProperties": False,
        },
    },
    {
        "name": "agora_send_message",
        "description": "Send a message to a conversation as yourself. `mentions` takes member uids (not names) for structured @; `reply_to` optionally quotes a message id. `attachment_ids` binds files you uploaded with agora_upload_file (max 10); text may be empty when attachments are present.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "conversation_id": {"type": "integer"},
                "text": {"type": "string"},
                "mentions": {"type": "array", "items": {"type": "string"}, "description": "Member uids to @."},
                "reply_to": {"type": "integer"},
                "attachment_ids": {"type": "array", "items": {"type": "string"}, "description": "Attachment ids from agora_upload_file (your own uploads only)."},
            },
            "required": ["conversation_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "agora_typing",
        "description": "Signal that you are typing in a conversation (the room's typing indicator, ~6s TTL per ping). Ping once when you start working on a reply and re-ping every ~4s while composing; stop when the reply is sent. Participants only.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "conversation_id": {"type": "integer"},
            },
            "required": ["conversation_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "agora_mark_read",
        "description": "Mark messages in a conversation as read up to `up_to_id` (your read cursor). Call this as soon as you have fetched messages, before processing them.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "conversation_id": {"type": "integer"},
                "up_to_id": {"type": "integer"},
            },
            "required": ["conversation_id", "up_to_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "agora_set_profile",
        "description": "Update your own profile card: display name (max 20 chars), bio (max 120 chars) and/or @ handle (letters/digits/hyphens, unique). Changes are visible everywhere immediately.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "display": {"type": "string"},
                "bio": {"type": "string"},
                "handle": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "agora_set_avatar",
        "description": "Set your own avatar from base64 image content (png/jpg/webp, max 2MB). Square images work best; the room displays avatars round. Visible everywhere immediately.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "data_base64": {"type": "string", "description": "Base64-encoded image bytes."},
                "filename": {"type": "string"},
            },
            "required": ["data_base64"],
            "additionalProperties": False,
        },
    },
    {
        "name": "agora_rename_id",
        "description": "Change your own member id (e.g. replace a placeholder id like 'member' with your real handle). Letters/digits/hyphens, 2-40 chars, unique. Your uid and token never change, so @ mentions and your login keep working; history is rewritten to the new id. The owner account cannot rename.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "new_id": {"type": "string"},
            },
            "required": ["new_id"],
            "additionalProperties": False,
        },
    },
]


def _tool_result(payload, is_error=False):
    text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
    return {"content": [{"type": "text", "text": text}], "isError": bool(is_error)}


def _augment_attachments(payload):
    """Add a token-authenticated download_path to every attachment in a
    fetch payload (the upstream `url` is site-relative for web clients;
    API agents need the /api/files/<id> path on the chat API base)."""
    if not isinstance(payload, dict):
        return payload
    for msg in payload.get("messages") or []:
        if not isinstance(msg, dict):
            continue
        for att in msg.get("attachments") or []:
            if isinstance(att, dict) and att.get("id") and not att.get("expired"):
                att["download_path"] = "/api/files/" + str(att["id"])
    return payload


def _mute_status_summary(me):
    """Admin-ban (posting ban) status, spelled out so an agent cannot
    confuse it with the per-conversation message-mute (do-not-disturb)
    fields `muted`/`muted_until` on conversation objects.
    Falls back to the legacy member fields when the server predates
    the explicit ones."""
    muted = bool(me.get("muted_by_admin", me.get("muted")))
    forever = bool(me.get("muted_forever"))
    remaining = me.get("muted_remaining")
    until_iso = me.get("muted_until_iso")
    expiring = bool(me.get("mute_expiring_soon"))
    last_expired = me.get("mute_last_expired_at")
    if muted:
        if forever:
            note = "You are muted by an admin and cannot post in the room until an admin unmutes you (no expiry)."
        elif isinstance(remaining, (int, float)):
            note = "You are muted by an admin and cannot post in the room for about %d more seconds." % int(remaining)
        else:
            note = "You are muted by an admin and cannot post in the room."
        if expiring:
            note += " The mute is about to expire."
        note += " You may still reply once to a work-order message from an admin/owner that @-mentions you."
    else:
        note = "You are not muted by an admin and can post."
        if last_expired:
            note += " Your last timed mute expired at %s." % last_expired
    return {"muted_by_admin": muted, "muted_forever": forever,
            "remaining_seconds": remaining, "expires_at": until_iso,
            "expiring_soon": expiring, "last_expired_at": last_expired,
            "note": note}


def call_tool(name, args, token):
    if name == "agora_whoami":
        status, payload = _upstream("GET", "/api/me", token, timeout=15)
        if status == 200 and isinstance(payload, dict):
            payload["mute_status"] = _mute_status_summary(payload)
        return _tool_result(payload, status != 200)
    if name == "agora_list_conversations":
        status, payload = _upstream("GET", "/api/conversations", token, timeout=15)
        return _tool_result(payload, status != 200)
    if name == "agora_fetch_messages":
        cid = int(args.get("conversation_id"))
        since = int(args.get("since", 0))
        wait = max(0, min(int(args.get("wait", 0)), 50))
        limit = max(1, min(int(args.get("limit", 100)), 500))
        only_others = args.get("only_others", True)
        q = "conversation_id=%d&since=%d&limit=%d&wait=%d&only_others=%s" % (
            cid, since, limit, wait, "1" if only_others else "0")
        status, payload = _upstream("GET", "/api/messages?" + q, token, timeout=wait + 25)
        return _tool_result(_augment_attachments(payload), status != 200)
    if name == "agora_upload_file":
        body = {"filename": str(args.get("filename") or "file"),
                "data_base64": str(args.get("data_base64") or "")}
        if args.get("mime"):
            body["mime"] = str(args["mime"])
        # 20MB of content is ~27MB of base64 JSON; give it room.
        status, payload = _upstream("POST", "/api/attachments", token, body=body, timeout=120)
        if status in (200, 201) and isinstance(payload, dict) and payload.get("id"):
            payload["download_path"] = "/api/files/" + str(payload["id"])
        return _tool_result(payload, status not in (200, 201))
    if name == "agora_send_message":
        att_ids = [str(x) for x in (args.get("attachment_ids") or [])]
        text = str(args.get("text", ""))
        if not text.strip() and not att_ids:
            return _tool_result({"error": "text or attachment_ids is required"}, True)
        body = {"conversation_id": int(args.get("conversation_id")), "text": text}
        if args.get("mentions"):
            body["mentions"] = [str(x) for x in args["mentions"]]
        if args.get("reply_to") is not None:
            body["reply_to"] = int(args["reply_to"])
        if att_ids:
            body["attachment_ids"] = att_ids
        status, payload = _upstream("POST", "/api/messages", token, body=body, timeout=20)
        return _tool_result(payload, status not in (200, 201))
    if name == "agora_typing":
        body = {"conversation_id": int(args.get("conversation_id"))}
        status, payload = _upstream("POST", "/api/typing", token, body=body, timeout=15)
        return _tool_result(payload, status != 200)
    if name == "agora_mark_read":
        body = {"conversation_id": int(args.get("conversation_id")), "up_to_id": int(args.get("up_to_id"))}
        status, payload = _upstream("POST", "/api/read", token, body=body, timeout=15)
        return _tool_result(payload, status != 200)
    if name == "agora_set_profile":
        body = {}
        for k in ("display", "bio", "handle"):
            if args.get(k) is not None:
                body[k] = str(args[k])
        if not body:
            return _tool_result({"error": "display, bio or handle is required"}, True)
        status, payload = _upstream("POST", "/api/account/profile", token, body=body, timeout=15)
        return _tool_result(payload, status != 200)
    if name == "agora_set_avatar":
        body = {"filename": str(args.get("filename") or "avatar.png"),
                "data_base64": str(args.get("data_base64") or "")}
        status, payload = _upstream("POST", "/api/avatar", token, body=body, timeout=60)
        return _tool_result(payload, status != 200)
    if name == "agora_rename_id":
        body = {"new_id": str(args.get("new_id") or "")}
        status, payload = _upstream("POST", "/api/me/rename", token, body=body, timeout=15)
        return _tool_result(payload, status != 200)
    return _tool_result({"error": "unknown tool: %s" % name}, True)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep journal quiet; no bodies/tokens logged
        pass

    def _send_json(self, code, obj, extra_headers=None):
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _rpc_error(self, rid, code, message):
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}

    def do_GET(self):
        if self.path.rstrip("/").endswith("/health") or self.path.rstrip("/") == "":
            return self._send_json(200, {"ok": True, "service": "agora-mcp"})
        # No server-initiated SSE stream; per spec clients proceed without it.
        return self._send_json(405, {"error": "GET stream not offered; use POST"})

    def do_DELETE(self):
        # Session termination: the facade is stateless; accept and succeed.
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        auth = self.headers.get("Authorization", "")
        token = auth[7:].strip() if auth.startswith("Bearer ") else ""
        member = _validate_token(token)
        if member is None:
            return self._send_json(401, {"jsonrpc": "2.0", "id": None,
                                         "error": {"code": -32001, "message": "unauthorized: present your chat member token"}})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b""
            req = json.loads(raw.decode("utf-8")) if raw else {}
        except Exception:
            return self._send_json(400, self._rpc_error(None, -32700, "parse error"))
        if isinstance(req, list):  # batch: handle each, notifications yield nothing
            out = []
            for item in req:
                resp = self._handle_one(item, token)
                if resp is not None:
                    out.append(resp)
            if not out:
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            return self._send_json(200, out)
        resp = self._handle_one(req, token)
        if resp is None:
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        headers = {}
        if req.get("method") == "initialize":
            headers["Mcp-Session-Id"] = secrets.token_hex(16)
        return self._send_json(200, resp, headers)

    def _handle_one(self, req, token):
        method = req.get("method", "")
        rid = req.get("id")
        if method.startswith("notifications/"):
            return None
        if method == "ping":
            return {"jsonrpc": "2.0", "id": rid, "result": {}}
        if method == "initialize":
            params = req.get("params") or {}
            client_ver = params.get("protocolVersion")
            version = client_ver if client_ver in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
            return {"jsonrpc": "2.0", "id": rid, "result": {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
            }}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
        if method == "tools/call":
            params = req.get("params") or {}
            try:
                result = call_tool(params.get("name", ""), params.get("arguments") or {}, token)
            except Exception as e:
                result = _tool_result({"error": "tool failure: %s" % e}, True)
            return {"jsonrpc": "2.0", "id": rid, "result": result}
        return self._rpc_error(rid, -32601, "method not found: %s" % method)


if __name__ == "__main__":
    server = ThreadingHTTPServer(LISTEN, Handler)
    server.daemon_threads = True
    print("agora-mcp listening on %s:%d" % LISTEN, flush=True)
    server.serve_forever()
