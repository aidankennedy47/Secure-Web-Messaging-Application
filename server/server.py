# Group members: Aidan, Avintha, Abdullah, Dean, and Kian
# Group number: UG-91

# server/server.py
import asyncio
import json
import uuid
import time
from typing import Dict, Optional
import os
import sqlite3
import base64
import argparse

import websockets
from websockets.server import WebSocketServerProtocol

# Auth + DB
from authentication.signup import signup as do_signup
from authentication.login import login as do_login
from authentication.utils import validate_key_size

# Config
from server.config import load_config, get_bootstrap_info, ConfigError, ServerConfig, BootstrapServer

# Crypto
from Crypto.PublicKey import RSA
from Crypto.Signature import pss
from Crypto.Hash import SHA256
from Crypto.Cipher import PKCS1_OAEP

# Helpers
def now_ms() -> int:
    return int(time.time() * 1000)

def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')

def canonical_payload_bytes(payload: dict) -> bytes:
    s = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    return s.encode("utf-8")

# Server identity & transport signing (initialized from config in main())
SERVER_ID: str = ""
SERVER_CONFIG: Optional[ServerConfig] = None
_server_key: Optional[RSA.RsaKey] = None
_server_pub_pem: str = ""

def sign_payload(payload: dict) -> str:
    h = SHA256.new(canonical_payload_bytes(payload))
    signer = pss.new(_server_key)
    sig = signer.sign(h)
    return b64url(sig)

def verify_signature(payload: dict, sig_b64url: str, pubkey_b64url: str) -> bool:
    """Verify RSASSA-PSS signature over canonical payload (§12)."""
    try:
        # Decode signature (add padding if needed)
        padding_needed = (4 - len(sig_b64url) % 4) % 4
        sig_bytes = base64.urlsafe_b64decode(sig_b64url + '=' * padding_needed)

        # Decode and import public key (base64url encoded PEM)
        padding_needed = (4 - len(pubkey_b64url) % 4) % 4
        pubkey_pem = base64.urlsafe_b64decode(pubkey_b64url + '=' * padding_needed)
        pubkey = RSA.import_key(pubkey_pem)

        # Verify signature
        h = SHA256.new(canonical_payload_bytes(payload))
        verifier = pss.new(pubkey)
        verifier.verify(h, sig_bytes)
        return True
    except (ValueError, TypeError, Exception) as e:
        return False

# In-memory tables
servers: Dict[str, WebSocketServerProtocol] = {}  # server_id -> Link (WebSocket)
server_addrs: Dict[str, tuple] = {}  # server_id -> (host, port)
server_pubkeys: Dict[str, str] = {}  # server_id -> base64url pubkey
local_users: Dict[str, WebSocketServerProtocol] = {}  # user_id -> Link (to that client)
user_locations: Dict[str, str] = {}  # user_id -> "local" | f"server_{server_id}"
user_pubkeys: Dict[str, str] = {}  # user_id -> base64url pubkey (cached from USER_ADVERTISE)
user_meta_cache: Dict[str, dict] = {}  # user_id -> meta dict (cached from USER_ADVERTISE for remote users)
user_pubkeys_verified: Dict[str, bool] = {}  # user_id -> True if pubkey has been verified via S2S USER_ADVERTISE

# Heartbeat tracking (§11)
server_last_seen: Dict[str, int] = {}  # server_id -> timestamp of last received message
HEARTBEAT_INTERVAL_MS = 15000  # 15 seconds
HEARTBEAT_TIMEOUT_MS = 45000  # 45 seconds

# Loop suppression cache (§10, §11)
# Stores (type, from, ts) tuples to detect duplicate messages
# Messages expire after 60 seconds
seen_ids: Dict[tuple, int] = {}  # (type, from, ts) -> expiry_time_ms
SEEN_IDS_TTL_MS = 60000  # 60 seconds

# Envelope helpers
def make_envelope(msg_type: str, from_id: str, to_id: str, payload: dict) -> str:
    env = {
        "type": msg_type,
        "from": from_id,
        "to": to_id,
        "ts": now_ms(),
        "payload": payload,
    }
    env["sig"] = sign_payload(payload)
    return json.dumps(env)

def error_envelope(to_id: str, code: str, detail: str) -> str:
    return make_envelope("ERROR", SERVER_ID, to_id, {"code": code, "detail": detail})

def is_seen(msg_type: str, from_id: str, ts: int) -> bool:
    """Check if message has been seen (for loop suppression §10, §11)."""
    key = (msg_type, from_id, ts)
    now = now_ms()

    # Clean expired entries
    expired = [k for k, expiry in seen_ids.items() if expiry < now]
    for k in expired:
        seen_ids.pop(k, None)

    # Check if seen
    if key in seen_ids:
        return True

    # Mark as seen
    seen_ids[key] = now + SEEN_IDS_TTL_MS
    return False

def print_server_list():
    """Print current server mesh status."""
    print(f"[S2S] Known servers ({len(server_addrs)}):")
    for sid, (h, p) in server_addrs.items():
        status = "connected" if sid in servers else "disconnected"
        print(f"  - {sid[:8]}... ({h}:{p}) [{status}]")

# Directory helper
DB_PATH = os.path.join("database", "chat.db")  # Default path, will be updated from config

def db_get_pubkey(user_id: str) -> str | None:
    con = sqlite3.connect(DB_PATH)
    try:
        row = con.execute("SELECT pubkey FROM users WHERE user_id=?", (user_id,)).fetchone()
        return row[0] if row else None
    finally:
        con.close()


def db_get_meta(user_id: str) -> dict | None:
    """Fetch meta JSON for a user; return parsed dict or None."""
    con = sqlite3.connect(DB_PATH)
    try:
        row = con.execute("SELECT meta FROM users WHERE user_id=?", (user_id,)).fetchone()
        if not row or row[0] is None:
            return None
        try:
            return json.loads(row[0])
        except Exception:
            return None
    finally:
        con.close()

# Core handlers
async def handle_signup(ws: WebSocketServerProtocol, env: dict):
    to_id = env.get("from", "")
    p = env.get("payload", {}) or {}
    user_id, password = p.get("user_id"), p.get("password")
    if not user_id or not password:
        await ws.send(error_envelope(to_id, "BAD_KEY", "Missing user_id or password"))
        return
    try:
        res = do_signup(user_id, password, SERVER_CONFIG.database)
    except Exception as e:
        await ws.send(error_envelope(to_id, "UNKNOWN_TYPE", f"Signup failed: {e}"))
        return
    if res and isinstance(res, dict):
        await ws.send(make_envelope("ACK", SERVER_ID, to_id, {
            "msg": "signup_ok",
            "user_id": res["user_id"],
            "pubkey": res["pubkey"],
            "privkey_store": res["privkey_store"],
        }))
    else:
        await ws.send(error_envelope(to_id, "NAME_IN_USE", f"User '{user_id}' already exists"))

async def handle_login(ws: WebSocketServerProtocol, env: dict):
    to_id = env.get("from", "")
    p = env.get("payload", {}) or {}
    user_id, password = p.get("user_id"), p.get("password")
    if not user_id or not password:
        await ws.send(error_envelope(to_id, "BAD_KEY", "Missing user_id or password"))
        return
    session = do_login(user_id, password, SERVER_CONFIG.database)
    if not session:
        await ws.send(error_envelope(to_id, "USER_NOT_FOUND", "Invalid credentials"))
        return
    await ws.send(make_envelope("ACK", SERVER_ID, to_id, {
        "msg": "login_ok",
        "user_id": session["user_id"],
        "pubkey": session["pubkey"],
        "privkey_store": session["privkey_store"],
    }))

async def handle_user_hello(ws: WebSocketServerProtocol, env: dict):
    user_id = env.get("from", "")
    p = env.get("payload", {}) or {}
    pubkey = p.get("pubkey")

    if not user_id or not pubkey:
        await ws.send(error_envelope(user_id or "*", "BAD_KEY", "USER_HELLO requires user_id + pubkey"))
        return
    
    # Validate key size (SOCP §4 RSA-4096 requirement)
    if not validate_key_size(pubkey, SERVER_CONFIG.min_rsa_bits):
        await ws.send(error_envelope(user_id, "BAD_KEY", f"RSA key must be ≥ {SERVER_CONFIG.min_rsa_bits} bits"))
        return
    
    if user_id in local_users:
        await ws.send(error_envelope(user_id, "NAME_IN_USE", f"{user_id} already connected"))
        return
    local_users[user_id] = ws
    user_locations[user_id] = "local"

    # Send ACK with server's public key for signature verification
    await ws.send(make_envelope("ACK", SERVER_ID, user_id, {
        "msg": "hello_ok",
        "user_id": user_id,
        "server_pubkey": b64url(_server_key.publickey().export_key())
    }))

    # Send USER_ADVERTISE for all existing online users (local and remote) to the new user
    for existing_uid, location in list(user_locations.items()):
        if existing_uid != user_id:
            # Get pubkey and meta from DB for local users, from cache for remote users
            if location == "local":
                existing_pubkey_pem = db_get_pubkey(existing_uid)
                existing_pubkey = b64url(existing_pubkey_pem.encode("utf-8")) if existing_pubkey_pem else None
                existing_meta = db_get_meta(existing_uid) or {}
            else:
                existing_pubkey = user_pubkeys.get(existing_uid)
                existing_meta = user_meta_cache.get(existing_uid, {})

            existing_server = SERVER_ID if location == "local" else location
            existing_presence = make_envelope("USER_ADVERTISE", SERVER_ID, user_id,
                                             {"user_id": existing_uid, "server_id": existing_server,
                                              "pubkey": existing_pubkey, "meta": existing_meta})
            try:
                await ws.send(existing_presence)
            except Exception:
                pass

    # Broadcast new user to all local users
    meta = db_get_meta(user_id) or {}
    user_pubkey_pem = db_get_pubkey(user_id)
    user_pubkey = b64url(user_pubkey_pem.encode("utf-8")) if user_pubkey_pem else None
    presence = make_envelope("USER_ADVERTISE", SERVER_ID, "*", {"user_id": user_id, "server_id": SERVER_ID,
                                                                 "pubkey": user_pubkey, "meta": meta})
    await fanout_local(presence)

    # Broadcast to all connected servers (§8.2 Presence Gossip)
    await broadcast_user_advertise(user_id)

async def handle_public(ws: WebSocketServerProtocol, env: dict):
    from_user = env.get("from", "")
    p = env.get("payload", {}) or {}
    deliver = make_envelope(
        "USER_DELIVER",
        SERVER_ID,
        "*",
        {
            "mode": "public",
            "sender": from_user,
            "sender_pub": p.get("sender_pub"),
            "ciphertext": p.get("ciphertext"),
            "content_sig": p.get("content_sig"),
            "content_ts": p.get("content_ts"),
        }
    )
    await fanout_local(deliver)

async def handle_direct(ws: WebSocketServerProtocol, env: dict):
    """
    Handle MSG_DIRECT from user client.

    SOCP §9.2: Route message to local user or wrap in SERVER_DELIVER for remote delivery (§8.3, §10)

    Args:
        ws: WebSocket connection from sender
        env: MSG_DIRECT envelope
    """
    p = env.get("payload", {}) or {}
    to_user, from_user = env.get("to", ""), env.get("from", "")

    # Check user location (§10 Routing Algorithm)
    location = user_locations.get(to_user)

    if location == "local":
        # Local delivery - send USER_DELIVER directly to recipient
        deliver = make_envelope(
            "USER_DELIVER",
            SERVER_ID,
            to_user,
            {
                "mode": "direct",
                "sender": from_user,
                "sender_pub": p.get("sender_pub"),
                "ciphertext": p.get("ciphertext"),
                "content_sig": p.get("content_sig"),
                "content_ts": p.get("content_ts"),
            }
        )
        try:
            await local_users[to_user].send(deliver)
            print(f"[ROUTE] Delivered message from {from_user} to local user {to_user}")
        except Exception:
            await ws.send(error_envelope(from_user, "USER_NOT_FOUND", f"{to_user} not reachable"))

    elif location and location in servers:
        # Remote delivery - wrap in SERVER_DELIVER and forward to remote server (§8.3)
        server_deliver = make_envelope(
            "SERVER_DELIVER",
            SERVER_ID,
            location,  # to = remote server_id
            {
                "user_id": to_user,
                "sender": from_user,
                "sender_pub": p.get("sender_pub"),
                "ciphertext": p.get("ciphertext"),
                "content_sig": p.get("content_sig"),
            }
        )
        try:
            await servers[location].send(server_deliver)
            print(f"[ROUTE] Forwarded message from {from_user} to remote user {to_user} via server {location}")
        except Exception as e:
            print(f"[ROUTE] Failed to forward to server {location}: {e}")
            await ws.send(error_envelope(from_user, "USER_NOT_FOUND", f"{to_user} not reachable on remote server"))

    else:
        # User not found in directory (§10)
        await ws.send(error_envelope(from_user, "USER_NOT_FOUND", f"{to_user} not found in network"))

async def handle_cmd_list(ws: WebSocketServerProtocol, env: dict):
    to_id = env.get("from", "")
    # Return all users in the network (from user_locations), not just local users (§14)
    users = sorted(user_locations.keys())
    await ws.send(make_envelope("LIST", SERVER_ID, to_id, {"online": users}))

async def handle_dir_get_pubkey(ws: WebSocketServerProtocol, env: dict):
    requester = env.get("from", "")
    p = env.get("payload", {}) or {}
    target = p.get("user_id")
    if not target:
        await ws.send(error_envelope(requester or "*", "BAD_KEY", "user_id required"))
        return

    # Check local database first for local users
    pub = db_get_pubkey(target)


    if not pub:
        if user_pubkeys_verified.get(target):
            pub = user_pubkeys.get(target)
        else:
            print(f"[DIR] No verified pubkey for {target}, ignoring cached value")

    if not pub:
        await ws.send(error_envelope(requester or "*", "USER_NOT_FOUND", f"{target}"))
        return
    # Ensure pubkey is base64url-encoded PEM in JSON
    pub_json = b64url(pub.encode("utf-8")) if pub.startswith("-----BEGIN") else pub
    await ws.send(make_envelope("DIR_PUBKEY", SERVER_ID, requester, {"user_id": target, "pubkey": pub_json}))
    

# Local broadcast
async def fanout_local(frame_json: str):
    dead = []
    for uid in list(local_users.keys()):
        link = local_users[uid]
        try:
            await link.send(frame_json)
        except Exception:
            dead.append(uid)
    for uid in dead:
        local_users.pop(uid, None)
        user_locations.pop(uid, None)
        user_pubkeys.pop(uid, None)
        user_meta_cache.pop(uid, None)
        # Broadcast to local users
        try:
            removal = make_envelope("USER_REMOVE", SERVER_ID, "*", {"user_id": uid, "server_id": SERVER_ID})
            await fanout_local(removal)
        except Exception as e:
            print(f"[FANOUT] Error broadcasting removal for {uid} to local users: {e}")
        # Broadcast to all connected servers (§8.2 Presence Gossip)
        try:
            await broadcast_user_remove(uid)
        except Exception as e:
            print(f"[FANOUT] Error broadcasting removal for {uid} to servers: {e}")

async def handle_file_start(ws, env):
    to_user = env.get("to", "")
    from_user = env.get("from", "")
    location = user_locations.get(to_user)

    if location == "local":
        try:
            await local_users[to_user].send(json.dumps(env))
        except Exception:
            await ws.send(error_envelope(from_user, "USER_NOT_FOUND", f"{to_user} not reachable"))
    elif location and location in servers:
        try:
            await servers[location].send(json.dumps(env))
            print(f"[FILE] Forwarded FILE_START to server {location} for user {to_user}")
        except Exception as e:
            print(f"[FILE] Failed to forward FILE_START to {location}: {e}")
            await ws.send(error_envelope(from_user, "USER_NOT_FOUND", f"{to_user} not reachable on remote server"))
    else:
        await ws.send(error_envelope(from_user, "USER_NOT_FOUND", f"{to_user} not found in network"))

async def handle_file_chunk(ws, env):
    to_user = env.get("to", "")
    from_user = env.get("from", "")
    location = user_locations.get(to_user)

    if location == "local":
        try:
            await local_users[to_user].send(json.dumps(env))
        except Exception:
            print(f"[FILE] Failed delivering FILE_CHUNK to local {to_user}")
    elif location and location in servers:
        try:
            await servers[location].send(json.dumps(env))
        except Exception as e:
            print(f"[FILE] Failed to forward FILE_CHUNK to {location}: {e}")
            try:
                await ws.send(error_envelope(from_user or "*", "USER_NOT_FOUND", f"{to_user} not reachable on remote server"))
            except Exception:
                pass
    else:
        try:
            await ws.send(error_envelope(from_user or "*", "USER_NOT_FOUND", f"{to_user} not found in network"))
        except Exception:
            pass

async def handle_file_end(ws, env):
    to_user = env.get("to", "")
    from_user = env.get("from", "")
    location = user_locations.get(to_user)

    if location == "local":
        try:
            await local_users[to_user].send(json.dumps(env))
        except Exception:
            print(f"[FILE] Failed delivering FILE_END to local {to_user}")
    elif location and location in servers:
        try:
            await servers[location].send(json.dumps(env))
            print(f"[FILE] Forwarded FILE_END to server {location} for user {to_user}")
        except Exception as e:
            print(f"[FILE] Failed to forward FILE_END to {location}: {e}")
            try:
                await ws.send(error_envelope(from_user or "*", "USER_NOT_FOUND", f"{to_user} not reachable on remote server"))
            except Exception:
                pass
    else:
        try:
            await ws.send(error_envelope(from_user or "*", "USER_NOT_FOUND", f"{to_user} not found in network"))
        except Exception:
            pass

# Main connection handler
async def handle_connection(ws: WebSocketServerProtocol):
    client_addr = getattr(ws, "remote_address", ("?", "?"))
    print(f"[+] New client: {client_addr}")
    bound_user = ""
    try:
        async for raw in ws:
            try:
                env = json.loads(raw)
                mtype = env.get("type")
                from_id = env.get("from", "?")
                print(f"[RECV] {mtype} from {from_id} on handle_connection")

                # Update server heartbeat tracking for S2S messages (§11)
                if from_id in servers:
                    server_last_seen[from_id] = now_ms()
            except Exception:
                await ws.send(error_envelope("*", "UNKNOWN_TYPE", "Malformed JSON frame"))
                continue
            if not isinstance(env.get("payload", {}), dict):
                await ws.send(error_envelope(env.get("from", "*"), "BAD_KEY", "payload must be object"))
                continue

            if mtype == "signup":
                await handle_signup(ws, env)
            elif mtype == "login":
                await handle_login(ws, env)
            elif mtype == "USER_HELLO":
                await handle_user_hello(ws, env)
                bound_user = env.get("from", "") or bound_user
            elif mtype == "MSG_PUBLIC_CHANNEL":
                await handle_public(ws, env)
            elif mtype == "MSG_DIRECT":
                await handle_direct(ws, env)
            elif mtype in ("CMD_LIST", "/list"):
                await handle_cmd_list(ws, env)
            elif mtype == "DIR_GET_PUBKEY":
                await handle_dir_get_pubkey(ws, env)
            elif mtype == "FILE_START":
                await handle_file_start(ws, env)
            elif mtype == "FILE_CHUNK":
                await handle_file_chunk(ws, env)
            elif mtype == "FILE_END":
                await handle_file_end(ws, env)
            elif mtype == "SERVER_HELLO_JOIN":
                await handle_server_hello_join(ws, env)
            elif mtype == "SERVER_ANNOUNCE":
                await handle_server_announce(ws, env)
            elif mtype == "SERVER_WELCOME":
                await handle_server_welcome(ws, env)
            elif mtype == "USER_ADVERTISE":
                await handle_user_advertise(ws, env)
            elif mtype == "USER_REMOVE":
                await handle_user_remove(ws, env)
            elif mtype == "SERVER_DELIVER":
                await handle_server_deliver(ws, env)
            elif mtype == "HEARTBEAT":
                await handle_heartbeat(ws, env)
            elif mtype == "CTRL_CLOSE":
                break
            else:
                await ws.send(error_envelope(env.get("from", "*"), "UNKNOWN_TYPE", f"Unsupported type: {mtype}"))

    except websockets.exceptions.ConnectionClosed:
        pass
    finally:
        if bound_user:
            if local_users.get(bound_user) is ws:
                local_users.pop(bound_user, None)
                user_locations.pop(bound_user, None)
                user_pubkeys.pop(bound_user, None)
                user_meta_cache.pop(bound_user, None)
                # Broadcast to local users
                removal = make_envelope("USER_REMOVE", SERVER_ID, "*", {"user_id": bound_user, "server_id": SERVER_ID})
                await fanout_local(removal)
                # Broadcast to all connected servers (§8.2 Presence Gossip)
                await broadcast_user_remove(bound_user)
        print(f"[-] Client disconnected: {client_addr}")

# Server-to-Server Protocol (§8.1 Bootstrap Flow)

async def broadcast_server_announce(announced_server_id: str, exclude_server_id: Optional[str] = None):
    """
    Broadcast SERVER_ANNOUNCE to all connected servers in the mesh.

    SOCP §8.1: After successful SERVER_HELLO_JOIN, announce new server to mesh

    Args:
        announced_server_id: Server ID being announced
        exclude_server_id: Optional server ID to exclude from broadcast (e.g., the joining server itself)
    """
    if announced_server_id not in server_addrs or announced_server_id not in server_pubkeys:
        print(f"[S2S] WARNING: Cannot announce {announced_server_id} - missing address or pubkey")
        return

    host, port = server_addrs[announced_server_id]
    pubkey = server_pubkeys[announced_server_id]

    payload = {
        "server_id": announced_server_id,
        "host": host,
        "port": port,
        "pubkey": pubkey
    }

    env = {
        "type": "SERVER_ANNOUNCE",
        "from": SERVER_ID,
        "to": "*",
        "ts": now_ms(),
        "payload": payload
    }
    env["sig"] = sign_payload(payload)

    announce_json = json.dumps(env)

    # Broadcast to all connected servers except the excluded one
    dead = []
    announced_count = 0
    for sid, ws in list(servers.items()):
        if exclude_server_id and sid == exclude_server_id:
            continue
        try:
            await ws.send(announce_json)
            announced_count += 1
            print(f"[S2S] Sent SERVER_ANNOUNCE for {announced_server_id} to {sid}")
        except Exception as e:
            print(f"[S2S] Failed to send SERVER_ANNOUNCE to {sid}: {e}")
            dead.append(sid)

    # Clean up dead connections
    for sid in dead:
        servers.pop(sid, None)
        server_addrs.pop(sid, None)
        server_pubkeys.pop(sid, None)

    print(f"[S2S] Broadcast SERVER_ANNOUNCE for {announced_server_id} to {announced_count} servers")

async def broadcast_user_advertise(user_id: str):
    """
    Broadcast USER_ADVERTISE to all connected servers in the mesh.

    SOCP §8.2: Announce user join to all servers for presence directory

    Args:
        user_id: User ID being advertised
    """
    pubkey_pem = db_get_pubkey(user_id)
    payload = {
        "user_id": user_id,
        "server_id": SERVER_ID,
        "pubkey": b64url(pubkey_pem.encode("utf-8")) if pubkey_pem else None,
        "meta": db_get_meta(user_id) or {}
    }

    env = {
        "type": "USER_ADVERTISE",
        "from": SERVER_ID,
        "to": "*",
        "ts": now_ms(),
        "payload": payload
    }
    env["sig"] = sign_payload(payload)

    advertise_json = json.dumps(env)

    # Broadcast to all connected servers
    dead = []
    advertised_count = 0
    for sid, ws in list(servers.items()):
        try:
            await ws.send(advertise_json)
            advertised_count += 1
            print(f"[S2S] Sent USER_ADVERTISE for {user_id} to {sid}")
        except Exception as e:
            print(f"[S2S] Failed to send USER_ADVERTISE to {sid}: {e}")
            dead.append(sid)

    # Clean up dead connections
    for sid in dead:
        servers.pop(sid, None)
        server_addrs.pop(sid, None)
        server_pubkeys.pop(sid, None)

    if advertised_count > 0:
        print(f"[S2S] Broadcast USER_ADVERTISE for {user_id} to {advertised_count} servers")

async def broadcast_user_remove(user_id: str):
    """
    Broadcast USER_REMOVE to all connected servers in the mesh.

    SOCP §8.2: Announce user disconnect to all servers for presence directory

    Args:
        user_id: User ID being removed
    """
    payload = {
        "user_id": user_id,
        "server_id": SERVER_ID
    }

    env = {
        "type": "USER_REMOVE",
        "from": SERVER_ID,
        "to": "*",
        "ts": now_ms(),
        "payload": payload
    }
    env["sig"] = sign_payload(payload)

    remove_json = json.dumps(env)

    # Broadcast to all connected servers
    dead = []
    removed_count = 0
    for sid, ws in list(servers.items()):
        try:
            await ws.send(remove_json)
            removed_count += 1
            print(f"[S2S] Sent USER_REMOVE for {user_id} to {sid}")
        except Exception as e:
            print(f"[S2S] Failed to send USER_REMOVE to {sid}: {e}")
            dead.append(sid)

    # Clean up dead connections
    for sid in dead:
        servers.pop(sid, None)
        server_addrs.pop(sid, None)
        server_pubkeys.pop(sid, None)

    if removed_count > 0:
        print(f"[S2S] Broadcast USER_REMOVE for {user_id} to {removed_count} servers")

async def handle_server_announce(ws: WebSocketServerProtocol, env: dict):
    """
    Handle SERVER_ANNOUNCE from another server in the mesh.

    SOCP §8.1: Process announcement of new server joining the mesh

    Args:
        ws: WebSocket connection from announcing server
        env: SERVER_ANNOUNCE envelope
    """
    from_server = env.get("from", "")
    ts = env.get("ts", 0)
    payload = env.get("payload", {}) or {}
    sig = env.get("sig", "")

    # Loop suppression (§10, §11)
    if is_seen("SERVER_ANNOUNCE", from_server, ts):
        print(f"[S2S] Dropping duplicate SERVER_ANNOUNCE from {from_server} (ts={ts})")
        return

    announced_server_id = payload.get("server_id")
    host = payload.get("host")
    port = payload.get("port")
    pubkey = payload.get("pubkey")

    if not all([announced_server_id, host, port, pubkey]):
        print(f"[S2S] Invalid SERVER_ANNOUNCE from {from_server}: missing required fields")
        return

    print(f"[S2S] SERVER_ANNOUNCE received from {from_server}: {announced_server_id} at {host}:{port}")

    # Verify signature from the announcing server (not the announced server)
    if from_server in server_pubkeys:
        if not verify_signature(payload, sig, server_pubkeys[from_server]):
            print(f"[S2S] INVALID SIGNATURE on SERVER_ANNOUNCE from {from_server}")
            return
    else:
        print(f"[S2S] WARNING: No pubkey for {from_server}, cannot verify signature")

    # Check if this is a new server we don't know about
    if announced_server_id == SERVER_ID:
        print(f"[S2S] Ignoring SERVER_ANNOUNCE for self ({SERVER_ID})")
        return

    if announced_server_id in servers:
        print(f"[S2S] Server {announced_server_id} already connected, updating metadata")

    # Update server metadata
    server_addrs[announced_server_id] = (host, port)
    server_pubkeys[announced_server_id] = pubkey

    # If not already connected, initiate connection
    if announced_server_id not in servers:
        print(f"[S2S] Connecting to newly announced server {announced_server_id}...")
        # Create BootstrapServer object and connect
        from server.config import BootstrapServer
        new_server = BootstrapServer(
            server_id=announced_server_id,
            host=host,
            port=port,
            pubkey=pubkey,
            name=announced_server_id[:8]  # Use truncated ID as name
        )
        asyncio.create_task(connect_to_server(new_server))

    # Print updated server list
    print_server_list()

    # Forward announcement to other servers (gossip propagation)
    await forward_server_announce(env, exclude_server_id=from_server)

async def forward_server_announce(original_env: dict, exclude_server_id: Optional[str] = None):
    """
    Forward SERVER_ANNOUNCE to other servers (gossip propagation).

    Args:
        original_env: Original SERVER_ANNOUNCE envelope to forward
        exclude_server_id: Server ID to exclude (usually the sender)
    """
    announce_json = json.dumps(original_env)
    forwarded_count = 0

    for sid, ws in list(servers.items()):
        if exclude_server_id and sid == exclude_server_id:
            continue
        try:
            await ws.send(announce_json)
            forwarded_count += 1
        except Exception as e:
            print(f"[S2S] Failed to forward SERVER_ANNOUNCE to {sid}: {e}")

    if forwarded_count > 0:
        print(f"[S2S] Forwarded SERVER_ANNOUNCE to {forwarded_count} servers")

async def forward_user_advertise(original_env: dict, exclude_server_id: Optional[str] = None):
    advertise_json = json.dumps(original_env)
    forwarded_count = 0

    for sid, ws in list(servers.items()):
        if exclude_server_id and sid == exclude_server_id:
            continue
        try:
            await ws.send(advertise_json)
            forwarded_count += 1
        except Exception as e:
            print(f"[S2S] Failed to forward USER_ADVERTISE to {sid}: {e}")

    if forwarded_count > 0:
        print(f"[S2S] Forwarded USER_ADVERTISE to {forwarded_count} servers")

async def forward_user_remove(original_env: dict, exclude_server_id: Optional[str] = None):
    remove_json = json.dumps(original_env)
    forwarded_count = 0

    for sid, ws in list(servers.items()):
        if exclude_server_id and sid == exclude_server_id:
            continue
        try:
            await ws.send(remove_json)
            forwarded_count += 1
        except Exception as e:
            print(f"[S2S] Failed to forward USER_REMOVE to {sid}: {e}")

    if forwarded_count > 0:
        print(f"[S2S] Forwarded USER_REMOVE to {forwarded_count} servers")

async def handle_server_hello_join(ws: WebSocketServerProtocol, env: dict):
    """
    Handle SERVER_HELLO_JOIN from joining server (introducer side).

    SOCP §8.1: Introducer receives join request and responds with SERVER_WELCOME

    Args:
        ws: WebSocket connection from joining server
        env: SERVER_HELLO_JOIN envelope
    """
    joining_server_id = env.get("from", "")
    payload = env.get("payload", {}) or {}

    join_host = payload.get("host")
    join_port = payload.get("port")
    join_pubkey = payload.get("pubkey")

    if not all([joining_server_id, join_host, join_port, join_pubkey]):
        await ws.send(error_envelope(joining_server_id or "*", "BAD_KEY",
                                     "SERVER_HELLO_JOIN requires from, host, port, pubkey"))
        return

    print(f"[S2S] SERVER_HELLO_JOIN from {joining_server_id} ({join_host}:{join_port})")

    # Check if server_id already exists in mesh
    assigned_id = joining_server_id
    if joining_server_id in servers or joining_server_id == SERVER_ID:
        # ID collision - assign new UUID (spec says return new unique ID)
        assigned_id = str(uuid.uuid4())
        print(f"[S2S] ID collision detected, assigning new ID: {assigned_id}")

    # Register the joining server
    servers[assigned_id] = ws
    server_addrs[assigned_id] = (join_host, join_port)
    server_pubkeys[assigned_id] = join_pubkey
    server_last_seen[assigned_id] = now_ms()  # Initialize last_seen (§11)

    print(f"[S2S] Registered server {assigned_id} in mesh (pubkey stored)")

    # Print updated server list
    print_server_list()

    # Build list of known servers for SERVER_WELCOME payload
    server_list = []
    for sid, (host, port) in server_addrs.items():
        if sid != assigned_id:  # Don't send the joining server back to itself
            server_list.append({
                "server_id": sid,
                "host": host,
                "port": port,
                "pubkey": server_pubkeys.get(sid, "")
            })

    # Create SERVER_WELCOME response
    welcome_payload = {
        "assigned_id": assigned_id,
        "servers": server_list,  # List of other servers in mesh
        "introducer_pubkey": b64url(_server_key.publickey().export_key())  # Our pubkey for signature verification
    }

    welcome_env = {
        "type": "SERVER_WELCOME",
        "from": SERVER_ID,
        "to": assigned_id,
        "ts": now_ms(),
        "payload": welcome_payload
    }
    welcome_env["sig"] = sign_payload(welcome_payload)

    await ws.send(json.dumps(welcome_env))
    print(f"[S2S] Sent SERVER_WELCOME to {assigned_id} with {len(server_list)} servers")

    # Broadcast SERVER_ANNOUNCE to all other servers about the new server (§8.1)
    await broadcast_server_announce(assigned_id, exclude_server_id=assigned_id)


async def create_server_hello_join(introducer: BootstrapServer) -> str:
    """
    Create SERVER_HELLO_JOIN message for bootstrap introducer.

    SOCP §8.1: New server → introducer handshake

    Args:
        introducer: BootstrapServer with pinned pubkey

    Returns:
        JSON envelope with SERVER_HELLO_JOIN message
    """
    payload = {
        "host": SERVER_CONFIG.host,
        "port": SERVER_CONFIG.port,
        "pubkey": b64url(_server_key.publickey().export_key())
    }

    # Create envelope: from=our server_id, to=introducer address string
    # Note: 'to' field uses "host:port" format per spec example
    to_addr = f"{introducer.host}:{introducer.port}"

    env = {
        "type": "SERVER_HELLO_JOIN",
        "from": SERVER_ID,
        "to": to_addr,
        "ts": now_ms(),
        "payload": payload
    }

    # Sign payload with our server private key
    env["sig"] = sign_payload(payload)

    return json.dumps(env)


async def handle_server_welcome(ws: WebSocketServerProtocol, env: dict):
    """
    Handle SERVER_WELCOME response from introducer.

    SOCP §8.1: Process assigned_id and validate ID uniqueness

    Args:
        ws: WebSocket connection to introducer
        env: SERVER_WELCOME envelope
    """
    from_server = env.get("from", "")
    payload = env.get("payload", {}) or {}
    assigned_id = payload.get("assigned_id")
    server_list = payload.get("servers", [])
    introducer_pubkey = payload.get("introducer_pubkey")

    if not assigned_id:
        print(f"[S2S] ERROR: SERVER_WELCOME missing assigned_id")
        return

    # Store introducer's public key for signature verification
    if introducer_pubkey and from_server:
        server_pubkeys[from_server] = introducer_pubkey
        print(f"[S2S] Stored pubkey for introducer {from_server}")

    print(f"[S2S] SERVER_WELCOME received: assigned_id={assigned_id}")

    # Validate that our server_id was accepted
    if assigned_id != SERVER_ID:
        print(f"")
        print(f"[S2S] FATAL ERROR: Server ID collision detected!")
        print(f"[S2S] ")
        print(f"[S2S] Requested ID: {SERVER_ID}")
        print(f"[S2S] Assigned ID:  {assigned_id}")
        print(f"[S2S] ")
        print(f"[S2S] Your server_id '{SERVER_ID}' is already in use on the network.")
        print(f"[S2S] Server IDs must be unique across the entire mesh.")
        print(f"[S2S] ")
        print(f"[S2S] Please update your config.yaml with a unique UUID v4 server_id.")
        print(f"[S2S] Generate a new one with: python3 -c 'import uuid; print(uuid.uuid4())'")
        print(f"[S2S] ")
        print(f"[S2S] Shutting down...")
        print(f"")

        # Close connection and exit
        await ws.close()
        import sys
        sys.exit(1)

    print(f"[S2S] Server ID accepted by network: {assigned_id}")
    print(f"[S2S] Received mesh topology with {len(server_list)} servers")

    # Process server list and register mesh servers
    for server_info in server_list:
        sid = server_info.get("server_id")
        host = server_info.get("host")
        port = server_info.get("port")
        pubkey = server_info.get("pubkey")

        if sid and host and port:
            server_addrs[sid] = (host, port)
            if pubkey:
                server_pubkeys[sid] = pubkey
            print(f"[S2S] Registered mesh server {sid} at {host}:{port}")

    print(f"[S2S] Mesh join successful")

    # Print updated server list
    print_server_list()

    # TODO: Connect to other servers in mesh
    # TODO: Broadcast our local users via USER_ADVERTISE


async def handle_user_advertise(ws: WebSocketServerProtocol, env: dict):
    """
    Handle USER_ADVERTISE from another server in the mesh.

    SOCP §8.2: Process user join announcement and update user_locations directory

    Args:
        ws: WebSocket connection from announcing server
        env: USER_ADVERTISE envelope
    """
    from_server = env.get("from", "")
    ts = env.get("ts", 0)
    payload = env.get("payload", {}) or {}
    sig = env.get("sig", "")

    # Loop suppression (§10, §11)
    if is_seen("USER_ADVERTISE", from_server, ts):
        print(f"[S2S] Dropping duplicate USER_ADVERTISE from {from_server} (ts={ts})")
        return

    user_id = payload.get("user_id")
    server_id = payload.get("server_id")
    pubkey = payload.get("pubkey")

    if not user_id or not server_id:
        print(f"[S2S] Invalid USER_ADVERTISE from {from_server}: missing user_id or server_id")
        return

    print(f"[S2S] USER_ADVERTISE received from {from_server}: user {user_id} on server {server_id}")

    # Vulnerability f1 fixed 
    # Check that announcing server is known
    if from_server not in server_pubkeys:
        print(f"[S2S] REJECTING USER_ADVERTISE from {from_server}: unknown server")
        # Send error back to announcing server
        await ws.send(error_envelope(from_server, "UNAUTH_S2S", "Unknown server - USER_ADVERTISE rejected"))
        return
    
    # Verify signature from the announcing server
    if not verify_signature(payload, sig, server_pubkeys[from_server]):
        print(f"[S2S] REJECTING USER_ADVERTISE from {from_server}: invalid signature")
        await ws.send(error_envelope(from_server, "BAD_SIG", "Invalid SIGNATURE on USER_ADVERTISE"))
        return


    # Update user_locations directory with server_id
    user_locations[user_id] = server_id  
    if pubkey is not None:
        user_pubkeys[user_id] = pubkey
    user_pubkeys_verified[user_id] = True
    user_meta_cache[user_id] = payload.get("meta", {})
    print(f"[S2S] Updated user_locations: {user_id} -> {server_id}")



    # Cache user pubkey if provided
    if pubkey:
        user_pubkeys[user_id] = pubkey
        user_pubkeys_verified[user_id] = True
        print(f"[S2S] Cached pubkey for user {user_id}")

    # Cache user metadata if provided (for display names)
    user_meta = payload.get("meta")
    if user_meta:
        user_meta_cache[user_id] = user_meta
        print(f"[S2S] Cached metadata for user {user_id}")

    # Forward to other servers
    try:
        await forward_user_advertise(env, exclude_server_id=from_server)
    except Exception as e:
        print(f"[S2S] Error forwarding USER_ADVERTISE: {e}")

    # Notify all local users about the new user
    try:
        # Create new envelope signed by our server for local clients
        local_payload = {
            "user_id": user_id,
            "server_id": server_id,
            "pubkey": pubkey,
            "meta": payload.get("meta", {})
        }
        local_env = make_envelope("USER_ADVERTISE", SERVER_ID, "*", local_payload)
        await fanout_local(local_env)
    except Exception as e:
        print(f"[S2S] Error fanning out USER_ADVERTISE to local users: {e}")

async def handle_user_remove(ws: WebSocketServerProtocol, env: dict):
    """
    Handle USER_REMOVE from another server in the mesh.

    SOCP §8.2: Process user disconnect announcement and update user_locations directory

    Args:
        ws: WebSocket connection from announcing server
        env: USER_REMOVE envelope
    """
    from_server = env.get("from", "")
    ts = env.get("ts", 0)
    payload = env.get("payload", {}) or {}
    sig = env.get("sig", "")

    # Loop suppression (§10, §11)
    if is_seen("USER_REMOVE", from_server, ts):
        print(f"[S2S] Dropping duplicate USER_REMOVE from {from_server} (ts={ts})")
        return

    user_id = payload.get("user_id")
    server_id = payload.get("server_id")

    if not user_id or not server_id:
        print(f"[S2S] Invalid USER_REMOVE from {from_server}: missing user_id or server_id")
        return

    print(f"[S2S] USER_REMOVE received from {from_server}: user {user_id} from server {server_id}")

    # Verify signature from the announcing server
    if from_server in server_pubkeys:
        if not verify_signature(payload, sig, server_pubkeys[from_server]):
            print(f"[S2S] INVALID SIGNATURE on USER_REMOVE from {from_server}")
            return
    else:
        print(f"[S2S] WARNING: No pubkey for {from_server}, cannot verify signature")

    # Remove from user_locations directory
    if user_id in user_locations and user_locations[user_id] == server_id:
        user_locations.pop(user_id, None)
        user_pubkeys.pop(user_id, None)
        user_meta_cache.pop(user_id, None)
        print(f"[S2S] Removed {user_id} from user_locations, pubkey cache, and meta cache")

        # Forward to other servers (gossip) as per §8.2 processing rules
        try:
            await forward_user_remove(env, exclude_server_id=from_server)
        except Exception as e:
            print(f"[S2S] Error forwarding USER_REMOVE: {e}")

        # Notify all local users about the user removal
        try:
            # Create new envelope signed by our server for local clients
            local_payload = {
                "user_id": user_id,
                "server_id": server_id
            }
            local_env = make_envelope("USER_REMOVE", SERVER_ID, "*", local_payload)
            await fanout_local(local_env)
        except Exception as e:
            print(f"[S2S] Error fanning out USER_REMOVE to local users: {e}")
    else:
        print(f"[S2S] User {user_id} not found in user_locations or server_id mismatch")

async def handle_server_deliver(ws: WebSocketServerProtocol, env: dict):
    """
    Handle SERVER_DELIVER from another server in the mesh.

    SOCP §8.3: Process forwarded message delivery for remote user routing

    Routing rule (§8.3):
    - If user_locations[user_id] == "local" → deliver to local user link via USER_DELIVER
    - Otherwise, if user_locations[user_id] == "server_id" → forward unchanged to server_id
    - Otherwise, drop and emit ERROR upstream

    Args:
        ws: WebSocket connection from sending server
        env: SERVER_DELIVER envelope
    """
    from_server = env.get("from", "")
    to_server = env.get("to", "")
    ts = env.get("ts", 0)
    payload = env.get("payload", {}) or {}
    sig = env.get("sig", "")

    # Loop suppression (§10)
    if is_seen("SERVER_DELIVER", from_server, ts):
        print(f"[S2S] Dropping duplicate SERVER_DELIVER from {from_server} (ts={ts})")
        return

    target_user = payload.get("user_id")
    sender = payload.get("sender")
    sender_pub = payload.get("sender_pub")
    ciphertext = payload.get("ciphertext")
    content_sig = payload.get("content_sig")

    if not all([target_user, sender, sender_pub, ciphertext, content_sig]):
        print(f"[S2S] Invalid SERVER_DELIVER from {from_server}: missing required fields")
        return

    # Verify signature from the sending server
    if from_server in server_pubkeys:
        if not verify_signature(payload, sig, server_pubkeys[from_server]):
            print(f"[S2S] INVALID SIGNATURE on SERVER_DELIVER from {from_server}")
            return
    else:
        print(f"[S2S] WARNING: No pubkey for {from_server}, cannot verify signature")

    print(f"[S2S] SERVER_DELIVER from {from_server} for user {target_user} (sender: {sender})")

    # Apply routing algorithm (§8.3, §10)
    location = user_locations.get(target_user)

    if location == "local":
        # Deliver to local user via USER_DELIVER
        user_deliver = make_envelope(
            "USER_DELIVER",
            SERVER_ID,
            target_user,
            {
                "mode": "direct",
                "sender": sender,
                "sender_pub": sender_pub,
                "ciphertext": ciphertext,
                "content_sig": content_sig,
            }
        )
        try:
            await local_users[target_user].send(user_deliver)
            print(f"[ROUTE] Delivered forwarded message to local user {target_user}")
        except Exception as e:
            print(f"[ROUTE] Failed to deliver to local user {target_user}: {e}")
            # Send error back to originating server
            error = error_envelope(from_server, "USER_NOT_FOUND", f"{target_user} not reachable")
            try:
                await ws.send(error)
            except Exception:
                pass

    elif location and location in servers:
        # Forward unchanged to next hop server (multi-hop routing)
        try:
            await servers[location].send(json.dumps(env))
            print(f"[ROUTE] Forwarded SERVER_DELIVER to next hop server {location} for user {target_user}")
        except Exception as e:
            print(f"[ROUTE] Failed to forward to server {location}: {e}")
            # Send error back to originating server
            error = error_envelope(from_server, "USER_NOT_FOUND", f"{target_user} not reachable on server {location}")
            try:
                await ws.send(error)
            except Exception:
                pass

    else:
        # User not found in directory - send error upstream
        print(f"[ROUTE] User {target_user} not found in user_locations directory")
        error = error_envelope(from_server, "USER_NOT_FOUND", f"{target_user} not found in network")
        try:
            await ws.send(error)
        except Exception:
            pass

async def handle_heartbeat(ws: WebSocketServerProtocol, env: dict):
    """
    Handle HEARTBEAT from another server in the mesh.

    SOCP §11: Process heartbeat and update last_seen timestamp

    Args:
        ws: WebSocket connection from remote server
        env: HEARTBEAT envelope
    """
    from_server = env.get("from", "")

    # Update last seen timestamp (handled in handle_server_message)
    # No response needed - just presence check
    pass

async def handle_server_message(ws, server_id: str):
    """
    Handle incoming messages from a server connection.

    Args:
        ws: WebSocket connection to remote server
        server_id: Server ID of the remote server
    """
    try:
        async for raw in ws:
            try:
                env = json.loads(raw)
                mtype = env.get("type")
                from_id = env.get("from", "")

                # Update last seen timestamp for heartbeat tracking (§11)
                server_last_seen[from_id] = now_ms()

                print(f"[S2S] Received {mtype} from {from_id}")

                if mtype == "SERVER_WELCOME":
                    await handle_server_welcome(ws, env)
                elif mtype == "SERVER_ANNOUNCE":
                    await handle_server_announce(ws, env)
                elif mtype == "USER_ADVERTISE":
                    await handle_user_advertise(ws, env)
                elif mtype == "USER_REMOVE":
                    await handle_user_remove(ws, env)
                elif mtype == "SERVER_DELIVER":
                    await handle_server_deliver(ws, env)
                elif mtype in ("FILE_START", "FILE_CHUNK", "FILE_END"):
                    # Route incoming FILE_* frames from remote servers to local user or next hop
                    to_user = env.get("to", "")
                    location = user_locations.get(to_user)

                    if location == "local":
                        # Deliver directly to local recipient
                        try:
                            await local_users[to_user].send(json.dumps(env))
                        except Exception as e:
                            print(f"[FILE] Failed to deliver {mtype} to local {to_user}: {e}")
                    elif location and location in servers:
                        # Forward unchanged to next hop server
                        try:
                            await servers[location].send(json.dumps(env))
                        except Exception as e:
                            print(f"[FILE] Failed to forward {mtype} to server {location}: {e}")
                    else:
                        print(f"[FILE] {mtype} target {to_user} not found; dropping")
                elif mtype == "HEARTBEAT":
                    await handle_heartbeat(ws, env)
                elif mtype == "ERROR":
                    payload = env.get("payload", {})
                    print(f"[S2S] ERROR from {from_id}: {payload.get('code')} - {payload.get('detail')}")
                else:
                    print(f"[S2S] Unknown server message type: {mtype}")

            except json.JSONDecodeError:
                print(f"[S2S] Malformed JSON from {server_id}")
            except Exception as e:
                print(f"[S2S] Error handling message from {server_id}: {e}")

    except websockets.exceptions.ConnectionClosed:
        print(f"[S2S] Connection closed to {server_id}")
    finally:
        # Clean up server connection
        servers.pop(server_id, None)
        server_addrs.pop(server_id, None)
        server_pubkeys.pop(server_id, None)
        server_last_seen.pop(server_id, None)
        print(f"[S2S] Removed {server_id} from server mesh")

        # Print updated server list
        print_server_list()


async def connect_to_server(introducer: BootstrapServer):
    """
    Establish WebSocket connection to introducer and send SERVER_HELLO_JOIN.

    SOCP §8.1: Client-side server-to-server connection

    Args:
        introducer: Bootstrap server to connect to
    """
    ws_url = f"ws://{introducer.host}:{introducer.port}"

    try:
        async with websockets.connect(ws_url) as ws:
            print(f"[S2S] Connected to {introducer.server_id} at {ws_url}")

            # Register server connection
            servers[introducer.server_id] = ws
            server_addrs[introducer.server_id] = (introducer.host, introducer.port)
            server_pubkeys[introducer.server_id] = introducer.pubkey
            server_last_seen[introducer.server_id] = now_ms()  # Initialize last_seen (§11)

            # Send SERVER_HELLO_JOIN
            hello_join_msg = await create_server_hello_join(introducer)
            await ws.send(hello_join_msg)
            print(f"[S2S] Sent SERVER_HELLO_JOIN to {introducer.server_id}")

            # Handle incoming messages from this server
            await handle_server_message(ws, introducer.server_id)

    except Exception as e:
        print(f"[S2S] Failed to connect to {introducer.server_id} at {ws_url}: {e}")
        servers.pop(introducer.server_id, None)
        server_addrs.pop(introducer.server_id, None)
        server_pubkeys.pop(introducer.server_id, None)
        server_last_seen.pop(introducer.server_id, None)


async def send_heartbeats():
    """
    Periodically send HEARTBEAT messages to all connected servers.

    SOCP §11: Send HEARTBEAT every 15s to all servers
    """
    while True:
        await asyncio.sleep(HEARTBEAT_INTERVAL_MS / 1000.0)

        # Send heartbeat to all connected servers
        print(f"[HEARTBEAT] Sending to {len(servers)} server(s): {list(servers.keys())}")
        dead = []
        for sid, ws in list(servers.items()):
            payload = {}
            env = {
                "type": "HEARTBEAT",
                "from": SERVER_ID,
                "to": sid,
                "ts": now_ms(),
                "payload": payload
            }
            env["sig"] = sign_payload(payload)

            try:
                await ws.send(json.dumps(env))
                print(f"[HEARTBEAT] Sent to {sid}")
            except Exception as e:
                print(f"[HEARTBEAT] Failed to send to {sid}: {e}")
                dead.append(sid)

        # Clean up dead connections
        for sid in dead:
            servers.pop(sid, None)
            server_addrs.pop(sid, None)
            server_pubkeys.pop(sid, None)
            server_last_seen.pop(sid, None)
            print(f"[HEARTBEAT] Removed dead connection to {sid}")

async def check_server_timeouts():
    """
    Monitor server connections and detect timeouts.

    SOCP §11: If 45s without any frame from a server, mark as dead and reconnect
    """
    while True:
        await asyncio.sleep(5.0)  # Check every 5 seconds

        now = now_ms()
        timed_out = []

        for sid in list(server_last_seen.keys()):
            last_seen = server_last_seen.get(sid, 0)
            elapsed = now - last_seen

            if elapsed > HEARTBEAT_TIMEOUT_MS:
                print(f"[TIMEOUT] Server {sid} timed out ({elapsed}ms since last message)")
                timed_out.append(sid)

        # Handle timeouts
        for sid in timed_out:
            # Close and remove connection
            ws = servers.pop(sid, None)
            addr = server_addrs.get(sid)
            pubkey = server_pubkeys.get(sid)
            server_last_seen.pop(sid, None)

            if ws:
                try:
                    await ws.close()
                except Exception:
                    pass

            print(f"[TIMEOUT] Closed connection to {sid}, attempting reconnection...")

            # Attempt reconnection if we have the address
            if addr and pubkey:
                from server.config import BootstrapServer
                server_to_reconnect = BootstrapServer(
                    server_id=sid,
                    host=addr[0],
                    port=addr[1],
                    pubkey=pubkey,
                    name=sid[:8]
                )
                asyncio.create_task(connect_to_server(server_to_reconnect))

async def join_network():
    """
    Bootstrap into server mesh by connecting to introducer(s).

    SOCP §8.1: Initiate mesh join via SERVER_HELLO_JOIN
    """
    if not SERVER_CONFIG.bootstrap_servers:
        print("[BOOTSTRAP] No bootstrap peers configured - running as introducer")
        return

    print(f"[BOOTSTRAP] Attempting to join mesh via {len(SERVER_CONFIG.bootstrap_servers)} introducer(s)")

    # Select first bootstrap server as introducer
    # TODO: Implement retry logic with fallback to other bootstrap servers
    introducer = SERVER_CONFIG.bootstrap_servers[0]

    print(f"[BOOTSTRAP] Connecting to introducer: {introducer.server_id} ({introducer.host}:{introducer.port})")

    # Launch connection task in background
    asyncio.create_task(connect_to_server(introducer))


# Server bootstrap
async def main(config_path: Optional[str] = None):
    global SERVER_ID, SERVER_CONFIG, _server_key, _server_pub_pem, DB_PATH

    # Load configuration from YAML
    try:
        SERVER_CONFIG = load_config(config_path)
        print("[CONFIG] Bootstrap configuration loaded successfully")
        if config_path:
            print(f"[CONFIG] Using config file: {config_path}")
        print(get_bootstrap_info(SERVER_CONFIG))
        print()
    except (ConfigError, FileNotFoundError) as e:
        print(f"[ERROR] Failed to load configuration: {e}")
        print("[ERROR] Server cannot start without valid config.yaml")
        return

    # Initialize server identity from config
    SERVER_ID = SERVER_CONFIG.server_id
    DB_PATH = os.path.join("database", SERVER_CONFIG.database)
    _server_key = RSA.generate(4096)
    assert _server_key is not None
    _server_pub_pem = _server_key.publickey().export_key().decode("utf-8")

    print(f"[BOOT] SOCP server starting")
    print(f"[BOOT] Server ID: {SERVER_ID}")
    print(f"[BOOT] RSA transport pubkey (first 80 chars):")
    print(_server_pub_pem[:80] + "...")
    print()

    # Start WebSocket server
    host = SERVER_CONFIG.host
    port = SERVER_CONFIG.port
    async with websockets.serve(handle_connection, host, port):
        print(f"[READY] WebSocket listening on ws://{host}:{port}")
        print(f"[READY] Bootstrap peers configured: {len(SERVER_CONFIG.bootstrap_servers)}")
        print()

        # Join server mesh if bootstrap servers are configured
        await join_network()

        # Start heartbeat and timeout monitoring background tasks (§11)
        asyncio.create_task(send_heartbeats())
        asyncio.create_task(check_server_timeouts())
        print(f"[HEARTBEAT] Started heartbeat sender (every {HEARTBEAT_INTERVAL_MS}ms)")
        print(f"[HEARTBEAT] Started timeout monitor (timeout: {HEARTBEAT_TIMEOUT_MS}ms)")
        print()

        # Keep server running
        await asyncio.Future()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SOCP WebSocket Server")
    parser.add_argument(
        "-c", "--config",
        metavar="PATH",
        help="Path to bootstrap configuration file (default: server/config.yaml)"
    )
    args = parser.parse_args()
    asyncio.run(main(args.config)) 
