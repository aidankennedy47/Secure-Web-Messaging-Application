# Group members: Aidan, Avintha, Abdullah, Dean, and Kian
# Group number: UG-91

# client/client.py
import asyncio
import websockets
import json
import time
import base64
import math
import os
import uuid
import argparse

from authentication.utils import decrypt_private_pem, load_public_key, load_private_key

from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Signature import pss
from Crypto.Hash import SHA256

SERVER_URL = "ws://localhost:8080"

# Helpers
def now_ms() -> int:
    return int(time.time() * 1000)

def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

def b64url_decode(data_b64: str) -> bytes:
    pad_len = (-len(data_b64)) % 4
    return base64.urlsafe_b64decode(data_b64 + ("=" * pad_len))

def canonical_payload_bytes(payload: dict) -> bytes:
    s = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    return s.encode("utf-8")

def make_envelope (msg_type: str, from_id: str, to_id: str, payload: dict, sig: str = "") -> str:
    env = {
        "type": msg_type,
        "from": from_id,
        "to": to_id,
        "ts": now_ms(),
        "payload": payload,
        "sig": sig,
    }
    return json.dumps(env)

# Message Crypto helpers
def rsa_oaep_encrypt(recipient_pub_pem: str, plaintext: bytes) -> bytes:
    pub = RSA.import_key(recipient_pub_pem.encode("utf-8"))
    cipher = PKCS1_OAEP.new(pub, hashAlgo=SHA256)
    return cipher.encrypt(plaintext)

def rsa_oaep_decrypt(private_key, ciphertext: bytes) -> bytes:
    cipher = PKCS1_OAEP.new(private_key, hashAlgo=SHA256)
    return cipher.decrypt(ciphertext)

def encrypt_for(recipient_pub_pem: str, plaintext: str) -> str:
    ct = rsa_oaep_encrypt(recipient_pub_pem, plaintext.encode("utf-8"))
    return b64url_encode(ct)

def decrypt_with_private(private_key, ciphertext_b64: str) -> str:
    ct = b64url_decode(ciphertext_b64)
    pt = rsa_oaep_decrypt(private_key, ct)
    return pt.decode("utf-8")

def sign_fields(private_key, *fields: str) -> str:
    data = "".join(fields).encode("utf-8")
    h = SHA256.new(data)
    sig = pss.new(private_key).sign(h)
    return b64url_encode(sig)

def sign_payload(private_key, payload: dict) -> str:
    h = SHA256.new(canonical_payload_bytes(payload))
    sig = pss.new(private_key).sign(h)
    return b64url_encode(sig)

def verify_fields(sender_pub_pem: str, sig_b64: str, *fields: str) -> bool:
    try:
        pub = RSA.import_key(sender_pub_pem.encode("utf-8"))
        data = "".join(fields).encode("utf-8")
        h = SHA256.new(data)
        pss.new(pub).verify(h, b64url_decode(sig_b64))
        return True
    except Exception:
        return False

def verify_payload_sig(pub_pem: str, sig_b64: str, payload: dict) -> bool:
    try:
        pub = RSA.import_key(pub_pem.encode("utf-8"))
        h = SHA256.new(canonical_payload_bytes(payload))
        pss.new(pub).verify(h, b64url_decode(sig_b64))
        return True
    except Exception:
        return False

# Authentication
async def handle_authentication(server_url):
    async def auth_request(msg_type: str, payload: dict):
        temp_from = str(uuid.uuid4())
        env = json.dumps({
            "type": msg_type,
            "from": temp_from,
            "to": "*",
            "ts": now_ms(),
            "payload": payload,
            "sig": ""
        })
        async with websockets.connect(server_url) as ws:
            await ws.send(env)
            raw = await ws.recv()
            return json.loads(raw)

    while True:
        choice = input("1: Sign up, 2: Login, 3: Exit: ")
        if choice == "1":
            username = input("Enter Username: ")
            password = input("Enter Password: ")
            resp = await auth_request("signup", {"user_id": username, "password": password})
            if resp.get("type") == "ERROR":
                print(resp.get("payload", {}).get("detail", "Sign up failed."))
                continue
            payload = resp.get("payload", {}) or {}
            print(f"Sign up successful! Your user_id (UUID): {payload.get('user_id')}")
            try:
                private_pem = decrypt_private_pem(payload["privkey_store"], password)
                session = {
                    "user_id": payload["user_id"],
                    "public_key": load_public_key(payload["pubkey"]),
                    "private_key": load_private_key(private_pem),
                }
                return session
            except Exception as e:
                print(f"Sign-up key setup failed: {e}")
                continue

        elif choice == "2":
            user_id = input("Enter User ID: ")
            password = input("Enter Password: ")
            resp = await auth_request("login", {"user_id": user_id, "password": password})
            if resp.get("type") == "ERROR":
                print(resp.get("payload", {}).get("detail", "Invalid credentials."))
                continue
            payload = resp.get("payload", {}) or {}
            try:
                private_pem = decrypt_private_pem(payload["privkey_store"], password)
                session = {
                    "user_id": payload["user_id"],
                    "public_key": load_public_key(payload["pubkey"]),
                    "private_key": load_private_key(private_pem),
                }
                print(f"Login successful! Welcome, {session['user_id']}")
                return session
            except Exception as e:
                print(f"Login key setup failed: {e}")
                continue

        elif choice == "3":
            print("Exiting authentication.")
            return None
        else:
            print("Invalid choice. Try again.")

# Chat loop
online_users = []
user_meta_cache: dict[str, dict] = {}

def display_label(user_id: str) -> str:
    meta = user_meta_cache.get(user_id) or {}
    name = meta.get("display_name") if isinstance(meta, dict) else None
    return name or user_id
async def chat_loop(ws, session):
    dir_pubkey_queue = asyncio.Queue()
    incoming_file_queue = asyncio.Queue()
    current_file: dict[str, dict] = {}
    server_pubkey = None  # Will be set from USER_HELLO ACK

    async def sender():
        while True:
            try:
                line = await asyncio.get_event_loop().run_in_executor(None, input, "")
            except EOFError:
                break

            if line.startswith("/list"):
                env = make_envelope("CMD_LIST", session["user_id"], "*", {})
                await ws.send(env)

            elif line.startswith("/file "):
                parts = line.split(" ", 2)
                if len(parts) < 3:
                    print("\nUsage: /file <user_id> <path>")
                    continue
                to_user, filepath = parts[1], parts[2]
                
                try:
                    with open(filepath, "rb") as f:
                        data = f.read()
                except FileNotFoundError:
                    print("\nFile not found")
                    continue

                # Get recipient public key
                dir_req = make_envelope("DIR_GET_PUBKEY", session["user_id"], "server", {"user_id": to_user})
                await ws.send(dir_req)
                try:
                    env_dir = await asyncio.wait_for(dir_pubkey_queue.get(), timeout=2.0)
                    recip_pub = env_dir["payload"]["pubkey"]
                except asyncio.TimeoutError:
                    print("\n[!] Timed out waiting for recipient pubkey")
                    continue

                # Generate file_id and compute SHA-256
                file_id = str(uuid.uuid4())
                h = SHA256.new(data)
                file_sha256 = h.hexdigest()
                
                # Send FILE_START manifest
                start_payload = {
                    "file_id": file_id,
                    "name": os.path.basename(filepath),
                    "size": len(data),
                    "sha256": file_sha256,
                    "mode": "dm"
                }
                start_sig = sign_payload(session["private_key"], start_payload)
                start_env = make_envelope("FILE_START", session["user_id"], to_user, start_payload, start_sig)
                await ws.send(start_env)

                # Send encrypted chunks
                chunk_size = 190  
                total_chunks = math.ceil(len(data) / chunk_size)

                for i in range(total_chunks):
                    chunk = data[i * chunk_size: (i+1) * chunk_size]
                    # Encrypt chunk with recipient public key
                    ct = rsa_oaep_encrypt(recip_pub, chunk)
                    ct_b64 = b64url_encode(ct)
                    
                    chunk_payload = {
                        "file_id": file_id,
                        "index": i,
                        "ciphertext": ct_b64
                    }
                    chunk_sig = sign_payload(session["private_key"], chunk_payload)
                    chunk_env = make_envelope("FILE_CHUNK", session["user_id"], to_user, chunk_payload, chunk_sig)
                    await ws.send(chunk_env)
                    await asyncio.sleep(0)

                # Send FILE_END
                end_payload = {"file_id": file_id}
                end_sig = sign_payload(session["private_key"], end_payload)
                end_env = make_envelope("FILE_END", session["user_id"], to_user, end_payload, end_sig)
                await ws.send(end_env)
                print(f"\n[*] File '{os.path.basename(filepath)}' sent to {display_label(to_user)}.")

            elif line.startswith("/all "):
                msg_text = line[5:].strip()
                if not msg_text:
                    print("\nUsage: /all <message>")
                    continue

                if not online_users:
                    print("\n[!] No online user list yet. Use /list first.")
                    continue

                targets = [u for u in online_users if u != session["user_id"]]
                if not targets:
                    print("\n[ALL] nobody online")
                    continue

                for to_user in targets:
                    dir_req = make_envelope("DIR_GET_PUBKEY", session["user_id"], "server", {"user_id": to_user})
                    await ws.send(dir_req)
                    try:
                        env_dir = await asyncio.wait_for(dir_pubkey_queue.get(), timeout=1.0)
                        recip_pub = env_dir["payload"]["pubkey"]
                    except Exception:
                        print(f"\n[ALL] skipping {display_label(to_user)}: no pubkey")
                        continue

                    public_text = "[PUBLIC] " + msg_text
                    ct_b64 = encrypt_for(recip_pub, public_text)
                    content_ts = now_ms()
                    content_sig = sign_fields(session["private_key"], ct_b64, session["user_id"], to_user, str(content_ts))

                    # Use base64url-encoded PEM for sender_pub in JSON
                    sender_pub_b64url = b64url_encode(session["public_key"].export_key())
                    payload = {
                        "ciphertext": ct_b64,
                        "sender_pub": sender_pub_b64url,
                        "content_sig": content_sig,
                        "content_ts": content_ts,
                    }
                    transport_sig = sign_payload(session["private_key"], payload)
                    env = make_envelope("MSG_DIRECT", session["user_id"], to_user, payload, transport_sig)
                    await ws.send(env)

                print(f"\n[ALL] sent to {len(targets)} users")


            elif line.startswith("/tell "):
                parts = line.split(" ", 2)
                if len(parts) < 3:
                    print("\nUsage: /tell <user> <msg>")
                    continue
                to_user, msg_text = parts[1], parts[2]

                dir_req = make_envelope("DIR_GET_PUBKEY", session["user_id"], "server", {"user_id": to_user})
                await ws.send(dir_req)

                try:
                    env = await asyncio.wait_for(dir_pubkey_queue.get(), timeout=2.0)
                except asyncio.TimeoutError:
                    print("\n[!] Timed out waiting for DIR_PUBKEY")
                    continue

                recip_pub = env["payload"]["pubkey"]
                ct_b64 = encrypt_for(recip_pub, msg_text)
                content_ts = now_ms()
                content_sig = sign_fields(session["private_key"], ct_b64, session["user_id"], to_user, str(content_ts))

                sender_pub_b64url = b64url_encode(session["public_key"].export_key())
                payload = {
                    "ciphertext": ct_b64,
                    "sender_pub": sender_pub_b64url,
                    "content_sig": content_sig,
                    "content_ts": content_ts,
                }
                transport_sig = sign_payload(session["private_key"], payload)
                env = make_envelope("MSG_DIRECT", session["user_id"], to_user, payload, transport_sig)
                await ws.send(env)
                print(f"\n[TELL] sent to {display_label(to_user)}")

            elif line.startswith("/quit"):
                env = make_envelope("CTRL_CLOSE", session["user_id"], "*", {})
                await ws.send(env)
                await ws.close()
                break

            else:
                print("\nUse: /list, /file <user> <path>, /all <text>, /tell <user> <text>, /quit.")

    async def receiver():
        nonlocal server_pubkey
        try:
            async for raw in ws:
                try:
                    env = json.loads(raw)
                except Exception:
                    print("\n[!] Received malformed JSON")
                    continue

                mtype = env.get("type")
                payload = env.get("payload", {})
                sender_id = env.get("from", "?")
                sig = env.get("sig", "")
                
                # Verify server signature only for actual server messages
                server_message_types = {"ACK", "ERROR", "LIST", "USER_ADVERTISE", "USER_REMOVE", "USER_DELIVER"}
                if server_pubkey and mtype in server_message_types and sig:
                    if not verify_payload_sig(server_pubkey, sig, payload):
                        print(f"\n[!] Invalid server signature on {mtype}, dropping frame")
                        continue

                if mtype.startswith("FILE_") and sender_id == session["user_id"]:
                    continue

                if mtype == "FILE_START":
                    file_id = payload.get("file_id")
                    incoming_file_queue.put_nowait({
                        "name": payload.get("name"),
                        "size": payload.get("size"),
                        "sha256": payload.get("sha256"),
                        "file_id": file_id,
                        "sender_id": sender_id
                    })
                    current_file[file_id] = {
                        "name": payload.get("name"),
                        "data": b"",
                        "sha256": payload.get("sha256")
                    }
                    continue

                elif mtype == "FILE_CHUNK":
                    file_id = payload.get("file_id")
                    if file_id in current_file and current_file[file_id] is not None:
                        ct_b64 = payload.get("ciphertext", "")
                        try:
                            # Decrypt chunk with private key
                            chunk = decrypt_with_private(session["private_key"], ct_b64).encode("utf-8")
                        except Exception:
                            # Try decoding as bytes directly
                            ct = b64url_decode(ct_b64)
                            chunk = rsa_oaep_decrypt(session["private_key"], ct)
                        current_file[file_id]["data"] += chunk
                    continue

                elif mtype == "FILE_END":
                    file_id = payload.get("file_id")
                    if file_id in current_file and current_file[file_id] is not None:
                        calc_hash = SHA256.new(current_file[file_id]["data"]).hexdigest()
                        if calc_hash == current_file[file_id]["sha256"]:
                            with open("recv_" + current_file[file_id]["name"], "wb") as f:
                                f.write(current_file[file_id]["data"])
                            print(f"\n[*] File {current_file[file_id]['name']} received from {display_label(sender_id)}.")
                        else:
                            print(f"\n[!] Hash mismatch for {current_file[file_id]['name']}")
                        del current_file[file_id]
                    continue

                elif mtype == "ACK":
                    msg = payload.get('msg')
                    # Store server's public key from USER_HELLO ACK for signature verification
                    if msg == "hello_ok" and "server_pubkey" in payload:
                        # Decode base64url-encoded server pubkey to PEM
                        server_pubkey_b64 = payload.get("server_pubkey")
                        server_pubkey = b64url_decode(server_pubkey_b64).decode("utf-8")
                        print(f"\n[ACK] {msg} (server pubkey received)")
                    else:
                        print(f"\n[ACK] {msg}")

                elif mtype == "ERROR":
                    error_code = payload.get('code')
                    error_detail = payload.get('detail')
                    print(f"\n[ERROR] {error_code}: {error_detail}")

                elif mtype == "LIST":
                    online_users.clear()
                    online_users.extend(payload.get("online", []))
                    # Sort users by display name (case-insensitive) and print "Name (UUID)"
                    sorted_users = sorted(online_users, key=lambda u: (display_label(u) or "").lower())
                    labels = [f"{display_label(u)} ({u})" for u in sorted_users]
                    print(f"\n[ONLINE] {labels}")

                elif mtype == "USER_DELIVER":
                    sender = payload.get("sender", "?")
                    sender_pub = payload.get("sender_pub", "")
                    content_sig = payload.get("content_sig", "")
                    content_ts = payload.get("content_ts")

                    ct_b64 = payload.get("ciphertext", "")
                    try:
                        plaintext = decrypt_with_private(session["private_key"], ct_b64)
                        verified = False
                        if sender_pub and content_sig and content_ts is not None:
                            # If sender_pub is base64url, decode to PEM before verify
                            try:
                                if not sender_pub.startswith("-----BEGIN"):
                                    sender_pub = b64url_decode(sender_pub).decode("utf-8")
                            except Exception:
                                pass
                            verified = verify_fields(sender_pub, content_sig, ct_b64, sender, session["user_id"], str(content_ts))
                        if plaintext.startswith("[PUBLIC] "):
                            shown_text = plaintext[len("[PUBLIC] "):]
                            print(f"\n[PUBLIC] {display_label(sender)}: {shown_text}")
                        else:
                            tag = "DM" if verified else "DM"
                            print(f"\n[{tag}] {display_label(sender)}: {plaintext}")
                    except Exception as e:
                        print(f"\n[DM✗] {display_label(sender)}: <decrypt failed> ({e})")

                elif mtype == "USER_ADVERTISE":
                    uid = payload.get('user_id')
                    meta = payload.get('meta') or {}
                    if isinstance(meta, dict):
                        user_meta_cache[uid] = meta
                    # Add to online users list if not already present
                    if uid not in online_users:
                        online_users.append(uid)
                    print(f"\n[JOIN] {display_label(uid)} is online")

                elif mtype == "USER_REMOVE":
                    uid = payload.get('user_id')
                    # Remove from online users list
                    if uid in online_users:
                        online_users.remove(uid)
                    print(f"\n[LEAVE] {display_label(uid)} went offline")

                elif mtype == "DIR_PUBKEY":
                    # If pubkey is base64url, decode to PEM for cryptographic use
                    try:
                        pk = payload.get("pubkey")
                        if isinstance(pk, str) and not pk.startswith("-----BEGIN"):
                            payload["pubkey"] = b64url_decode(pk).decode("utf-8")
                    except Exception:
                        pass
                    await dir_pubkey_queue.put(env)

                else:
                    print(f"\n[RECV] {env}")
        except websockets.exceptions.ConnectionClosed:
            print("\n[*] Disconnected from server")

    await asyncio.gather(sender(), receiver())

# Main exe
async def main():
    parser = argparse.ArgumentParser(description="SOCP Client")
    parser.add_argument("-p", "--port", type=int, default=8080, help="Server port (default: 8080)")
    parser.add_argument("-H", "--host", type=str, default="localhost", help="Server host (default: localhost)")
    args = parser.parse_args()

    server_url = f"ws://{args.host}:{args.port}"

    # Verify server connection before authentication
    try:
        print(f"[*] Verifying connection to {server_url}...")
        async with websockets.connect(server_url) as ws:
            await ws.close()
        print("[✓] Server connection verified")
    except Exception as e:
        print(f"[✗] Cannot connect to server at {server_url}")
        print(f"    Error: {e}")
        print(f"    Please ensure the server is running.")
        return

    session = await handle_authentication(server_url)
    if not session:
        return

    async with websockets.connect(server_url) as ws:
        payload = {
            "client": "cli-v1",
            "pubkey": session["public_key"].export_key().decode("utf-8"),
            "enc_pubkey": session["public_key"].export_key().decode("utf-8"),
        }

        env = make_envelope("USER_HELLO", session["user_id"], "server", payload)
        await ws.send(env)

        print(f"[*] Connected to {server_url}. Use /list, /file <user> <path>, /all <text>, /tell <user> <text>, /quit.")
        await chat_loop(ws, session)

if __name__ == "__main__":
    asyncio.run(main())