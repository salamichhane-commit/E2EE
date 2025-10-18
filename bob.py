import socket, json, os, base64, time
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes
import threading

HOST = '127.0.0.1'
PORT = 5001
NAME = "Bob"
KEYDIR = ".keys_bob"
PRIVATE_F = os.path.join(KEYDIR, "bob_private.pem")
PUBLIC_F = os.path.join(KEYDIR, "bob_public.pem")
MESSAGES_F = "messages_bob.json"

def ensure_keys():
    os.makedirs(KEYDIR, exist_ok=True)
    if not os.path.exists(PRIVATE_F):
        key = RSA.generate(2048)
        with open(PRIVATE_F, "wb") as f:
            f.write(key.export_key())
        with open(PUBLIC_F, "wb") as f:
            f.write(key.publickey().export_key())
    else:
        print("Bob keys found.")

def load_pubkey_pem(path):
    with open(path, "rb") as f:
        return f.read()

def load_privkey():
    with open(PRIVATE_F, "rb") as f:
        return RSA.import_key(f.read())

def append_message_log(entry):
    arr = []
    if os.path.exists(MESSAGES_F):
        with open(MESSAGES_F, "r") as f:
            try: arr = json.load(f)
            except: arr = []
    arr.append(entry)
    with open(MESSAGES_F, "w") as f:
        json.dump(arr, f, indent=2)

def send_json(conn, obj):
    data = json.dumps(obj).encode() + b'\n'
    conn.sendall(data)

def aes_encrypt(key, plaintext):
    cipher = AES.new(key, AES.MODE_EAX)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    payload = cipher.nonce + tag + ct
    return payload

def aes_decrypt(key, payload):
    nonce = payload[:16]
    tag = payload[16:32]
    ct = payload[32:]
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    plain = cipher.decrypt_and_verify(ct, tag)
    return plain

def interact(conn, privkey):
    session_key = None
    file = conn.makefile('rb')

    def reader():
        nonlocal session_key
        for raw in file:
            raw = raw.strip()
            if not raw:
                continue
            msg = json.loads(raw.decode())
            mtype = msg.get("type")
            if mtype == "SESSION":
                payload_b64 = msg["payload_b64"]
                data = base64.b64decode(payload_b64)
                rsa_cipher = PKCS1_OAEP.new(privkey)
                try:
                    session_key = rsa_cipher.decrypt(data)
                    print("[Bob] Received and decrypted KS from Alice.")
                    # send confirmation back
                    enc = PKCS1_OAEP.new(RSA.import_key(open(".keys_alice/alice_public.pem","rb").read())).encrypt(session_key)
                    send_json(conn, {"type":"SESSION_CONFIRM","from":NAME,"to":"Alice","payload_b64":base64.b64encode(enc).decode(),"time":time.time()})
                    print("[Bob] Sent SESSION_CONFIRM back to Alice.")
                except Exception as e:
                    print("Failed to decrypt session key:", e)
            elif mtype in ("DATA", "FORWARDED"):
                payload_b64 = msg.get("payload_b64")
                if not payload_b64:
                    continue
                data = base64.b64decode(payload_b64)
                if session_key:
                    try:
                        plaintext = aes_decrypt(session_key, data)
                        text = plaintext.decode()
                        sender = msg.get("from", "Unknown")
                        print(f"{sender}: {text}")
                        append_message_log({
                            "from": sender,
                            "encrypted": payload_b64,
                            "decrypted": text,
                            "time": time.ctime()
                        })
                    except Exception as e:
                        print("Failed to decrypt message:", e)
                else:
                    print("[Bob] No session key yet; can't decrypt.")
            else:
                print("Received:", msg)

    threading.Thread(target=reader, daemon=True).start()

    print("Type commands: 'send <message>' to send, 'quit' to exit.")
    while True:
        cmd = input("> ").strip()
        if not cmd:
            continue
        if cmd == "quit":
            conn.close()
            break
        elif cmd.startswith("send "):
            if not session_key:
                print("No session key yet.")
                continue
            text = cmd[len("send "):]
            payload = aes_encrypt(session_key, text.encode())
            payload_b64 = base64.b64encode(payload).decode()
            msg = {"type":"DATA","from":NAME,"to":"Alice","payload_b64":payload_b64,"time":time.time()}
            send_json(conn, msg)
            append_message_log({"to":"Alice","encrypted":payload_b64,"decrypted":text,"time":time.ctime()})
            print("[Bob] Sent encrypted message.")
        else:
            print("Unknown command.")

def main():
    ensure_keys()
    priv = load_privkey()
    pub_pem = load_pubkey_pem(PUBLIC_F)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect((HOST, PORT))
    register = {"type":"REGISTER","name":NAME,"pubkey":pub_pem.decode()}
    send_json(s, register)
    interact(s, priv)

if __name__ == "__main__":
    main()