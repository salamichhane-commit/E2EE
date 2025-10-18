import socket, threading, json, base64, time

HOST = '127.0.0.1'
PORT = 5001
clients = {}
lock = threading.Lock()

def send_json(conn, obj):
    data = json.dumps(obj).encode() + b'\n'
    conn.sendall(data)

def handle_client(conn, addr):
    name = None
    try:
        with conn:
            file = conn.makefile('rb')
            for raw in file:
                raw = raw.strip()
                if not raw:
                    continue
                msg = json.loads(raw.decode())
                mtype = msg.get("type")
                if mtype == "REGISTER":
                    name = msg["name"]
                    pub = msg["pubkey"]
                    with lock:
                        clients[name] = (conn, addr, pub)
                    print(f"[{time.ctime()}] Registered {name} from {addr}")
                    send_json(conn, {"type":"REGISTERED", "message":f"Welcome {name}"})
                else:
                    to = msg.get("to")
                    if to is None:
                        send_json(conn, {"type":"ERROR", "message":"Missing 'to' field"})
                        continue
                    with lock:
                        target = clients.get(to)
                    if not target:
                        send_json(conn, {"type":"ERROR", "message":f"User {to} not connected"})
                        continue
                    if msg.get("payload_b64"):
                        print(f"[{time.ctime()}] Server received encrypted message from {msg.get('from')} to {to}: (ciphertext logged)")
                    try:
                        tgt_conn = target[0]
                        send_json(tgt_conn, msg)
                        print(f"[{time.ctime()}] Forwarded message from {msg.get('from')} to {to}")
                        send_json(conn, {"type":"FORWARDED", "to": to})
                    except Exception as e:
                        print("Error forwarding:", e)
                        send_json(conn, {"type":"ERROR", "message":"Forward failed"})
    except Exception as e:
        print("Client connection error:", e)
    finally:
        if name:
            with lock:
                if name in clients and clients[name][0] is conn:
                    del clients[name]
            print(f"[{time.ctime()}] {name} disconnected")

def main():
    print("Server starting...")
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((HOST, PORT))
    s.listen()
    print(f"Listening on {HOST}:{PORT}")
    try:
        while True:
            conn, addr = s.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
    finally:
        s.close()

if __name__ == "__main__":
    main()