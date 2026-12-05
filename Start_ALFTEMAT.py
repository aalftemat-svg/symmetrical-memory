import os
import sys
import time
import socket
import threading
import webbrowser

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import desktop_app as core


def find_free_port(host="127.0.0.1", start=8765):
    for p in range(start, start + 50):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind((host, p))
                return p
            except OSError:
                continue
    return start


def main():
    port = find_free_port("127.0.0.1", 8765)
    url = f"http://127.0.0.1:{port}/"
    t = threading.Thread(target=core.run_server, kwargs={"host": "127.0.0.1", "port": port}, daemon=True)
    t.start()
    time.sleep(0.4)
    try:
        webbrowser.open(url)
    except Exception:
        pass
    print(f"ALFTEMAT PRO v2.9.0 is running at {url}")
    print("Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
