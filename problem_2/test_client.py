import socket
import time
import os
import sys

HOST = "127.0.0.1"
PORT = 8000

print("curr PID: ", os.getpid())

if len(sys.argv) > 1:
    try:
        PORT = int(sys.argv[1])
    except ValueError:
        print("Invalid port")
        print("Using default port 8000")

while True:
    time.sleep(5)
    try:
        with socket.create_connection((HOST, PORT), timeout=2) as s:
            print(f"Successfully connected to {HOST}:{PORT}")

    except Exception as e:
        print(f"Connection to {HOST}:{PORT} failed: {e}")
