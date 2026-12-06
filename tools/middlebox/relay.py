"""A TCP relay that acts like three kinds of network device (specs/05, CMP-R9).

It does no cryptography: it reads the length of the first TLS record, and it moves bytes.
One port per mode:

  8443  split         The relay sends the first flight of the client to the server in
                      pieces of 100 bytes, each in its own TCP segment.
  8444  small-mss     Each side of the relay has a maximum segment size of 536 bytes,
                      as on a path with a small MTU.
  8445  first-packet  A device that reads only the first packet. When the ClientHello is
                      larger than one segment of the connection, the relay resets the
                      connection. A classical ClientHello fits; a hybrid one does not.

For each connection the relay prints one JSON line: the mode, the size of the
ClientHello record, the segment size of the connection, and what it did.
"""

import json
import socket
import struct
import sys
import threading
import time

MODES = {8443: "split", 8444: "small-mss", 8445: "first-packet"}
SMALL_MSS = 536
PIECE = 100
TLS_HANDSHAKE = 22


def read_first_record(client: socket.socket) -> bytes:
    """Read until the first TLS record is complete, or the client stops."""
    data = b""
    client.settimeout(10)
    while True:
        if len(data) >= 5 and len(data) >= 5 + int.from_bytes(data[3:5], "big"):
            return data
        try:
            more = client.recv(65536)
        except OSError:
            return data
        if not more:
            return data
        data += more


def pipe(source: socket.socket, target: socket.socket) -> None:
    try:
        while True:
            data = source.recv(65536)
            if not data:
                break
            target.sendall(data)
    except OSError:
        pass
    finally:
        for side in (source, target):
            try:
                side.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def handle(client: socket.socket, mode: str, origin: tuple[str, int]) -> None:
    mss = client.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG)
    first = read_first_record(client)
    is_hello = len(first) >= 5 and first[0] == TLS_HANDSHAKE
    hello = 5 + int.from_bytes(first[3:5], "big") if is_hello else 0
    report = {"mode": mode, "hello_bytes": hello, "segment_bytes": mss, "action": "relay"}
    if mode == "first-packet" and hello > mss:
        report["action"] = "reset"
        print(json.dumps(report), flush=True)
        # SO_LINGER with a time of zero: close with a reset, as such a device does.
        client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        client.close()
        return
    print(json.dumps(report), flush=True)
    server = socket.socket()
    if mode == "small-mss":
        server.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, SMALL_MSS)
    server.settimeout(10)
    try:
        server.connect(origin)
    except OSError:
        client.close()
        return
    server.settimeout(None)
    client.settimeout(None)
    server.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        if mode == "split":
            for start in range(0, len(first), PIECE):
                server.sendall(first[start : start + PIECE])
                time.sleep(0.005)
        else:
            server.sendall(first)
    except OSError:
        client.close()
        server.close()
        return
    threading.Thread(target=pipe, args=(server, client), daemon=True).start()
    pipe(client, server)
    client.close()
    server.close()


def serve(port: int, mode: str, origin: tuple[str, int]) -> None:
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if mode == "small-mss":
        # An accepted connection takes the limit of its listener.
        listener.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, SMALL_MSS)
    listener.bind(("0.0.0.0", port))  # noqa: S104 - a test container on a private network
    listener.listen(16)
    while True:
        client, _ = listener.accept()
        threading.Thread(target=handle, args=(client, mode, origin), daemon=True).start()


def main() -> None:
    host, _, port = sys.argv[1].rpartition(":")
    origin = (host, int(port))
    for listen_port, mode in MODES.items():
        threading.Thread(target=serve, args=(listen_port, mode, origin), daemon=True).start()
    print(json.dumps({"ready": True, "origin": sys.argv[1]}), flush=True)
    threading.Event().wait()


if __name__ == "__main__":
    main()
