#!/usr/bin/env python3
"""Transfer packed OpenACELP files through XLX module T."""

import argparse
import re
import socket
import struct
import time
from pathlib import Path

HEADER = b"OA\x01T"
JOIN, JOINED, START, STARTED, VOICE, END, BUSY = range(1, 8)
FRAME_SIZE = 18


def message(kind, body=b""):
    return HEADER + bytes([kind]) + body


def request(sock, packet, expected):
    sock.settimeout(0.25)
    for _ in range(8):
        sock.send(packet)
        deadline = time.monotonic() + 0.25
        while time.monotonic() < deadline:
            sock.settimeout(max(0.001, deadline - time.monotonic()))
            try:
                reply = sock.recv(256)
            except socket.timeout:
                break
            if reply == message(expected):
                return
            if reply == message(BUSY):
                raise RuntimeError("Modul T ist belegt.")
    raise RuntimeError("Keine Antwort von XLX auf Modul T.")


def send_file(sock, join, payload):
    request(sock, message(START), STARTED)
    started = time.monotonic()
    try:
        for index, offset in enumerate(range(0, len(payload), FRAME_SIZE)):
            time.sleep(max(0, started + index * 0.030 - time.monotonic()))
            if index and index % 300 == 0:
                sock.send(join)
            sequence = struct.pack("!H", index % 65536)
            sock.send(message(VOICE, sequence + payload[offset:offset + FRAME_SIZE]))
        time.sleep(max(0, started + len(payload) / FRAME_SIZE * 0.030 - time.monotonic()))
    finally:
        sock.send(message(END))


def receive_file(sock, join, path, seconds):
    deadline = time.monotonic() + seconds
    keepalive = time.monotonic() + 5
    previous = None
    frames = 0
    with path.open("xb") as output:
        while time.monotonic() < deadline:
            if time.monotonic() >= keepalive:
                sock.send(join)
                keepalive = time.monotonic() + 5
            sock.settimeout(min(0.25, max(0.001, deadline - time.monotonic())))
            try:
                packet = sock.recv(256)
            except socket.timeout:
                continue
            if packet == message(END) and frames:
                break
            if len(packet) != 7 + FRAME_SIZE or not packet.startswith(message(VOICE)):
                continue
            sequence = struct.unpack_from("!H", packet, 5)[0]
            if previous is not None and sequence != (previous + 1) % 65536:
                print(f"Sequenzsprung von {previous} auf {sequence}")
            previous = sequence
            output.write(packet[7:])
            frames += 1
    print(f"{frames} Frames empfangen.")
    if not frames:
        raise RuntimeError("Innerhalb der Wartezeit kamen keine Sprachframes an.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server")
    parser.add_argument("callsign", type=str.upper)
    parser.add_argument("mode", choices=["send", "receive"])
    parser.add_argument("file", type=Path)
    parser.add_argument("--port", type=int, default=17030)
    parser.add_argument("--seconds", type=float, default=60)
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Z0-9]{3,8}", args.callsign):
        parser.error("Rufzeichen mit 3 bis 8 Buchstaben oder Ziffern erwartet.")
    join = message(JOIN, args.callsign.ljust(8).encode("ascii"))

    try:
        payload = args.file.read_bytes() if args.mode == "send" else None
        if payload is not None and (not payload or len(payload) % FRAME_SIZE):
            parser.error("Datei muss gepackte OpenACELP-Frames zu je 18 Byte enthalten.")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect((args.server, args.port))
            request(sock, join, JOINED)
            print("Mit XLX-Modul T verbunden.", flush=True)
            if payload is None:
                receive_file(sock, join, args.file, args.seconds)
            else:
                send_file(sock, join, payload)
    except (OSError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
