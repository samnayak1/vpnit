#!/usr/bin/env python3
"""Poor man's tcpdump: capture raw frames on an interface for N seconds and report whether a byte
pattern appears in any of them. Used by netns-test.sh to prove the wire traffic is (or isn't) encrypted.

usage: sniff.py <ifname> <seconds> <hex-pattern>
prints: "<frames> frames captured, pattern FOUND|absent"
"""
import socket
import sys
import time

ETH_P_ALL = 0x0003

ifname, seconds, pattern = sys.argv[1], float(sys.argv[2]), bytes.fromhex(sys.argv[3])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
s.bind((ifname, 0))
s.settimeout(0.2)

frames, found = 0, False
deadline = time.monotonic() + seconds
while time.monotonic() < deadline:
    try:
        data = s.recv(65535)
    except socket.timeout:
        continue
    frames += 1
    if pattern in data:
        found = True

print(f"{frames} frames captured, pattern {'FOUND' if found else 'absent'}")
