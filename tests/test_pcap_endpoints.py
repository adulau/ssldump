"""Verify that -w writes TCP endpoints, payloads, and valid checksums."""

import ipaddress
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def write_connection(path, client, server, payloads=()):
    # A handshake and FIN exercise the writer without requiring TLS keys.
    packets = [
        (client, server, 10, 0, 0x02, b""),
        (server, client, 20, 11, 0x12, b""),
        (client, server, 11, 21, 0x10, b""),
    ]
    seqs = {client: 11, server: 21}
    for from_client, payload in payloads:
        src, dst = (client, server) if from_client else (server, client)
        packets.append((src, dst, seqs[src], seqs[dst], 0x18, payload))
        seqs[src] += len(payload)
    packets.append((client, server, seqs[client], seqs[server], 0x11, b""))

    with path.open("wb") as stream:
        stream.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for src, dst, seq, ack, flags, payload in packets:
            tcp = struct.pack(
                "!HHIIBBHHH", src[1], dst[1], seq, ack, 0x50, flags, 8192, 0, 0
            ) + payload
            if src[0].version == 6:
                header = struct.pack("!HIHBB", 0x86DD, 6 << 28, len(tcp), 6, 64)
            else:
                header = struct.pack(
                    "!HBBHHHBBH", 0x0800, 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0
                )
            frame = bytes(12) + header + src[0].packed + dst[0].packed + tcp
            stream.write(struct.pack("<IIII", 1, 0, len(frame), len(frame)))
            stream.write(frame)


def checksum_valid(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(word for (word,) in struct.iter_unpack("!H", data))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return total == 0xFFFF


def read_packets(path):
    with path.open("rb") as stream:
        stream.read(24)  # Global PCAP header. ssldump writes in native byte order.
        while True:
            record = stream.read(16)
            if not record:
                return
            size = struct.unpack("=IIII", record)[2]
            frame = stream.read(size)
            if frame[12:14] == b"\x86\xdd":
                ip, tcp = frame[14:54], frame[54:]
                src, dst = struct.unpack_from("!16s16s", ip, 8)
                pseudo = src + dst + struct.pack("!I3xB", len(tcp), 6)
            elif frame[12:14] == b"\x08\x00":
                ip, tcp = frame[14:34], frame[34:]
                src, dst = struct.unpack_from("!4s4s", ip, 12)
                pseudo = src + dst + struct.pack("!BBH", 0, 6, len(tcp))
                assert checksum_valid(ip), "Invalid IPv4 header checksum"
            else:
                raise AssertionError("Unexpected Ethernet frame in PCAP output")
            assert checksum_valid(pseudo + tcp), "Invalid TCP checksum"
            sport, dport = struct.unpack_from("!HH", tcp)
            payload = tcp[(tcp[12] >> 4) * 4:]
            yield (ipaddress.ip_address(src), sport), (ipaddress.ip_address(dst), dport), payload


def check_connection(binary, src, dst):
    client = (ipaddress.ip_address(src), 49152)
    server = (ipaddress.ip_address(dst), 443)
    with tempfile.TemporaryDirectory() as directory:
        capture = Path(directory) / "in.pcap"
        output = Path(directory) / "out.pcap"
        # Cover an odd-length payload ending in a high-bit byte and an even-length reply.
        request, response = b"hello!\xff", b"reply\n"
        write_connection(capture, client, server, [(True, request), (False, response)])
        subprocess.run(
            [binary, "-n", "-r", str(capture), "-w", str(output)],
            check=True,
            timeout=30,
        )
        packets = list(read_packets(output))
        actual = {(src, dst) for src, dst, _ in packets}
        expected = {(client, server), (server, client)}
        if actual != expected:
            raise AssertionError(f"Expected {expected}, got {actual}")
        payloads = [(src, dst, data) for src, dst, data in packets if data]
        assert payloads == [(client, server, request), (server, client, response)], payloads


if __name__ == "__main__":
    check_connection(sys.argv[1], "192.0.2.1", "198.51.100.2")
    check_connection(sys.argv[1], "2001:db8:1:2:3:4:5:6", "2001:db8:1:2:a:b:c:d")
