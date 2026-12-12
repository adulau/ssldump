"""Verify registered TLS parameter names and unknown ID handling."""

import ipaddress
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from test_pcap_endpoints import write_connection


def uint16(value):
    return struct.pack("!H", value)


def vector(payload):
    return uint16(len(payload)) + payload


def parameter_vector(*values):
    return vector(b"".join(uint16(value) for value in values))


def record(content_type, payload):
    return bytes([content_type, 3, 3]) + vector(payload)


def client_hello():
    host = b"example.test"
    # RFC 7748 X25519 public key. An offer may omit shares for some groups.
    share = bytes.fromhex(
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    )
    extensions = (
        (10, parameter_vector(0x11EC, 0x2A2A, 0x001D)),
        (0, vector(b"\x00" + vector(host))),
        (13, parameter_vector(0x0804, 0x0904)),
        (43, b"\x02\x03\x04"),
        (45, b"\x02\x00\x01"),
        (50, parameter_vector(0x0807)),
        (51, vector(uint16(0x001D) + vector(share))),
        (58, b"\x01\x00"),
    )
    body = (
        b"\x03\x03" + bytes(range(32)) + b"\x00"
        + parameter_vector(0x1301, 0x1306) + b"\x01\x00"
        + vector(b"".join(uint16(kind) + vector(payload) for kind, payload in extensions))
    )
    return record(22, b"\x01" + len(body).to_bytes(3, "big") + body)


def output(binary, *args):
    return subprocess.run(
        [binary, "-n", *args], check=True, capture_output=True, text=True, timeout=30
    ).stdout


def check_offered_parameters(binary):
    client = (ipaddress.ip_address("192.0.2.1"), 49152)
    server = (ipaddress.ip_address("198.51.100.2"), 443)
    with tempfile.TemporaryDirectory() as directory:
        capture = str(Path(directory) / "parameters.pcap")
        write_connection(
            Path(capture), client, server,
            [(True, client_hello()), (False, record(21, b"\x02\x75"))],
        )
        text = output(binary, "-r", capture)
        for label in (
            "X25519MLKEM768", "TLS_AEGIS_256_SHA512", "example.test", "ticket_request"
        ):
            assert label in text, text
        records = [
            json.loads(line) for line in output(binary, "-j", "-r", capture).splitlines()
        ]

    hello = next(item for item in records if item.get("handshake_type") == "ClientHello")
    assert hello["supported_groups"] == [
        {"id": 0x11EC, "name": "X25519MLKEM768"},
        {"id": 0x2A2A},
        {"id": 0x001D, "name": "x25519"},
    ], hello
    assert hello["ja3_str"].split(",")[2:4] == [
        "10-0-13-43-45-50-51-58", "4588-10794-29"
    ], hello
    assert hello["fan1_tls_features"].endswith(
        "|g=4588-29|p=|sv=772|alpn=|sig=2052-2308"
    ), hello
    assert hello["signature_algorithms"] == [
        {"id": 0x0804, "name": "rsa_pss_rsae_sha256"},
        {"id": 0x0904, "name": "mldsa44"},
    ], hello
    assert hello["signature_algorithms_cert"] == [{"id": 0x0807, "name": "ed25519"}], hello
    assert hello["psk_key_exchange_modes"] == [
        {"id": 0, "name": "psk_ke"}, {"id": 1, "name": "psk_dhe_ke"}
    ], hello
    assert hello["key_share_groups"] == [{"id": 0x001D, "name": "x25519"}], hello

    alert = next(item for item in records if item.get("msg_type") == "Alert")
    assert alert["alert_description_code"] == 117, alert
    assert alert["alert_description"] == "general_error", alert


def check_selected_parameters(binary, capture, key_log):
    records = [
        json.loads(line)
        for line in output(binary, "-j", "-r", capture, "-l", key_log).splitlines()
    ]
    hello = next(item for item in records if item.get("handshake_type") == "ServerHello")
    assert hello["key_share_groups"] == [{"id": 0x001D, "name": "x25519"}], hello

    verify = next(item for item in records if item.get("handshake_type") == "CertificateVerify")
    assert verify["signature_scheme_id"] == 0x0603, verify
    assert verify["signature_scheme"] == "ecdsa_secp521r1_sha512", verify


if __name__ == "__main__":
    check_offered_parameters(sys.argv[1])
    check_selected_parameters(*sys.argv[1:])
