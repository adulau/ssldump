"""Check RFC 8998 suite recognition and TLS 1.3 record decryption."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile


def run(binary, capture, *options):
    return subprocess.run(
        [binary, "-n", "-r", str(capture), *options],
        capture_output=True,
        check=True,
        text=True,
        timeout=30,
    )


def main(binary, capture, mode):
    suite = f"TLS_SM4_{mode.upper()}_SM3"
    hello = run(binary, capture, "-d").stdout
    if suite not in hello or "curveSM2" not in hello:
        raise AssertionError(f"Missing {suite} or curveSM2 in handshake")
    if "sm4 request" in hello or "sm4 response" in hello:
        raise AssertionError("Unexpected plaintext without a key log")

    # Both synthetic captures use fixed, distinct secrets for each direction
    # and phase. The client application record includes TLS 1.3 padding.
    labels = [
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
        "SERVER_HANDSHAKE_TRAFFIC_SECRET",
        "CLIENT_TRAFFIC_SECRET_0",
        "SERVER_TRAFFIC_SECRET_0",
    ]
    client_random = bytes(range(32)).hex()
    with tempfile.TemporaryDirectory() as directory:
        key_log = Path(directory) / "keys.log"
        lines = [
            f"{label} {client_random} {(bytes([i]) * 32).hex()}\n"
            for i, label in enumerate(labels, 1)
        ]
        key_log.write_text("".join(lines))
        result = run(binary, capture, "-j", "-l", str(key_log))
        records = [json.loads(line) for line in result.stdout.splitlines()]
        payloads = [r["msg_data"] for r in records if "msg_data" in r]
        if (
            f"OpenSSL cipher unavailable: SM4-{mode.upper()}" in result.stderr
            or "OpenSSL digest unavailable: SM3" in result.stderr
        ):
            if payloads:
                raise AssertionError("Unexpected plaintext without algorithm support")
            print(f"OpenSSL lacks the algorithms for {suite}")
            return 77
        if not any(r.get("signature_scheme") == "sm2sig_sm3" for r in records):
            raise AssertionError("Missing SM2 CertificateVerify signature scheme")
        if sum(r.get("handshake_type") == "Finished" for r in records) != 2:
            raise AssertionError("Expected both Finished messages")
        if payloads != ["sm4 request", "sm4 response"]:
            raise AssertionError(f"Unexpected {suite} application data: {payloads}")

        # The last record is the server response. Reject a modified tag.
        altered = Path(directory) / "bad-tag.pcap"
        data = bytearray(Path(capture).read_bytes())
        data[-1] ^= 1
        altered.write_bytes(data)
        result = run(binary, altered, "-j", "-l", str(key_log))
        records = [json.loads(line) for line in result.stdout.splitlines()]
        if [r["msg_data"] for r in records if "msg_data" in r] != ["sm4 request"]:
            raise AssertionError("Unexpected application data after tag corruption")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
