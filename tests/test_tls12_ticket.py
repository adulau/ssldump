"""Check key log handling for TLS 1.2 ticket resumption with empty session IDs."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile


def decode(binary, capture, key_log):
    result = subprocess.run(
        [binary, "-n", "-j", "-r", capture, "-l", str(key_log)],
        check=True,
        stdout=subprocess.PIPE,
        text=True,
        timeout=30,
    )
    records = [json.loads(line) for line in result.stdout.splitlines()]
    handshakes = [r["handshake_type"] for r in records if "handshake_type" in r]
    payloads = [r["msg_data"] for r in records if "msg_data" in r]
    return handshakes, payloads


def main(binary, capture):
    # The synthetic AES-128-GCM capture uses sequential bytes for both values.
    client_random = bytes(range(32)).hex()
    master_secret = bytes(range(48)).hex()
    hellos = ["ClientHello", "ServerHello"]
    with tempfile.TemporaryDirectory() as directory:
        key_log = Path(directory) / "keys.log"
        key_log.write_text(f"CLIENT_RANDOM {'00' * 32} {master_secret}\n")
        if decode(binary, capture, key_log) != (hellos, []):
            raise AssertionError("Unexpected result with a different client random")

        key_log.write_text(f"CLIENT_RANDOM {client_random} {master_secret}\n")
        handshakes, payloads = decode(binary, capture, key_log)
        if handshakes != hellos + ["Finished", "Finished"]:
            raise AssertionError(f"Unexpected abbreviated handshake: {handshakes}")
        if payloads != ["ticket request", "ticket response"]:
            raise AssertionError(f"Unexpected application data: {payloads}")


if __name__ == "__main__":
    main(*sys.argv[1:])
