"""Verify that decryption continues in both directions after TLS 1.3 key updates."""

import json
import subprocess
import sys


def main(binary, capture, key_log):
    result = subprocess.run(
        [binary, "-n", "-j", "-r", capture, "-l", key_log, "tcp"],
        stdout=subprocess.PIPE,
        text=True,
        check=True,
        timeout=30,
    )
    records = [json.loads(line) for line in result.stdout.splitlines()]
    payloads = [record["msg_data"] for record in records if "msg_data" in record]
    expected = [
        "hello\n", "hello\n",
        "keyupdate\n", "keyupdate\n",
        "hello\n", "hello\n",
        "bye\n", "bye\n",
        "kill\n",
    ]
    if payloads != expected:
        raise AssertionError(f"Unexpected TLS 1.3 plaintext: {payloads}")


if __name__ == "__main__":
    main(*sys.argv[1:])
