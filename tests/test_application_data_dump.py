"""Verify text and hexadecimal formats for ASCII application data."""

import ipaddress
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from test_pcap_endpoints import write_connection


def read_output(binary, capture, *options):
    return subprocess.run(
        [binary, "-n", "-r", str(capture), *options],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    ).stdout


def check_formats(binary, capture, *options):
    hex_bytes = "68 65 6c 6c 6f 0a"
    for mode in ("-d", "-dx", "-dX", "-dxX"):
        output = read_output(binary, capture, *options, mode)
        lines = [line.strip() for line in output.splitlines()]
        has_columns = any(
            line.startswith(hex_bytes + " ") and line.endswith("hello.")
            for line in lines
        )
        if ("hello" in lines) != (mode == "-d") or has_columns != (mode == "-dx"):
            raise AssertionError(f"Unexpected {mode} display in {capture}")
        if mode in ("-dX", "-dxX") and hex_bytes not in lines:
            raise AssertionError(f"Missing {mode} hexadecimal data in {capture}")


def main(binary, tls_capture, key_log):
    with tempfile.TemporaryDirectory() as directory:
        plaintext = Path(directory) / "plaintext.pcap"
        client = (ipaddress.ip_address("192.0.2.1"), 49152)
        server = (ipaddress.ip_address("198.51.100.2"), 443)
        write_connection(plaintext, client, server, [(True, b"hello\n")])
        check_formats(binary, plaintext)

    check_formats(binary, tls_capture, "-l", key_log)
    lines = read_output(binary, tls_capture, "-l", key_log, "-j", "-dxX").splitlines()
    if not any(json.loads(line).get("msg_data") == "hello\n" for line in lines):
        raise AssertionError("Expected unformatted plaintext in JSON output")


if __name__ == "__main__":
    main(*sys.argv[1:])
