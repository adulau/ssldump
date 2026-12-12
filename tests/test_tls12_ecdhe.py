"""Verify TLS 1.2 ECDHE and client authentication from a local capture."""

import ipaddress
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile

from test_pcap_endpoints import write_connection
from test_tls12_rsa import create_test_certificate, transcript


def main(binary, openssl):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        key, cert = create_test_certificate(root, openssl)
        key_log = root / "keys.log"

        client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_ctx.hostname_checks_common_name = False
        client_ctx.keylog_filename = str(key_log)
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.verify_mode = ssl.CERT_REQUIRED
        server_ctx.set_ecdh_curve("prime256v1")
        for context in (client_ctx, server_ctx):
            context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
            context.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256")
            context.load_verify_locations(cafile=str(cert))
            context.load_cert_chain(cert, key)

        capture = root / "ecdhe.pcap"
        client = (ipaddress.ip_address("192.0.2.1"), 49152)
        server = (ipaddress.ip_address("198.51.100.2"), 443)
        write_connection(capture, client, server,
                         transcript(client_ctx, server_ctx, "request"))

        command = [binary, "-n", "-r", str(capture), "-l", str(key_log)]
        result = subprocess.run(
            [*command, "-AN"],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if "Not enough data" in result.stderr:
            raise AssertionError(result.stderr)
        for field in (
            "ServerKeyExchange",
            "named_group = secp256r1",
            "signature_scheme = ",
            "CertificateRequest",
            "signature_algorithm = ",
            "ClientKeyExchange",
            "CertificateVerify",
        ):
            if field not in result.stdout:
                raise AssertionError(f"Missing {field!r} in the TLS handshake")
        if result.stdout.count("ECPoint[65]") != 2:
            raise AssertionError("Expected the server and client public keys")

        result = subprocess.run(
            [*command, "-j"],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        records = [json.loads(line) for line in result.stdout.splitlines()]
        payloads = [record["msg_data"] for record in records if "msg_data" in record]
        if payloads != ["request", "response"]:
            raise AssertionError(f"Unexpected TLS plaintext: {payloads}")


if __name__ == "__main__":
    main(*sys.argv[1:])
