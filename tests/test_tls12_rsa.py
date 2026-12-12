"""Verify offline RSA key exchange and CBC authentication with a local capture."""

import ipaddress
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile

from test_pcap_endpoints import write_connection


def transcript(client_ctx, server_ctx, request):
    client_in, client_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    server_in, server_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = client_ctx.wrap_bio(client_in, client_out, server_hostname="localhost")
    server = server_ctx.wrap_bio(server_in, server_out, server_side=True)
    segments = []

    def transfer(from_client, outgoing, incoming):
        data = outgoing.read()
        if data:
            segments.append((from_client, data))
            incoming.write(data)

    complete = set()
    for _ in range(10):
        for side, endpoint, outgoing, incoming in (
            (True, client, client_out, server_in),
            (False, server, server_out, client_in),
        ):
            if side not in complete:
                try:
                    endpoint.do_handshake()
                except ssl.SSLWantReadError:
                    pass
                else:
                    complete.add(side)
            transfer(side, outgoing, incoming)
        if len(complete) == 2:
            break
    else:
        raise AssertionError("TLS handshake did not finish")

    client.write(request.encode())
    transfer(True, client_out, server_in)
    assert server.read() == request.encode()
    server.write(b"response")
    transfer(False, server_out, client_in)
    assert client.read() == b"response"
    return segments


def create_test_certificate(root, openssl):
    key, cert = root / "key.pem", root / "cert.pem"
    config = root / "openssl.cnf"
    config.write_text(
        "[req]\n"
        "prompt = no\n"
        "distinguished_name = dn\n"
        "x509_extensions = server_cert\n"
        "[dn]\n"
        "CN = localhost\n"
        "[server_cert]\n"
        "subjectAltName = DNS:localhost\n"
    )
    subprocess.run(
        [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-config", str(config), "-days", "1",
         "-keyout", str(key), "-out", str(cert)],
        check=True,
        capture_output=True,
        timeout=30,
    )
    return key, cert


def main(binary, openssl):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        key, cert = create_test_certificate(root, openssl)

        client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_ctx.hostname_checks_common_name = False
        client_ctx.load_verify_locations(cafile=str(cert))
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.load_cert_chain(cert, key)
        for ctx in (client_ctx, server_ctx):
            ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            ctx.set_ciphers("AES128-SHA256")

        capture = root / "rsa-cbc.pcap"
        connection = root / "connection.pcap"
        server = (ipaddress.ip_address("198.51.100.2"), 443)
        requests = ["first request", "second request"]
        with capture.open("wb") as stream:
            for index, request in enumerate(requests):
                client = (ipaddress.ip_address("192.0.2.1"), 49152 + index)
                write_connection(connection, client, server,
                                 transcript(client_ctx, server_ctx, request))
                packets = connection.read_bytes()
                stream.write(packets[24:] if index else packets)

        encrypted = root / "encrypted.pem"
        passfile = root / "passphrase"
        passphrase = b" test-only passphrase "
        subprocess.run(
            [openssl, "pkcs8", "-topk8", "-v2", "aes-256-cbc", "-in", str(key),
             "-out", str(encrypted), "-passout", "stdin"],
            input=passphrase + b"\n",
            check=True,
            capture_output=True,
            timeout=30,
        )
        passfile.write_bytes(passphrase + b"\r\n")

        command = [binary, "-n", "-j", "-r", str(capture)]
        for key_args, key_input in (
            (["-k", str(key)], None),
            (["-k", "-", "-W", str(passfile)], encrypted.read_bytes()),
            (["-k", str(encrypted), "-W", str(passfile)], None),
            (["-k", str(encrypted), "-p", passphrase.decode()], None),
        ):
            result = subprocess.run(
                [*command, *key_args], input=key_input, check=True,
                capture_output=True, timeout=30,
            )
            records = [json.loads(line) for line in result.stdout.splitlines()]
            payloads = [record["msg_data"] for record in records if "msg_data" in record]
            assert payloads == [requests[0], "response", requests[1], "response"], payloads

        passfile.write_bytes(b"incorrect\n")
        result = subprocess.run(
            [*command, "-k", str(encrypted), "-W", str(passfile)],
            capture_output=True, timeout=30,
        )
        assert result.returncode > 0 and b"Problem loading private key" in result.stderr, result

        result = subprocess.run(
            [binary, "-r", "-", "-k", "-"], input=b"", capture_output=True, timeout=30,
        )
        assert result.returncode > 0 and b"both require standard input" in result.stderr, result


if __name__ == "__main__":
    main(*sys.argv[1:])
