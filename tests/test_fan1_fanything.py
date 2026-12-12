"""Verify ssldump against fanything's canonical passive SHA-256 fingerprints."""

import base64
import hashlib
import json
import subprocess
import sys


# Exported with fanything b0b94ed. The local fixture has TLS 1.2 and TLS 1.3
# handshakes with ALPN and a TLS 1.2 certificate chain with RSA and EC keys.
TLS_DIGESTS = [
    "9410141bc77719837b4956dc950c6611938ce31ae75590f15f6008d9bc30f403",
    "8982c3000ca67e31d14e871c8d2c9862fe89b4c536005d8614b570d3aede6a69",
    "b711590d477911066e256881405619f29c3eb9558a9875a7d612a45f77c6cb0e",
    "97fd17ebe99a8b11f8ca627c5e67c19994f2f2d5b96827cdd9b4b1250d345d0b",
]
X509_DIGESTS = [
    "1a80674384b0da55b171c4a08e56d2a6ee1649ec58d1b87dcb2c0a4b36f3657e",
    "369c754642a88036d8bf1d55e3e2fa285c5edb957a8254d37c9b910d8483794a",
]


def verify_fingerprint(record, protocol):
    features = record[f"fan1_{protocol}_features"].encode("utf-8")
    _, role, _ = features.decode().split("|", 2)
    digest = hashlib.sha256(features).hexdigest()
    encoded = base64.urlsafe_b64encode(features).rstrip(b"=").decode("ascii")
    assert record[f"fan1_{protocol}_fp"] == f"fan1:{protocol}:{role}:passive:{encoded}:sha256:{digest}"
    return digest


def main(binary, capture):
    result = subprocess.run(
        [binary, "-n", "-j", "-N", "-r", capture],
        capture_output=True, check=True, text=True, timeout=30,
    )
    records = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    tls = [verify_fingerprint(r, "tls") for r in records if "fan1_tls_fp" in r]
    x509 = [
        verify_fingerprint(certificate, "x509")
        for r in records
        for certificate in r.get("cert_chain", [])
    ]
    assert tls == TLS_DIGESTS, tls
    assert x509 == X509_DIGESTS, x509


if __name__ == "__main__":
    main(*sys.argv[1:])
