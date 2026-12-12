"""Check complete FAN/1 X.509 fingerprints through the certificate parser."""

import base64
import hashlib
import json
import subprocess
import sys


def main():
    # Serial number in the certificate from samples/tls1.2_aes256.pcap.
    expected_serial = "59:c3:c8:9a:61:4c:14:29:93:7d:1d:3b:60:fe:95:e6:96:39:f8:46"
    result = subprocess.run(
        [sys.argv[1], "-n", "-j", "-N", "-r", sys.argv[2]],
        check=True,
        stdout=subprocess.PIPE,
        text=True,
        timeout=30,
    )
    certificates = 0
    for line in result.stdout.splitlines():
        record = json.loads(line)
        for certificate in record.get("cert_chain", []):
            if certificate["cert_serial"] != expected_serial:
                raise AssertionError("Incorrect X.509 serial number")
            feature_text = certificate["fan1_x509_features"]
            if "serial_len=20" not in feature_text.split("|"):
                raise AssertionError("Incorrect X.509 serial length in FAN/1 features")
            features = feature_text.encode("utf-8")
            encoded = base64.urlsafe_b64encode(features).rstrip(b"=").decode("ascii")
            digest = hashlib.sha256(features).hexdigest()
            expected = "fan1:x509:server:passive:{}:sha256:{}".format(encoded, digest)
            if certificate["fan1_x509_fp"] != expected:
                raise AssertionError("Incomplete or incorrect FAN/1 X.509 fingerprint")
            certificates += 1
    if certificates == 0:
        raise AssertionError("No X.509 certificates were checked")
    print("Verified {} FAN/1 X.509 fingerprint(s)".format(certificates))


if __name__ == "__main__":
    main()
