# ssldump - (de-facto repository gathering patches around the cyberspace)

[![Build CI](https://github.com/adulau/ssldump/actions/workflows/build.yml/badge.svg)](https://github.com/adulau/ssldump/actions/workflows/build.yml)
[![CodeQL analysis](https://github.com/adulau/ssldump/actions/workflows/codeql-analysis.yml/badge.svg)](https://github.com/adulau/ssldump/actions/workflows/codeql-analysis.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/adulau/ssldump/badge)](https://securityscorecards.dev/viewer/?uri=github.com/adulau/ssldump)

# Release and tagging

- Current version of ssldump is [v1.9](https://github.com/adulau/ssldump/releases/tag/v1.9) (released: 2024-11-03) - [ChangeLog](https://raw.githubusercontent.com/adulau/ssldump/master/ChangeLog)

# What about the original ssldump?

This repository is composed of the original SSLDUMP 0.9b3 + a myriad of patches (from Debian and other distributions) + contributions via PR

ssldump is an SSLv3/TLS network protocol analyzer. It identifies TCP
connections on the chosen network interface and attempts to interpret
them as SSLv3/TLS traffic. When it identifies SSLv3/TLS traffic, it
decodes the records and displays them in a textual form to stdout. If
provided with the appropriate keying material, it will also decrypt
the connections and display the application data traffic. It also
includes a JSON output option, supports [JA3](https://github.com/salesforce/ja3) and IPv6.
It also emits passive [FAN/1](https://github.com/fanything-project/fanything) fingerprints for TLS ClientHello/ServerHello messages and X.509 certificates in JSON output.

# How to do I run ssldump?

`./ssldump -j -ANH -n -i any | jq` will run ssldump on all interfaces and output the result in JSON format including JA3 and FAN/1 fingerprints.

For more details, check the man page.

## FAN/1 passive fingerprints

ssldump can emit [FAN/1](https://github.com/fanything-project/fanything/) fingerprints, a passive fingerprint format from the fanything project. The fingerprints are produced automatically in JSON output (`-j`) when the corresponding handshake data is present; no extra command-line option is required.

For TLS handshakes, ClientHello and ServerHello JSON objects include:

- `fan1_tls_features`: the canonical feature string used as the FAN/1 input.
- `fan1_tls_fp`: the final FAN/1 fingerprint string.

For certificate messages, each certificate object in `cert_chain` can include:

- `fan1_x509_features`: the canonical X.509 feature string used as the FAN/1 input.
- `fan1_x509_fp`: the final FAN/1 X.509 fingerprint string.

A quick way to inspect these values from a capture is:

```sh
./ssldump -r yourcapture.pcap -j | jq 'select(.fan1_tls_fp != null or .cert_chain != null) | {handshake_type, fan1_tls_features, fan1_tls_fp, cert_chain}'
```

The TLS FAN/1 feature string is derived from the same decoded ClientHello/ServerHello data used for JA3/JA3S, while filtering GREASE values. Certificate FAN/1 feature strings are derived from X.509 metadata such as version, serial length, signature algorithms, issuer, subject, validity duration, public-key algorithm and size, and extension OIDs.

## How can I lookup ja3 hashes?

This example will query ja3er.com service to display the known ja3 hashes from the TLS handshaked in the pcap.

`./ssldump -r yourcapture.pcap -j | jq -r 'select(.ja3_fp != null) | .ja3_fp' | parallel 'curl -s -X GET 'https://ja3er.com/search/{}' | jq .'`

# Why do you maintain this repository?

Because it's a mess. The software maintenance process for old free (unmaintained) software
like ssldump is a complete chaotic process. I do this to ease my pain and this could help
other too (but this is just a collateral damage).

# Where ssldump is used?

- I used it for a relatively small project called Passive SSL. For more information, [Passive SSL Passive Detection and Reconnaissance Techniques, to Find, Track, and Attribute Vulnerable ”Devices”](https://www.first.org/resources/papers/conf2015/first_2015_-_leverett_-_dulaunoy_-_passive_detection_20150604.pdf). Additional back-end code available is in the [crl-monitor ](https://github.com/adulau/crl-monitor/tree/master/bin/x509) repository.
- ssldump is used in the [D4-Project](https://github.com/D4-project/).

# Where ssldump is available? 

- Alpine Linux [ssldump](https://pkgs.alpinelinux.org/packages?name=ssldump&branch=edge&repo=&arch=&maintainer=)
- Arch Linux [ssldump](https://aur.archlinux.org/packages/ssldump)
- CentOS, RHEL, Rocky (via [EPEL](https://docs.fedoraproject.org/en-US/epel/)) [ssldump](https://packages.fedoraproject.org/pkgs/ssldump/ssldump/)
- Debian [ssldump](https://tracker.debian.org/pkg/ssldump)
- Fedora [ssldump](https://packages.fedoraproject.org/pkgs/ssldump/ssldump/)
- FreeBSD [ssldump](https://www.freshports.org/net/ssldump/)
- Kali Linux [ssldump](https://www.kali.org/tools/ssldump/)
- Ubuntu Linux [ssldump](http://changelogs.ubuntu.com/changelogs/pool/universe/s/ssldump/)

# Build instructions

Install dependencies on Debian & Ubuntu (as root):
```
apt install build-essential git cmake ninja-build libssl-dev libpcap-dev libnet1-dev libjson-c-dev
```

On Fedora, CentOS, RHEL & Rocky (as root):
```
dnf install git cmake ninja-build gcc openssl-devel libpcap-devel libnet-devel json-c-devel
```

On SLES and openSUSE (as root):
```
zypper install git cmake ninja gcc libopenssl-devel libpcap-devel libnet-devel libjson-c-devel
```

On OpenBSD (as root):
```
pkg_add git cmake ninja json-c libnet
```

On FreeBSD (as root):
```
pkg install git cmake ninja json-c libnet
```

On MacOS (as root):
```
brew install cmake ninja openssl@3 libpcap libnet json-c
```

Compile & install:
```
git clone https://github.com/adulau/ssldump.git
cd ssldump
cmake -G Ninja -B build
ninja -C build
./build/ssldump -v
(optional, as root) ninja -C build install
```

## Static Linux binaries

New GitHub releases include statically linked Linux builds for `x86_64` and
`aarch64`. Download the archive for your architecture and `SHA256SUMS` from the
[releases page](https://github.com/adulau/ssldump/releases), then verify the
download before extracting it:

```sh
sha256sum --ignore-missing -c SHA256SUMS
tar -xzf ssldump-linux-x86_64.tar.gz
./ssldump-linux-x86_64/bin/ssldump -v
```

## Regression tests

When Python 3 is available, CMake registers regression tests with CTest. After
building, run `ctest --test-dir build --output-on-failure`. These tests can be
disabled at configure time with `-DBUILD_TESTING=OFF`.

The FAN/1 X.509 regression processes the existing TLS 1.2 sample with `-j -N`
and verifies each certificate fingerprint against its feature string. CI also
runs this test with AddressSanitizer to detect buffer overflows.

# Notes

The "save to pcap" (-w) option by @ryabkov, is heavily based on the work of
@droe on https://github.com/droe/sslsplit .

# Contributing

The contributing policy is simple. If you have a patch to propose, make a pull-request
via the interface. If the patch works for me, it's merged.


