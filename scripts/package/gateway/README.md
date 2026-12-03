# ConMan 0.3 gateway release artifacts

Build from the verified finite browser package created by
scripts/package/browser/build.py:

    python3 scripts/package/gateway/build-release.py /path/to/package dist/gateway

The package input must pass package_tools.py verify. This is a Fedora 43
x86_64 release with an x86-64-v3 CPU baseline, including AVX2. The builder
emits:

- conman-gateway-VERSION-1.x86_64.rpm, for Fedora 43 x86_64
- conman-web-VERSION.tar.gz, standalone same-origin browser assets
- SHA256SUMS-conman-web-gateway, covering both release artifacts

Build dependencies are Python 3.11+, rpmbuild, rpm, rpm2cpio, and cpio. The
RPM builder can run on Fedora or Ubuntu with RPM tooling installed; package
runtime remains targeted at Fedora 43. The gateway artifact is not rebuilt by
this step: its binary and WASM assets must already share the build identity
from the browser package. After rpmbuild, the script extracts the RPM, runs the
full browser-package verifier against its payload, and compares the sealed
gateway, private index, and public manifest bytes with the verified input.

Use a fresh output directory per build. Release publication should upload all
three files together so the checksum file and matched client/gateway pair stay
available.
