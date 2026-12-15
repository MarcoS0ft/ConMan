# ConMan 0.3 gateway release artifacts

Recommended container entrypoint (from the repository root):

    scripts/package/gateway/build-release-container.sh [dist/packages] [--version VERSION]

The wrapper builds inside the digest-pinned Debian 12 (Bookworm) image defined
by `packaging/linux/Containerfile.gateway`, running
`scripts/package/browser/build.py` with deterministic path remapping, verifying
the gateway ELF against a `glibc >= 2.36` baseline (only `libc.so.6`,
`libm.so.6`, `libgcc_s.so.1`, and `ld-linux-x86-64.so.2`, with no `GLIBC`
symbol version newer than `2.36`), and invoking
`scripts/package/gateway/build-release.py`.

To package directly from an already-verified finite browser package created by
`scripts/package/browser/build.py`:

    python3 scripts/package/gateway/build-release.py /path/to/package dist/gateway

The package input must pass `package_tools.py verify`. The Linux `x86_64`
release targets a `glibc >= 2.36` runtime baseline (including Fedora 43 and
other modern RPM distributions) with an `x86-64-v3` CPU baseline, including
AVX2. The builder emits:

- `conman-gateway-VERSION-1.x86_64.rpm`, requiring `glibc >= 2.36`, `libgcc`,
  and `systemd >= 250`
- `conman-web-VERSION.tar.gz`, standalone same-origin browser assets
- `SHA256SUMS-conman-web-gateway`, covering both release artifacts

Direct RPM packaging dependencies are Python 3.11+, `rpmbuild`, `rpm`,
`rpm2cpio`, and `cpio` (all included in `Containerfile.gateway`). The gateway
artifact is not rebuilt by `build-release.py`: its binary and WASM assets must
already share the build identity from the browser package. After `rpmbuild`,
the script extracts the RPM, runs the full browser-package verifier against its
payload, and compares the sealed gateway, private index, and public manifest
bytes with the verified input.

Use a fresh output directory per build. Release publication should upload all
three files together so the checksum file and matched client/gateway pair stay
available.
