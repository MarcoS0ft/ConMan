# Browser package build tools

These private build tools compile, assemble and verify the finite P13.5 runtime
package. They do not start a gateway, install a service, or deploy a package.
Run them from a clean checkout.

Install only the pinned parser dependency with `npm ci --ignore-scripts` from
this directory (Node.js 22 or newer). The graph scanner uses Acorn 8.19.0 and
does not execute generated JavaScript. Python 3.11 or newer provides the
standard-library-only stamp and package commands.

The scanner dependency is Acorn 8.19.0 (MIT); its registry tarball URL and
integrity digest are pinned in `package-lock.json`. The tooling package is
private and adds no runtime browser, Rust, or workspace dependency.

Build the gateway and browser from one source stamp, with the identical compiled
identity, then assemble and verify the package. Pass `--gateway-target
aarch64-unknown-linux-gnu` (or `x86_64-unknown-linux-gnu`, the default) to
select the gateway binary architecture; the Rust WASM target and build identity
stay unchanged so both architectures share the generated web client:

```sh
python3 scripts/package/browser/build.py \
  --source-root . \
  --ghostty-source /path/to/clean/pinned-ghostty-checkout \
  --zig /path/to/zig \
  --wasm-bindgen /path/to/wasm-bindgen \
  --cargo-target-dir /path/to/existing/workspace/target \
  --output /path/to/fresh/external/build-directory
```

The Cargo target directory must already exist and may be the checkout's shared
workspace target directory. Both native and WASM Cargo builds use it, and the
gateway binary and WASM input are read from that same target. The output
directory's parent must exist and the output itself must be fresh and external
to the checkout. Temporary files, the stamp, generated modules and the verified
`package` remain under the output directory. Failed builds leave their output
available for diagnosis; a retry uses a fresh output directory.
The user Cargo config may set only `[build].build-dir` to relocate intermediate
artifacts. The build command sets `CARGO_TARGET_DIR` from the explicit argument
for final artifacts; other user Cargo config settings remain rejected.
Install the pinned parser dependency before building. This command verifies the
source identity again after compilation and does not make a deployment claim.

Create the canonical source stamp once, before either release binary is built:

```sh
python3 scripts/package/browser/stamp.py create \
  --source-root . \
  --ghostty-source /path/to/clean/pinned-ghostty-checkout \
  --zig /path/to/zig \
  --wasm-bindgen /path/to/wasm-bindgen \
  --output /path/outside/checkout/browser-build-stamp.json
```

Use the printed `build_id` as `CONMAN_BROWSER_BUILD_ID` for both builds. Then
assemble and verify into a new staging path outside the source checkout:

```sh
python3 scripts/package/browser/package_tools.py assemble \
  --source-root . \
  --stamp /path/outside/checkout/browser-build-stamp.json \
  --gateway-binary /path/to/release/conman-gateway \
  --wasm-bindgen-dir /path/to/wasm-bindgen-output \
  --staging /path/outside/checkout/package

python3 scripts/package/browser/package_tools.py verify \
  --package-root /path/outside/checkout/package
```

Exporting a publishable manifest re-verifies the complete private package and
writes only the frozen public WIRE2 projection:

```sh
python3 scripts/package/browser/package_tools.py public-manifest \
  --package-root /path/outside/checkout/package \
  --output /path/outside/checkout/public-manifest.json
```

The stamp command requires the clean checkout, tracked lockfile, frozen Rust,
Zig, wasm-bindgen and Ghostty revisions, and rejects unstamped compiler and
feature overrides. Package assembly uses a fresh staging directory, scans the
generated ECMAScript module import closure, checks the exact finite route/MIME
mapping, and writes canonical private and public JSON. Verification checks
all package bytes and hashes, bounds, paths, generated module closure and
public DTO projection. These checks do not establish gateway startup behavior,
HTTP delivery, or release acceptance.

The package tool inventories generated inputs before invoking the scanner and
checks per-file, route, file-count, and combined generated/static/gateway byte
bounds before reading the remaining artifacts. The scanner independently
bounds its generated-tree inventory and output capture. The package's final
output-size checks remain authoritative; these artifact limits do not claim a
process-memory bound.

Focused tooling tests:

```sh
python3 -m unittest discover -s scripts/package/browser/tests -p 'test_*.py'
npm test --prefix scripts/package/browser
```
