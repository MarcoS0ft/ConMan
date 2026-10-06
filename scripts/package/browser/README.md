# Browser package build tools

These private build tools create and verify the finite P13.5 runtime package.
They do not compile Rust, start a gateway, install a service, or deploy a
package. Run them from a clean checkout after the coordinator's release build
has produced its gateway executable and `wasm-bindgen --target web` output.

Install only the pinned parser dependency with `npm ci --ignore-scripts` from
this directory (Node.js 22 or newer). The graph scanner uses Acorn 8.19.0 and
does not execute generated JavaScript. Python 3.11 or newer provides the
standard-library-only stamp and package commands.

The scanner dependency is Acorn 8.19.0 (MIT); its registry tarball URL and
integrity digest are pinned in `package-lock.json`. The tooling package is
private and adds no runtime browser, Rust, or workspace dependency.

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
writes only the frozen public WIRE1 projection:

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
