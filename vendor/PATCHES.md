# Vendored IronRDP patches

`ironrdp-svc` 0.7.0 and `ironrdp-session` 0.10.0 are copied from the exact
Cargo.lock sources and checksums reviewed for P13.4 native clipboard staging:

- `ironrdp-svc 0.7.0`: `869ce3a7664bd4e20a2991673f9f4288120c22a26fd8e37b997ebedc0512713b`
- `ironrdp-session 0.10.0`: `006a6a4c1da1f67b14da7e89bd9a05c9ffe8485e54320a229623d077da51f5be`

The only source changes add `client_encode_svc_messages_into` and forwarding
methods on `X224Processor` and `ActiveStage`. They encode one SVC PDU at a
time into caller-owned PDU scratch (largest PDU plus an eight-byte channel
header prefix), frame each channel chunk into the caller-owned output buffer,
and reject undersized buffers before encoding. The scratch uses one bounded
in-place `copy_within` per chunk so upstream X.224 encoding receives the same
contiguous channel payload without allocating chunk vectors. The implementation
preserves the existing 1600-byte channel chunking and client MCS/X.224 framing.
The upstream allocating API remains unchanged for unrelated protocol paths.
