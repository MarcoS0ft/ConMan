# Vendored IronRDP patches

`ironrdp-svc` 0.11.0 and `ironrdp-session` 0.15.0 are copied from the exact
crates.io sources and checksums reviewed for Dependency Upgrade Wave 2 (re-ported
from the P13.4 native clipboard staging patches):

- `ironrdp-svc 0.11.0`: `28ae3bb502079dfe68c1f4cebae34ede2320b76d361bd2b2cb6e1aadefb439a8`
- `ironrdp-session 0.15.0`: `7f63131fd90da2a70817c23cd50609d7fc876cd3e11d06c4afbf98fb4b6d85bb`

The only source changes add `client_encode_svc_messages_into` (accepting the
negotiated `max_chunk_len`) in `ironrdp-svc` and forwarding methods
`process_svc_processor_messages_into` on `X224Processor` and `ActiveStage` in
`ironrdp-session`:

- `ironrdp-svc`: validates `max_chunk_len` against
  `CHANNEL_CHUNK_LENGTH..=MAX_CHANNEL_CHUNK_LENGTH`, encodes one SVC PDU at a
  time into caller-owned PDU scratch (largest PDU plus an eight-byte channel
  header prefix), frames each channel chunk into the caller-owned output buffer
  using one bounded in-place `copy_within` per chunk, and rejects undersized
  buffers before encoding.
- `ironrdp-session`: `X224Processor::process_svc_processor_messages_into`
  preserves upstream `ChannelOptions::SHOW_PROTOCOL` flag propagation and passes
  `self.static_channels.maximum_chunk_size()`.
  `ActiveStage::process_svc_processor_messages_into` rejects sessions with
  standard RDP security (`self.rdp_security.is_some()`) so unencrypted framed
  output is never written into a caller-owned buffer.
- The upstream allocating APIs remain unchanged for unrelated protocol paths.

Previously vendored `sspi`, `ironrdp-connector`, `ironrdp-async`, and
`ironrdp-pdu` were removed in Wave 2 once stock `sspi 0.24.0`, `russh 0.67.1`,
and `IronRDP 0.14/0.15` unified on stable RustCrypto without `[patch.crates-io]`.
