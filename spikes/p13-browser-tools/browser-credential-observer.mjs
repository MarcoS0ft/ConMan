// Secret-safe metadata observer for the real browser secret upload path.
// Binary payloads are inspected only for the fixed CMW2 header and erased;
// they are never hashed, assembled, or copied into evidence.

const HEADER = 60;
const MAX_PAYLOAD = 64 * 1024;
const MAX_RECORDS = 32;
const MAX_PENDING = 8;
const MAX_SNAPSHOT = 16 * 1024 * 1024;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function uuidHex(bytes) {
  const hex = bytes.toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export class SecretUploadObserver {
  #ready = new Map();
  #pending = new Map();
  #records = [];
  #seenTransfers = new Set();
  #purposes = new Map();
  #commits = new Map();
  #snapshotChunks = new Map();
  #workspace = null;
  #mutations = [];
  #wsIds = new Set();
  #activeRequest = null;
  #authSent = false;
  #authenticated = false;
  #epoch = null;
  #error = null;
  #truncated = false;

  ready({ requestId, transferId, purpose }) {
    if (!UUID.test(requestId ?? '') || !UUID.test(transferId ?? '') || !['create', 'replace'].includes(purpose)) return false;
    if (this.#ready.size >= MAX_PENDING || this.#seenTransfers.size >= MAX_RECORDS || this.#ready.has(transferId) || this.#seenTransfers.has(transferId)) {
      this.#truncated = true;
      return false;
    }
    this.#ready.set(transferId, { purpose, requestId, binaryCount: 0, acknowledged: false, committed: false });
    this.#seenTransfers.add(transferId);
    return true;
  }

  // Accepts one browser-observed binary frame. Parse only the CMW2 envelope;
  // zero the temporary bytes before returning, including on malformed input.
  binary(base64, direction = 'out') {
    if (typeof base64 !== 'string' || base64.length > Math.ceil((HEADER + MAX_SNAPSHOT) * 4 / 3) + 8) return false;
    const bytes = Buffer.from(base64, 'base64');
    try {
      if (!['in', 'out'].includes(direction) || bytes.length < HEADER || bytes.length > HEADER + MAX_SNAPSHOT || bytes.toString('ascii', 0, 4) !== 'CMW2' || bytes.readUInt16LE(6) !== HEADER || bytes.readUInt32LE(8) !== bytes.length - HEADER) return false;
      if (direction === 'in' && bytes[4] === 0x07 && bytes.length <= HEADER + MAX_SNAPSHOT) {
        const accepted = this.workspaceChunk({ kind: 0x07, flag: bytes[5], transferId: uuidHex(bytes.subarray(32, 48)), chunkIndex: bytes.readUInt32LE(48), chunkCount: bytes.readUInt32LE(52), totalBytes: bytes.readUInt32LE(56), payload: bytes.subarray(HEADER) });
        return accepted;
      }
      if (bytes.length > HEADER + MAX_PAYLOAD || bytes[4] !== 0x04) return false;
      const transferId = uuidHex(bytes.subarray(32, 48));
      const pending = [...this.#ready.entries()].find(([id]) => id.toLowerCase() === transferId.toLowerCase());
      if (!pending) return false;
      if (direction === 'out' && bytes[5] === 1 && bytes.readUInt32LE(52) === 1 && bytes.readUInt32LE(48) === 0 && bytes.readUInt32LE(56) === bytes.length - HEADER && bytes.length > HEADER) {
        pending[1].binaryCount = Math.min(256, pending[1].binaryCount + 1);
        return true;
      }
      if (direction === 'in' && bytes[5] === 4 && bytes.length === HEADER && bytes.readUInt32LE(48) === 0 && bytes.readUInt32LE(52) === 0 && bytes.readUInt32LE(56) === 0 && pending[1].binaryCount > 0) {
        pending[1].acknowledged = true;
        this.#finalize(pending[0], pending[1]);
        return true;
      }
      return false;
    } finally {
      bytes.fill(0);
    }
  }

  acknowledged(transferId) {
    const item = this.#ready.get(transferId);
    if (!item || item.binaryCount < 1 || !item.acknowledged) return false;
    return true;
  }

  committed(transferId) {
    const item = this.#ready.get(transferId);
    if (!item || this.#records.length >= MAX_RECORDS) { this.#truncated ||= this.#records.length >= MAX_RECORDS; return false; }
    item.committed = true;
    return this.#finalize(transferId, item);
  }

  metadataCommitted(requestId) {
    const pair = [...this.#ready.entries()].find(([, item]) => item.requestId === requestId);
    if (!pair) return false;
    pair[1].committed = true;
    return this.#finalize(pair[0], pair[1]);
  }

  #finalize(transferId, item) {
    if (!item.acknowledged || !item.committed) return false;
    if (this.#records.length >= MAX_RECORDS) { this.#truncated = true; return false; }
    this.#records.push({ requestId: item.requestId, transferId, purpose: item.purpose, binaryRecords: item.binaryCount, acknowledged: item.acknowledged, committed: true });
    this.#ready.delete(transferId);
    return true;
  }

  control(direction, text) {
    if (typeof text !== 'string' || text.length > 1024 * 1024) return false;
    let envelope;
    try { envelope = JSON.parse(text); } catch { return false; }
    if (direction === 'in' && envelope?.notification?.type === 'secret_upload_ready') {
      const note = envelope.notification;
      if (note.kind !== 'secret_password') return false;
      const expected = this.#purposes.get(note.request_id);
      if (!expected || !UUID.test(note.transfer_id ?? '')
        || note.transfer_id.toLowerCase() !== expected.transferId) return false;
      const accepted = this.ready({ requestId: note.request_id, transferId: note.transfer_id, purpose: expected.purpose });
      if (accepted) this.#purposes.delete(note.request_id);
      return accepted;
    }
    if (direction === 'out' && envelope?.command?.type === 'mutate' && typeof envelope.request_id === 'string') {
      const operation = envelope.command.operation;
      const value = operation?.value;
      const intent = operation?.secret_intent?.password;
      if (operation?.type === 'upsert_credential' && intent && ['replace', 'keep', 'clear'].includes(intent.type)) {
        const id = typeof value?.id === 'string' ? value.id : null;
        const purpose = intent.type === 'replace' ? (!id || !this.#workspace?.credentials.some((row) => row.id === id) ? 'create' : 'replace') : intent.type;
        if (purpose === 'create' || purpose === 'replace') {
          if (typeof intent.transfer_id !== 'string') return false;
          this.#purposes.set(envelope.request_id, { purpose, transferId: intent.transfer_id.toLowerCase() });
          while (this.#purposes.size > MAX_PENDING) this.#purposes.delete(this.#purposes.keys().next().value);
        }
        this.#mutations.push({ requestId: envelope.request_id, operation: purpose, id });
        if (this.#mutations.length > MAX_RECORDS) this.#mutations.shift();
      } else if (operation?.type === 'delete_credential' && typeof operation.id === 'string') {
        this.#mutations.push({ requestId: envelope.request_id, operation: 'delete', id: operation.id });
        if (this.#mutations.length > MAX_RECORDS) this.#mutations.shift();
      } else if (operation?.type === 'upsert_connection' && value && typeof value.id === 'string') {
        const source = value.credential_source;
        this.#mutations.push({ requestId: envelope.request_id, operation: 'connection_upsert', id: value.id, credentialId: source?.kind === 'object' ? source.value : null });
        if (this.#mutations.length > MAX_RECORDS) this.#mutations.shift();
      }
    }
    if (direction === 'in' && envelope?.result?.type === 'mutation_committed' && typeof envelope.request_id === 'string') {
      const result = envelope.result.result;
      if (result?.type === 'credential_id' && typeof result.id === 'string' && /^\d+$/.test(result.id)) {
        if (this.#commits.size < MAX_RECORDS) this.#commits.set(envelope.request_id, result.id);
        else this.#truncated = true;
      }
      const credentialMutation = this.#mutations.find((item) => item.requestId === envelope.request_id && ['create', 'replace', 'keep', 'clear'].includes(item.operation));
      if (credentialMutation) {
        credentialMutation.committed = true;
        if (credentialMutation.operation === 'create' && result?.type === 'credential_id' && typeof result.id === 'string') credentialMutation.id = result.id;
      }
      const connectionMutation = this.#mutations.find((item) => item.requestId === envelope.request_id && item.operation === 'connection_upsert');
      if (connectionMutation && result?.type === 'connection_id' && typeof result.id === 'string') { connectionMutation.id = result.id; connectionMutation.committed = true; }
      const mutation = this.#mutations.find((item) => item.requestId === envelope.request_id);
      if (mutation) mutation.committed = true;
      const completed = this.metadataCommitted(envelope.request_id);
      return completed;
    }
    return false;
  }

  get activeWs() { return this.#authenticated ? this.#activeRequest : null; }
  get transportRequestId() { return this.#activeRequest; }
  get error() { return this.#error; }
  assertHealthy() { if (this.#error) throw new Error(this.#error); }
  socketCreated(requestId, url, origin) {
    try { const parsed = new URL(url); if (parsed.origin !== origin || parsed.pathname !== '/api/v1/ws') return false; } catch { return false; }
    if (this.#wsIds.size >= 8 || typeof requestId !== 'string') { this.#error = 'WebSocket observer bound exceeded'; return false; }
    this.#wsIds.add(requestId); return true;
  }
  socketHandshake(requestId, status) {
    if (!this.#wsIds.has(requestId) || status !== 101 || this.#activeRequest !== null) { this.#error = 'Authenticated WebSocket handshake invalid'; return false; }
    this.#activeRequest = requestId; this.#authenticated = false; this.#authSent = false; this.#epoch = null; return true;
  }
  socketClosed(requestId) {
    if (this.#activeRequest === requestId) {
      this.#activeRequest = null; this.#authenticated = false; this.#authSent = false; this.#epoch = null;
      for (const transfer of this.#snapshotChunks.values()) for (const chunk of transfer.chunks) chunk?.fill(0);
      this.#snapshotChunks.clear(); this.#ready.clear(); this.#purposes.clear();
    }
  }
  pushText(direction, text) {
    if (typeof text !== 'string' || text.length > 1024 * 1024 || this.#error) return false;
    let root; try { root = JSON.parse(text); } catch { return false; }
    const envelopes = Array.isArray(root) ? root : [root];
    if (direction === 'out' && this.#activeRequest && !this.#authenticated) {
      const auth = envelopes[0];
      if (typeof auth?.ticket === 'string' && auth.ticket.length >= 32 && typeof auth.build_id === 'string' && Number.isInteger(auth.schema)) this.#authSent = true;
    }
    if (direction === 'in' && this.#activeRequest && !this.#authenticated) {
      const bootstrap = envelopes.find((value) => value?.bootstrap)?.bootstrap;
      if (this.#authSent && bootstrap && UUID.test(bootstrap.gateway_epoch ?? '') && /^\d+$/.test(String(bootstrap.lease_generation)) && UUID.test(bootstrap.workspace_transfer_id ?? '') && Number.isInteger(bootstrap.schema) && typeof bootstrap.build_id === 'string') {
        this.#authenticated = true; this.#epoch = bootstrap.gateway_epoch.toLowerCase();
      }
    }
    if (!this.#authenticated) return false;
    let matched = false;
    for (const envelope of envelopes) if (this.control(direction, JSON.stringify(envelope))) matched = true;
    return matched;
  }
  pushBinary(direction, base64) {
    if (!this.#authenticated || !this.#activeRequest) return false;
    return this.binary(base64, direction);
  }

  workspaceChunk(record) {
    if (!record || record.kind !== 0x07 || ![0, 1].includes(record.flag) || !UUID.test(record.transferId) || record.totalBytes < 1 || record.totalBytes > MAX_SNAPSHOT || record.chunkCount < 1 || record.chunkCount > 64 || record.chunkIndex >= record.chunkCount) return false;
    let transfer = this.#snapshotChunks.get(record.transferId);
    if (!transfer) {
      if (this.#snapshotChunks.size >= 2) this.#snapshotChunks.delete(this.#snapshotChunks.keys().next().value);
      transfer = { totalBytes: record.totalBytes, chunkCount: record.chunkCount, chunks: new Array(record.chunkCount), bytes: 0 };
      this.#snapshotChunks.set(record.transferId, transfer);
    }
    if (transfer.totalBytes !== record.totalBytes || transfer.chunkCount !== record.chunkCount || transfer.chunks[record.chunkIndex] || transfer.bytes + record.payload.length > MAX_SNAPSHOT) return false;
    transfer.chunks[record.chunkIndex] = Buffer.from(record.payload);
    transfer.bytes += record.payload.length;
    if (transfer.chunks.some((chunk) => !chunk)) return true;
    const bytes = Buffer.concat(transfer.chunks, transfer.bytes);
    for (const chunk of transfer.chunks) chunk.fill(0);
    this.#snapshotChunks.delete(record.transferId);
    if (bytes.length !== transfer.totalBytes) { bytes.fill(0); return false; }
    try {
      const decoded = JSON.parse(bytes.toString('utf8'));
      const snapshot = decoded.workspace;
      if (!Array.isArray(snapshot.connections) || !Array.isArray(snapshot.credentials)) return false;
      const credentials = snapshot.credentials.filter((row) => typeof row.id === 'string').map((row) => ({ id: row.id, kind: row.kind }));
      const connections = snapshot.connections.filter((row) => typeof row.id === 'string').map((row) => ({ id: row.id, credentialId: row.credential_source?.kind === 'object' ? row.credential_source.value : null }));
      this.#workspace = { revision: snapshot.revision, credentials, connections };
      return true;
    } catch { return false; }
    finally { bytes.fill(0); }
  }

  snapshot() {
    return { truncated: this.#truncated, records: this.#records.map((row) => ({ ...row })), pending: [...this.#ready].map(([transferId, item]) => ({ transferId, purpose: item.purpose, binaryRecords: item.binaryCount, acknowledged: item.acknowledged, committed: item.committed })), credentialIds: [...this.#commits.values()], mutations: this.#mutations.map((item) => ({ ...item })), workspace: this.#workspace && structuredClone(this.#workspace) };
  }
}

