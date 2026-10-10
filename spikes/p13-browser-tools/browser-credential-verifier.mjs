import { spawn } from 'node:child_process';

// Private native-store oracle contract. Secrets cross only child stdin and
// only boolean results cross back into the qualification process.
export function verifyCredential({ executable, workspace, credentialId, operation, expectedPassword }) {
  const validReservedId = /^[1-9]\d{0,18}$/.test(credentialId ?? '') && BigInt(credentialId) >= (1n << 40n) && BigInt(credentialId) < (1n << 48n);
  if (!['verify', 'absent'].includes(operation) || typeof executable !== 'string' || !executable || typeof workspace !== 'string' || !workspace.startsWith('/') || !validReservedId) {
    return Promise.reject(new Error('Invalid private credential verifier request'));
  }
  if (operation === 'verify' && (typeof expectedPassword !== 'string' || !expectedPassword)) return Promise.reject(new Error('Expected credential password is unavailable'));
  if (operation === 'absent' && expectedPassword !== undefined) return Promise.reject(new Error('Absent verification cannot include a password'));

  return new Promise((resolve, reject) => {
    const child = spawn(executable, ['--credential-verifier'], { stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true });
    let stdout = '';
    let settled = false;
    const finish = (error, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      stdout = '';
      child.stdin.destroy();
      if (error) reject(error); else resolve(result);
    };
    const timer = setTimeout(() => { child.kill('SIGKILL'); finish(new Error('Private credential verifier timed out')); }, 10_000);
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      if (stdout.length + chunk.length > 4096) { child.kill('SIGKILL'); finish(new Error('Private credential verifier output exceeded limit')); return; }
      stdout += chunk;
    });
    child.stdin.on('error', () => finish(new Error('Private credential verifier input failed')));
    child.once('error', () => finish(new Error('Private credential verifier could not start')));
    child.once('close', (code) => {
      if (code !== 0) return finish(new Error('Private credential verifier failed'));
      try {
        const value = JSON.parse(stdout);
        if (!value || Object.keys(value).sort().join(',') !== 'exists,match' || typeof value.exists !== 'boolean' || typeof value.match !== 'boolean') throw new Error();
        if (operation === 'absent' && (value.exists || value.match)) throw new Error();
        if (operation === 'verify' && (!value.exists || !value.match)) throw new Error();
        finish(null, { exists: value.exists, match: value.match });
      } catch { finish(new Error('Private credential verifier returned an invalid result')); }
    });
    const request = { operation, workspace, credential_id: credentialId };
    if (operation === 'verify') request.expected_password = expectedPassword;
    const input = Buffer.from(`${JSON.stringify(request)}\n`, 'utf8');
    child.stdin.write(input, () => { input.fill(0); if (operation === 'verify') request.expected_password = ''; child.stdin.end(); });
    expectedPassword = '';
  });
}
