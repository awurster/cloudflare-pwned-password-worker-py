export const RANGE_URL = 'https://api.pwnedpasswords.com/range/';
export const DEMO_PASSWORD = 'fictional-demonstration-only';
const MAX_BYTES = 262144;

export async function hashCandidate(candidate) {
  if (typeof candidate !== 'string' || !candidate.length || candidate.length > 1024) throw new Error('Invalid candidate');
  const bytes = new TextEncoder().encode(candidate);
  try {
    const digest = await crypto.subtle.digest('SHA-1', bytes);
    return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2,'0')).join('').toUpperCase();
  } finally { bytes.fill(0); }
}

export function matchRange(hash, body) {
  if (!/^[0-9A-F]{40}$/.test(hash) || typeof body !== 'string' || body.length > MAX_BYTES) throw new Error('Invalid response');
  const lines = body.trim().split(/\r?\n/);
  const seen = new Set();
  let count = 0;
  for (const line of lines) {
    const m = /^([0-9A-F]{35}):(\d{1,15})$/i.exec(line);
    if (!m) throw new Error('Invalid response');
    const suffix = m[1].toUpperCase();
    const n = Number(m[2]);
    // Padding entries can repeat or overlap; positive entries must be unique.
    if (n > 0) {
      if (seen.has(suffix)) throw new Error('Duplicate response entry');
      seen.add(suffix);
      if (suffix === hash.slice(5)) count = n;
    }
  }
  return count;
}

export async function readRange(response) {
  if (response.status !== 200 || !response.body) throw new Error('Lookup unavailable');
  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8', {fatal:true});
  let bytes = 0, body = '';
  try {
    while (true) {
      const {done, value} = await reader.read();
      if (done) return body + decoder.decode();
      bytes += value.byteLength;
      if (bytes > MAX_BYTES) throw new Error('Response too large');
      body += decoder.decode(value, {stream:true});
    }
  } catch (error) {
    await reader.cancel().catch(()=>{});
    throw error;
  } finally { reader.releaseLock(); }
}

export async function checkHash(hash, {fetcher = fetch, signal} = {}) {
  if (!/^[0-9A-F]{40}$/.test(hash)) throw new Error('Invalid hash');
  const response = await fetcher(RANGE_URL + hash.slice(0,5), {
    method:'GET', headers:{'Add-Padding':'true'}, credentials:'omit', cache:'no-store',
    redirect:'error', referrerPolicy:'no-referrer', signal
  });
  return matchRange(hash, await readRange(response));
}

export async function demoCount() {
  const hash = await hashCandidate(DEMO_PASSWORD);
  return matchRange(hash, hash.slice(5)+':42\r\n'+'0'.repeat(35)+':0\r\n');
}
