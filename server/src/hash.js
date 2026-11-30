// Hash utilities: keccak256 (Ethereum, original padding 0x01) and SHA-256 (WebCrypto).
// Pure JS keccak so the same code runs in Node and the browser with zero dependencies.

const RC = [
  [0x00000001, 0x00000000], [0x00008082, 0x00000000], [0x0000808a, 0x80000000], [0x80008000, 0x80000000],
  [0x0000808b, 0x00000000], [0x80000001, 0x00000000], [0x80008081, 0x80000000], [0x00008009, 0x80000000],
  [0x0000008a, 0x00000000], [0x00000088, 0x00000000], [0x80008009, 0x00000000], [0x8000000a, 0x00000000],
  [0x8000808b, 0x00000000], [0x0000008b, 0x80000000], [0x00008089, 0x80000000], [0x00008003, 0x80000000],
  [0x00008002, 0x80000000], [0x00000080, 0x80000000], [0x0000800a, 0x00000000], [0x8000000a, 0x80000000],
  [0x80008081, 0x80000000], [0x00008080, 0x80000000], [0x80000001, 0x00000000], [0x80008008, 0x80000000],
];
// Rotation offsets r[x + 5y]
const ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];

function rotl(lo, hi, n) {
  if (n === 0) return [lo, hi];
  if (n >= 32) { [lo, hi] = [hi, lo]; n -= 32; }
  if (n === 0) return [lo, hi];
  return [((lo << n) | (hi >>> (32 - n))) >>> 0, ((hi << n) | (lo >>> (32 - n))) >>> 0];
}

function keccakF(sLo, sHi) {
  const cLo = new Uint32Array(5), cHi = new Uint32Array(5);
  const bLo = new Uint32Array(25), bHi = new Uint32Array(25);
  for (let round = 0; round < 24; round++) {
    for (let x = 0; x < 5; x++) {
      cLo[x] = sLo[x] ^ sLo[x + 5] ^ sLo[x + 10] ^ sLo[x + 15] ^ sLo[x + 20];
      cHi[x] = sHi[x] ^ sHi[x + 5] ^ sHi[x + 10] ^ sHi[x + 15] ^ sHi[x + 20];
    }
    for (let x = 0; x < 5; x++) {
      const [rl, rh] = rotl(cLo[(x + 1) % 5], cHi[(x + 1) % 5], 1);
      const dLo = cLo[(x + 4) % 5] ^ rl, dHi = cHi[(x + 4) % 5] ^ rh;
      for (let y = 0; y < 25; y += 5) { sLo[x + y] ^= dLo; sHi[x + y] ^= dHi; }
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        const i = x + 5 * y;
        const [rl, rh] = rotl(sLo[i], sHi[i], ROT[i]);
        const j = y + 5 * ((2 * x + 3 * y) % 5);
        bLo[j] = rl; bHi[j] = rh;
      }
    }
    for (let y = 0; y < 25; y += 5) {
      for (let x = 0; x < 5; x++) {
        sLo[x + y] = bLo[x + y] ^ (~bLo[((x + 1) % 5) + y] & bLo[((x + 2) % 5) + y]);
        sHi[x + y] = bHi[x + y] ^ (~bHi[((x + 1) % 5) + y] & bHi[((x + 2) % 5) + y]);
      }
    }
    sLo[0] ^= RC[round][0];
    sHi[0] ^= RC[round][1];
  }
}

/** keccak256 of a Uint8Array or UTF-8 string. Returns a 0x-prefixed hex string. */
export function keccak256(input) {
  const data = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  const rate = 136;
  const padLen = rate - (data.length % rate);
  const msg = new Uint8Array(data.length + padLen);
  msg.set(data);
  msg[data.length] ^= 0x01;
  msg[msg.length - 1] ^= 0x80;
  const sLo = new Uint32Array(25), sHi = new Uint32Array(25);
  for (let off = 0; off < msg.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) {
      const p = off + i * 8;
      sLo[i] ^= (msg[p] | (msg[p + 1] << 8) | (msg[p + 2] << 16) | (msg[p + 3] << 24)) >>> 0;
      sHi[i] ^= (msg[p + 4] | (msg[p + 5] << 8) | (msg[p + 6] << 16) | (msg[p + 7] << 24)) >>> 0;
    }
    keccakF(sLo, sHi);
  }
  let hex = '0x';
  for (let i = 0; i < 4; i++) {
    for (const w of [sLo[i], sHi[i]]) {
      for (let k = 0; k < 4; k++) hex += ((w >>> (8 * k)) & 0xff).toString(16).padStart(2, '0');
    }
  }
  return hex;
}

/** 4-byte function selector. */
export const selector = (sig) => keccak256(sig).slice(0, 10);

/** SHA-256 via WebCrypto (Node >= 18 and browsers). Matches Solidity `sha256(bytes)`. */
export async function sha256(input) {
  const data = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  const buf = await globalThis.crypto.subtle.digest('SHA-256', data);
  return '0x' + Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Deterministic JSON (sorted keys, no whitespace) used for report digests. */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(typeof value === 'bigint' ? value.toString() : value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  return '{' + Object.keys(value).filter((k) => value[k] !== undefined).sort()
    .map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}
