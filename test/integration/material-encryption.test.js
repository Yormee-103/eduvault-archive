/**
 * Integration coverage for encrypted material delivery — Issue #471.
 *
 * Exercises the real download route handler against a controllable fake
 * Mongo + a stubbed IPFS gateway (global fetch), proving that:
 *   - the bytes sitting at a CID are never plaintext,
 *   - only an authenticated, entitled wallet can trigger decryption,
 *   - tampering with the ciphertext is detected and blocks the download,
 *   - key rotation doesn't break existing access,
 *   - Range/partial requests decrypt correctly and can't leak data from a
 *     tampered chunk outside the requested range.
 */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { encryptMaterialBuffer, generateDek, sha256Hex } from '../../src/lib/security/contentEncryption.js';

// ── Controllable fake Mongo ─────────────────────────────────────────────────
const { fakeState } = vi.hoisted(() => {
  function makeStore() {
    const docs = new Map();
    return {
      docs,
      async findOne(query) {
        for (const doc of docs.values()) {
          if (Object.entries(query).every(([k, v]) => String(doc?.[k]) === String(v))) return doc;
        }
        return null;
      },
      async updateOne(query, update, opts = {}) {
        for (const doc of docs.values()) {
          if (Object.entries(query).every(([k, v]) => String(doc?.[k]) === String(v))) {
            if (update.$set) Object.assign(doc, update.$set);
            return { matchedCount: 1, upsertedCount: 0 };
          }
        }
        if (opts.upsert) {
          const doc = { ...query };
          if (update.$set) Object.assign(doc, update.$set);
          if (update.$setOnInsert) Object.assign(doc, update.$setOnInsert);
          docs.set(`auto-${docs.size}-${Math.random()}`, doc);
          return { matchedCount: 0, upsertedCount: 1 };
        }
        return { matchedCount: 0, upsertedCount: 0 };
      },
      seed(key, doc) {
        docs.set(key, doc);
      },
    };
  }

  const collections = { materials: makeStore(), material_key_envelopes: makeStore() };
  const db = { collection: (name) => collections[name] };
  return {
    fakeState: {
      collections,
      db,
      reset() {
        for (const store of Object.values(collections)) store.docs.clear();
      },
    },
  };
});

// ── Controllable "IPFS gateway" via global fetch ────────────────────────────
const { gatewayState } = vi.hoisted(() => ({ gatewayState: { blobs: new Map() } }));

function registerGatewayBlob(cid, buffer) {
  gatewayState.blobs.set(cid, buffer);
}

// ── Controllable entitlement result ─────────────────────────────────────────
const { entitlementState } = vi.hoisted(() => ({ entitlementState: { result: { hasAccess: true, source: 'purchases-db' } } }));

vi.mock('@/lib/mongodb', () => ({ getDb: vi.fn(async () => fakeState.db) }));

const AUTH_USER = { sub: 'buyer-1', walletAddress: 'gbuyer' };
const { authState } = vi.hoisted(() => ({ authState: { user: null } }));
vi.mock('@/lib/api/auth', () => ({ getUserFromCookie: vi.fn(async () => authState.user) }));

vi.mock('@/lib/entitlement', () => ({ verifyEntitlement: vi.fn(async () => entitlementState.result) }));

vi.mock('@/lib/logger', () => ({ default: { info: vi.fn(), warn: vi.fn(), error: vi.fn() } }));

const { GET: downloadGet } = await import('../../src/app/api/materials/download/[id]/route.js');
const { GET: deliverGet } = await import('../../src/app/api/materials/deliver/[id]/route.js');
const {
  createMaterialKeyEnvelope,
  rotateKeyEnvelope,
  revokeKeyEnvelope,
  bindEnvelopeToMaterial,
  getCurrentKeyVersion,
} = await import('../../src/lib/security/keyEnvelope.js');

const KEK_V1 = Buffer.alloc(32, 1).toString('base64');
const KEK_V2 = Buffer.alloc(32, 2).toString('base64');
const MATERIAL_ID = '507f1f77bcf86cd799439011'; // valid ObjectId-shaped string

beforeEach(() => {
  fakeState.reset();
  gatewayState.blobs.clear();
  authState.user = AUTH_USER;
  entitlementState.result = { hasAccess: true, source: 'purchases-db' };
  process.env.MATERIAL_KEK_KEYS = JSON.stringify({ 1: KEK_V1, 2: KEK_V2 });
  process.env.MATERIAL_KEK_CURRENT_VERSION = '1';

  vi.stubGlobal(
    'fetch',
    vi.fn(async (url) => {
      const urlStr = String(url);
      for (const [cid, buf] of gatewayState.blobs.entries()) {
        if (urlStr.includes(cid)) {
          return {
            ok: true,
            arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength),
          };
        }
      }
      return { ok: false, arrayBuffer: async () => new ArrayBuffer(0) };
    })
  );
});

async function seedEncryptedMaterial({ plaintext, cid = 'bafy-cid-1', keyVersion = getCurrentKeyVersion(), price = 1000 }) {
  const plaintextBuffer = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(plaintext);
  const dek = generateDek();
  const contentHash = sha256Hex(plaintextBuffer);
  const { container } = encryptMaterialBuffer(plaintextBuffer, { dek, keyVersion, contentHash });
  registerGatewayBlob(cid, container);

  await createMaterialKeyEnvelope(fakeState.db, { cid, contentHash, dek, keyVersion });

  fakeState.collections.materials.seed(MATERIAL_ID, {
    _id: MATERIAL_ID,
    title: 'Secret Notes',
    fileName: 'secret-notes.txt',
    contentType: 'text/plain',
    storageKey: cid,
    price,
    visibility: 'private',
    userAddress: 'gcreator',
  });

  return { cid, container, dek, contentHash };
}

function makeRequest(rangeHeader) {
  const headers = rangeHeader ? { range: rangeHeader } : {};
  return new Request(`http://localhost/api/materials/download/${MATERIAL_ID}`, { headers });
}

describe('fetching the raw CID never reveals plaintext', () => {
  it('the bytes stored at the CID do not contain the plaintext', async () => {
    const plaintext = 'THE ANSWER IS 42 — paid content, do not leak me';
    const { container } = await seedEncryptedMaterial({ plaintext });

    expect(container.includes(Buffer.from(plaintext))).toBe(false);
    expect(container.toString('latin1')).not.toContain('THE ANSWER IS 42');
  });
});

describe('authorized, entitled download', () => {
  it('streams the exact original plaintext back', async () => {
    const plaintext = 'This is the licensed course material.';
    await seedEncryptedMaterial({ plaintext });

    const res = await downloadGet(makeRequest(), { params: { id: MATERIAL_ID } });
    expect(res.status).toBe(200);
    const body = Buffer.from(await res.arrayBuffer());
    expect(body.toString('utf8')).toBe(plaintext);
    expect(res.headers.get('Content-Disposition')).toContain('secret-notes.txt');
  });
});

describe('wrong wallet', () => {
  it('denies a buyer who never purchased this material — no key release, no content', async () => {
    const plaintext = 'Only the real buyer should see this.';
    await seedEncryptedMaterial({ plaintext });

    authState.user = { sub: 'attacker-1', walletAddress: 'gattacker' };
    entitlementState.result = { hasAccess: false, source: 'not-found' };

    const res = await downloadGet(makeRequest(), { params: { id: MATERIAL_ID } });
    expect(res.status).toBe(403);
    const text = await res.text();
    expect(text).not.toContain(plaintext);
  });
});

describe('refunded entitlement', () => {
  it('denies a buyer whose purchase was refunded', async () => {
    const plaintext = 'Refunded buyers lose access to this.';
    await seedEncryptedMaterial({ plaintext });

    entitlementState.result = { hasAccess: false, source: 'chain-refunded' };

    const res = await downloadGet(makeRequest(), { params: { id: MATERIAL_ID } });
    expect(res.status).toBe(403);
    const text = await res.text();
    expect(text).not.toContain(plaintext);
  });
});

describe('tampered ciphertext', () => {
  it('refuses to decrypt and never returns plaintext when a chunk is corrupted', async () => {
    const plaintext = 'Integrity must hold even under attack.';
    const { cid, container } = await seedEncryptedMaterial({ plaintext });

    const tampered = Buffer.from(container);
    tampered[tampered.length - 5] ^= 0xff; // corrupt near the end (inside the tag/ciphertext)
    registerGatewayBlob(cid, tampered);

    const res = await downloadGet(makeRequest(), { params: { id: MATERIAL_ID } });
    expect(res.status).toBe(502);
    const text = await res.text();
    expect(text).not.toContain(plaintext);
  });
});

describe('rotated keys', () => {
  it('a material encrypted under key v1 still decrypts after its envelope is rotated to v2', async () => {
    const plaintext = 'Rotation must not break existing access.';
    const { cid } = await seedEncryptedMaterial({ plaintext, keyVersion: '1' });

    const rotated = await rotateKeyEnvelope(fakeState.db, cid, '2');
    expect(rotated.keyVersion).toBe('2');

    const res = await downloadGet(makeRequest(), { params: { id: MATERIAL_ID } });
    expect(res.status).toBe(200);
    const body = Buffer.from(await res.arrayBuffer());
    expect(body.toString('utf8')).toBe(plaintext);
  });

  it('denies access once a key envelope is revoked, even with a valid entitlement', async () => {
    const plaintext = 'Revocation must win over entitlement.';
    const { cid } = await seedEncryptedMaterial({ plaintext });
    await revokeKeyEnvelope(fakeState.db, cid, 'dmca-takedown');

    const res = await downloadGet(makeRequest(), { params: { id: MATERIAL_ID } });
    expect(res.status).toBe(403);
    const text = await res.text();
    expect(text).not.toContain(plaintext);
  });

  it('refuses to release a key bound to a different material id', async () => {
    const plaintext = 'This content belongs to a different listing.';
    const { cid } = await seedEncryptedMaterial({ plaintext });
    // Simulate the envelope having already been claimed by another material
    // (e.g. a reused/duplicated CID) before this material's first download.
    await bindEnvelopeToMaterial(fakeState.db, { cid, materialId: 'some-other-material', rightsHash: null });

    const res = await downloadGet(makeRequest(), { params: { id: MATERIAL_ID } });
    expect(res.status).toBe(409);
    const text = await res.text();
    expect(text).not.toContain(plaintext);
  });
});

describe('partial / range downloads', () => {
  it('returns exactly the requested byte range with a 206 and correct Content-Range', async () => {
    const plaintext = Array.from({ length: 5000 }, (_, i) => String(i % 10)).join('');
    await seedEncryptedMaterial({ plaintext });

    const res = await downloadGet(makeRequest('bytes=100-199'), { params: { id: MATERIAL_ID } });
    expect(res.status).toBe(206);
    expect(res.headers.get('Content-Range')).toBe(`bytes 100-199/${plaintext.length}`);
    const body = Buffer.from(await res.arrayBuffer());
    expect(body.length).toBe(100);
    expect(body.toString('utf8')).toBe(plaintext.slice(100, 200));
  });

  it('supports a resume-style suffix range (last N bytes)', async () => {
    const plaintext = Array.from({ length: 3000 }, (_, i) => String(i % 10)).join('');
    await seedEncryptedMaterial({ plaintext });

    const res = await downloadGet(makeRequest('bytes=-50'), { params: { id: MATERIAL_ID } });
    expect(res.status).toBe(206);
    const body = Buffer.from(await res.arrayBuffer());
    expect(body.toString('utf8')).toBe(plaintext.slice(-50));
  });

  it('a range spanning multiple chunks decrypts correctly across the boundary', async () => {
    const { CHUNK_SIZE } = await import('../../src/lib/security/contentEncryption.js');
    const plaintext = Buffer.alloc(Math.floor(CHUNK_SIZE * 1.5));
    for (let i = 0; i < plaintext.length; i++) plaintext[i] = i % 256;
    await seedEncryptedMaterial({ plaintext });

    const start = CHUNK_SIZE - 500;
    const end = CHUNK_SIZE + 500;
    const res = await downloadGet(makeRequest(`bytes=${start}-${end}`), { params: { id: MATERIAL_ID } });
    expect(res.status).toBe(206);
    const body = Buffer.from(await res.arrayBuffer());
    expect(body.length).toBe(end - start + 1);
    expect(body.equals(plaintext.subarray(start, end + 1))).toBe(true);
  });

  it('a corrupted chunk outside the requested range does not block a valid range read', async () => {
    const { CHUNK_SIZE } = await import('../../src/lib/security/contentEncryption.js');
    const plaintext = Buffer.alloc(Math.floor(CHUNK_SIZE * 2.2));
    for (let i = 0; i < plaintext.length; i++) plaintext[i] = i % 256;
    const { cid, container } = await seedEncryptedMaterial({ plaintext });

    // Corrupt a byte inside the last chunk.
    const tampered = Buffer.from(container);
    tampered[tampered.length - 3] ^= 0xff;
    registerGatewayBlob(cid, tampered);

    // Requesting a range entirely inside chunk 0 must still succeed.
    const res = await downloadGet(makeRequest('bytes=0-99'), { params: { id: MATERIAL_ID } });
    expect(res.status).toBe(206);
    const body = Buffer.from(await res.arrayBuffer());
    expect(body.equals(plaintext.subarray(0, 100))).toBe(true);
  });

  it('an unsatisfiable range falls back to a full 200 response', async () => {
    const plaintext = 'short file';
    await seedEncryptedMaterial({ plaintext });

    const res = await downloadGet(makeRequest('bytes=9999-19999'), { params: { id: MATERIAL_ID } });
    expect(res.status).toBe(200);
    const body = Buffer.from(await res.arrayBuffer());
    expect(body.toString('utf8')).toBe(plaintext);
  });
});

describe('legacy (pre-encryption) materials', () => {
  it('falls back to the public-CID JSON redirect when no key envelope exists', async () => {
    fakeState.collections.materials.seed(MATERIAL_ID, {
      _id: MATERIAL_ID,
      title: 'Old Material',
      storageKey: 'bafy-legacy-cid',
      price: 500,
      visibility: 'private',
      userAddress: 'gcreator',
    });

    const res = await downloadGet(makeRequest(), { params: { id: MATERIAL_ID } });
    expect(res.status).toBe(200);
    expect(res.headers.get('Content-Type')).toContain('application/json');
    const data = await res.json();
    expect(data.downloadUrl).toContain('bafy-legacy-cid');
  });
});

// materials/deliver/[id] is a duplicate of materials/download/[id] wired to
// the same deliverMaterialContent boundary — the scenarios above already
// cover that shared logic exhaustively, so this just confirms the deliver
// route is actually plumbed through it (allow, deny, and tamper paths).
describe('materials/deliver/[id] — wired to the same decrypt-and-stream boundary', () => {
  it('streams decrypted plaintext for an entitled buyer', async () => {
    const plaintext = 'Deliver route must decrypt too.';
    await seedEncryptedMaterial({ plaintext });

    const res = await deliverGet(makeRequest(), { params: { id: MATERIAL_ID } });
    expect(res.status).toBe(200);
    const body = Buffer.from(await res.arrayBuffer());
    expect(body.toString('utf8')).toBe(plaintext);
  });

  it('denies a buyer without entitlement — no plaintext leaks', async () => {
    const plaintext = 'Deliver route must also deny properly.';
    await seedEncryptedMaterial({ plaintext });
    entitlementState.result = { hasAccess: false, source: 'not-found' };

    const res = await deliverGet(makeRequest(), { params: { id: MATERIAL_ID } });
    expect(res.status).toBe(403);
    const text = await res.text();
    expect(text).not.toContain(plaintext);
  });

  it('refuses tampered ciphertext', async () => {
    const plaintext = 'Deliver route must verify integrity too.';
    const { cid, container } = await seedEncryptedMaterial({ plaintext });
    const tampered = Buffer.from(container);
    tampered[tampered.length - 5] ^= 0xff;
    registerGatewayBlob(cid, tampered);

    const res = await deliverGet(makeRequest(), { params: { id: MATERIAL_ID } });
    expect(res.status).toBe(502);
    const text = await res.text();
    expect(text).not.toContain(plaintext);
  });
});
