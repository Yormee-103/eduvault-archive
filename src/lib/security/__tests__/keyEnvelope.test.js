import { describe, it, expect, beforeEach, vi } from 'vitest';

vi.mock('@/lib/logger', () => ({ default: { info: vi.fn(), warn: vi.fn(), error: vi.fn() } }));

const KEY_A = Buffer.alloc(32, 1).toString('base64');
const KEY_B = Buffer.alloc(32, 2).toString('base64');

function withKekEnv(map, currentVersion, fn) {
  const prevKeys = process.env.MATERIAL_KEK_KEYS;
  const prevVersion = process.env.MATERIAL_KEK_CURRENT_VERSION;
  process.env.MATERIAL_KEK_KEYS = JSON.stringify(map);
  process.env.MATERIAL_KEK_CURRENT_VERSION = currentVersion;
  try {
    return fn();
  } finally {
    if (prevKeys === undefined) delete process.env.MATERIAL_KEK_KEYS;
    else process.env.MATERIAL_KEK_KEYS = prevKeys;
    if (prevVersion === undefined) delete process.env.MATERIAL_KEK_CURRENT_VERSION;
    else process.env.MATERIAL_KEK_CURRENT_VERSION = prevVersion;
  }
}

// Minimal in-memory Mongo-like collection, matching the pattern used
// elsewhere in this repo's test suites.
function createCollection() {
  const docs = new Map();
  return {
    docs,
    async findOne(query) {
      for (const doc of docs.values()) {
        if (Object.entries(query).every(([k, v]) => doc?.[k] === v)) return doc;
      }
      return null;
    },
    async updateOne(query, update, opts = {}) {
      for (const doc of docs.values()) {
        if (Object.entries(query).every(([k, v]) => doc?.[k] === v)) {
          if (update.$set) Object.assign(doc, update.$set);
          return { matchedCount: 1, upsertedCount: 0 };
        }
      }
      if (opts.upsert) {
        const doc = { ...query };
        if (update.$set) Object.assign(doc, update.$set);
        if (update.$setOnInsert) Object.assign(doc, update.$setOnInsert);
        docs.set(query.cid, doc);
        return { matchedCount: 0, upsertedCount: 1 };
      }
      return { matchedCount: 0, upsertedCount: 0 };
    },
  };
}

function createDb() {
  const collections = { material_key_envelopes: createCollection() };
  return { collection: (name) => collections[name] };
}

const {
  wrapDek,
  unwrapDek,
  getCurrentKeyVersion,
  createMaterialKeyEnvelope,
  getKeyEnvelope,
  bindEnvelopeToMaterial,
  revokeKeyEnvelope,
  rotateKeyEnvelope,
  logKeyRelease,
  KeyEnvelopeError,
} = await import('../keyEnvelope.js');

describe('wrapDek / unwrapDek', () => {
  it('round-trips a DEK through wrap and unwrap', () => {
    withKekEnv({ 1: KEY_A }, '1', () => {
      const dek = Buffer.alloc(32, 7);
      const wrapped = wrapDek(dek, '1');
      const unwrapped = unwrapDek(wrapped);
      expect(unwrapped.equals(dek)).toBe(true);
    });
  });

  it('getCurrentKeyVersion falls back to "1" when unset', () => {
    const prev = process.env.MATERIAL_KEK_CURRENT_VERSION;
    delete process.env.MATERIAL_KEK_CURRENT_VERSION;
    try {
      expect(getCurrentKeyVersion()).toBe('1');
    } finally {
      if (prev !== undefined) process.env.MATERIAL_KEK_CURRENT_VERSION = prev;
    }
  });

  it('throws when no KEK is configured for the requested version', () => {
    withKekEnv({}, '1', () => {
      const dek = Buffer.alloc(32, 3);
      expect(() => wrapDek(dek, '1')).toThrow(KeyEnvelopeError);
    });
  });

  it('fails to unwrap under the wrong key version (tamper/misconfiguration)', () => {
    withKekEnv({ 1: KEY_A, 2: KEY_B }, '1', () => {
      const dek = Buffer.alloc(32, 9);
      const wrapped = wrapDek(dek, '1');
      const wrongVersion = { ...wrapped, keyVersion: '2' };
      expect(() => unwrapDek(wrongVersion)).toThrow(KeyEnvelopeError);
    });
  });
});

describe('key envelope lifecycle', () => {
  beforeEach(() => {
    process.env.MATERIAL_KEK_KEYS = JSON.stringify({ 1: KEY_A, 2: KEY_B });
    process.env.MATERIAL_KEK_CURRENT_VERSION = '1';
  });

  it('creates an envelope that can be unwrapped back to the original DEK', async () => {
    const db = createDb();
    const dek = Buffer.alloc(32, 5);
    await createMaterialKeyEnvelope(db, { cid: 'cid-1', contentHash: 'hash-1', dek });

    const envelope = await getKeyEnvelope(db, 'cid-1');
    expect(envelope.revoked).toBe(false);
    expect(envelope.materialId).toBeNull();
    expect(unwrapDek(envelope).equals(dek)).toBe(true);
  });

  it('binds materialId/rightsHash on first access and enforces it thereafter', async () => {
    const db = createDb();
    await createMaterialKeyEnvelope(db, { cid: 'cid-2', contentHash: 'hash-2', dek: Buffer.alloc(32, 1) });

    const first = await bindEnvelopeToMaterial(db, { cid: 'cid-2', materialId: 'mat-A', rightsHash: 'rights-A' });
    expect(first.materialId).toBe('mat-A');

    const second = await bindEnvelopeToMaterial(db, { cid: 'cid-2', materialId: 'mat-A', rightsHash: 'rights-A' });
    expect(second.materialId).toBe('mat-A');
  });

  it('refuses to release a key when a different materialId is presented (wrong material id)', async () => {
    const db = createDb();
    await createMaterialKeyEnvelope(db, { cid: 'cid-3', contentHash: 'hash-3', dek: Buffer.alloc(32, 1) });
    await bindEnvelopeToMaterial(db, { cid: 'cid-3', materialId: 'mat-A', rightsHash: 'rights-A' });

    await expect(
      bindEnvelopeToMaterial(db, { cid: 'cid-3', materialId: 'mat-B', rightsHash: 'rights-A' })
    ).rejects.toThrow(KeyEnvelopeError);
  });

  it('refuses to release a key when the rights hash no longer matches', async () => {
    const db = createDb();
    await createMaterialKeyEnvelope(db, { cid: 'cid-4', contentHash: 'hash-4', dek: Buffer.alloc(32, 1) });
    await bindEnvelopeToMaterial(db, { cid: 'cid-4', materialId: 'mat-A', rightsHash: 'rights-A' });

    await expect(
      bindEnvelopeToMaterial(db, { cid: 'cid-4', materialId: 'mat-A', rightsHash: 'rights-DIFFERENT' })
    ).rejects.toThrow(KeyEnvelopeError);
  });

  it('revoked envelopes are flagged and callers must check it themselves before unwrapping', async () => {
    const db = createDb();
    await createMaterialKeyEnvelope(db, { cid: 'cid-5', contentHash: 'hash-5', dek: Buffer.alloc(32, 1) });
    await revokeKeyEnvelope(db, 'cid-5', 'dmca-takedown');

    const envelope = await getKeyEnvelope(db, 'cid-5');
    expect(envelope.revoked).toBe(true);
    expect(envelope.revokedReason).toBe('dmca-takedown');
  });

  it('rotates the key envelope to a new KEK version without changing the underlying DEK', async () => {
    const db = createDb();
    const dek = Buffer.alloc(32, 42);
    await createMaterialKeyEnvelope(db, { cid: 'cid-6', contentHash: 'hash-6', dek, keyVersion: '1' });

    const rotated = await rotateKeyEnvelope(db, 'cid-6', '2');
    expect(rotated.keyVersion).toBe('2');
    expect(rotated.previousKeyVersion).toBe('1');
    // The DEK itself — and therefore the pinned ciphertext it protects — is unchanged.
    expect(unwrapDek(rotated).equals(dek)).toBe(true);
  });

  it('refuses to rotate a revoked envelope', async () => {
    const db = createDb();
    await createMaterialKeyEnvelope(db, { cid: 'cid-7', contentHash: 'hash-7', dek: Buffer.alloc(32, 1) });
    await revokeKeyEnvelope(db, 'cid-7', 'compromised');

    await expect(rotateKeyEnvelope(db, 'cid-7', '2')).rejects.toThrow(KeyEnvelopeError);
  });

  it('a key wrapped under a since-removed KEK version fails closed rather than granting access', async () => {
    const db = createDb();
    await createMaterialKeyEnvelope(db, { cid: 'cid-8', contentHash: 'hash-8', dek: Buffer.alloc(32, 1), keyVersion: '2' });
    const envelope = await getKeyEnvelope(db, 'cid-8');

    // Simulate operator removing version "2" from the KEK map.
    process.env.MATERIAL_KEK_KEYS = JSON.stringify({ 1: KEY_A });
    expect(() => unwrapDek(envelope)).toThrow(KeyEnvelopeError);
  });

  it('logKeyRelease never includes key material in its log payload', async () => {
    const loggerModule = await import('@/lib/logger');
    logKeyRelease({ materialId: 'mat-A', cid: 'cid-9', buyerAddress: 'gbuyer', keyVersion: '1', source: 'purchases-db' });

    expect(loggerModule.default.info).toHaveBeenCalledTimes(1);
    const [payload] = loggerModule.default.info.mock.calls[0];
    const serialized = JSON.stringify(payload);
    expect(payload.materialId).toBe('mat-A');
    expect(payload.keyVersion).toBe('1');
    expect(serialized).not.toContain('wrappedKey');
    expect(serialized.toLowerCase()).not.toContain('dek');
  });
});
