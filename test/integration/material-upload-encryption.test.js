// @vitest-environment node
/**
 * Integration coverage for encrypt-before-pin on upload — Issue #471.
 *
 * Proves the upload route never hands Pinata plaintext bytes: it encrypts
 * the file first, pins only the ciphertext container, and creates a key
 * envelope committing to the plaintext's content hash and the key version
 * used — before returning a response.
 *
 * Forced to the "node" environment (rather than the project-wide jsdom
 * default) because jsdom's File/FormData/Blob globals don't interoperate
 * with Node's native (undici) Request — a multipart FormData body built
 * from a jsdom File hangs `request.formData()` indefinitely. Route
 * handlers run under Node in production anyway, so this is also the more
 * representative environment for this test.
 */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { readContainerHeader, sha256Hex } from '../../src/lib/security/contentEncryption.js';

const { fakeState } = vi.hoisted(() => {
  function makeStore() {
    const docs = new Map();
    return {
      docs,
      async insertOne(doc) {
        const key = doc._id || `auto-${docs.size}-${Math.random()}`;
        docs.set(key, doc);
        return { insertedId: key };
      },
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
      async createIndex() {
        return 'ok';
      },
    };
  }
  const collections = { quarantine: makeStore(), material_key_envelopes: makeStore() };
  const db = {
    collection: (name) => {
      if (!collections[name]) collections[name] = makeStore();
      return collections[name];
    },
  };
  return { fakeState: { collections, db, reset: () => Object.values(collections).forEach((c) => c.docs.clear()) } };
});

const { pinataState } = vi.hoisted(() => ({ pinataState: { uploadedFiles: [] } }));

vi.mock('@/lib/mongodb', () => ({ getDb: vi.fn(async () => fakeState.db) }));

vi.mock('@/lib/pinata', () => ({
  pinata: {
    upload: {
      public: {
        file: vi.fn(async (file) => {
          const bytes = Buffer.from(await file.arrayBuffer());
          pinataState.uploadedFiles.push({ name: file.name, type: file.type, bytes });
          return { cid: `cid-${pinataState.uploadedFiles.length}` };
        }),
      },
    },
    gateways: {
      public: {
        convert: vi.fn(async (cid) => `https://gateway.test/ipfs/${cid}`),
      },
    },
  },
}));

vi.mock('@/lib/backend/outbox', () => ({ enqueueSideEffect: vi.fn(async () => {}) }));

const { POST: uploadPost } = await import('../../src/app/api/materials/upload/route.js');
const { getKeyEnvelope, getCurrentKeyVersion } = await import('../../src/lib/security/keyEnvelope.js');

const KEK_V1 = Buffer.alloc(32, 9).toString('base64');

beforeEach(() => {
  fakeState.reset();
  pinataState.uploadedFiles.length = 0;
  process.env.MATERIAL_KEK_KEYS = JSON.stringify({ 1: KEK_V1 });
  process.env.MATERIAL_KEK_CURRENT_VERSION = '1';
});

function buildUploadForm({ text = 'This is the real, paid, plaintext course material.', title = 'Test Material' } = {}) {
  const form = new FormData();
  const file = new File([text], 'notes.txt', { type: 'text/plain' });
  form.append('file', file);
  form.append('title', title);
  form.append('description', 'A test upload');
  form.append('price', '10');
  form.append('visibility', 'private');
  return { form, text };
}

function makeUploadRequest(form) {
  return new Request('http://localhost/api/materials/upload', {
    method: 'POST',
    headers: { 'x-wallet-address': 'gcreator' },
    body: form,
  });
}

describe('materials/upload — encrypt before pin', () => {
  it('never uploads plaintext bytes to Pinata', async () => {
    const { form, text } = buildUploadForm();
    const res = await uploadPost(makeUploadRequest(form));
    expect(res.status).toBe(200);

    expect(pinataState.uploadedFiles).toHaveLength(1);
    const uploaded = pinataState.uploadedFiles[0];
    expect(uploaded.bytes.includes(Buffer.from(text))).toBe(false);
    expect(uploaded.bytes.toString('latin1')).not.toContain('paid, plaintext course material');
  });

  it('creates a key envelope committing to the plaintext content hash and current key version', async () => {
    const { form, text } = buildUploadForm();
    const res = await uploadPost(makeUploadRequest(form));
    const body = await res.json();

    const envelope = await getKeyEnvelope(fakeState.db, body.storageKey);
    expect(envelope).toBeTruthy();
    expect(envelope.contentHash).toBe(sha256Hex(Buffer.from(text)));
    expect(envelope.keyVersion).toBe(getCurrentKeyVersion());
    expect(envelope.revoked).toBe(false);
    expect(envelope.materialId).toBeNull(); // bound later, at first authorized download
  });

  it('the pinned container header commits to the same content hash and can be decrypted with the unwrapped DEK', async () => {
    const { form, text } = buildUploadForm();
    const res = await uploadPost(makeUploadRequest(form));
    const body = await res.json();

    const { unwrapDek } = await import('../../src/lib/security/keyEnvelope.js');
    const { decryptMaterialContainer } = await import('../../src/lib/security/contentEncryption.js');

    const envelope = await getKeyEnvelope(fakeState.db, body.storageKey);
    const uploaded = pinataState.uploadedFiles[0];
    const { header } = readContainerHeader(uploaded.bytes);
    expect(header.contentHash).toBe(envelope.contentHash);

    const dek = unwrapDek(envelope);
    const { plaintext } = decryptMaterialContainer(uploaded.bytes, dek);
    expect(plaintext.toString('utf8')).toBe(text);
  });

  it('fails closed (does not pin or persist anything) when no KEK is configured', async () => {
    delete process.env.MATERIAL_KEK_KEYS;
    const { form } = buildUploadForm();

    const res = await uploadPost(makeUploadRequest(form));
    expect(res.status).toBe(500);
    expect(pinataState.uploadedFiles).toHaveLength(0);
  });

  it('does not encrypt the thumbnail — it stays public preview material', async () => {
    const { form } = buildUploadForm();
    const thumb = new File([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3])], 'thumb.png', {
      type: 'image/png',
    });
    form.append('thumbnail', thumb);

    const res = await uploadPost(makeUploadRequest(form));
    expect(res.status).toBe(200);

    expect(pinataState.uploadedFiles).toHaveLength(2);
    const thumbUpload = pinataState.uploadedFiles[1];
    expect(thumbUpload.name).toBe('thumb.png');
    expect(thumbUpload.bytes.subarray(0, 8)).toEqual(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
  });
});
