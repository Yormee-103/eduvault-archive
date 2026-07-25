/**
 * Envelope key management for encrypted material content — Issue #471.
 *
 * Every material's data-encryption key (DEK) is generated once at upload
 * time, wrapped (AES-256-GCM) under a server-side key-encryption key (KEK)
 * pulled from the environment, and stored in the `material_key_envelopes`
 * collection — never on IPFS, never alongside the ciphertext it protects.
 *
 * KEKs are versioned so they can be rotated without touching pinned
 * content: `rotateKeyEnvelope` re-wraps the small DEK under a new KEK
 * version in place. Envelopes can also be revoked independently of any
 * purchase/entitlement state (e.g. a takedown or a suspected key
 * compromise) — a revoked envelope refuses to unwrap regardless of who's
 * asking or what they're entitled to.
 *
 * Configuration (env):
 *   MATERIAL_KEK_KEYS            JSON map of {"<version>": "<base64 32-byte key>"}
 *   MATERIAL_KEK_CURRENT_VERSION Which version new envelopes are wrapped under (default "1")
 */
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import logger from '@/lib/logger';

export const ENVELOPE_COLLECTION = 'material_key_envelopes';
const WRAP_IV_LENGTH = 12;

export class KeyEnvelopeError extends Error {
  constructor(message, code) {
    super(message);
    this.name = 'KeyEnvelopeError';
    this.code = code;
  }
}

function loadKekMap() {
  const raw = process.env.MATERIAL_KEK_KEYS;
  if (!raw) return {};
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return {};
  }
  const map = {};
  for (const [version, b64] of Object.entries(parsed || {})) {
    try {
      const buf = Buffer.from(b64, 'base64');
      if (buf.length === 32) map[version] = buf;
    } catch {
      // skip malformed entries rather than fail the whole map
    }
  }
  return map;
}

export function getCurrentKeyVersion() {
  return process.env.MATERIAL_KEK_CURRENT_VERSION || '1';
}

function getKek(keyVersion) {
  const kek = loadKekMap()[keyVersion];
  if (!kek) {
    throw new KeyEnvelopeError(`No key-encryption-key configured for version "${keyVersion}"`, 'kek-not-found');
  }
  return kek;
}

/** Wraps a DEK under the given (or current) KEK version. */
export function wrapDek(dek, keyVersion = getCurrentKeyVersion()) {
  const kek = getKek(keyVersion);
  const iv = randomBytes(WRAP_IV_LENGTH);
  const cipher = createCipheriv('aes-256-gcm', kek, iv);
  const wrapped = Buffer.concat([cipher.update(dek), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    keyVersion,
    wrappedKey: wrapped.toString('base64'),
    wrapIv: iv.toString('base64'),
    wrapAuthTag: tag.toString('base64'),
  };
}

/** Unwraps a DEK from an envelope record. Never logs or returns the KEK itself. */
export function unwrapDek(envelope) {
  const kek = getKek(envelope.keyVersion);
  const decipher = createDecipheriv('aes-256-gcm', kek, Buffer.from(envelope.wrapIv, 'base64'));
  decipher.setAuthTag(Buffer.from(envelope.wrapAuthTag, 'base64'));
  try {
    return Buffer.concat([decipher.update(Buffer.from(envelope.wrappedKey, 'base64')), decipher.final()]);
  } catch {
    throw new KeyEnvelopeError(
      'Failed to unwrap material key — the envelope may be corrupted or was wrapped under a since-removed KEK version',
      'unwrap-failed'
    );
  }
}

/**
 * Creates the key envelope for a freshly-encrypted upload. Keyed by `cid`
 * (the ciphertext's own content identifier) since the material record the
 * content will eventually belong to doesn't exist yet at upload time —
 * see {@link bindEnvelopeToMaterial}.
 */
export async function createMaterialKeyEnvelope(db, { cid, contentHash, dek, keyVersion = getCurrentKeyVersion() }) {
  if (!cid || !contentHash || !Buffer.isBuffer(dek)) {
    throw new KeyEnvelopeError('cid, contentHash, and dek are required to create a key envelope', 'invalid-args');
  }
  const wrapped = wrapDek(dek, keyVersion);
  const now = new Date();
  const envelope = {
    cid,
    contentHash,
    materialId: null,
    rightsHash: null,
    ...wrapped,
    revoked: false,
    revokedAt: null,
    revokedReason: null,
    createdAt: now,
    updatedAt: now,
  };
  await db.collection(ENVELOPE_COLLECTION).updateOne({ cid }, { $setOnInsert: envelope }, { upsert: true });
  return db.collection(ENVELOPE_COLLECTION).findOne({ cid });
}

export async function getKeyEnvelope(db, cid) {
  return db.collection(ENVELOPE_COLLECTION).findOne({ cid });
}

/**
 * Binds a key envelope to the material it belongs to the first time it's
 * seen (upload happens before the material record exists), and verifies
 * that binding on every call after that — the "wrong material id" / "wrong
 * rights" defense: an encrypted blob can never be silently re-pointed at a
 * different material or a different set of usage rights than the ones it
 * was originally bound to.
 */
export async function bindEnvelopeToMaterial(db, { cid, materialId, rightsHash }) {
  const col = db.collection(ENVELOPE_COLLECTION);
  const envelope = await col.findOne({ cid });
  if (!envelope) return null;

  if (envelope.materialId == null) {
    await col.updateOne({ cid }, { $set: { materialId: String(materialId), rightsHash, updatedAt: new Date() } });
    return { ...envelope, materialId: String(materialId), rightsHash };
  }

  if (String(envelope.materialId) !== String(materialId)) {
    throw new KeyEnvelopeError(
      'Key envelope is bound to a different material id — refusing to release the key',
      'material-id-mismatch'
    );
  }
  if (envelope.rightsHash && rightsHash && envelope.rightsHash !== rightsHash) {
    throw new KeyEnvelopeError(
      "Key envelope's committed rights hash does not match the material's current usage rights",
      'rights-hash-mismatch'
    );
  }
  return envelope;
}

/** Revokes an envelope independent of any purchase/entitlement state. */
export async function revokeKeyEnvelope(db, cid, reason = 'manual-revocation') {
  await db.collection(ENVELOPE_COLLECTION).updateOne(
    { cid },
    { $set: { revoked: true, revokedAt: new Date(), revokedReason: reason } }
  );
}

/**
 * Re-wraps a DEK under a new KEK version. The pinned ciphertext on IPFS is
 * never touched — rotation only ever rewrites the small wrapped-key
 * metadata, which is the entire point of envelope encryption.
 */
export async function rotateKeyEnvelope(db, cid, newKeyVersion) {
  const envelope = await getKeyEnvelope(db, cid);
  if (!envelope) throw new KeyEnvelopeError('No key envelope found for this content', 'envelope-not-found');
  if (envelope.revoked) throw new KeyEnvelopeError('Cannot rotate a revoked key envelope', 'envelope-revoked');

  const dek = unwrapDek(envelope);
  const rewrapped = wrapDek(dek, newKeyVersion);
  await db.collection(ENVELOPE_COLLECTION).updateOne(
    { cid },
    { $set: { ...rewrapped, previousKeyVersion: envelope.keyVersion, updatedAt: new Date() } }
  );
  return getKeyEnvelope(db, cid);
}

/**
 * Records that a decryption key was released for a download — deliberately
 * carries only non-secret identifiers (who, what, which key *version*) and
 * never the DEK, the wrapped key, or any other key material.
 */
export function logKeyRelease({ materialId, cid, buyerAddress, keyVersion, source }) {
  logger.info(
    { event: 'material_key_released', materialId, cid, buyerAddress, keyVersion, source },
    'material decryption key released'
  );
}
