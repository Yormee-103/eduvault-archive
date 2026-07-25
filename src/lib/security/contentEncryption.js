/**
 * Chunked AES-256-GCM envelope for material content — Issue #471.
 *
 * An IPFS CID is globally retrievable, so a plaintext pinned file is public
 * the moment it's pinned regardless of any access check layered on top of
 * it. This module encrypts material bytes into a self-describing container
 * before they're ever pinned, so the CID that ends up public only resolves
 * to ciphertext. The actual plaintext is only reachable by whoever holds
 * the per-material data encryption key (DEK) — see keyEnvelope.js for how
 * that key is wrapped, released, rotated, and revoked.
 *
 * Container format (all integers big-endian):
 *   [4 bytes]  magic "MENC"
 *   [1 byte]   format version
 *   [4 bytes]  header length (uint32)
 *   [N bytes]  header (UTF-8 JSON — plaintext metadata, see below)
 *   then, for each chunk:
 *     [12 bytes] IV
 *     [<=chunkSize bytes] ciphertext
 *     [16 bytes] GCM authentication tag
 *
 * The file is split into fixed-size chunks, each independently encrypted
 * and authenticated under the same DEK with its own random IV. This is
 * what makes range/resume downloads possible without weakening integrity:
 * a partial read only ever needs to decrypt (and can only successfully
 * decrypt) the specific chunks it overlaps, and any tampering in any chunk
 * is caught by that chunk's own GCM tag before a single byte of it is
 * released. The header additionally commits to a SHA-256 hash of the full
 * plaintext, checked once decryption completes, as a second, independent
 * integrity commitment over the whole file.
 *
 * The header itself is not encrypted — it only carries non-secret sizing
 * and commitment metadata (chunk size, plaintext size, content hash, the
 * key envelope version used) needed to structure decryption before the DEK
 * is even available.
 */
import { createCipheriv, createDecipheriv, randomBytes, createHash } from 'node:crypto';

export const CHUNK_SIZE = 1024 * 1024; // 1 MiB
export const FORMAT_VERSION = 1;
export const DEK_LENGTH = 32;

const MAGIC = Buffer.from('MENC', 'utf8');
const IV_LENGTH = 12;
const TAG_LENGTH = 16;
const CHUNK_OVERHEAD = IV_LENGTH + TAG_LENGTH;

export class ContentIntegrityError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'ContentIntegrityError';
    this.details = details;
  }
}

export function sha256Hex(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

export function generateDek() {
  return randomBytes(DEK_LENGTH);
}

/**
 * Encrypts `plaintext` into the chunked container format described above.
 *
 * @param {Buffer} plaintext
 * @param {{dek: Buffer, keyVersion: string, contentHash?: string}} opts
 * @returns {{container: Buffer, header: object}}
 */
export function encryptMaterialBuffer(plaintext, { dek, keyVersion, contentHash } = {}) {
  const plain = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(plaintext);
  if (!Buffer.isBuffer(dek) || dek.length !== DEK_LENGTH) {
    throw new Error(`Data encryption key must be a ${DEK_LENGTH}-byte Buffer`);
  }
  if (!keyVersion) {
    throw new Error('keyVersion is required to encrypt material content');
  }

  const chunkCount = Math.max(1, Math.ceil(plain.length / CHUNK_SIZE));
  const header = {
    v: FORMAT_VERSION,
    alg: 'aes-256-gcm',
    chunkSize: CHUNK_SIZE,
    plaintextSize: plain.length,
    chunkCount,
    contentHash: contentHash ?? sha256Hex(plain),
    keyVersion,
    createdAt: new Date().toISOString(),
  };
  const headerBuf = Buffer.from(JSON.stringify(header), 'utf8');
  const headerLenBuf = Buffer.alloc(4);
  headerLenBuf.writeUInt32BE(headerBuf.length, 0);

  const parts = [MAGIC, Buffer.from([FORMAT_VERSION]), headerLenBuf, headerBuf];
  for (let i = 0; i < chunkCount; i++) {
    const start = i * CHUNK_SIZE;
    const end = Math.min(start + CHUNK_SIZE, plain.length);
    const iv = randomBytes(IV_LENGTH);
    const cipher = createCipheriv('aes-256-gcm', dek, iv);
    const ciphertext = Buffer.concat([cipher.update(plain.subarray(start, end)), cipher.final()]);
    const tag = cipher.getAuthTag();
    parts.push(iv, ciphertext, tag);
  }

  return { container: Buffer.concat(parts), header };
}

/**
 * Parses (but does not decrypt) a container's plaintext header. Useful for
 * reading committed metadata (content hash, key version) without needing
 * the DEK.
 */
export function readContainerHeader(container) {
  if (!Buffer.isBuffer(container) || container.length < 9) {
    throw new ContentIntegrityError('Encrypted container is too short to be valid');
  }
  if (!container.subarray(0, 4).equals(MAGIC)) {
    throw new ContentIntegrityError('Encrypted container has an invalid magic header — not a recognized material envelope');
  }
  const formatVersion = container.readUInt8(4);
  if (formatVersion !== FORMAT_VERSION) {
    throw new ContentIntegrityError(`Unsupported material container format version: ${formatVersion}`);
  }
  const headerLen = container.readUInt32BE(5);
  const headerStart = 9;
  const headerEnd = headerStart + headerLen;
  if (headerLen <= 0 || headerEnd > container.length) {
    throw new ContentIntegrityError('Encrypted container header is truncated or malformed');
  }

  let header;
  try {
    header = JSON.parse(container.subarray(headerStart, headerEnd).toString('utf8'));
  } catch {
    throw new ContentIntegrityError('Encrypted container header is not valid JSON');
  }
  if (!header || typeof header.chunkSize !== 'number' || typeof header.plaintextSize !== 'number' || typeof header.chunkCount !== 'number') {
    throw new ContentIntegrityError('Encrypted container header is missing required fields');
  }

  return { header, bodyOffset: headerEnd };
}

/**
 * Decrypts every chunk in `container` under `dek`, verifying each chunk's
 * GCM auth tag, then checks the decrypted plaintext against the header's
 * committed SHA-256 hash. Throws {@link ContentIntegrityError} — never
 * returns partial/unverified plaintext — on any tamper, truncation, or
 * hash mismatch.
 *
 * @param {Buffer} container
 * @param {Buffer} dek
 * @returns {{header: object, plaintext: Buffer}}
 */
export function decryptMaterialContainer(container, dek) {
  const { header, bodyOffset } = readContainerHeader(container);
  const plaintext = decryptChunkRange(container, bodyOffset, header, dek, 0, header.chunkCount - 1);

  const actualHash = sha256Hex(plaintext);
  if (actualHash !== header.contentHash) {
    throw new ContentIntegrityError('Decrypted content hash does not match the committed content hash', {
      expected: header.contentHash,
      actual: actualHash,
    });
  }

  return { header, plaintext };
}

/**
 * Decrypts only chunks [startChunk, endChunk] (inclusive) — the primitive
 * range/resume downloads are built on. Each returned chunk's auth tag is
 * verified independently, so a partial read can never leak unauthenticated
 * bytes even though the overall content-hash commitment (which covers the
 * whole file) isn't checked here.
 */
export function decryptChunkRange(container, bodyOffset, header, dek, startChunk, endChunk) {
  const plainChunks = [];
  let offset = bodyOffset;

  for (let i = 0; i < header.chunkCount; i++) {
    const remainingPlain = header.plaintextSize - i * header.chunkSize;
    const chunkPlainLen = Math.max(0, Math.min(header.chunkSize, remainingPlain));
    const chunkTotalLen = CHUNK_OVERHEAD + chunkPlainLen;

    if (i < startChunk || i > endChunk) {
      offset += chunkTotalLen;
      continue;
    }

    if (offset + chunkTotalLen > container.length) {
      throw new ContentIntegrityError('Encrypted container is truncated (missing chunk data)', { chunkIndex: i });
    }

    const iv = container.subarray(offset, offset + IV_LENGTH);
    const ciphertext = container.subarray(offset + IV_LENGTH, offset + IV_LENGTH + chunkPlainLen);
    const tag = container.subarray(offset + IV_LENGTH + chunkPlainLen, offset + chunkTotalLen);
    offset += chunkTotalLen;

    const decipher = createDecipheriv('aes-256-gcm', dek, iv);
    decipher.setAuthTag(tag);
    try {
      plainChunks.push(Buffer.concat([decipher.update(ciphertext), decipher.final()]));
    } catch {
      throw new ContentIntegrityError('Ciphertext integrity check failed — content may have been tampered with', { chunkIndex: i });
    }
  }

  return Buffer.concat(plainChunks);
}

/** Which chunk index a plaintext byte offset falls into. */
export function chunkIndexForByte(byteOffset, chunkSize = CHUNK_SIZE) {
  return Math.floor(byteOffset / chunkSize);
}
