import { describe, it, expect } from 'vitest';
import {
  CHUNK_SIZE,
  encryptMaterialBuffer,
  decryptMaterialContainer,
  decryptChunkRange,
  readContainerHeader,
  chunkIndexForByte,
  generateDek,
  sha256Hex,
  ContentIntegrityError,
} from '../contentEncryption.js';

const KEY_VERSION = '1';

function encrypt(plaintext, overrides = {}) {
  const dek = overrides.dek || generateDek();
  const { container, header } = encryptMaterialBuffer(Buffer.from(plaintext), {
    dek,
    keyVersion: KEY_VERSION,
    ...overrides,
  });
  return { container, header, dek };
}

describe('encryptMaterialBuffer / decryptMaterialContainer round trip', () => {
  it('decrypts back to the exact original plaintext for a small file', () => {
    const plaintext = Buffer.from('hello, entitled buyer — this is the real content');
    const { container, dek } = encrypt(plaintext);

    const { plaintext: decrypted, header } = decryptMaterialContainer(container, dek);

    expect(decrypted.equals(plaintext)).toBe(true);
    expect(header.contentHash).toBe(sha256Hex(plaintext));
    expect(header.keyVersion).toBe(KEY_VERSION);
  });

  it('handles an empty file', () => {
    const plaintext = Buffer.alloc(0);
    const { container, dek } = encrypt(plaintext);
    const { plaintext: decrypted, header } = decryptMaterialContainer(container, dek);
    expect(decrypted.length).toBe(0);
    expect(header.chunkCount).toBe(1);
  });

  it('handles a multi-chunk file spanning several chunk boundaries', () => {
    const plaintext = Buffer.alloc(Math.floor(CHUNK_SIZE * 2.5), 0);
    // Fill with a repeating, position-dependent pattern so any chunk
    // misalignment during decrypt would be caught by content mismatch.
    for (let i = 0; i < plaintext.length; i++) plaintext[i] = i % 256;

    const { container, dek } = encrypt(plaintext);
    const { header } = readContainerHeader(container);
    expect(header.chunkCount).toBe(3);

    const { plaintext: decrypted } = decryptMaterialContainer(container, dek);
    expect(decrypted.equals(plaintext)).toBe(true);
  });

  it('produces a different ciphertext container for the same plaintext on repeated calls (random IVs/DEK)', () => {
    const plaintext = Buffer.from('same content, different ciphertext every time');
    const a = encrypt(plaintext);
    const b = encrypt(plaintext);
    expect(a.container.equals(b.container)).toBe(false);
    // But the committed content hash is identical, since it's a hash of plaintext.
    expect(a.header.contentHash).toBe(b.header.contentHash);
  });
});

describe('tamper detection', () => {
  it('rejects a flipped byte inside a chunk ciphertext', () => {
    const plaintext = Buffer.from('do not tamper with this file');
    const { container, dek } = encrypt(plaintext);

    const tampered = Buffer.from(container);
    // Flip a byte well inside the first chunk's ciphertext (after magic +
    // version + header length + header + IV).
    const { bodyOffset } = readContainerHeader(tampered);
    tampered[bodyOffset + 12 + 2] ^= 0xff;

    expect(() => decryptMaterialContainer(tampered, dek)).toThrow(ContentIntegrityError);
  });

  it('rejects a flipped byte in the auth tag', () => {
    const plaintext = Buffer.from('tag tampering must be caught too');
    const { container, dek } = encrypt(plaintext);
    const tampered = Buffer.from(container);
    tampered[tampered.length - 1] ^= 0xff;

    expect(() => decryptMaterialContainer(tampered, dek)).toThrow(ContentIntegrityError);
  });

  it('rejects decryption with the wrong DEK', () => {
    const plaintext = Buffer.from('wrong key should never decrypt this');
    const { container } = encrypt(plaintext);
    const wrongDek = generateDek();

    expect(() => decryptMaterialContainer(container, wrongDek)).toThrow(ContentIntegrityError);
  });

  it('rejects a truncated container', () => {
    const plaintext = Buffer.from('this file got cut off mid-transfer');
    const { container, dek } = encrypt(plaintext);
    const truncated = container.subarray(0, container.length - 5);

    expect(() => decryptMaterialContainer(truncated, dek)).toThrow(ContentIntegrityError);
  });

  it('rejects an invalid magic header', () => {
    const notAContainer = Buffer.from('just some random bytes, not our format');
    expect(() => readContainerHeader(notAContainer)).toThrow(ContentIntegrityError);
  });

  it('rejects a corrupted header length that overruns the buffer', () => {
    const plaintext = Buffer.from('short file');
    const { container, dek } = encrypt(plaintext);
    const corrupted = Buffer.from(container);
    corrupted.writeUInt32BE(0xffffffff, 5); // headerLen field
    expect(() => decryptMaterialContainer(corrupted, dek)).toThrow(ContentIntegrityError);
  });

  it('detects a content-hash mismatch even if every chunk individually authenticates', () => {
    // Construct a container whose header claims a content hash that does
    // not match the (correctly, independently authenticated) plaintext —
    // simulates a header rewritten to a stale/mismatched commitment.
    const plaintext = Buffer.from('legit ciphertext, lying header');
    const { container, dek } = encrypt(plaintext);
    const { header, bodyOffset } = readContainerHeader(container);

    const tamperedHeader = { ...header, contentHash: 'a'.repeat(64) };
    const tamperedHeaderBuf = Buffer.from(JSON.stringify(tamperedHeader), 'utf8');
    const lenBuf = Buffer.alloc(4);
    lenBuf.writeUInt32BE(tamperedHeaderBuf.length, 0);

    // Header length must stay identical for the offsets below to line up;
    // pad the JSON with whitespace if needed so byte length matches.
    const originalHeaderBuf = container.subarray(9, bodyOffset);
    expect(tamperedHeaderBuf.length).toBeLessThanOrEqual(originalHeaderBuf.length + 40);

    const rebuilt = Buffer.concat([
      container.subarray(0, 5),
      lenBuf,
      tamperedHeaderBuf,
      container.subarray(bodyOffset),
    ]);

    expect(() => decryptMaterialContainer(rebuilt, dek)).toThrow(ContentIntegrityError);
  });
});

describe('range/partial decryption', () => {
  it('decryptChunkRange returns only the requested chunks, each independently authenticated', () => {
    const plaintext = Buffer.alloc(Math.floor(CHUNK_SIZE * 2.2));
    for (let i = 0; i < plaintext.length; i++) plaintext[i] = i % 256;
    const { container, dek } = encrypt(plaintext);
    const { header, bodyOffset } = readContainerHeader(container);

    const middleChunk = decryptChunkRange(container, bodyOffset, header, dek, 1, 1);
    const expectedMiddle = plaintext.subarray(CHUNK_SIZE, CHUNK_SIZE * 2);
    expect(middleChunk.equals(expectedMiddle)).toBe(true);
  });

  it('a tampered chunk outside the requested range does not affect a valid range read', () => {
    const plaintext = Buffer.alloc(Math.floor(CHUNK_SIZE * 2.2));
    for (let i = 0; i < plaintext.length; i++) plaintext[i] = i % 256;
    const { container, dek } = encrypt(plaintext);
    const { header, bodyOffset } = readContainerHeader(container);

    const tampered = Buffer.from(container);
    // Corrupt a byte inside chunk 2 (last chunk).
    const perChunkLen = 12 + CHUNK_SIZE + 16;
    const chunk2Start = bodyOffset + perChunkLen * 2;
    tampered[chunk2Start + 20] ^= 0xff;

    // Reading only chunk 0 must still succeed and be correct.
    const chunk0 = decryptChunkRange(tampered, bodyOffset, header, dek, 0, 0);
    expect(chunk0.equals(plaintext.subarray(0, CHUNK_SIZE))).toBe(true);

    // Reading chunk 2 must fail.
    expect(() => decryptChunkRange(tampered, bodyOffset, header, dek, 2, 2)).toThrow(ContentIntegrityError);
  });

  it('chunkIndexForByte maps byte offsets to the correct chunk', () => {
    expect(chunkIndexForByte(0)).toBe(0);
    expect(chunkIndexForByte(CHUNK_SIZE - 1)).toBe(0);
    expect(chunkIndexForByte(CHUNK_SIZE)).toBe(1);
    expect(chunkIndexForByte(CHUNK_SIZE * 2 + 100)).toBe(2);
  });
});
