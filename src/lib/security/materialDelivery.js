/**
 * Shared decrypt-and-stream boundary for protected material downloads —
 * Issue #471. Used by every route that releases material content
 * (materials/download/[id], materials/deliver/[id]) so there is exactly
 * one place that resolves a key envelope, unwraps a DEK, verifies
 * ciphertext integrity, and streams plaintext back to the client.
 *
 * Callers are responsible for authentication and entitlement verification
 * *before* calling this — it assumes access is already authorized and only
 * concerns itself with safely releasing the content itself.
 */
import { NextResponse } from 'next/server';
import { getIpfsUrl } from '@/lib/config/chain';
import { auditLog } from '@/lib/api/audit';
import {
  decryptChunkRange,
  readContainerHeader,
  chunkIndexForByte,
  sha256Hex,
} from './contentEncryption';
import { getKeyEnvelope, bindEnvelopeToMaterial, unwrapDek, logKeyRelease } from './keyEnvelope';

/**
 * Parses an HTTP Range header (`bytes=start-end`, `bytes=start-`, or
 * `bytes=-suffixLength`) against a known total size. Returns `null` for a
 * missing/unsatisfiable/unparseable range — callers should treat that as
 * "serve the whole thing", per RFC 7233's guidance to ignore a range
 * request the server doesn't understand or can't satisfy.
 */
export function parseRangeHeader(rangeHeader, totalSize) {
  if (!rangeHeader || totalSize <= 0) return null;
  const match = /^bytes=(\d*)-(\d*)$/.exec(rangeHeader.trim());
  if (!match) return null;
  const [, startStr, endStr] = match;
  if (startStr === '' && endStr === '') return null;

  let start;
  let end;
  if (startStr === '') {
    const suffixLength = parseInt(endStr, 10);
    if (!Number.isFinite(suffixLength) || suffixLength <= 0) return null;
    start = Math.max(0, totalSize - suffixLength);
    end = totalSize - 1;
  } else {
    start = parseInt(startStr, 10);
    end = endStr === '' ? totalSize - 1 : parseInt(endStr, 10);
  }

  if (!Number.isFinite(start) || !Number.isFinite(end) || start > end || start < 0 || start >= totalSize) {
    return null;
  }
  return { start, end: Math.min(end, totalSize - 1) };
}

export async function deliverMaterialContent({ db, request, material, materialId, buyerAddress, accessSource, route }) {
  const cid = material.ipfsCid ?? material.cid ?? material.fileHash ?? material.storageKey ?? material.fileUrl ?? '';
  if (!cid) {
    auditLog({ event: `${route}_no_file`, route, method: 'GET', status: 404, actor: buyerAddress, materialId });
    return NextResponse.json({ error: 'Material has no associated file' }, { status: 404 });
  }

  const envelope = await getKeyEnvelope(db, cid);

  // Legacy materials uploaded before encryption was introduced have no key
  // envelope. Rather than break already-published content, fall back to
  // the pre-#471 public-CID redirect for those only. Every new upload
  // always creates an envelope (see materials/upload/route.js), so this
  // branch is purely a migration path for pre-existing data.
  if (!envelope) {
    auditLog({ event: `${route}_legacy_plaintext`, route, method: 'GET', status: 200, actor: buyerAddress, materialId });
    return NextResponse.json(
      {
        success: true,
        downloadUrl: getIpfsUrl(cid),
        fileName: material.fileName ?? material.title ?? materialId,
        contentType: material.contentType ?? 'application/octet-stream',
        source: accessSource,
      },
      { headers: { 'Cache-Control': 'private, max-age=60', 'X-Access-Source': accessSource } }
    );
  }

  if (envelope.revoked) {
    auditLog({ event: `${route}_key_revoked`, route, method: 'GET', status: 403, actor: buyerAddress, materialId });
    return NextResponse.json({ error: 'This material is no longer available for decryption.' }, { status: 403 });
  }

  let boundEnvelope;
  try {
    boundEnvelope = await bindEnvelopeToMaterial(db, {
      cid,
      materialId,
      rightsHash: material.usageRights ? sha256Hex(Buffer.from(String(material.usageRights), 'utf8')) : null,
    });
  } catch (err) {
    auditLog({ event: `${route}_key_binding_failed`, route, method: 'GET', status: 409, actor: buyerAddress, materialId, reason: err.code });
    return NextResponse.json({ error: 'Content integrity check failed.' }, { status: 409 });
  }

  // Fetched in full: materials are capped at a small size at upload time
  // (see MAX_FILE_SIZE_BYTES in materials/upload/route.js), so buffering
  // the whole ciphertext is bounded and simple, and — importantly — means
  // a single request only ever sees one consistent snapshot of the pinned
  // bytes. That's what guarantees a range request can never mix bytes from
  // two different ciphertext versions of the same CID.
  let containerRes;
  try {
    containerRes = await fetch(getIpfsUrl(cid));
  } catch {
    auditLog({ event: `${route}_gateway_error`, route, method: 'GET', status: 502, actor: buyerAddress, materialId });
    return NextResponse.json({ error: 'Failed to fetch material from storage.' }, { status: 502 });
  }
  if (!containerRes.ok) {
    auditLog({ event: `${route}_gateway_error`, route, method: 'GET', status: 502, actor: buyerAddress, materialId });
    return NextResponse.json({ error: 'Failed to fetch material from storage.' }, { status: 502 });
  }
  const container = Buffer.from(await containerRes.arrayBuffer());

  let header;
  let bodyOffset;
  try {
    ({ header, bodyOffset } = readContainerHeader(container));
  } catch (err) {
    auditLog({ event: `${route}_tampered`, route, method: 'GET', status: 502, actor: buyerAddress, materialId, reason: err.message });
    return NextResponse.json({ error: 'Stored content failed an integrity check.' }, { status: 502 });
  }

  if (header.contentHash !== envelope.contentHash) {
    auditLog({ event: `${route}_version_mismatch`, route, method: 'GET', status: 409, actor: buyerAddress, materialId });
    return NextResponse.json({ error: 'Content version mismatch — refusing to decrypt.' }, { status: 409 });
  }

  let dek;
  try {
    dek = unwrapDek(boundEnvelope || envelope);
  } catch {
    auditLog({ event: `${route}_key_unwrap_failed`, route, method: 'GET', status: 500, actor: buyerAddress, materialId });
    return NextResponse.json({ error: 'Failed to release decryption key.' }, { status: 500 });
  }

  const range = parseRangeHeader(request.headers.get('range'), header.plaintextSize);
  const startChunk = range ? chunkIndexForByte(range.start, header.chunkSize) : 0;
  const endChunk = range ? chunkIndexForByte(range.end, header.chunkSize) : header.chunkCount - 1;

  let decryptedChunks;
  try {
    decryptedChunks = decryptChunkRange(container, bodyOffset, header, dek, startChunk, endChunk);
  } catch (err) {
    auditLog({ event: `${route}_tampered`, route, method: 'GET', status: 502, actor: buyerAddress, materialId, reason: err.message });
    return NextResponse.json({ error: 'Stored content failed an integrity check.' }, { status: 502 });
  }

  // The whole-file hash commitment is only checkable (and only checked)
  // when the entire file was decrypted; per-chunk GCM tags already
  // authenticate every byte released on a partial/range read.
  if (!range) {
    const actualHash = sha256Hex(decryptedChunks);
    if (actualHash !== header.contentHash) {
      auditLog({ event: `${route}_tampered`, route, method: 'GET', status: 502, actor: buyerAddress, materialId });
      return NextResponse.json({ error: 'Stored content failed an integrity check.' }, { status: 502 });
    }
  }

  logKeyRelease({ materialId, cid, buyerAddress, keyVersion: envelope.keyVersion, source: accessSource });
  auditLog({ event: `${route}_granted`, route, method: 'GET', status: range ? 206 : 200, actor: buyerAddress, materialId });

  const fileName = material.fileName ?? material.title ?? materialId;
  const contentType = material.contentType ?? 'application/octet-stream';
  const disposition = `attachment; filename="${encodeURIComponent(String(fileName))}"`;

  if (range) {
    const chunkStartByte = startChunk * header.chunkSize;
    const sliceStart = range.start - chunkStartByte;
    const sliceEnd = sliceStart + (range.end - range.start + 1);
    const body = decryptedChunks.subarray(sliceStart, sliceEnd);
    return new NextResponse(body, {
      status: 206,
      headers: {
        'Content-Type': contentType,
        'Content-Disposition': disposition,
        'Content-Range': `bytes ${range.start}-${range.end}/${header.plaintextSize}`,
        'Content-Length': String(body.length),
        'Accept-Ranges': 'bytes',
        'Cache-Control': 'private, no-store',
        'X-Access-Source': accessSource,
      },
    });
  }

  return new NextResponse(decryptedChunks, {
    status: 200,
    headers: {
      'Content-Type': contentType,
      'Content-Disposition': disposition,
      'Content-Length': String(decryptedChunks.length),
      'Accept-Ranges': 'bytes',
      'Cache-Control': 'private, no-store',
      'X-Access-Source': accessSource,
    },
  });
}
