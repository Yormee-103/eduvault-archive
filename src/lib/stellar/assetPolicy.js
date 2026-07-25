/**
 * Decimal-safe, policy-governed multi-asset support — Issue #467.
 *
 * The Soroban contracts already treat amounts as integer minor units
 * end-to-end (raw `i128`) and never scale them by an asset's `decimals` in
 * on-chain arithmetic — `decimals` is committed purely as display metadata
 * (see material-registry's `AllowedAssetInfo` and purchase-manager's
 * `AssetInfo`, which mirrors it field-for-field). This module is the JS-side
 * half of that contract: every conversion between a human-entered decimal
 * amount and integer minor units happens here, using BigInt/string
 * arithmetic — never `parseFloat`/`Number` math, which loses precision past
 * 2^53 and is exactly the kind of "floating-point conversion" the contracts
 * were built to avoid.
 */

export class AssetPolicyError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'AssetPolicyError';
    this.details = details;
  }
}

/** Mirrors the contracts' MAX_ASSET_DECIMALS — see lib.rs in both crates. */
export const MAX_ASSET_DECIMALS = 18;

/**
 * Fixtures for the three asset classes this platform is required to
 * round-trip exactly (contract -> API -> UI): the native asset, a
 * SAC-wrapped stablecoin, and a representative creator token. These are
 * illustrative defaults for environments/tests that haven't (yet) read
 * live policy from the registry — `kind`/`decimals` for a real deployed
 * asset always come from `get_asset_info` on-chain, never from this table,
 * once that data is available.
 */
export const ASSET_FIXTURES = Object.freeze({
  XLM: Object.freeze({ code: 'XLM', kind: 'native', decimals: 7 }),
  USDC: Object.freeze({ code: 'USDC', kind: 'token', decimals: 7 }),
  CREATOR_TOKEN: Object.freeze({ code: 'CREATOR', kind: 'creator_token', decimals: 18 }),
});

function assertValidDecimals(decimals) {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > MAX_ASSET_DECIMALS) {
    throw new AssetPolicyError(`decimals must be an integer in [0, ${MAX_ASSET_DECIMALS}], got: ${decimals}`, {
      decimals,
    });
  }
}

const DISPLAY_AMOUNT_PATTERN = /^\d+(\.\d+)?$/;

/**
 * Converts a human-readable decimal amount (string or number — numbers are
 * stringified first, so callers should prefer passing a string for amounts
 * that might exceed safe-integer precision) into integer minor units.
 *
 * @param {string|number} displayAmount - e.g. "12.345678"
 * @param {number} decimals - the asset's decimal precision
 * @returns {string} integer minor units, as a decimal string (safe for i128)
 */
export function toMinorUnits(displayAmount, decimals) {
  assertValidDecimals(decimals);

  const str = String(displayAmount).trim();
  if (!DISPLAY_AMOUNT_PATTERN.test(str)) {
    throw new AssetPolicyError(`Invalid display amount: "${displayAmount}"`, { displayAmount });
  }

  const [wholePart, fractionPart = ''] = str.split('.');
  if (fractionPart.length > decimals) {
    throw new AssetPolicyError(
      `Amount has more precision than the asset supports (${decimals} decimals): "${displayAmount}"`,
      { displayAmount, decimals }
    );
  }

  const paddedFraction = fractionPart.padEnd(decimals, '0');
  const combined = `${wholePart}${paddedFraction}`.replace(/^0+(?=\d)/, '');
  return BigInt(combined).toString();
}

/**
 * Converts integer minor units back into a human-readable decimal amount.
 *
 * @param {string|number|bigint} minorUnits
 * @param {number} decimals
 * @returns {string} display amount, e.g. "12.345678" (trailing zeros kept
 *   so the number of displayed decimal places always matches `decimals`)
 */
export function fromMinorUnits(minorUnits, decimals) {
  assertValidDecimals(decimals);

  let value;
  try {
    value = BigInt(minorUnits);
  } catch {
    throw new AssetPolicyError(`Invalid minor-unit amount: "${minorUnits}"`, { minorUnits });
  }

  const negative = value < 0n;
  const abs = negative ? -value : value;
  const digits = abs.toString().padStart(decimals + 1, '0');
  const wholePart = digits.slice(0, digits.length - decimals) || '0';
  const fractionPart = decimals > 0 ? digits.slice(digits.length - decimals) : '';

  const result = decimals > 0 ? `${wholePart}.${fractionPart}` : wholePart;
  return negative ? `-${result}` : result;
}

/**
 * Validates a raw asset-policy record — e.g. one just read from
 * `get_asset_info` over Soroban RPC, or deserialized from an API response —
 * before it's trusted for anything. Mirrors the contracts' own defensive
 * validation (#468): a misconfigured or malicious source must never be
 * able to push a bad policy through to the UI layer either.
 *
 * @param {object} policy
 * @param {string} policy.kind - 'native' | 'token' | 'creator_token'
 * @param {boolean} policy.enabled
 * @param {number} policy.decimals
 * @param {number} policy.version
 * @returns {object} the same policy object, once validated
 */
export function assertValidAssetPolicy(policy) {
  if (!policy || typeof policy !== 'object') {
    throw new AssetPolicyError('Asset policy must be an object', { policy });
  }
  const { kind, enabled, decimals, version } = policy;

  if (!['native', 'token', 'creator_token'].includes(kind)) {
    throw new AssetPolicyError(`Unknown asset kind: "${kind}"`, { policy });
  }
  if (typeof enabled !== 'boolean') {
    throw new AssetPolicyError('Asset policy "enabled" must be a boolean', { policy });
  }
  assertValidDecimals(decimals);
  if (!Number.isInteger(version) || version < 1) {
    throw new AssetPolicyError(`Asset policy "version" must be a positive integer, got: ${version}`, { policy });
  }

  return policy;
}

/**
 * Round-trips a display amount through minor units and back, purely to
 * assert exactness in tests/diagnostics — `fromMinorUnits(toMinorUnits(x))`
 * should always equal the canonical (zero-padded) form of `x`.
 */
export function roundTripDisplayAmount(displayAmount, decimals) {
  return fromMinorUnits(toMinorUnits(displayAmount, decimals), decimals);
}
