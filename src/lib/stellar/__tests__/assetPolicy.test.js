import { describe, it, expect } from 'vitest';
import {
  toMinorUnits,
  fromMinorUnits,
  assertValidAssetPolicy,
  roundTripDisplayAmount,
  AssetPolicyError,
  ASSET_FIXTURES,
  MAX_ASSET_DECIMALS,
} from '../assetPolicy.js';

describe('toMinorUnits / fromMinorUnits round trip — XLM, USDC-like, creator-token fixtures', () => {
  it.each([
    ['XLM', ASSET_FIXTURES.XLM.decimals, '10', '100000000'],
    ['XLM', ASSET_FIXTURES.XLM.decimals, '0.0000001', '1'],
    ['XLM', ASSET_FIXTURES.XLM.decimals, '123.4567891', '1234567891'],
    ['USDC', ASSET_FIXTURES.USDC.decimals, '99.99', '999900000'],
    ['USDC', ASSET_FIXTURES.USDC.decimals, '1000000', '10000000000000'],
    ['CREATOR_TOKEN', ASSET_FIXTURES.CREATOR_TOKEN.decimals, '1', '1000000000000000000'],
    ['CREATOR_TOKEN', ASSET_FIXTURES.CREATOR_TOKEN.decimals, '0.000000000000000001', '1'],
  ])('%s (%i decimals): %s -> %s minor units, and back exactly', (_name, decimals, display, expectedMinor) => {
    const minor = toMinorUnits(display, decimals);
    expect(minor).toBe(expectedMinor);

    const backToDisplay = fromMinorUnits(minor, decimals);
    expect(toMinorUnits(backToDisplay, decimals)).toBe(expectedMinor);
  });

  it('round-trips exactly for every fixture at a representative large amount', () => {
    for (const fixture of Object.values(ASSET_FIXTURES)) {
      const display = '42.5';
      // Skip fractions the fixture cannot represent at 0 decimals — none
      // of the current fixtures are 0dp, but guard the test against a
      // future fixture that is.
      if (fixture.decimals === 0) continue;
      const minor = toMinorUnits(display, fixture.decimals);
      const restored = fromMinorUnits(minor, fixture.decimals);
      expect(toMinorUnits(restored, fixture.decimals)).toBe(minor);
    }
  });
});

describe('toMinorUnits — precision and validation', () => {
  it('never loses precision for amounts beyond Number.MAX_SAFE_INTEGER', () => {
    // 2^53 - 1 is the largest exactly-representable double; go well past it.
    const huge = '123456789012345678.123456789012345678';
    const minor = toMinorUnits(huge, 18);
    expect(minor).toBe('123456789012345678123456789012345678');
    expect(fromMinorUnits(minor, 18)).toBe(huge);
  });

  it('rejects an amount with more fractional digits than the asset supports', () => {
    expect(() => toMinorUnits('1.12345678', 7)).toThrow(AssetPolicyError);
  });

  it('rejects non-numeric input', () => {
    expect(() => toMinorUnits('not-a-number', 7)).toThrow(AssetPolicyError);
    expect(() => toMinorUnits('1.2.3', 7)).toThrow(AssetPolicyError);
    expect(() => toMinorUnits('-5', 7)).toThrow(AssetPolicyError);
    expect(() => toMinorUnits('1e10', 7)).toThrow(AssetPolicyError);
  });

  it('rejects decimals outside the valid range', () => {
    expect(() => toMinorUnits('1', -1)).toThrow(AssetPolicyError);
    expect(() => toMinorUnits('1', MAX_ASSET_DECIMALS + 1)).toThrow(AssetPolicyError);
    expect(() => toMinorUnits('1', 1.5)).toThrow(AssetPolicyError);
  });

  it('handles a whole number with no decimal point', () => {
    expect(toMinorUnits('5', 7)).toBe('50000000');
  });

  it('handles zero', () => {
    expect(toMinorUnits('0', 7)).toBe('0');
    expect(toMinorUnits('0.0000000', 7)).toBe('0');
  });
});

describe('fromMinorUnits — rounding-free formatting', () => {
  it('always shows exactly `decimals` fractional digits, including trailing zeros', () => {
    expect(fromMinorUnits('100000000', 7)).toBe('10.0000000');
    expect(fromMinorUnits(0, 7)).toBe('0.0000000');
  });

  it('handles decimals = 0 (no fractional part)', () => {
    expect(fromMinorUnits('42', 0)).toBe('42');
    expect(toMinorUnits('42', 0)).toBe('42');
  });

  it('rejects a malformed minor-unit value', () => {
    expect(() => fromMinorUnits('12.5', 7)).toThrow(AssetPolicyError);
    expect(() => fromMinorUnits('not-a-number', 7)).toThrow(AssetPolicyError);
  });

  it('preserves negative amounts exactly (e.g. a refund delta), without misplacing the sign', () => {
    expect(fromMinorUnits('-100000000', 7)).toBe('-10.0000000');
    expect(toMinorUnits('10.0000000', 7)).toBe('100000000');
  });
});

describe('assertValidAssetPolicy — defensive validation mirroring the contracts (#468)', () => {
  const validPolicy = { kind: 'token', enabled: true, decimals: 7, version: 1 };

  it('accepts a well-formed policy', () => {
    expect(assertValidAssetPolicy(validPolicy)).toBe(validPolicy);
  });

  it('rejects an unknown asset kind (counterfeit/malformed response)', () => {
    expect(() => assertValidAssetPolicy({ ...validPolicy, kind: 'not-a-real-kind' })).toThrow(AssetPolicyError);
  });

  it('rejects decimals outside the sane range', () => {
    expect(() => assertValidAssetPolicy({ ...validPolicy, decimals: MAX_ASSET_DECIMALS + 1 })).toThrow(
      AssetPolicyError
    );
    expect(() => assertValidAssetPolicy({ ...validPolicy, decimals: -1 })).toThrow(AssetPolicyError);
  });

  it('rejects a non-boolean enabled flag', () => {
    expect(() => assertValidAssetPolicy({ ...validPolicy, enabled: 'true' })).toThrow(AssetPolicyError);
  });

  it('rejects an invalid version', () => {
    expect(() => assertValidAssetPolicy({ ...validPolicy, version: 0 })).toThrow(AssetPolicyError);
    expect(() => assertValidAssetPolicy({ ...validPolicy, version: 1.5 })).toThrow(AssetPolicyError);
  });

  it('rejects a non-object policy', () => {
    expect(() => assertValidAssetPolicy(null)).toThrow(AssetPolicyError);
    expect(() => assertValidAssetPolicy('token')).toThrow(AssetPolicyError);
  });
});

describe('roundTripDisplayAmount', () => {
  it('is idempotent once normalized to the canonical zero-padded form', () => {
    const canonical = roundTripDisplayAmount('7', 7);
    expect(canonical).toBe('7.0000000');
    expect(roundTripDisplayAmount(canonical, 7)).toBe(canonical);
  });
});
