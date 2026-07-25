import { fetchFeeStats } from './horizonClient';
import logger from '@/lib/logger';
import { toMinorUnits, fromMinorUnits } from './assetPolicy';
import { NATIVE_ASSET_DECIMALS } from '@/lib/config/chain';

// Base fee stroops (100 stroops = 0.00001 XLM per operation is Stellar's minimum)
const BASE_FEE_STROOPS = 100;

// Congestion thresholds (p95 fee in stroops)
const SURGE_THRESHOLD_STROOPS = Number(process.env.STELLAR_SURGE_FEE_THRESHOLD || 500);

// Multipliers applied during congestion (configurable via env)
const SURGE_MULTIPLIER = Number(process.env.STELLAR_SURGE_FEE_MULTIPLIER || 3);
const HIGH_SURGE_MULTIPLIER = Number(process.env.STELLAR_HIGH_SURGE_FEE_MULTIPLIER || 5);

// Hard ceiling for the fee we are willing to pay (in stroops)
const MAX_FEE_STROOPS = Number(process.env.STELLAR_MAX_FEE_STROOPS || 10000);

// Wallet address mismatch: maximum warnings before session is cleared
const MAX_ADDRESS_WARNINGS = Number(process.env.CHECKOUT_MAX_ADDRESS_WARNINGS || 2);

/**
 * Detect whether the network is currently surging based on Horizon fee stats.
 *
 * @returns {Promise<{ surging: boolean, p95Fee: number, p99Fee: number }>}
 */
export async function detectSurgePricing() {
  try {
    const stats = await fetchFeeStats();
    const p95 = Number(stats.fee_charged?.p95 ?? stats.max_fee?.p95 ?? BASE_FEE_STROOPS);
    const p99 = Number(stats.fee_charged?.p99 ?? stats.max_fee?.p99 ?? BASE_FEE_STROOPS);

    const surging = p95 > SURGE_THRESHOLD_STROOPS;

    if (surging) {
      logger.warn({ p95, p99, threshold: SURGE_THRESHOLD_STROOPS }, 'Stellar network surge detected');
    }

    return { surging, p95Fee: p95, p99Fee: p99 };
  } catch (err) {
    logger.warn({ err: err.message }, 'Failed to fetch Horizon fee stats — assuming no surge');
    return { surging: false, p95Fee: BASE_FEE_STROOPS, p99Fee: BASE_FEE_STROOPS };
  }
}

/**
 * Calculate the recommended transaction fee in stroops.
 * Applies a surge multiplier when the network is congested, capped at MAX_FEE_STROOPS.
 *
 * @returns {Promise<{ feeStoops: number, surging: boolean, p95Fee: number }>}
 */
export async function calculateDynamicFee() {
  const { surging, p95Fee, p99Fee } = await detectSurgePricing();

  let recommendedFee = BASE_FEE_STROOPS;

  if (surging) {
    const multiplier = p99Fee > SURGE_THRESHOLD_STROOPS * 2 ? HIGH_SURGE_MULTIPLIER : SURGE_MULTIPLIER;
    recommendedFee = Math.min(Math.ceil(p95Fee * multiplier), MAX_FEE_STROOPS);

    logger.info(
      { p95Fee, p99Fee, multiplier, recommendedFee },
      'Surge fee applied to checkout transaction'
    );
  }

  return { feeStroops: recommendedFee, surging, p95Fee };
}

/**
 * Verify that the wallet address in the signed checkout payload matches the
 * address stored in the user's session token.  Prevents address-spoofing
 * attacks where a buyer substitutes another wallet's signed credentials.
 *
 * @param {object} params
 * @param {string} params.sessionAddress  - Stellar G-address from the JWT session
 * @param {string} params.payloadAddress  - Stellar G-address extracted from the signed payload
 * @param {object} [params.sessionState]  - Mutable session state for warning tracking
 * @returns {{ valid: boolean, reason?: string, clearSession?: boolean }}
 */
export function verifyWalletAddressMatch({ sessionAddress, payloadAddress, sessionState = {} }) {
  if (!sessionAddress || !payloadAddress) {
    return { valid: false, reason: 'missing_address' };
  }

  const normalised = (addr) => addr.trim().toUpperCase();
  const sessionNorm = normalised(sessionAddress);
  const payloadNorm = normalised(payloadAddress);

  if (sessionNorm !== payloadNorm) {
    const warnings = (sessionState.addressMismatchWarnings ?? 0) + 1;
    sessionState.addressMismatchWarnings = warnings;

    logger.warn(
      { sessionAddress: sessionNorm, payloadAddress: payloadNorm, warnings },
      'Wallet address mismatch detected at checkout'
    );

    const clearSession = warnings >= MAX_ADDRESS_WARNINGS;
    if (clearSession) {
      logger.error(
        { sessionAddress: sessionNorm, payloadAddress: payloadNorm },
        'Repeated address mismatch — clearing session'
      );
    }

    return {
      valid: false,
      reason: 'address_mismatch',
      warnings,
      clearSession,
    };
  }

  // Reset warning counter on success
  sessionState.addressMismatchWarnings = 0;
  return { valid: true };
}

/**
 * Converts a checkout amount (a plain JS number, as produced by upstream
 * price/fee calculations) into native-asset minor units without floating
 * point ever entering the comparison. `toFixed` normalizes any float noise
 * down to the asset's actual precision *before* the string ever reaches
 * `toMinorUnits`'s strict parser.
 */
function amountToMinorUnits(amount) {
  const normalized = Number.isFinite(amount) ? amount : 0;
  return BigInt(toMinorUnits(normalized.toFixed(NATIVE_ASSET_DECIMALS), NATIVE_ASSET_DECIMALS));
}

/**
 * Validate that a wallet has enough XLM to cover the total price and estimated gas fee.
 *
 * Balance comparisons are done in integer minor units (stroops) via BigInt —
 * never `parseFloat` — so the pass/fail decision can't be skewed by
 * floating-point rounding (#467).
 *
 * @param {object} params
 * @param {string} params.walletAddress - Stellar G-address of the buyer
 * @param {number} params.totalPrice - Total price of the checkout items (in XLM)
 * @param {number} params.estimatedGas - Estimated gas fee (in XLM)
 * @returns {Promise<{ hasEnough: boolean, balance: number, required: number, remainingBalance: number }>}
 */
export async function validateCheckoutBalance({ walletAddress, totalPrice, estimatedGas }) {
  try {
    const { loadAccount } = await import('./horizonClient');
    const account = await loadAccount(walletAddress);
    const nativeBalanceObj = account.balances.find(b => b.asset_type === 'native');

    // Horizon already returns the native balance as an exact decimal string
    // at 7dp — feed it straight into toMinorUnits rather than parseFloat.
    const balanceMinor = nativeBalanceObj
      ? BigInt(toMinorUnits(nativeBalanceObj.balance, NATIVE_ASSET_DECIMALS))
      : 0n;
    const requiredMinor = amountToMinorUnits(totalPrice) + amountToMinorUnits(estimatedGas);

    // In Stellar, the account minimum balance is 1 XLM. Let's subtract the required amount.
    const remainingMinor = balanceMinor - requiredMinor;
    const hasEnough = remainingMinor >= 0n;

    return {
      hasEnough,
      balance: Number(fromMinorUnits(balanceMinor, NATIVE_ASSET_DECIMALS)),
      required: Number(fromMinorUnits(requiredMinor, NATIVE_ASSET_DECIMALS)),
      remainingBalance: Number(fromMinorUnits(remainingMinor, NATIVE_ASSET_DECIMALS)),
    };
  } catch (err) {
    // If account not found (e.g., 404), or the amounts couldn't be parsed
    // into minor units — fail closed rather than allowing checkout through.
    return { hasEnough: false, balance: 0, required: totalPrice + estimatedGas, remainingBalance: -(totalPrice + estimatedGas) };
  }
}
