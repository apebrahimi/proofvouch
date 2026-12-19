/**
 * Applies a basis-points discount (`0..=10000`) to an order price in cents.
 *
 * @requires 0 <= price_cents <= 100_000_000
 * @requires 0 <= discount_bps <= 10_000
 * @ensures 0 <= result <= price_cents
 */
export function applyDiscountCents(price_cents: number, discount_bps: number): number {
  const cut = Math.trunc((price_cents * discount_bps) / 10000);
  return price_cents - cut;
}
