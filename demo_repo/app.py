"""Demo e-commerce checkout and promo pricing service.

Contains a deliberate bug in `apply_promo_discount`:
- Promo code `SAVE20` applies a 20% discount, but the current implementation
  mistakenly subtracts 20.0 flat dollars instead of multiplying by 0.20,
  and fails to clamp negative totals to 0.0.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional


PROMO_PERCENTAGES: Dict[str, float] = {
    "SAVE10": 0.10,
    "SAVE20": 0.20,
    "VIP30": 0.30,
}


@dataclass(frozen=True)
class CartItem:
    sku: str
    unit_price: float
    quantity: int = 1


def calculate_subtotal(items: List[CartItem]) -> float:
    """Compute raw subtotal for all cart items."""
    subtotal = 0.0
    for item in items:
        if item.unit_price < 0 or item.quantity < 0:
            raise ValueError("Item price and quantity must be non-negative")
        subtotal += item.unit_price * item.quantity
    return round(subtotal, 2)


def apply_promo_discount(subtotal: float, promo_code: Optional[str]) -> float:
    """Apply a percentage promo code to a cart subtotal.

    BUG: Currently subtracts `rate * 100` as a flat dollar amount instead of
    computing `subtotal * rate`, and does not clamp to 0.0.
    """
    if not promo_code:
        return round(subtotal, 2)

    code = promo_code.strip().upper()
    if code not in PROMO_PERCENTAGES:
        raise ValueError(f"Unknown promo code: {promo_code}")

    rate = PROMO_PERCENTAGES[code]
    # Deliberate bug for CI remediation demo:
    discounted = subtotal - (rate * 100.0)
    return round(discounted, 2)


def checkout_total(
    items: List[CartItem],
    promo_code: Optional[str] = None,
    tax_rate: float = 0.08,
) -> Dict[str, float]:
    """Return subtotal, discounted_subtotal, tax, and grand_total."""
    subtotal = calculate_subtotal(items)
    discounted = apply_promo_discount(subtotal, promo_code)
    tax = round(discounted * tax_rate, 2)
    grand_total = round(discounted + tax, 2)
    return {
        "subtotal": subtotal,
        "discounted_subtotal": discounted,
        "tax": tax,
        "grand_total": grand_total,
    }
