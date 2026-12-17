"""CI test suite for demo_repo/app.py (deliberately fails until patched)."""

from demo_repo.app import CartItem, apply_promo_discount, checkout_total


def test_save20_applies_twenty_percent_discount():
    # 20% off $50.00 should be $40.00 (buggy code returns $30.00)
    assert apply_promo_discount(50.00, "SAVE20") == 40.00


def test_save20_small_cart_never_negative():
    # 20% off $10.00 should be $8.00 (buggy code returns -$10.00)
    assert apply_promo_discount(10.00, "SAVE20") == 8.00


def test_checkout_total_with_promo_and_tax():
    items = [CartItem(sku="WIDGET-1", unit_price=25.00, quantity=2)]
    result = checkout_total(items, promo_code="SAVE20", tax_rate=0.10)
    assert result["subtotal"] == 50.00
    assert result["discounted_subtotal"] == 40.00
    assert result["tax"] == 4.00
    assert result["grand_total"] == 44.00
