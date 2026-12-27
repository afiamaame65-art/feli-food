"use strict";

class CheckoutPricingError extends Error {
  constructor(status, message) {
    super(message);
    this.name = "CheckoutPricingError";
    this.status = status;
  }
}

async function calculateCheckoutPricing({
  restaurantId,
  restaurant,
  items,
  getMenuItem
}) {
  if (
    !restaurantId ||
    !restaurant ||
    !Array.isArray(items) ||
    items.length === 0 ||
    items.length > 50
  ) {
    throw new CheckoutPricingError(
      400,
      "Invalid order information."
    );
  }

  if (restaurant.approved !== true) {
    throw new CheckoutPricingError(
      403,
      "This restaurant has not been approved to accept orders."
    );
  }

  if ((restaurant.status || "Open") !== "Open") {
    throw new CheckoutPricingError(
      400,
      "This restaurant is not accepting orders."
    );
  }

  if (typeof getMenuItem !== "function") {
    throw new Error("Menu lookup function is required.");
  }

  const verifiedItems = [];
  let total = 0;

  for (const item of items) {
    const quantity = Number(item?.quantity);

    if (
      !item?.menuItemId ||
      item.restaurantId !== restaurantId ||
      !Number.isSafeInteger(quantity) ||
      quantity < 1 ||
      quantity > 50
    ) {
      throw new CheckoutPricingError(
        400,
        "Invalid menu item or quantity."
      );
    }

    const menu = await getMenuItem(item.menuItemId);

    if (!menu) {
      throw new CheckoutPricingError(
        400,
        "A selected food item is no longer available."
      );
    }

    const basePrice = Number(menu.price);

    if (!Number.isFinite(basePrice) || basePrice < 0) {
      throw new CheckoutPricingError(
        400,
        "Invalid menu price."
      );
    }

    const trustedExtras = new Map();

    if (typeof menu.extras === "string" && menu.extras.trim()) {
      menu.extras.split(",").forEach(extra => {
        const parts = extra.split("-");
        const extraName = parts[0]?.trim();
        const extraPrice = Number(parts[1]?.trim());

        if (
          extraName &&
          Number.isFinite(extraPrice) &&
          extraPrice >= 0
        ) {
          trustedExtras.set(extraName, extraPrice);
        }
      });
    }

    const selectedExtras = [];
    const requestedExtras = Array.isArray(item.selectedExtras)
      ? item.selectedExtras
      : [];

    for (const selected of requestedExtras) {
      const extraName = String(selected?.name || "").trim();

      if (!trustedExtras.has(extraName)) {
        throw new CheckoutPricingError(
          400,
          "An extra option is invalid. Please refresh your cart."
        );
      }

      selectedExtras.push({
        name: extraName,
        price: trustedExtras.get(extraName)
      });
    }

    const itemPrice =
      basePrice +
      selectedExtras.reduce(
        (sum, extra) => sum + extra.price,
        0
      );

    total += itemPrice * quantity;

    verifiedItems.push({
      restaurant: restaurant.name || item.restaurant || "",
      restaurantId,
      food: menu.name || item.food || "",
      menuItemId: item.menuItemId,
      price: Number(itemPrice.toFixed(2)),
      quantity,
      selectedExtras
    });
  }

  total = Number(total.toFixed(2));

  const expectedAmount = Math.round(total * 100);

  if (expectedAmount <= 0) {
    throw new CheckoutPricingError(
      400,
      "Invalid order total."
    );
  }

  return {
    verifiedItems,
    total,
    expectedAmount
  };
}

module.exports = {
  calculateCheckoutPricing,
  CheckoutPricingError
};