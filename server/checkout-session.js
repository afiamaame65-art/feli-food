"use strict";

const crypto = require("crypto");

const CHECKOUT_EXPIRY_MS = 15 * 60 * 1000;

function createCheckoutSession({
  customerId,
  restaurantId,
  pricing,
  customerName,
  phone,
  address,
  deliveryLocation
}) {
  if (
    !customerId ||
    !restaurantId ||
    !pricing ||
    !Array.isArray(pricing.verifiedItems) ||
    !Number.isSafeInteger(pricing.expectedAmount) ||
    pricing.expectedAmount <= 0
  ) {
    throw new Error("INVALID_CHECKOUT_SESSION");
  }

  const checkoutId = crypto.randomBytes(24).toString("hex");

  const now = Date.now();

  return {
    checkoutId,

    document: {
      customerId,
      restaurantId,

      customerName: String(customerName).trim(),
      phone: String(phone).trim(),
      address: String(address).trim(),

      deliveryLocation: deliveryLocation || null,

      items: pricing.verifiedItems,

      total: pricing.total,
      expectedAmount: pricing.expectedAmount,

      status: "initializing",

      createdAt: new Date(now),
      expiresAt: new Date(now + CHECKOUT_EXPIRY_MS)
    }
  };
}

module.exports = {
  createCheckoutSession,
  CHECKOUT_EXPIRY_MS
};