"use strict";

class CheckoutStateError extends Error {
  constructor(status, message) {
    super(message);
    this.name = "CheckoutStateError";
    this.status = status;
  }
}

function getExpiryTime(expiresAt) {
  if (expiresAt instanceof Date) {
    return expiresAt.getTime();
  }

  if (expiresAt && typeof expiresAt.toMillis === "function") {
    return expiresAt.toMillis();
  }

  if (typeof expiresAt === "number") {
    return expiresAt;
  }

  return NaN;
}

function validateCheckoutForOrder({
  checkout,
  customerId,
  paymentReference,
  now = Date.now()
}) {
  if (!checkout || typeof checkout !== "object") {
    throw new CheckoutStateError(404, "Checkout not found.");
  }

  if (
    !customerId ||
    checkout.customerId !== customerId
  ) {
    throw new CheckoutStateError(403, "Checkout access denied.");
  }

  if (
    typeof paymentReference !== "string" ||
    !paymentReference.trim() ||
    checkout.paymentReference !== paymentReference.trim()
  ) {
    throw new CheckoutStateError(400, "Payment reference does not match checkout.");
  }

  // A completed checkout must never create another order.
  if (checkout.status === "completed") {
    if (!checkout.orderId) {
      throw new CheckoutStateError(409, "Completed checkout has no order record.");
    }

    return {
      status: "completed",
      orderId: checkout.orderId
    };
  }

  if (checkout.status !== "pending") {
    throw new CheckoutStateError(409, "Checkout is not available for order creation.");
  }

  const expiryTime = getExpiryTime(checkout.expiresAt);

  if (!Number.isFinite(expiryTime) || expiryTime <= now) {
    throw new CheckoutStateError(410, "Checkout has expired. Please start again.");
  }

  return {
    status: "pending"
  };
}

module.exports = {
  CheckoutStateError,
  validateCheckoutForOrder
};