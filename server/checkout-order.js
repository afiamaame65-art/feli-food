"use strict";

const crypto = require("crypto");

class CheckoutOrderError extends Error {
  constructor(status, message) {
    super(message);
    this.name = "CheckoutOrderError";
    this.status = status;
  }
}

async function createOrderFromCheckout({
  db,
  FieldValue,
  checkoutId,
  customerId,
  paymentReference,
  commissionRate
}) {
  if (
    !db ||
    !FieldValue ||
    !checkoutId ||
    !customerId ||
    !paymentReference ||
    !Number.isFinite(commissionRate) ||
    commissionRate < 0 ||
    commissionRate > 1
  ) {
    throw new CheckoutOrderError(400, "Invalid order information.");
  }

  const checkoutRef = db
    .collection("pendingCheckouts")
    .doc(checkoutId);

  const referenceId = crypto
    .createHash("sha256")
    .update(paymentReference)
    .digest("hex");

  const paymentRef = db
    .collection("paymentReferences")
    .doc(referenceId);

  const globalRef = db
    .collection("orderCounters")
    .doc("global");

  const orderRef = db.collection("orders").doc();

  return db.runTransaction(async transaction => {
    const checkoutSnap = await transaction.get(checkoutRef);

    if (!checkoutSnap.exists) {
      throw new CheckoutOrderError(404, "Checkout not found.");
    }

    const checkout = checkoutSnap.data();

    if (checkout.customerId !== customerId) {
      throw new CheckoutOrderError(403, "Checkout access denied.");
    }

    if (checkout.paymentReference !== paymentReference) {
      throw new CheckoutOrderError(400, "Payment reference does not match checkout.");
    }

    if (checkout.status === "completed") {
      if (!checkout.orderId) {
        throw new CheckoutOrderError(409, "Completed checkout has no order ID.");
      }

      const existingOrderRef = db
        .collection("orders")
        .doc(checkout.orderId);

      const existingOrderSnap = await transaction.get(existingOrderRef);

      if (!existingOrderSnap.exists) {
        throw new CheckoutOrderError(503, "Existing order could not be found.");
      }

      return {
        alreadyCompleted: true,
        orderId: checkout.orderId,
        ...existingOrderSnap.data()
      };
    }

    if (checkout.status !== "pending") {
      throw new CheckoutOrderError(409, "Checkout is not available.");
    }

    const expiryTime = checkout.expiresAt?.toMillis
      ? checkout.expiresAt.toMillis()
      : new Date(checkout.expiresAt).getTime();

    if (!Number.isFinite(expiryTime) || expiryTime <= Date.now()) {
      throw new CheckoutOrderError(410, "Checkout has expired.");
    }

    const total = Number(checkout.total);

    if (
      !Number.isFinite(total) ||
      total <= 0 ||
      !Number.isSafeInteger(checkout.expectedAmount) ||
      checkout.expectedAmount <= 0 ||
      Math.round(total * 100) !== checkout.expectedAmount ||
      !Array.isArray(checkout.items) ||
      checkout.items.length === 0
    ) {
      throw new CheckoutOrderError(400, "Stored checkout information is invalid.");
    }

    const restaurantId = checkout.restaurantId;

    if (!restaurantId) {
      throw new CheckoutOrderError(400, "Restaurant information is missing.");
    }

    const restaurantRef = db
      .collection("restaurants")
      .doc(restaurantId);

    const restaurantCounterRef = db
      .collection("orderCounters")
      .doc(`restaurant_${restaurantId}`);

    // Read all remaining documents before making any transaction writes.
    const paymentSnap = await transaction.get(paymentRef);
    const globalSnap = await transaction.get(globalRef);
    const restaurantCounterSnap = await transaction.get(restaurantCounterRef);
    const restaurantSnap = await transaction.get(restaurantRef);

    if (paymentSnap.exists) {
      throw new CheckoutOrderError(
        409,
        "This payment has already been used."
      );
    }

    if (!globalSnap.exists || !restaurantCounterSnap.exists) {
      throw new CheckoutOrderError(
        503,
        "Order numbering is temporarily unavailable."
      );
    }

    if (!restaurantSnap.exists) {
      throw new CheckoutOrderError(404, "Restaurant not found.");
    }

    const globalMax = Number(globalSnap.data().lastOrderNumber);
    const restaurantMax = Number(
      restaurantCounterSnap.data().lastOrderNumber
    );

    if (
      !Number.isSafeInteger(globalMax) ||
      globalMax < 0 ||
      globalMax >= Number.MAX_SAFE_INTEGER ||
      !Number.isSafeInteger(restaurantMax) ||
      restaurantMax < 0 ||
      restaurantMax >= Number.MAX_SAFE_INTEGER
    ) {
      throw new CheckoutOrderError(
        503,
        "Order numbering is temporarily unavailable."
      );
    }

    const orderNumber = globalMax + 1;
    const restaurantOrderNumber = restaurantMax + 1;

    const commissionAmount = Number(
      (total * commissionRate).toFixed(2)
    );

    const restaurantAmount = Number(
      (total - commissionAmount).toFixed(2)
    );

    const restaurant = restaurantSnap.data();

    const order = {
      orderNumber,
      restaurantOrderNumber,

      customerName: checkout.customerName,
      phone: checkout.phone,
      address: checkout.address,
      deliveryLocation: checkout.deliveryLocation || null,

      paymentMethod: "Paystack",
      paymentStatus: "Paid",
      paymentReference,

      total,
      commissionRate,
      commissionAmount,
      restaurantAmount,

      items: checkout.items,

      restaurantId,
      restaurantIds: [restaurantId],

      restaurantOwnerUids: restaurant.ownerUid
        ? [restaurant.ownerUid]
        : [],

      customerId,

      status: "Pending",
      date: new Date().toLocaleString(),
      createdAt: FieldValue.serverTimestamp()
    };

    transaction.create(orderRef, order);

    transaction.set(globalRef, {
      lastOrderNumber: orderNumber
    }, { merge: true });

    transaction.set(restaurantCounterRef, {
      lastOrderNumber: restaurantOrderNumber
    }, { merge: true });

    transaction.create(paymentRef, {
      paymentReference,
      orderId: orderRef.id,
      checkoutId,
      customerId,
      createdAt: FieldValue.serverTimestamp()
    });

    transaction.update(checkoutRef, {
      status: "completed",
      orderId: orderRef.id,
      completedAt: FieldValue.serverTimestamp()
    });

    return {
      alreadyCompleted: false,
      orderId: orderRef.id,
      orderNumber,
      restaurantOrderNumber,
      total,
      commissionRate,
      commissionAmount,
      restaurantAmount
    };
  });
}

module.exports = {
  CheckoutOrderError,
  createOrderFromCheckout
};