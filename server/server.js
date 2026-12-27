const express = require("express");
const dotenv = require("dotenv");
const cors = require("cors");
const axios = require("axios");
const { Resend } = require("resend");
const path = require("path");
const crypto = require("crypto");
const {
  calculateCheckoutPricing,
  CheckoutPricingError
} = require("./checkout-pricing");
const {
  createCheckoutSession
} = require("./checkout-session");
const {
  CheckoutStateError,
  validateCheckoutForOrder
} = require("./checkout-state");
const {
  CheckoutOrderError,
  createOrderFromCheckout
} = require("./checkout-order");
const net = require("net");
dotenv.config({ path: path.join(__dirname, ".env") });

const { initializeApp, cert } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const { getMessaging } = require("firebase-admin/messaging");
const { getFirestore, FieldValue } = require("firebase-admin/firestore");

const isFirebaseEmulatorMode =
  process.env.FIREBASE_EMULATOR_MODE === "true";

const firebaseProjectId =
  process.env.FIREBASE_PROJECT_ID ||
  (isFirebaseEmulatorMode ? "demo-feli-food" : "feli-food");

if (isFirebaseEmulatorMode) {
  if (
    process.env.FIRESTORE_EMULATOR_HOST !== "127.0.0.1:8080" ||
    process.env.FIREBASE_AUTH_EMULATOR_HOST !== "127.0.0.1:9099"
  ) {
    throw new Error(
      "EMULATOR SAFETY CHECK FAILED: Local Firebase emulators are not correctly configured."
    );
  }

  if (firebaseProjectId !== "demo-feli-food") {
    throw new Error("Invalid Firebase emulator project.");
  }

  initializeApp({
    projectId: "demo-feli-food"
  });

  console.log("⚠️ Feli Food running in LOCAL FIREBASE EMULATOR mode.");
} else {
  let serviceAccount;

  if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
    try {
      serviceAccount = JSON.parse(
        process.env.FIREBASE_SERVICE_ACCOUNT_JSON
      );
    } catch {
      throw new Error("FIREBASE_SERVICE_ACCOUNT_JSON is invalid JSON.");
    }
  } else {
    serviceAccount = require(
      "./feli-food-firebase-adminsdk-fbsvc-6af07a7986.json"
    );
  }

  if (serviceAccount.project_id !== firebaseProjectId) {
    throw new Error(
      `Firebase credential mismatch: expected ${firebaseProjectId}, received ${serviceAccount.project_id}.`
    );
  }

  if (!["feli-food", "feli-food-testing"].includes(firebaseProjectId)) {
    throw new Error("Unapproved Firebase project ID.");
  }

  initializeApp({
    credential: cert(serviceAccount),
    projectId: firebaseProjectId
  });

  console.log(`Feli Food connected to Firebase: ${firebaseProjectId}`);
}

const adminDb = getFirestore();
const adminAuth = getAuth();

const adminMessaging = isFirebaseEmulatorMode
  ? null
  : getMessaging();
// VERIFY FELI FOOD ADMIN
async function requireFeliAdmin(req, res, next) {
  const authHeader = req.headers.authorization || "";
  const idToken = authHeader.startsWith("Bearer ")
    ? authHeader.slice(7)
    : "";

  if (!idToken) {
    return res.status(401).json({
      success: false,
      message: "Admin login required."
    });
  }

  try {
    const decoded = await adminAuth.verifyIdToken(idToken);

    if (
      (decoded.email || "").toLowerCase() !== "loddyfx58@gmail.com" ||
      decoded.email_verified !== true
    ) {
      return res.status(403).json({
        success: false,
        message: "Admin access denied."
      });
    }

    req.feliAdmin = decoded;
    next();
  } catch (error) {
    return res.status(401).json({
      success: false,
      message: "Invalid login session."
    });
  }
}

// VERIFY CUSTOMER LOGIN
async function requireCustomer(req, res, next) {
  const authHeader = req.headers.authorization || "";
  const idToken = authHeader.startsWith("Bearer ")
    ? authHeader.slice(7)
    : "";

  if (!idToken) {
    return res.status(401).json({
      success: false,
      message: "Please log in before placing an order."
    });
  }

  try {
    const decoded = await adminAuth.verifyIdToken(idToken);
    req.customer = decoded;
    next();
  } catch (error) {
    return res.status(401).json({
      success: false,
      message: "Your login session has expired. Please sign in again."
    });
  }
}

// VERIFY APPROVED RIDER LOGIN
async function requireApprovedRider(req, res, next) {
  const authHeader = req.headers.authorization || "";

  const idToken = authHeader.startsWith("Bearer ")
    ? authHeader.slice(7)
    : "";

  if (!idToken) {
    return res.status(401).json({
      success: false,
      message: "Rider login required."
    });
  }

  let decoded;

  // Verify Firebase authentication.
  try {
    decoded = await adminAuth.verifyIdToken(idToken);
  } catch (error) {
    return res.status(401).json({
      success: false,
      message: "Your rider login session has expired. Please sign in again."
    });
  }

  // Verify that this account belongs to an approved rider.
  try {
    const riderSnap = await adminDb
      .collection("riders")
      .doc(decoded.uid)
      .get();

    if (!riderSnap.exists) {
      return res.status(403).json({
        success: false,
        message: "Rider account not found."
      });
    }

    const riderData = riderSnap.data();

    if (riderData.status !== "Approved") {
      return res.status(403).json({
        success: false,
        message: "Your rider account is not approved."
      });
    }

    req.rider = {
      ...decoded,
      profile: riderData
    };

    return next();

  } catch (error) {
    console.error("Rider authentication error:", error);

    return res.status(500).json({
      success: false,
      message: "Could not verify rider account."
    });
  }
}
const resend = new Resend(process.env.RESEND_API_KEY);
const app = express();
const OTP_EXPIRY_MS = 10 * 60 * 1000;
const OTP_WINDOW_MS = 15 * 60 * 1000;
const OTP_COOLDOWN_MS = 60 * 1000;
const OTP_MAX_REQUESTS = 3;
const OTP_MAX_ATTEMPTS = 5;
const OTP_IP_MAX_REQUESTS = 5;
const OTP_IP_WINDOW_MS = 15 * 60 * 1000;
const OTP_VERIFY_IP_MAX_REQUESTS = 10;
const OTP_VERIFY_IP_WINDOW_MS = 15 * 60 * 1000;
const OTP_HASH_SECRET = process.env.OTP_HASH_SECRET;

if (!OTP_HASH_SECRET || OTP_HASH_SECRET.length < 32) {
  throw new Error("OTP_HASH_SECRET is missing or too short.");
}

function otpHash(value) {
  return crypto
    .createHmac("sha256", OTP_HASH_SECRET)
    .update(value)
    .digest("hex");
}

function otpEmailKey(email) {
  return otpHash(email);
}
function getClientIP(req) {
  // Local emulator: use the actual socket address.
  if (isFirebaseEmulatorMode) {
    const localIP = req.socket.remoteAddress;
    return localIP && net.isIP(localIP) ? localIP : null;
  }

  // Render: read the forwarded client IP.
  const forwardedFor = req.get("X-Forwarded-For");
console.log("[IP HEADER TEST]", {
  cfConnectingIP: req.get("CF-Connecting-IP") || null,
  xForwardedFor: req.get("X-Forwarded-For") || null,
  cfRay: req.get("CF-Ray") || null
});
  if (!forwardedFor) {
    return null;
  }

  const clientIP = forwardedFor.split(",")[0].trim();

  if (net.isIP(clientIP) === 0) {
    return null;
  }

  return clientIP;
}
async function createPersistentOTP(email, role, otp) {
  const key = otpEmailKey(email);

  const rateRef = adminDb
    .collection("_otpRateLimits")
    .doc(key);

  const challengeRef = adminDb
    .collection("_otpChallenges")
    .doc(key);

  return adminDb.runTransaction(async (transaction) => {
    const snapshot = await transaction.get(rateRef);
    const now = Date.now();

    let windowStart = now;
    let lastSent = 0;
    let count = 0;

    if (snapshot.exists) {
      const data = snapshot.data();

      if (now - data.windowStart < OTP_WINDOW_MS) {
        windowStart = data.windowStart;
        lastSent = data.lastSent;
        count = data.count;
      }
    }

    const cooldownRemaining =
      OTP_COOLDOWN_MS - (now - lastSent);

    if (lastSent && cooldownRemaining > 0) {
      return {
        allowed: false,
        retryAfter: Math.ceil(cooldownRemaining / 1000)
      };
    }

    if (count >= OTP_MAX_REQUESTS) {
      return {
        allowed: false,
        retryAfter: Math.ceil(
          (OTP_WINDOW_MS - (now - windowStart)) / 1000
        )
      };
    }

    transaction.set(rateRef, {
      windowStart,
      lastSent: now,
      count: count + 1
    });

    transaction.set(challengeRef, {
      otpHash: otpHash(`${email}:${role}:${otp}`),
      role,
      expiresAt: now + OTP_EXPIRY_MS,
      attempts: 0,
      createdAt: now
    });

    return { allowed: true };
  });
}
async function checkPersistentIPLimit(ip) {
  const ipKey = otpHash(`ip:${ip}`);

  const rateRef = adminDb
    .collection("_otpIPRateLimits")
    .doc(ipKey);

  return adminDb.runTransaction(async (transaction) => {
    const snapshot = await transaction.get(rateRef);
    const now = Date.now();

    let windowStart = now;
    let count = 0;

    if (snapshot.exists) {
      const data = snapshot.data();

      if (now - data.windowStart < OTP_IP_WINDOW_MS) {
        windowStart = data.windowStart;
        count = data.count;
      }
    }

    if (count >= OTP_IP_MAX_REQUESTS) {
      return {
        allowed: false,
        retryAfter: Math.ceil(
          (OTP_IP_WINDOW_MS - (now - windowStart)) / 1000
        )
      };
    }

    transaction.set(rateRef, {
      windowStart,
      count: count + 1,
      updatedAt: now
    });

    return { allowed: true };
  });
}
async function checkPersistentOTPVerifyIPLimit(ip) {
  const ipKey = otpHash(`otp-verify-ip:${ip}`);

  const rateRef = adminDb
    .collection("_otpVerifyIPRateLimits")
    .doc(ipKey);

  return adminDb.runTransaction(async (transaction) => {
    const snapshot = await transaction.get(rateRef);
    const now = Date.now();

    let windowStart = now;
    let count = 0;

    if (snapshot.exists) {
      const data = snapshot.data();

      if (now - data.windowStart < OTP_VERIFY_IP_WINDOW_MS) {
        windowStart = data.windowStart;
        count = data.count;
      }
    }

    if (count >= OTP_VERIFY_IP_MAX_REQUESTS) {
      return {
        allowed: false,
        retryAfter: Math.ceil(
          (OTP_VERIFY_IP_WINDOW_MS - (now - windowStart)) / 1000
        )
      };
    }

    transaction.set(rateRef, {
      windowStart,
      count: count + 1,
      updatedAt: now
    });

    return { allowed: true };
  });
}
app.use(express.json());
app.use(cors());

app.get("/", (req, res) => {
  res.send("Feli Food Paystack Server is running ✅");
});


// ---------- ADMIN COMMISSION SETTINGS ----------

// Get the current commission rate (admin only)
app.get("/api/admin/commission", requireFeliAdmin, async (req, res) => {
  try {
    const commissionDoc = await adminDb
      .collection("appSettings")
      .doc("commission")
      .get();

    let rate = 0.05;

    if (commissionDoc.exists) {
      const savedRate = Number(commissionDoc.data().rate);

      if (Number.isFinite(savedRate) && savedRate >= 0 && savedRate <= 1) {
        rate = savedRate;
      }
    }

    return res.json({
      success: true,
      rate,
      percent: rate * 100
    });
  } catch (error) {
    console.error("Get commission setting error:", error);

    return res.status(500).json({
      success: false,
      message: "Could not load commission rate."
    });
  }
});

// Update commission rate (verified admin only)
app.put("/api/admin/commission", requireFeliAdmin, async (req, res) => {
  try {
    const percent = Number(req.body.percent);

    if (!Number.isFinite(percent) || percent < 0 || percent > 100) {
      return res.status(400).json({
        success: false,
        message: "Commission rate must be between 0% and 100%."
      });
    }

    const rate = percent / 100;

    await adminDb
      .collection("appSettings")
      .doc("commission")
      .set({
        rate,
        updatedAt: FieldValue.serverTimestamp(),
        updatedBy: req.feliAdmin.email
      });

    return res.json({
      success: true,
      rate,
      percent
    });
  } catch (error) {
    console.error("Update commission setting error:", error);

    return res.status(500).json({
      success: false,
      message: "Could not save commission rate."
    });
  }
});

// ---------- END ADMIN COMMISSION SETTINGS ----------

// SEND EMAIL OTP
app.post("/api/auth/send-email-otp", async (req, res) => {
  try {
    const { email, role } = req.body;

    if (typeof email !== "string" || !email.trim()) {
  return res.status(400).json({
    status: false,
    message: "A valid email address is required."
  });
}

const normalizedEmail = email.trim().toLowerCase();

const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

if (!emailPattern.test(normalizedEmail) || normalizedEmail.length > 254) {
  return res.status(400).json({
    status: false,
    message: "Please enter a valid email address."
  });
}

const allowedRoles = ["customer", "rider", "restaurant"];
const normalizedRole = role || "customer";

if (!allowedRoles.includes(normalizedRole)) {
  return res.status(400).json({
    status: false,
    message: "Invalid account role."
  });
}
const clientIP = getClientIP(req);

if (!clientIP) {
  return res.status(400).json({
    status: false,
    message: "Unable to verify your connection. Please try again."
  });
}

const ipLimit = await checkPersistentIPLimit(clientIP);

if (!ipLimit.allowed) {
  return res.status(429).json({
    status: false,
    message: `Too many OTP requests. Please try again in ${ipLimit.retryAfter} seconds.`,
    retryAfter: ipLimit.retryAfter
  });
}
const otp = crypto.randomInt(100000, 1000000).toString();

const result = await createPersistentOTP(
  normalizedEmail,
  normalizedRole,
  otp
);

if (!result.allowed) {
  return res.status(429).json({
    status: false,
    message: `Please wait ${result.retryAfter} seconds before requesting another OTP.`,
    retryAfter: result.retryAfter
  });
}
if (isFirebaseEmulatorMode) {
  console.log(`[LOCAL TEST] OTP for ${email}: ${otp}`);
  return res.json({
    status: true,
    message: "Local test OTP generated. No email was sent.",
    localTest: true
  });
}
    const emailResponse = await resend.emails.send({
      from: "Feli Food <otp@felifoodgh.com>",
      to: [email],
      subject: "Your Feli Food Verification Code",
      html: `
        <div style="font-family: Arial, sans-serif; max-width: 500px; margin: auto;">
          <h2 style="color: #ff5a00;">Feli Food</h2>
          <p>Please use the one-time-password (OTP) below:</p>
          <h1 style="letter-spacing: 8px; color: #222;">${otp}</h1>
          <p>The OTP will expire in <strong>10 minutes</strong>.</p>
          <p>If you did not request this code, you can ignore this email.</p>
        </div>
      `
    });

    if (emailResponse.error) {
      console.error("Resend error:", emailResponse.error);
      return res.status(500).json({ status: false, message: "Could not send OTP email" });
    }

    res.json({ status: true, message: "OTP sent successfully" });
  } catch (error) {
    console.error("OTP email error:", error);
    res.status(500).json({ status: false, message: "Could not send OTP email" });
  }
});

// VERIFY EMAIL OTP
app.post("/api/auth/verify-email-otp", async (req, res) => {
  try {
    const { email, role, otp } = req.body;

    if (!email || !otp) {
      return res.status(400).json({
        status: false,
        message: "Email and OTP are required."
      });
    }

    const normalizedEmail = String(email).trim().toLowerCase();
    const normalizedRole = role || "customer";
    const submittedOTP = String(otp).trim();

    if (!/^\d{6}$/.test(submittedOTP)) {
      return res.status(400).json({
        status: false,
        message: "Enter a valid 6-digit OTP."
      });
    }
const clientIP = getClientIP(req);

if (!clientIP) {
  return res.status(400).json({
    status: false,
    message: "Unable to verify your connection. Please try again."
  });
}

const ipLimit = await checkPersistentOTPVerifyIPLimit(clientIP);

if (!ipLimit.allowed) {
  return res.status(429).json({
    status: false,
    message: `Too many verification requests. Please try again in ${ipLimit.retryAfter} seconds.`,
    retryAfter: ipLimit.retryAfter
  });
}
    const key = otpEmailKey(normalizedEmail);

    const challengeRef = adminDb
      .collection("_otpChallenges")
      .doc(key);

    const result = await adminDb.runTransaction(async (transaction) => {
      const snapshot = await transaction.get(challengeRef);

      if (!snapshot.exists) {
        return {
          success: false,
          status: 400,
          message: "OTP not found. Please request a new code."
        };
      }

      const savedOTP = snapshot.data();

      if (savedOTP.role !== normalizedRole) {
        return {
          success: false,
          status: 400,
          message: "OTP role mismatch. Please request a new code."
        };
      }

      const now = Date.now();

      if (now > savedOTP.expiresAt) {
        transaction.delete(challengeRef);

        return {
          success: false,
          status: 400,
          message: "OTP has expired. Please request a new code."
        };
      }

      const submittedHash = otpHash(
        `${normalizedEmail}:${normalizedRole}:${submittedOTP}`
      );

      if (submittedHash !== savedOTP.otpHash) {
        const attempts = (savedOTP.attempts || 0) + 1;

        if (attempts >= OTP_MAX_ATTEMPTS) {
          transaction.delete(challengeRef);

          return {
            success: false,
            status: 429,
            message: "Too many incorrect attempts. Please request a new OTP."
          };
        }

        transaction.update(challengeRef, { attempts });

        return {
          success: false,
          status: 400,
          message: `Invalid OTP. ${OTP_MAX_ATTEMPTS - attempts} attempts remaining.`
        };
      }

      transaction.delete(challengeRef);

      return {
        success: true
      };
    });

    if (!result.success) {
      return res.status(result.status).json({
        status: false,
        message: result.message
      });
    }

    return res.json({
      status: true,
      message: "Email verified successfully."
    });

  } catch (error) {
    console.error("OTP verification error:", error);

    return res.status(500).json({
      status: false,
      message: "Could not verify OTP."
    });
  }
});
function blockExternalPaymentsInEmulator(req, res, next) {
  if (isFirebaseEmulatorMode) {
    return res.status(503).json({
      success: false,
      message: "Paystack is disabled during local emulator testing."
    });
  }

  next();
}
// SECURE CHECKOUT INITIALIZATION
app.post(
  "/api/orders/initialize-secure",
  requireCustomer,
  async (req, res) => {
    let checkoutRef = null;

    try {
      const {
        customerName,
        phone,
        address,
        deliveryLocation,
        restaurantId,
        items
      } = req.body || {};

      if (
        !customerName ||
        !phone ||
        !address ||
        !restaurantId ||
        !Array.isArray(items) ||
        items.length === 0 ||
        items.length > 50
      ) {
        return res.status(400).json({
          success: false,
          message: "Missing or invalid checkout information."
        });
      }

      // Keep real payment initialization disabled locally.
      if (isFirebaseEmulatorMode) {
        return res.status(503).json({
          success: false,
          message: "Paystack is disabled during local emulator testing."
        });
      }

      const restaurantRef = adminDb
        .collection("restaurants")
        .doc(restaurantId);

      const restaurantSnap = await restaurantRef.get();

      if (!restaurantSnap.exists) {
        return res.status(404).json({
          success: false,
          message: "Restaurant not found."
        });
      }

      const restaurant = restaurantSnap.data();

      // Calculate prices exclusively from trusted Firestore menu records.
      const pricing = await calculateCheckoutPricing({
        restaurantId,
        restaurant,
        items,
        getMenuItem: async (menuItemId) => {
          const menuSnap = await restaurantRef
            .collection("menu")
            .doc(menuItemId)
            .get();

          return menuSnap.exists ? menuSnap.data() : null;
        }
      });

      const session = createCheckoutSession({
        customerId: req.customer.uid,
        restaurantId,
        pricing,
        customerName,
        phone,
        address,
        deliveryLocation
      });

      checkoutRef = adminDb
  .collection("pendingCheckouts")
  .doc(session.checkoutId);
      const phoneDigits = String(phone).replace(/\D/g, "");

      if (phoneDigits.length < 9 || phoneDigits.length > 15) {
        return res.status(400).json({
          success: false,
          message: "Please provide a valid phone number."
        });
      }

      const customerEmail =
        `${phoneDigits}@feli-food.com`.toLowerCase();

      // Create the pending checkout before contacting Paystack.
      await checkoutRef.create({
        ...session.document,
        status: "initializing"
      });

      const paystackPayload = {
        email: customerEmail,
        amount: String(pricing.expectedAmount),
        currency: "GHS",
        metadata: {
          checkoutId: session.checkoutId,
          customerId: req.customer.uid,
          restaurantId
        }
      };




      const paymentResponse = await axios.post(
        "https://api.paystack.co/transaction/initialize",
        paystackPayload,
        {
          headers: {
            Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}`,
            "Content-Type": "application/json"
          },
          timeout: 15000
        }
      );

      const paymentData = paymentResponse.data?.data;

      if (
        paymentResponse.data?.status !== true ||
        !paymentData?.access_code ||
        !paymentData?.reference
      ) {
        throw new Error("PAYSTACK_INITIALIZATION_FAILED");
      }

     await checkoutRef.update({
  paymentReference: paymentData.reference,
  status: "pending",
  initializedAt: FieldValue.serverTimestamp()
});

      return res.json({
        success: true,
        checkoutId: session.checkoutId,
        accessCode: paymentData.access_code,
        reference: paymentData.reference,
        total: pricing.total,
        expiresAt: session.document.expiresAt
      });

    } catch (error) {
      if (checkoutRef) {
  try {
    await checkoutRef.update({
      status: "failed",
      failedAt: FieldValue.serverTimestamp()
    });
  } catch (updateError) {
    console.error(
      "Could not mark checkout as failed:",
      updateError.message
    );
  }
}
      if (error instanceof CheckoutPricingError) {
        return res.status(error.status).json({
          success: false,
          message: error.message
        });
      }

      console.error(
        "Secure checkout initialization error:",
        error.response?.data || error.message
      );

      return res.status(500).json({
        success: false,
        message: "Could not initialize checkout. Please try again."
      });
    }
  }
);
app.post("/api/paystack/initialize", blockExternalPaymentsInEmulator, async (req, res) => {
  try {
    const { email, amount, subaccount } = req.body;

    if (!email || !amount) {
      return res.status(400).json({ status: false, message: "Email and amount are required" });
    }

    const response = await axios.post(
      "https://api.paystack.co/transaction/initialize",
      {
        email,
        amount: String(Math.round(Number(amount) * 100)),
        currency: "GHS",
        subaccount
      },
      {
        headers: {
          Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}`,
          "Content-Type": "application/json"
        }
      }
    );

    res.json(response.data);
  } catch (error) {
    console.error("Paystack error:", error.response?.data || error.message);
    res.status(500).json({ status: false, message: "Unable to initialize payment" });
  }
});

app.post("/api/paystack/subaccount", blockExternalPaymentsInEmulator, requireFeliAdmin, async (req, res) => {
  try {
    const { businessName, bankName, accountNumber, accountName, email, phone } = req.body;

    if (!businessName || !bankName || !accountNumber || !accountName) {
      return res.status(400).json({ status: false, message: "Restaurant and bank details are required" });
    }

    const headers = {
      Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}`
    };

    const banksResponse = await axios.get(
      "https://api.paystack.co/bank?country=ghana&currency=GHS&perPage=100",
      { headers }
    );

    const normalize = (value) => String(value || "").toLowerCase().replace(/[^a-z0-9]/g, "");
    const requestedBank = normalize(bankName);
    const bank = banksResponse.data.data.find(
      (item) => normalize(item.name) === requestedBank || normalize(item.slug) === requestedBank
    );

    if (!bank) {
      return res.status(400).json({
        status: false,
        message: "Bank not found. Please enter the bank name exactly as Paystack lists it."
      });
    }

    const accountResponse = await axios.get(
      `https://api.paystack.co/bank/resolve?account_number=${encodeURIComponent(accountNumber)}&bank_code=${encodeURIComponent(bank.code)}`,
      { headers }
    );

    if (!accountResponse.data.status) {
      return res.status(400).json({ status: false, message: "Could not verify this bank account." });
    }

    const resolvedAccountName = accountResponse.data.data.account_name;
    const subaccountResponse = await axios.post(
      "https://api.paystack.co/subaccount",
      {
        business_name: businessName,
        bank_code: bank.code,
        account_number: accountNumber,
        percentage_charge: 5,
        primary_contact_name: accountName,
        primary_contact_email: email,
        primary_contact_phone: phone
      },
      { headers }
    );

    res.json({
      status: true,
      message: "Restaurant Paystack subaccount created",
      data: {
        subaccountCode: subaccountResponse.data.data.subaccount_code,
        accountName: resolvedAccountName,
        bankName: bank.name,
        percentageCharge: 5
      }
    });
  } catch (error) {
    console.error("Paystack subaccount error:", error.response?.data || error.message);
    res.status(500).json({
      status: false,
      message: error.response?.data?.message || "Could not create restaurant Paystack subaccount"
    });
  }
});

app.get("/api/paystack/verify/:reference", blockExternalPaymentsInEmulator, async (req, res) => {
  try {
    const { reference } = req.params;
    if (!reference) {
      return res.status(400).json({ status: false, message: "Transaction reference is required" });
    }

    const response = await axios.get(
      `https://api.paystack.co/transaction/verify/${encodeURIComponent(reference)}`,
      { headers: { Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}` } }
    );

    res.json(response.data);
  } catch (error) {
    console.error("Paystack verification error:", error.response?.data || error.message);
    res.status(500).json({ status: false, message: "Could not verify payment" });
  }
});

// SECURE CHECKOUT PAYMENT CONFIRMATION
app.post(
  "/api/orders/confirm-checkout",
  blockExternalPaymentsInEmulator,
  requireCustomer,
  async (req, res) => {
    try {
      const { checkoutId, paymentReference } = req.body || {};

      if (
        typeof checkoutId !== "string" ||
        !checkoutId.trim() ||
        typeof paymentReference !== "string" ||
        !paymentReference.trim()
      ) {
        return res.status(400).json({
          success: false,
          message: "Checkout ID and payment reference are required."
        });
      }

      const cleanCheckoutId = checkoutId.trim();
      const cleanReference = paymentReference.trim();

      // Load the checkout belonging to this customer.
      const checkoutRef = adminDb
        .collection("pendingCheckouts")
        .doc(cleanCheckoutId);

      const checkoutSnap = await checkoutRef.get();

      if (!checkoutSnap.exists) {
        return res.status(404).json({
          success: false,
          message: "Checkout not found."
        });
      }

      const checkout = checkoutSnap.data();

      // Validate ownership, reference, status and expiry.
      const checkoutState = validateCheckoutForOrder({
        checkout,
        customerId: req.customer.uid,
        paymentReference: cleanReference
      });

      // Verify the transaction directly with Paystack.
      const paymentResponse = await axios.get(
        `https://api.paystack.co/transaction/verify/${encodeURIComponent(cleanReference)}`,
        {
          headers: {
            Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}`
          },
          timeout: 15000
        }
      );

      const payment = paymentResponse.data?.data;

      let metadata = payment?.metadata;

      if (typeof metadata === "string") {
        try {
          metadata = JSON.parse(metadata);
        } catch {
          metadata = null;
        }
      }

      if (
        paymentResponse.data?.status !== true ||
        payment?.status !== "success" ||
        payment?.reference !== cleanReference ||
        Number(payment?.amount) !== Number(checkout.expectedAmount) ||
        payment?.currency !== "GHS" ||
        metadata?.checkoutId !== cleanCheckoutId ||
        metadata?.customerId !== req.customer.uid ||
        metadata?.restaurantId !== checkout.restaurantId
      ) {
        return res.status(400).json({
          success: false,
          message: "Payment could not be verified for this checkout."
        });
      }

      // Read the commission rate approved by Feli Food admin.
      const commissionSettings = await adminDb
        .collection("appSettings")
        .doc("commission")
        .get();

      let commissionRate = 0.05;

      if (commissionSettings.exists) {
        const savedRate = Number(commissionSettings.data().rate);

        if (
          Number.isFinite(savedRate) &&
          savedRate >= 0 &&
          savedRate <= 1
        ) {
          commissionRate = savedRate;
        }
      }

      // Create the order using the trusted stored checkout.
      const orderResult = await createOrderFromCheckout({
        db: adminDb,
        FieldValue,
        checkoutId: cleanCheckoutId,
        customerId: req.customer.uid,
        paymentReference: cleanReference,
        commissionRate
      });

      return res.json({
        success: true,
        ...orderResult
      });

    } catch (error) {
      if (
        error instanceof CheckoutStateError ||
        error instanceof CheckoutOrderError
      ) {
        return res.status(error.status).json({
          success: false,
          message: error.message
        });
      }

      console.error(
        "Secure checkout confirmation error:",
        error.response?.data || error.message
      );

      return res.status(500).json({
        success: false,
        message: "Could not confirm your payment. Please contact Feli Food support before trying again."
      });
    }
  }
);

// OLD ORDER NUMBER ENDPOINT — DISABLED
app.post("/api/orders/next-number", async (req, res) => {
  return res.status(410).json({
    status: false,
    message: "This endpoint is no longer supported. Please use secure checkout."
  });
});
// ---------- RETIRED OLD ORDER CREATION ENDPOINT ----------
app.post("/api/orders/create-secure", requireCustomer, (req, res) => {
  return res.status(410).json({
    success: false,
    message: "This endpoint has been retired. Please use secure checkout."
  });
});

// ---------- FELI FOOD DELIVERY VERIFICATION ----------
// Delivery codes are stored separately from public order documents. Only a hash
// is stored; the plaintext code is returned once to the authenticated customer.
app.post("/api/delivery/create-code", async (req, res) => {
  try {
    const authHeader = req.headers.authorization || "";
    const idToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";

    if (!idToken) {
      return res.status(401).json({ success: false, message: "Please sign in again." });
    }

    const decoded = await adminAuth.verifyIdToken(idToken);
    const { orderId } = req.body || {};

    if (!orderId || typeof orderId !== "string") {
      return res.status(400).json({ success: false, message: "Order ID is required." });
    }

    const orderRef = adminDb.collection("orders").doc(orderId);
    const codeRef = adminDb.collection("deliveryVerifications").doc(orderId);
    const orderSnap = await orderRef.get();

    if (!orderSnap.exists) {
      return res.status(404).json({ success: false, message: "Order not found." });
    }

    const order = orderSnap.data();
    if (order.customerId !== decoded.uid) {
      return res.status(403).json({ success: false, message: "You do not own this order." });
    }

    if (order.status === "Delivered" || order.deliveryStatus === "Delivered") {
      return res.status(409).json({ success: false, message: "This order is already delivered." });
    }

    const existingCode = await codeRef.get();
    if (existingCode.exists) {
      return res.status(409).json({
        success: false,
        message: "A delivery code already exists for this order. Keep the code shown on your order page."
      });
    }

    const code = String(crypto.randomInt(100000, 1000000));
    const salt = crypto.randomBytes(16).toString("hex");
    const codeHash = crypto.createHash("sha256").update(salt + code).digest("hex");

    await codeRef.create({
      orderId,
      customerUid: decoded.uid,
      codeHash,
      salt,
      attempts: 0,
      createdAt: new Date(),
      expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000),
      used: false
    });

    return res.json({ success: true, code });
  } catch (error) {
    console.error("Delivery code creation error:", error);

    if (
      error.code === 6 ||
      error.code === "already-exists" ||
      error.code === "ALREADY_EXISTS"
    ) {
      return res.status(409).json({
        success: false,
        message: "A delivery code already exists for this order. Please use your existing code."
      });
    }

    return res.status(500).json({
      success: false,
      message: "Could not create the delivery code."
    });
  }
});

// RECOVER A LOST DELIVERY CODE
app.post("/api/delivery/recover-code", async (req, res) => {
  try {
    const authHeader = req.headers.authorization || "";
    const idToken = authHeader.startsWith("Bearer ")
      ? authHeader.slice(7)
      : "";

    if (!idToken) {
      return res.status(401).json({
        success: false,
        message: "Please sign in again."
      });
    }

    const decoded = await adminAuth.verifyIdToken(idToken);
    const { orderId } = req.body || {};

    if (!orderId || typeof orderId !== "string") {
      return res.status(400).json({
        success: false,
        message: "Order ID is required."
      });
    }

    const orderRef = adminDb.collection("orders").doc(orderId);
    const codeRef = adminDb.collection("deliveryVerifications").doc(orderId);

    const code = String(crypto.randomInt(100000, 1000000));
    const salt = crypto.randomBytes(16).toString("hex");
    const codeHash = crypto
      .createHash("sha256")
      .update(salt + code)
      .digest("hex");

    await adminDb.runTransaction(async (transaction) => {
      const [orderSnap, codeSnap] = await Promise.all([
        transaction.get(orderRef),
        transaction.get(codeRef)
      ]);

      if (!orderSnap.exists) {
        throw new Error("Order not found.");
      }

      const order = orderSnap.data();

      if (order.customerId !== decoded.uid) {
        throw new Error("You do not own this order.");
      }

      if (
        order.status === "Delivered" ||
        order.deliveryStatus === "Delivered"
      ) {
        throw new Error("This order is already delivered.");
      }
     if (!order.riderArrivedAt) {
     throw new Error(
      "Your rider has not arrived yet. Your delivery code will be available when the rider arrives."
  );
}
      if (codeSnap.exists && codeSnap.data().used) {
  throw new Error("This delivery code has already been used.");
}

const existing = codeSnap.exists ? codeSnap.data() : {};

if (
  existing.customerUid &&
  existing.customerUid !== decoded.uid
) {
  throw new Error("Delivery code ownership mismatch.");
}

const lastRecoveryMillis = existing.lastRecoveryAt?.toDate
  ? existing.lastRecoveryAt.toDate().getTime()
  : 0;

if (
  lastRecoveryMillis &&
  Date.now() - lastRecoveryMillis < 30000
) {
  throw new Error(
    "Please wait 30 seconds before recovering the code again."
  );
}

transaction.set(codeRef, {
  orderId,
  customerUid: decoded.uid,
  codeHash,
  salt,
  attempts: 0,
  createdAt: new Date(),
  expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000),
  lastRecoveryAt: FieldValue.serverTimestamp(),
  arrivedAt: order.riderArrivedAt,
  used: false
});
    });

    return res.json({
      success: true,
      code,
      message: "Recovered. The previous code is now invalid."
    });

  } catch (error) {
    console.error("Delivery code recovery error:", error);

    const message = error.message ||
      "Could not recover the delivery code.";

   const clientError =
  /not found|not own|not arrived|ownership mismatch|already delivered|already been used|wait 30|no delivery code/i
    .test(message);

    return res.status(clientError ? 400 : 500).json({
      success: false,
      message
    });
  }
});
// END RECOVER DELIVERY CODE

app.post("/api/delivery/verify-code", async (req, res) => {
  try {
    const authHeader = req.headers.authorization || "";
    const idToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";

    if (!idToken) {
      return res.status(401).json({ success: false, message: "Please sign in again." });
    }

    const decoded = await adminAuth.verifyIdToken(idToken);
    const { orderId, code } = req.body || {};

    if (!orderId || typeof orderId !== "string" || !/^\d{6}$/.test(String(code || ""))) {
      return res.status(400).json({ success: false, message: "Enter the order ID and a valid six-digit code." });
    }

    const orderRef = adminDb.collection("orders").doc(orderId);
    const riderRef = adminDb.collection("riders").doc(decoded.uid);
    const codeRef = adminDb.collection("deliveryVerifications").doc(orderId);

    const verificationResult = await adminDb.runTransaction(async (transaction) => {
      const [orderSnap, riderSnap, codeSnap] = await Promise.all([
        transaction.get(orderRef),
        transaction.get(riderRef),
        transaction.get(codeRef)
      ]);

      if (!orderSnap.exists) throw new Error("Order not found.");
      if (!riderSnap.exists || riderSnap.data().status !== "Approved") {
        throw new Error("Your rider account is not approved.");
      }

      const order = orderSnap.data();
      if (order.riderId !== decoded.uid) throw new Error("This delivery is not assigned to you.");
      if (order.deliveryStatus !== "Accepted") throw new Error("This order is not awaiting delivery completion.");
      if (!codeSnap.exists) throw new Error("Delivery code not found. Ask the customer to contact Feli Food support.");

      const saved = codeSnap.data();
      // A delivery can only be completed after the assigned rider records arrival.
if (!order.riderArrivedAt || !saved.arrivedAt) {
  throw new Error("Rider arrival must be recorded before completing delivery.");
}
      if (saved.used) throw new Error("This delivery code has already been used.");
      const expiryMillis = saved.expiresAt?.toDate
        ? saved.expiresAt.toDate().getTime()
        : new Date(saved.expiresAt).getTime();
      if (!Number.isFinite(expiryMillis) || expiryMillis < Date.now()) {
        throw new Error("This delivery code has expired.");
      }
      if (Number(saved.attempts || 0) >= 5) {
        throw new Error("Too many incorrect attempts. Contact Feli Food support.");
      }

      const submittedHash = crypto.createHash("sha256").update(saved.salt + String(code)).digest("hex");
      const expected = Buffer.from(saved.codeHash, "hex");
      const actual = Buffer.from(submittedHash, "hex");
      const matches = expected.length === actual.length && crypto.timingSafeEqual(expected, actual);

      if (!matches) {
        transaction.update(codeRef, { attempts: FieldValue.increment(1) });
        return { incorrect: true };
      }

      transaction.update(orderRef, {
        deliveryStatus: "Delivered",
        status: "Delivered",
        deliveredAt: FieldValue.serverTimestamp()
      });
      transaction.delete(codeRef);
      return { incorrect: false };
    });

    if (verificationResult.incorrect) {
      return res.status(400).json({ success: false, message: "Incorrect code. Please check with the customer." });
    }

    return res.json({ success: true, message: "Delivery verified and marked as delivered." });
  } catch (error) {
    console.error("Delivery code verification error:", error);
    const message = error.message || "Could not verify delivery.";
   const clientError = /not found|not assigned|not approved|not awaiting|arrival|incorrect|expired|already|too many|contact/i.test(message);
    return res.status(clientError ? 400 : 500).json({ success: false, message });
  }
});
// ---------- END DELIVERY VERIFICATION ----------
// ==========================================

// ---------- RIDER ARRIVAL: SEND FRESH CUSTOMER DELIVERY CODE ----------
app.post("/api/delivery/arrived", async (req, res) => {
  try {
    const authHeader = req.headers.authorization || "";
    const idToken = authHeader.startsWith("Bearer ")
      ? authHeader.slice(7)
      : "";

    if (!idToken) {
      return res.status(401).json({
        success: false,
        message: "Please sign in again."
      });
    }

    const decoded = await adminAuth.verifyIdToken(idToken);
    const { orderId } = req.body || {};

    if (!orderId || typeof orderId !== "string") {
      return res.status(400).json({
        success: false,
        message: "Order ID is required."
      });
    }

    const orderRef = adminDb.collection("orders").doc(orderId);
    const riderRef = adminDb.collection("riders").doc(decoded.uid);
    const codeRef = adminDb.collection("deliveryVerifications").doc(orderId);

    const result = await adminDb.runTransaction(async (transaction) => {
      const [orderSnap, riderSnap, codeSnap] = await Promise.all([
        transaction.get(orderRef),
        transaction.get(riderRef),
        transaction.get(codeRef)
      ]);

      if (!orderSnap.exists) throw new Error("Order not found.");
      if (!riderSnap.exists || riderSnap.data().status !== "Approved") {
        throw new Error("Your rider account is not approved.");
      }

      const order = orderSnap.data();
    if (order.riderArrivedAt) {
   throw new Error("Arrival has already been recorded for this order.");
}
      if (order.riderId !== decoded.uid) {
        throw new Error("This delivery is not assigned to you.");
      }

      if (order.deliveryStatus !== "Accepted") {
        throw new Error("This order is not awaiting delivery.");
      }

      if (!order.customerId) {
        throw new Error("Customer account not found for this order.");
      }

      if (order.status === "Delivered") {
        throw new Error("This order has already been delivered.");
      }

      
if (codeSnap.exists && codeSnap.data().used) {
  throw new Error("This delivery code has already been used.");
}

const code = String(crypto.randomInt(100000, 1000000));
const salt = crypto.randomBytes(16).toString("hex");
const codeHash = crypto.createHash("sha256")
  .update(salt + code)
  .digest("hex");

transaction.set(codeRef, {
  orderId,
  customerUid: order.customerId,
  codeHash,
  salt,
  attempts: 0,
  createdAt: new Date(),
  expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000),
  used: false,
  arrivedAt: FieldValue.serverTimestamp()
});


      transaction.update(orderRef, {
        riderArrivedAt: FieldValue.serverTimestamp()
      });

      return {
        code,
        customerUid: order.customerId
      };
    });

    const tokenSnap = await adminDb
      .collection("fcmTokens")
      .doc(result.customerUid)
      .get();
if (isFirebaseEmulatorMode) {
  return res.json({
    success: true,
    notificationSent: false,
    message: "Arrival recorded. Push notifications are disabled in local emulator mode."
  });
}
    if (!tokenSnap.exists || !tokenSnap.data().token) {
      return res.json({
        success: true,
        notificationSent: false,
        message: "Arrival recorded. Customer must recover the delivery code in My Orders."
      });
    }

    const tokenData = tokenSnap.data();

    if (tokenData.customerId !== result.customerUid) {
      return res.status(409).json({
        success: true,
        notificationSent: false,
        message: "Arrival recorded. Customer must recover the delivery code in My Orders."
      });
    }

    try {
      await adminMessaging.send({
        token: tokenData.token,
        notification: {
          title: "Your Feli Food rider has arrived!",
          body: `Your delivery verification code is ${result.code}. Share it with your rider when you receive your food.`
        },
        data: {
          type: "delivery_arrival",
          orderId
        }
      });

      return res.json({
        success: true,
        notificationSent: true,
        message: "Arrival recorded and customer notified."
      });
    } catch (pushError) {
      console.error("Customer arrival notification error:", pushError);

      return res.json({
        success: true,
        notificationSent: false,
        message: "Arrival recorded. Customer can recover the code in My Orders."
      });
    }

  } catch (error) {
    console.error("Rider arrival error:", error);

    const clientError = /not found|not assigned|not approved|not awaiting|already|unavailable/i.test(error.message);

    return res.status(clientError ? 400 : 500).json({
      success: false,
      message: error.message || "Could not record rider arrival."
    });
  }
});
// ---------- END RIDER ARRIVAL NOTIFICATION ----------

// ==========================================
// RIDER: LOAD AVAILABLE DELIVERIES SECURELY
// ==========================================

app.get("/api/rider/available-orders", requireApprovedRider, async (req, res) => {
  try {
    const snapshot = await adminDb
      .collection("orders")
      .where("status", "==", "Ready")
      .get();

    const availableOrders = snapshot.docs
      .filter(doc => {
        const order = doc.data();

        return (
          !order.riderId &&
          (!order.deliveryStatus || order.deliveryStatus === "Unassigned")
        );
      })
      .map(doc => {
        const order = doc.data();

        // Return only information the rider needs before accepting.
        return {
          orderId: doc.id,
          orderNumber: order.orderNumber || "",
          restaurant: order.items?.[0]?.restaurant || "",
          items: (Array.isArray(order.items) ? order.items : []).map(item => ({
            food: item.food || "",
            quantity: Number(item.quantity || 1)
          })),
          total: Number(order.total || 0),
          status: order.status
        };
      });

    return res.json({
      success: true,
      orders: availableOrders
    });

  } catch (error) {
    console.error("Available rider orders error:", error);

    return res.status(500).json({
      success: false,
      message: "Could not load available deliveries."
    });
  }
});

// ---------- END SECURE AVAILABLE DELIVERIES ----------
// ==========================================
// RIDER: ACCEPT DELIVERY SECURELY
// ==========================================

app.post("/api/rider/accept-order", requireApprovedRider, async (req, res) => {
  try {
    const { orderId } = req.body;

    if (!orderId || typeof orderId !== "string") {
      return res.status(400).json({
        success: false,
        message: "A valid order ID is required."
      });
    }

    const riderUid = req.rider.uid;

    const result = await adminDb.runTransaction(async (transaction) => {
      const riderRef = adminDb.collection("riders").doc(riderUid);
      const orderRef = adminDb.collection("orders").doc(orderId);

      const riderSnap = await transaction.get(riderRef);
      const orderSnap = await transaction.get(orderRef);

      if (!riderSnap.exists) {
        throw new Error("Rider account not found.");
      }

      if (!orderSnap.exists) {
        throw new Error("This order no longer exists.");
      }

      const rider = riderSnap.data();
      const order = orderSnap.data();

      if (rider.status !== "Approved" || rider.availability !== true) {
        throw new Error("You must be an approved, online rider.");
      }

      if (
        order.status !== "Ready" ||
        order.riderId ||
        (order.deliveryStatus &&
          order.deliveryStatus !== "Unassigned")
      ) {
        throw new Error("Sorry, another rider may have accepted this order.");
      }

      transaction.update(orderRef, {
        riderId: riderUid,
        riderName: rider.name || "Rider",
        riderPhone: rider.phone || "",
        deliveryStatus: "Accepted"
      });

      return {
        orderId,
        deliveryStatus: "Accepted"
      };
    });

    return res.json({
      success: true,
      message: "Delivery accepted successfully.",
      order: result
    });

  } catch (error) {
    console.error("Rider accept order error:", error);

    const clientError =
      /not found|no longer exists|approved|online|another rider/i.test(
        error.message
      );

    return res.status(clientError ? 400 : 500).json({
      success: false,
      message: error.message || "Could not accept delivery."
    });
  }
});

// ---------- END SECURE RIDER ACCEPTANCE ----------
// ==========================================
// RIDER: LOAD ASSIGNED DELIVERIES
// ==========================================

app.get("/api/rider/active-orders", requireApprovedRider, async (req, res) => {
  try {
    const riderUid = req.rider.uid;

    const snapshot = await adminDb
      .collection("orders")
      .where("riderId", "==", riderUid)
      .get();

    const activeOrders = snapshot.docs
      .map(doc => {
        const order = doc.data();

        return {
          orderId: doc.id,
          orderNumber: order.orderNumber || "",
          customerName: order.customerName || "Customer",
          phone: order.phone || "",
          address: order.address || "Not provided",
          total: Number(order.total || 0),
          deliveryStatus: order.deliveryStatus || "Accepted",
          status: order.status || "",
          riderArrivedAt: Boolean(order.riderArrivedAt)
        };
      })
      .filter(order =>
        order.deliveryStatus !== "Delivered" &&
        order.status !== "Delivered" &&
        order.status !== "Completed"
      );

    return res.json({
      success: true,
      orders: activeOrders
    });

  } catch (error) {
    console.error("Rider active orders error:", error);

    return res.status(500).json({
      success: false,
      message: "Could not load active deliveries."
    });
  }
});

// ---------- END SECURE ACTIVE DELIVERIES ----------
// ==========================================
// NEW RESTAURANT REGISTRATION ALERTS
// ==========================================

app.post("/api/restaurants/registration-notification", async (req, res) => {
  try {
    const authHeader = req.headers.authorization || "";
    const idToken = authHeader.startsWith("Bearer ")
      ? authHeader.slice(7)
      : "";

    if (!idToken) {
      return res.status(401).json({
        success: false,
        message: "Restaurant owner login required."
      });
    }

    const decoded = await adminAuth.verifyIdToken(idToken);
    const restaurantId = req.body?.restaurantId;

    if (typeof restaurantId !== "string" || !restaurantId.trim()) {
      return res.status(400).json({
        success: false,
        message: "Restaurant ID is required."
      });
    }

    const restaurantRef = adminDb.collection("restaurants").doc(restaurantId.trim());
    const restaurantSnapshot = await restaurantRef.get();

    if (!restaurantSnapshot.exists) {
      return res.status(404).json({
        success: false,
        message: "Restaurant application was not found."
      });
    }

    const restaurant = restaurantSnapshot.data();

    // Confirm that the logged-in user owns this pending application.
    if (
      !restaurant.ownerUid ||
      restaurant.ownerUid !== decoded.uid ||
      restaurant.status !== "Pending Approval"
    ) {
      return res.status(403).json({
        success: false,
        message: "You are not authorized to submit this restaurant alert."
      });
    }

    const notificationRef = adminDb
      .collection("adminNotifications")
      .doc(`restaurant_${restaurantSnapshot.id}`);

    const existingNotification = await notificationRef.get();

    if (!existingNotification.exists) {
      await notificationRef.set({
        type: "restaurant_registration",
        title: "New restaurant application",
        message: `${restaurant.name || "A restaurant"} has submitted a registration application.`,
        restaurantId: restaurantSnapshot.id,
        restaurantName: restaurant.name || "Unnamed restaurant",
        ownerName: restaurant.owner || "Not provided",
        ownerEmail: decoded.email || "Not provided",
        phone: restaurant.phone || "Not provided",
        location: restaurant.location || "Not provided",
        status: "Pending Approval",
        read: false,
        emailSent: false,
        createdAt: FieldValue.serverTimestamp()
      });
    }

    const latestNotification = await notificationRef.get();
    const notificationData = latestNotification.data() || {};

    // Retry email if a previous attempt did not complete.
    if (notificationData.emailSent !== true) {
      if (isFirebaseEmulatorMode) {
  return res.status(200).json({
    success: true,
    notificationCreated: true,
    emailSent: false,
    message: "Email disabled during local emulator testing."
  });
}
      if (!process.env.RESEND_API_KEY) {
        console.error("RESEND_API_KEY is missing.");
        return res.status(200).json({
          success: true,
          notificationCreated: true,
          emailSent: false,
          message: "Dashboard alert saved; email service is not configured."
        });
      }

      const escapeEmailHtml = (value) =>
        String(value ?? "Not provided").replace(/[&<>"']/g, (char) => ({
          "&": "&amp;",
          "<": "&lt;",
          ">": "&gt;",
          "\"": "&quot;",
          "'": "&#39;"
        }[char]));

      const emailResult = await resend.emails.send({
        from: "Feli Food <otp@felifoodgh.com>",
        to: ["loddyfx58@gmail.com"],
        subject: `New restaurant application: ${String(restaurant.name || "Unnamed restaurant").slice(0, 120)}`,
        html: `
          <h2>New Feli Food Restaurant Application</h2>
          <p>A restaurant has submitted an application and is waiting for your approval.</p>
          <p><strong>Restaurant:</strong> ${escapeEmailHtml(restaurant.name)}</p>
          <p><strong>Owner:</strong> ${escapeEmailHtml(restaurant.owner)}</p>
          <p><strong>Owner email:</strong> ${escapeEmailHtml(decoded.email)}</p>
          <p><strong>Phone:</strong> ${escapeEmailHtml(restaurant.phone)}</p>
          <p><strong>Location:</strong> ${escapeEmailHtml(restaurant.location)}</p>
          <p><strong>Status:</strong> Pending Approval</p>
          <p>Sign in to the Feli Food Admin Dashboard to review this application.</p>
        `
      });

      if (emailResult?.error) {
        console.error("Restaurant application email failed:", emailResult.error);
        return res.status(200).json({
          success: true,
          notificationCreated: true,
          emailSent: false,
          message: "Dashboard alert saved; admin email could not be sent."
        });
      }

      await notificationRef.set({
        emailSent: true,
        emailSentAt: FieldValue.serverTimestamp()
      }, { merge: true });
    }

    return res.json({
      success: true,
      notificationCreated: true,
      emailSent: true,
      message: "Restaurant application alert submitted."
    });

  } catch (error) {
    console.error("Restaurant registration notification error:", error);
    return res.status(500).json({
      success: false,
      message: "Could not submit the restaurant registration alert."
    });
  }
});

// FELI FOOD ADMIN PUSH NOTIFICATIONS
// ==========================================

app.post(
  "/api/admin/notifications/send",
  requireFeliAdmin,
  async (req, res) => {
    try {
      const { title, body } = req.body || {};

      if (
        typeof title !== "string" ||
        typeof body !== "string" ||
        !title.trim() ||
        !body.trim()
      ) {
        return res.status(400).json({
          success: false,
          message: "Notification title and message are required."
        });
      }
if (isFirebaseEmulatorMode) {
  return res.json({
    success: true,
    message: "Push notifications are disabled in local emulator mode.",
    total: 0,
    sent: 0,
    failed: 0,
    removed: 0
  });
}
      // Get subscribed customer tokens
      const tokensSnapshot = await adminDb
        .collection("fcmTokens")
        .get();

      if (tokensSnapshot.empty) {
        return res.json({
          success: true,
          message: "No subscribed customers found.",
          sent: 0,
          failed: 0
        });
      }

      const subscriptions = [];

      tokensSnapshot.forEach((doc) => {
        const data = doc.data();

        if (
          typeof data.customerId === "string" &&
          typeof data.token === "string" &&
          data.token.trim()
        ) {
          subscriptions.push({
            ref: doc.ref,
            token: data.token
          });
        }
      });

      if (subscriptions.length === 0) {
        return res.json({
          success: true,
          message: "No valid customer subscriptions found.",
          sent: 0,
          failed: 0
        });
      }

      let sent = 0;
      let failed = 0;
      let removed = 0;

      // Firebase supports up to 500 tokens per batch
      for (let i = 0; i < subscriptions.length; i += 500) {
        const batch = subscriptions.slice(i, i + 500);

        const response =
          await adminMessaging.sendEachForMulticast({
            tokens: batch.map(item => item.token),

            notification: {
              title: title.trim(),
              body: body.trim()
            }
          });

        sent += response.successCount;
        failed += response.failureCount;

        // Remove expired or invalid tokens
        const deletions = [];

        response.responses.forEach((result, index) => {
          if (
            !result.success &&
            (
              result.error?.code ===
                "messaging/registration-token-not-registered" ||
              result.error?.code ===
                "messaging/invalid-registration-token"
            )
          ) {
            deletions.push(batch[index].ref.delete());
            removed++;
          }
        });

        await Promise.all(deletions);
      }

      return res.json({
        success: true,
        message: "Push notification processing completed.",
        total: subscriptions.length,
        sent,
        failed,
        removed
      });

    } catch (error) {
      console.error("Admin push notification error:", error);

      return res.status(500).json({
        success: false,
        message: "Could not send push notifications."
      });
    }
  }
);

// END FELI FOOD ADMIN PUSH NOTIFICATIONS

// FELI FOOD CUSTOMER ORDER STATUS NOTIFICATIONS
app.post("/api/orders/status-notification", async (req, res) => {
  try {
    const authHeader = req.headers.authorization || "";
    const idToken = authHeader.startsWith("Bearer ")
      ? authHeader.slice(7)
      : "";

    if (!idToken) {
      return res.status(401).json({
        success: false,
        message: "Please sign in again."
      });
    }

    const decoded = await adminAuth.verifyIdToken(idToken);
    const { orderId, status } = req.body || {};
if (isFirebaseEmulatorMode) {
  return res.json({
    success: true,
    notificationSent: false,
    message: "Push notifications are disabled in local emulator mode."
  });
}
    if (
      typeof orderId !== "string" ||
      typeof status !== "string" ||
      !orderId.trim() ||
      !status.trim()
    ) {
      return res.status(400).json({
        success: false,
      });
    }

    const orderSnap = await adminDb
      .collection("orders")
      .doc(orderId)
      .get();

    if (!orderSnap.exists) {
      return res.status(404).json({
        success: false,
        message: "Order not found."
      });
    }

    const order = orderSnap.data();

    if (!order.restaurantOwnerUids?.includes(decoded.uid)) {
      return res.status(403).json({
        success: false,
        message: "You are not authorised to notify this customer."
      });
    }

    if (order.status !== status) {
      return res.status(409).json({
        success: false,
        message: "Order status does not match."
      });
    }

    if (!order.customerId) {
      return res.json({
        success: true,
        notificationSent: false,
        message: "Customer account not found."
      });
    }

    const tokenSnap = await adminDb
      .collection("fcmTokens")
      .doc(order.customerId)
      .get();

    if (
      !tokenSnap.exists ||
      tokenSnap.data().customerId !== order.customerId ||
      !tokenSnap.data().token
    ) {
      return res.json({
        success: true,
        notificationSent: false,
        message: "Customer has no registered notification token."
      });
    }

    await adminMessaging.send({
      token: tokenSnap.data().token,
      notification: {
        title: "Feli Food Order Update",
        body: `Your order status is now: ${status}.`
      },
      data: {
        type: "order_status",
        orderId: orderId,
        status: status
      }
    });

    return res.json({
      success: true,
      notificationSent: true,
      message: "Customer notification sent."
    });

  } catch (error) {
    console.error("Order status notification error:", error);

    return res.status(500).json({
      success: false,
      message: "Could not send customer notification."
    });
  }
});
// END CUSTOMER ORDER STATUS NOTIFICATIONS


// ---------- SECURE RESTAURANT PAYOUT RECORDING (ADMIN ONLY) ----------
app.post("/api/admin/restaurant-payouts", requireFeliAdmin, async (req, res) => {
  try {
    const restaurantId = String(req.body.restaurantId || "").trim();
    const amount = Number(req.body.amount);
    const paymentMethod = String(req.body.paymentMethod || "").trim();
    const transactionReference = String(req.body.transactionReference || "").trim();

    if (
      !restaurantId ||
      restaurantId.length > 200 ||
      !Number.isFinite(amount) ||
      amount <= 0 ||
      !["Mobile Money", "Bank Transfer"].includes(paymentMethod) ||
      !transactionReference ||
      transactionReference.length > 200
    ) {
      return res.status(400).json({
        success: false,
        message: "Enter a valid restaurant, amount, payment method and transaction reference."
      });
    }

    const amountCents = Math.round(amount * 100);

    if (Math.abs(amount - amountCents / 100) > 0.000001) {
      return res.status(400).json({
        success: false,
        message: "Payout amount can have no more than two decimal places."
      });
    }

    // Get the official restaurant name from Firestore.
    const restaurantSnap = await adminDb
      .collection("restaurants")
      .doc(restaurantId)
      .get();

    if (!restaurantSnap.exists) {
      return res.status(404).json({
        success: false,
        message: "Restaurant not found."
      });
    }

    const restaurantName = String(
      restaurantSnap.data().name || ""
    ).trim().slice(0, 120);

    if (!restaurantName) {
      return res.status(400).json({
        success: false,
        message: "Restaurant name is missing from its official record."
      });
    }

    const normalizedReference = transactionReference
      .toLowerCase()
      .replace(/\s+/g, " ");

    const referenceId = crypto
      .createHash("sha256")
      .update(normalizedReference)
      .digest("hex");

    const payoutRef = adminDb.collection("restaurantPayouts").doc();
    const referenceRef = adminDb.collection("restaurantPayoutReferences").doc(referenceId);
    const lockRef = adminDb.collection("restaurantPayoutLocks").doc(restaurantId);

    const ordersByRestaurantIdQuery = adminDb.collection("orders")
      .where("restaurantId", "==", restaurantId);

    const ordersByRestaurantIdsQuery = adminDb.collection("orders")
      .where("restaurantIds", "array-contains", restaurantId);

    const payoutsQuery = adminDb.collection("restaurantPayouts")
      .where("restaurantId", "==", restaurantId)
      .where("status", "==", "Paid");

    const result = await adminDb.runTransaction(async transaction => {
      const lockSnap = await transaction.get(lockRef);
      const referenceSnap = await transaction.get(referenceRef);

      if (referenceSnap.exists) {
        throw new Error("PAYOUT_REFERENCE_USED");
      }

      const ordersByIdSnap = await transaction.get(ordersByRestaurantIdQuery);
      const ordersByIdsSnap = await transaction.get(ordersByRestaurantIdsQuery);
      const payoutsSnap = await transaction.get(payoutsQuery);

      // Merge query results without counting an order twice.
      const uniqueOrders = new Map();

      ordersByIdSnap.docs.forEach(doc => uniqueOrders.set(doc.id, doc));
      ordersByIdsSnap.docs.forEach(doc => uniqueOrders.set(doc.id, doc));

      let earnedCents = 0;

      uniqueOrders.forEach(doc => {
        const order = doc.data();

        const primaryRestaurantId = String(order.restaurantId || "").trim();
        const restaurantIds = Array.isArray(order.restaurantIds)
          ? [...new Set(order.restaurantIds.map(id => String(id).trim()))]
          : [];

        // Only count orders whose earnings clearly belong to this restaurant.
        const singleRestaurantMatch =
          primaryRestaurantId === restaurantId &&
          (restaurantIds.length === 0 ||
            (restaurantIds.length === 1 && restaurantIds[0] === restaurantId));

        const legacySingleRestaurantMatch =
          !primaryRestaurantId &&
          restaurantIds.length === 1 &&
          restaurantIds[0] === restaurantId;

        if (!singleRestaurantMatch && !legacySingleRestaurantMatch) {
          return;
        }

        const paymentStatus = String(order.paymentStatus || "").toLowerCase();
        const orderStatus = String(order.status || "").toLowerCase();
        const deliveryStatus = String(order.deliveryStatus || "").toLowerCase();

        if (paymentStatus !== "paid") return;

        const excludedStatuses = [
          "cancelled",
          "canceled",
          "refunded"
        ];

        if (
          excludedStatuses.includes(orderStatus) ||
          excludedStatuses.includes(deliveryStatus)
        ) {
          return;
        }

        const total = Number(order.total);

        if (!Number.isFinite(total) || total < 0) {
          throw new Error("PAYOUT_ORDER_DATA_INVALID");
        }

        const rate = order.commissionRate != null
          ? Number(order.commissionRate)
          : 0.05;

        if (!Number.isFinite(rate) || rate < 0 || rate > 1) {
          throw new Error("PAYOUT_ORDER_DATA_INVALID");
        }

        const commission = order.commissionAmount != null
          ? Number(order.commissionAmount)
          : Number((total * rate).toFixed(2));

        const earned = order.restaurantAmount != null
          ? Number(order.restaurantAmount)
          : Number((total - commission).toFixed(2));

        if (
          !Number.isFinite(commission) ||
          commission < 0 ||
          !Number.isFinite(earned) ||
          earned < 0
        ) {
          throw new Error("PAYOUT_ORDER_DATA_INVALID");
        }

        earnedCents += Math.round(earned * 100);
      });

      let paidCents = 0;

      payoutsSnap.docs.forEach(doc => {
        const paid = Number(doc.data().amount);

        if (!Number.isFinite(paid) || paid < 0) {
          throw new Error("PAYOUT_RECORD_DATA_INVALID");
        }

        paidCents += Math.round(paid * 100);
      });

      const outstandingCents = Math.max(0, earnedCents - paidCents);

      if (amountCents > outstandingCents) {
        throw new Error("PAYOUT_EXCEEDS_BALANCE");
      }

      // Save the unique transaction reference.
      transaction.create(referenceRef, {
        restaurantId,
        payoutId: payoutRef.id,
        transactionReference,
        normalizedReference,
        createdAt: FieldValue.serverTimestamp()
      });

      // Record the payout. This does not transfer money.
      transaction.create(payoutRef, {
        restaurantId,
        restaurantName,
        amount: amountCents / 100,
        paymentMethod,
        transactionReference,
        paidAt: new Date().toISOString(),
        recordedBy: req.feliAdmin.email,
        status: "Paid",
        createdAt: FieldValue.serverTimestamp()
      });

      // Update the restaurant-specific lock.
      transaction.set(lockRef, {
        version: Number(
          lockSnap.exists ? lockSnap.data().version || 0 : 0
        ) + 1,
        lastPayoutAt: FieldValue.serverTimestamp()
      });

      return {
        payoutId: payoutRef.id,
        outstandingAfter: (outstandingCents - amountCents) / 100
      };
    });

    return res.status(201).json({
      success: true,
      message: "Restaurant payout recorded.",
      ...result
    });

  } catch (error) {
    if (error.message === "PAYOUT_REFERENCE_USED") {
      return res.status(409).json({
        success: false,
        message: "This transaction reference has already been used."
      });
    }

    if (error.message === "PAYOUT_EXCEEDS_BALANCE") {
      return res.status(400).json({
        success: false,
        message: "Payout amount exceeds the restaurant's outstanding balance."
      });
    }

    if (
      error.message === "PAYOUT_ORDER_DATA_INVALID" ||
      error.message === "PAYOUT_RECORD_DATA_INVALID"
    ) {
      return res.status(409).json({
        success: false,
        message: "Financial records need review before this payout can be recorded."
      });
    }

    console.error("Record restaurant payout error:", error);

    return res.status(500).json({
      success: false,
      message: "Could not record restaurant payout. Please try again."
    });
  }
});
// ---------- END SECURE RESTAURANT PAYOUT RECORDING ----------
const PORT = process.env.PORT || 3000;
app.listen(PORT, "0.0.0.0", () => {
  console.log(`Feli Food server running on port ${PORT}`);
});
