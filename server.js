require("dotenv").config();
const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = Number(process.env.PORT) || 3000;

const OPENPAY_BASE_URL = "https://openwa-pay.onrender.com";
const APP_SLUG = "sushil";
const OPENPAY_API_KEY = process.env.OPENPAY_API_KEY || "";
const OPENPAY_WEBHOOK_SECRET = process.env.OPENPAY_WEBHOOK_SECRET || "";

// Ephemeral in-memory cache (safe across Vercel serverless invocations; download auth uses stateless HMAC tokens)
const ordersCache = new Map();

// Authoritative backend product catalog — prices are NEVER accepted from the client
const PRODUCTS = {
  "ebook-199": {
    id: "ebook-199",
    title: "The UPI-First Digital Creator Playbook",
    subtitle: "Build, Launch & Monetize Digital Products in India",
    price: 1,
    currency: "INR",
    pages: 84,
    format: "PDF (Instant Download)",
    filename: "UPI-First-Digital-Creator-Playbook.pdf",
  },
};

function resolveEbookPdfPath() {
  const candidates = [
    path.join(process.cwd(), "assets", "ebook.pdf"),
    path.join(__dirname, "assets", "ebook.pdf"),
  ];
  return candidates.find((p) => fs.existsSync(p)) || candidates[0];
}

function getSigningSecret() {
  const secret = process.env.OPENPAY_WEBHOOK_SECRET || process.env.OPENPAY_API_KEY;
  if (!secret) {
    throw new Error("Missing signing secret (OPENPAY_WEBHOOK_SECRET or OPENPAY_API_KEY).");
  }
  return secret;
}

function signStatelessToken(payloadObj) {
  const payload = Buffer.from(JSON.stringify(payloadObj), "utf8").toString("base64url");
  const sig = crypto
    .createHmac("sha256", getSigningSecret())
    .update(payload)
    .digest("base64url");
  return `${payload}.${sig}`;
}

function verifyStatelessToken(token) {
  if (!token || typeof token !== "string" || !token.includes(".")) {
    return null;
  }
  const [payload, sig] = token.split(".");
  if (!payload || !sig) return null;

  const expectedSig = crypto
    .createHmac("sha256", getSigningSecret())
    .update(payload)
    .digest("base64url");

  const bufA = Buffer.from(sig, "utf8");
  const bufB = Buffer.from(expectedSig, "utf8");
  if (bufA.length !== bufB.length || !crypto.timingSafeEqual(bufA, bufB)) {
    return null;
  }

  try {
    return JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
  } catch {
    return null;
  }
}

/**
 * Create a stateless HMAC-SHA256 signed download token so PDF downloads work
 * seamlessly across Vercel serverless instances without requiring a database.
 */
function createDownloadToken(orderId, paymentId) {
  return signStatelessToken({
    purpose: "download",
    orderId,
    paymentId: paymentId || null,
    status: "PAID",
    iat: Date.now(),
  });
}

function verifyDownloadToken(token, expectedOrderId) {
  const decoded = verifyStatelessToken(token);
  if (!decoded || decoded.status !== "PAID") return null;
  if (decoded.purpose && decoded.purpose !== "download") return null;
  if (expectedOrderId && decoded.orderId !== expectedOrderId) return null;
  return decoded;
}

/**
 * Normalize Indian mobile input to 12-digit 91XXXXXXXXXX format expected by OpenPay WhatsApp OTP.
 */
function normalizeWhatsAppPhone(input) {
  const digits = String(input || "").replace(/\D/g, "");
  if (/^[6-9]\d{9}$/.test(digits)) return `91${digits}`;
  if (/^91[6-9]\d{9}$/.test(digits)) return digits;
  if (/^\d{10,12}$/.test(digits)) return digits.length === 10 ? `91${digits}` : digits;
  return "";
}

function createOtpToken(phone) {
  return signStatelessToken({
    purpose: "otp",
    phone,
    verified: true,
    exp: Date.now() + 30 * 60 * 1000,
  });
}

function verifyOtpToken(token, expectedPhone) {
  const decoded = verifyStatelessToken(token);
  if (!decoded || decoded.purpose !== "otp" || decoded.verified !== true) return null;
  if (!decoded.exp || Date.now() > decoded.exp) return null;
  if (expectedPhone && decoded.phone !== expectedPhone) return null;
  return decoded;
}

function getConfiguredApiKey() {
  const apiKey = process.env.OPENPAY_API_KEY || "";
  if (!apiKey || apiKey.includes("your_api_key")) return "";
  return apiKey;
}

function safeTimingEqualHex(a, b) {
  const cleanA = String(a || "").replace(/^sha256=/i, "").trim().toLowerCase();
  const cleanB = String(b || "").replace(/^sha256=/i, "").trim().toLowerCase();
  if (!cleanA || !cleanB || cleanA.length !== cleanB.length) return false;
  return crypto.timingSafeEqual(Buffer.from(cleanA, "utf8"), Buffer.from(cleanB, "utf8"));
}

function markOrderPaidIdempotent(orderId, paymentId, source) {
  const existing = ordersCache.get(orderId);
  if (existing && existing.status === "PAID") {
    return existing;
  }

  const downloadToken = existing?.downloadToken || createDownloadToken(orderId, paymentId);
  const updated = {
    ...(existing || {
      orderId,
      productId: "ebook-199",
      amount: PRODUCTS["ebook-199"].price,
      createdAt: new Date().toISOString(),
    }),
    orderId,
    paymentId: paymentId || existing?.paymentId || null,
    status: "PAID",
    paidAt: existing?.paidAt || new Date().toISOString(),
    verifiedVia: existing?.verifiedVia || source,
    downloadToken,
  };

  ordersCache.set(orderId, updated);
  return updated;
}

/**
 * 4. Optional Webhook Route: POST /api/openpay-webhook
 * Mounted BEFORE express.json() so rawBody is preserved untouched for HMAC-SHA256 verification.
 */
app.post(
  "/api/openpay-webhook",
  express.raw({ type: "application/json" }),
  (req, res) => {
    try {
      const webhookSecret = process.env.OPENPAY_WEBHOOK_SECRET || "";
      if (!webhookSecret) {
        return res.status(500).json({ error: "OPENPAY_WEBHOOK_SECRET is not configured on backend." });
      }

      const rawBody = Buffer.isBuffer(req.body)
        ? req.body
        : Buffer.from(typeof req.body === "string" ? req.body : JSON.stringify(req.body || {}));

      const receivedSignature = req.headers["x-openpay-signature"];
      if (!receivedSignature) {
        return res.status(401).json({ error: "Missing x-openpay-signature header." });
      }

      const expectedSignature = crypto
        .createHmac("sha256", webhookSecret)
        .update(rawBody)
        .digest("hex");

      if (!safeTimingEqualHex(receivedSignature, expectedSignature)) {
        return res.status(401).json({ error: "Invalid webhook signature." });
      }

      const payload = JSON.parse(rawBody.toString("utf8"));
      const event = payload.event;
      const payment = payload.payment || payload.data?.payment || payload.data || {};

      if (event === "payment.captured" && payment.orderId) {
        const order = markOrderPaidIdempotent(
          payment.orderId,
          payment.paymentId || payment.id || null,
          "webhook"
        );
        return res.status(200).json({
          received: true,
          event,
          orderId: order.orderId,
          status: order.status,
        });
      }

      return res.status(200).json({ received: true, event: event || "ignored" });
    } catch (err) {
      console.error("[Webhook Error]", err);
      return res.status(400).json({ error: "Invalid webhook payload." });
    }
  }
);

app.use(express.json());
app.use(express.static(path.join(process.cwd(), "public")));

app.get("/api/product", (_req, res) => {
  res.json({ product: PRODUCTS["ebook-199"] });
});

/**
 * WhatsApp OTP Step 1: POST /api/otp/send
 * Calls POST https://openwa-pay.onrender.com/api/v1/apps/sushil/send-otp
 */
app.post("/api/otp/send", async (req, res) => {
  try {
    const apiKey = getConfiguredApiKey();
    if (!apiKey) {
      return res.status(500).json({
        error: "Server OPENPAY_API_KEY is missing. Add your wa_live_... key in environment variables.",
      });
    }

    const phone = normalizeWhatsAppPhone(req.body?.phone);
    if (!phone) {
      return res.status(400).json({ error: "Please enter a valid 10-digit WhatsApp mobile number." });
    }

    const otpRes = await fetch(
      `${OPENPAY_BASE_URL}/api/v1/apps/${APP_SLUG}/send-otp`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": apiKey,
        },
        body: JSON.stringify({ phone }),
      }
    );

    const otpData = await otpRes.json().catch(() => ({}));
    if (!otpRes.ok || otpData.ok === false || otpData.success === false) {
      console.error("[OpenPay Send OTP Error]", otpRes.status, otpData);
      return res.status(otpRes.status >= 400 ? otpRes.status : 502).json({
        error: otpData.message || otpData.error || "Failed to send WhatsApp OTP.",
      });
    }

    return res.json({
      ok: true,
      phone,
      message: otpData.message || "OTP sent to your WhatsApp number.",
    });
  } catch (err) {
    console.error("[Send OTP Error]", err);
    return res.status(500).json({ error: "Internal server error sending WhatsApp OTP." });
  }
});

/**
 * WhatsApp OTP Step 2: POST /api/otp/verify
 * Calls POST https://openwa-pay.onrender.com/api/v1/apps/sushil/verify-otp
 */
app.post("/api/otp/verify", async (req, res) => {
  try {
    const apiKey = getConfiguredApiKey();
    if (!apiKey) {
      return res.status(500).json({
        verified: false,
        error: "Server OPENPAY_API_KEY is missing.",
      });
    }

    const phone = normalizeWhatsAppPhone(req.body?.phone);
    const otp = String(req.body?.otp || "").replace(/\D/g, "");

    if (!phone) {
      return res.status(400).json({ verified: false, error: "Invalid phone number." });
    }
    if (otp.length < 4 || otp.length > 8) {
      return res.status(400).json({ verified: false, error: "Please enter the valid OTP received on WhatsApp." });
    }

    const verifyRes = await fetch(
      `${OPENPAY_BASE_URL}/api/v1/apps/${APP_SLUG}/verify-otp`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": apiKey,
        },
        body: JSON.stringify({ phone, otp }),
      }
    );

    const verifyData = await verifyRes.json().catch(() => ({}));
    const isVerified =
      verifyRes.ok &&
      verifyData.verified !== false &&
      verifyData.ok !== false &&
      verifyData.success !== false;

    if (!isVerified) {
      console.warn("[OpenPay Verify OTP Failed]", verifyRes.status, verifyData);
      return res.status(400).json({
        verified: false,
        error: verifyData.message || verifyData.error || "Invalid or expired WhatsApp OTP.",
      });
    }

    return res.json({
      verified: true,
      phone,
      otpToken: createOtpToken(phone),
    });
  } catch (err) {
    console.error("[Verify OTP Error]", err);
    return res.status(500).json({ verified: false, error: "Internal server error verifying WhatsApp OTP." });
  }
});

/**
 * 1. Backend Route: POST /api/checkout/create-order
 * - Requires verified WhatsApp OTP token (otpToken) matching customerPhone.
 * - Strictly calculates cart total on the backend from product prices.
 * - Calls POST https://openwa-pay.onrender.com/api/v1/apps/sushil/payments/create
 * - Returns { paymentId, clientToken, orderId, amount } (NEVER exposes OPENPAY_API_KEY).
 */
app.post("/api/checkout/create-order", async (req, res) => {
  try {
    const apiKey = getConfiguredApiKey();
    if (!apiKey) {
      return res.status(500).json({
        error: "Server OPENPAY_API_KEY is missing. Add your wa_live_... key in environment variables.",
      });
    }

    const { items, customerName, customerPhone, otpToken } = req.body || {};
    const cleanName = String(customerName || "").trim();
    const cleanPhone = normalizeWhatsAppPhone(customerPhone);

    if (cleanName.length < 2) {
      return res.status(400).json({ error: "Please enter your full name (at least 2 characters)." });
    }
    if (!cleanPhone) {
      return res.status(400).json({ error: "Please enter a valid 10-digit mobile number." });
    }
    if (!verifyOtpToken(otpToken, cleanPhone)) {
      return res.status(403).json({
        error: "Please verify your WhatsApp number with OTP before proceeding to UPI payment.",
      });
    }

    // Strict backend cart calculation (ignores any client-submitted price/amount)
    const cartItems =
      Array.isArray(items) && items.length > 0
        ? items
        : [{ productId: "ebook-199", quantity: 1 }];

    let amount = 0;
    const normalizedItems = [];

    for (const item of cartItems) {
      const product = PRODUCTS[item?.productId];
      if (!product) {
        return res.status(400).json({ error: `Unknown product: ${item?.productId}` });
      }
      const qty = Math.max(1, Math.min(10, parseInt(item?.quantity, 10) || 1));
      amount += product.price * qty;
      normalizedItems.push({ productId: product.id, quantity: qty, unitPrice: product.price });
    }

    if (amount <= 0) {
      return res.status(400).json({ error: "Cart total must be greater than zero." });
    }

    const orderId = `ORD_${Date.now()}_${crypto.randomBytes(3).toString("hex").toUpperCase()}`;

    const gatewayRes = await fetch(
      `${OPENPAY_BASE_URL}/api/v1/apps/${APP_SLUG}/payments/create`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": apiKey,
        },
        body: JSON.stringify({
          amount,
          orderId,
          customerName: cleanName,
          customerPhone: cleanPhone,
        }),
      }
    );

    const gatewayData = await gatewayRes.json().catch(() => ({}));

    if (!gatewayRes.ok || !gatewayData.paymentId || !gatewayData.clientToken) {
      console.error("[OpenPay Create Error]", gatewayRes.status, gatewayData);
      return res.status(gatewayRes.status >= 400 ? gatewayRes.status : 502).json({
        error: gatewayData.message || gatewayData.error || "Failed to create OpenPay payment session.",
      });
    }

    ordersCache.set(orderId, {
      orderId,
      paymentId: gatewayData.paymentId,
      amount,
      currency: "INR",
      items: normalizedItems,
      customerName: cleanName,
      customerPhone: cleanPhone,
      status: "PENDING",
      createdAt: new Date().toISOString(),
    });

    return res.json({
      paymentId: gatewayData.paymentId,
      clientToken: gatewayData.clientToken,
      orderId,
      amount,
    });
  } catch (err) {
    console.error("[Create Order Error]", err);
    return res.status(500).json({ error: "Internal server error creating checkout order." });
  }
});

/**
 * 3. Backend Route: POST /api/checkout/verify
 * - Calls POST https://openwa-pay.onrender.com/api/v1/apps/sushil/payments/${paymentId}/verify
 * - Only marks the order PAID if response.verified === true.
 */
app.post("/api/checkout/verify", async (req, res) => {
  try {
    const apiKey = process.env.OPENPAY_API_KEY || "";
    if (!apiKey || apiKey.includes("your_api_key")) {
      return res.status(500).json({
        verified: false,
        error: "Server OPENPAY_API_KEY is missing.",
      });
    }

    const { paymentId, signature, orderId: clientOrderId } = req.body || {};

    if (!paymentId || !signature) {
      return res.status(400).json({
        verified: false,
        error: "Missing paymentId or signature for verification.",
      });
    }

    const verifyRes = await fetch(
      `${OPENPAY_BASE_URL}/api/v1/apps/${APP_SLUG}/payments/${encodeURIComponent(paymentId)}/verify`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": apiKey,
        },
        body: JSON.stringify({ signature }),
      }
    );

    const verifyData = await verifyRes.json().catch(() => ({}));

    if (!verifyRes.ok || verifyData.verified !== true) {
      console.warn("[OpenPay Verify Failed]", verifyRes.status, verifyData);
      return res.status(400).json({
        verified: false,
        error: verifyData.message || verifyData.error || "Payment verification failed.",
      });
    }

    const cachedByPayment = Array.from(ordersCache.values()).find((o) => o.paymentId === paymentId);
    const resolvedOrderId =
      cachedByPayment?.orderId || verifyData.orderId || clientOrderId || `ORD_${paymentId}`;

    const paidOrder = markOrderPaidIdempotent(resolvedOrderId, paymentId, "verify_api");

    return res.json({
      verified: true,
      status: paidOrder.status,
      orderId: paidOrder.orderId,
      paymentId: paidOrder.paymentId,
      amount: paidOrder.amount,
      downloadToken: paidOrder.downloadToken,
      downloadUrl: `/api/ebook/download?orderId=${encodeURIComponent(paidOrder.orderId)}&token=${encodeURIComponent(paidOrder.downloadToken)}`,
    });
  } catch (err) {
    console.error("[Verify Payment Error]", err);
    return res.status(500).json({ verified: false, error: "Internal server error verifying payment." });
  }
});

/**
 * Check order status (works across Vercel cold starts via stateless token OR in-memory cache)
 */
app.get("/api/orders/:orderId/status", (req, res) => {
  const { orderId } = req.params;
  const { paymentId, token } = req.query;

  if (token) {
    const decoded = verifyDownloadToken(String(token), orderId);
    if (decoded) {
      return res.json({
        orderId,
        status: "PAID",
        verified: true,
        downloadToken: String(token),
        downloadUrl: `/api/ebook/download?orderId=${encodeURIComponent(orderId)}&token=${encodeURIComponent(String(token))}`,
      });
    }
  }

  const order = ordersCache.get(orderId);
  if (!order) {
    return res.status(404).json({ error: "Order not found." });
  }

  if (order.status === "PAID" && paymentId && order.paymentId === paymentId) {
    return res.json({
      orderId: order.orderId,
      status: order.status,
      verified: true,
      downloadToken: order.downloadToken,
      downloadUrl: `/api/ebook/download?orderId=${encodeURIComponent(order.orderId)}&token=${encodeURIComponent(order.downloadToken)}`,
    });
  }

  return res.json({
    orderId: order.orderId,
    status: order.status,
    verified: order.status === "PAID",
  });
});

/**
 * Protected E-Book PDF download endpoint — unlocked only when signed token verifies PAID status
 */
app.get("/api/ebook/download", (req, res) => {
  const { orderId, token } = req.query;

  if (!orderId || !token) {
    return res.status(403).json({ error: "Payment required to download this E-Book." });
  }

  const verifiedToken = verifyDownloadToken(String(token), String(orderId));
  if (!verifiedToken) {
    return res.status(403).json({ error: "Invalid or unverified download token." });
  }

  const pdfPath = resolveEbookPdfPath();
  if (!fs.existsSync(pdfPath)) {
    return res.status(404).json({ error: "E-Book PDF file not found on server." });
  }

  const filename = PRODUCTS["ebook-199"].filename;
  res.setHeader("Content-Type", "application/pdf");
  res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
  return fs.createReadStream(pdfPath).pipe(res);
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`E-Book Store running at http://localhost:${PORT}`);
    if (!OPENPAY_API_KEY || OPENPAY_API_KEY.includes("your_api_key")) {
      console.warn("WARNING: OPENPAY_API_KEY is not set in .env. Set wa_live_... before testing live payments.");
    }
    if (!OPENPAY_WEBHOOK_SECRET || OPENPAY_WEBHOOK_SECRET.includes("your_webhook_secret")) {
      console.warn("WARNING: OPENPAY_WEBHOOK_SECRET is not set in .env. Webhook verification requires whsec_...");
    }
  });
}

module.exports = app;
