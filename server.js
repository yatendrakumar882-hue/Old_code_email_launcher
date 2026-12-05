
import "dotenv/config";

import express from "express";
import nodemailer from "nodemailer";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

const app = express();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const SITE_PASSWORD = process.env.SITE_PASSWORD || "";
const SESSION_SECRET = process.env.SESSION_SECRET || "";
const APP_ORIGIN = process.env.APP_ORIGIN || "";

const SESSION_COOKIE = "secure_mail_session";
const SESSION_MAX_AGE = 60 * 60; // 1 hour

const SMTP_HOST = "smtp.gmail.com";
const SMTP_PORT = 587;

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

app.disable("x-powered-by");
app.set("trust proxy", 1);

app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false, limit: "1mb" }));

app.use(
  express.static(path.join(__dirname, "public"), {
    index: "index.html",
    dotfiles: "ignore"
  })
);

// --------------------
// Environment checks
// --------------------

function checkConfiguration() {
  const missing = [];

  if (!SITE_PASSWORD) {
    missing.push("SITE_PASSWORD");
  }

  if (SESSION_SECRET.length < 32) {
    missing.push("SESSION_SECRET (minimum 32 characters)");
  }

  if (!APP_ORIGIN) {
    missing.push("APP_ORIGIN");
  }

  if (missing.length) {
    console.error("Missing configuration:", missing.join(", "));
  }
}

checkConfiguration();

// --------------------
// Origin protection
// --------------------

function getAllowedOrigins() {
  return APP_ORIGIN
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean)
    .map((item) => {
      try {
        return new URL(item).origin;
      } catch {
        return null;
      }
    })
    .filter(Boolean);
}

function isValidOrigin(req) {
  const origin = req.headers.origin;

  if (!origin || typeof origin !== "string") {
    return false;
  }

  let requestOrigin;

  try {
    requestOrigin = new URL(origin).origin;
  } catch {
    return false;
  }

  return getAllowedOrigins().includes(requestOrigin);
}

function requireValidOrigin(req, res, next) {
  if (!isValidOrigin(req)) {
    return res.status(403).json({
      success: false,
      ok: false,
      error: "Invalid request origin."
    });
  }

  next();
}

// Apply to all API POST requests.
// Same-origin browser requests send the Origin header.
app.use("/api", (req, res, next) => {
  if (req.method === "POST") {
    return requireValidOrigin(req, res, next);
  }

  next();
});

// --------------------
// Signed session cookie
// --------------------

function createSignature(value) {
  return crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(value)
    .digest("base64url");
}

function createSessionToken() {
  const payload = {
    authenticated: true,
    expiresAt: Math.floor(Date.now() / 1000) + SESSION_MAX_AGE
  };

  const encodedPayload = Buffer
    .from(JSON.stringify(payload))
    .toString("base64url");

  const signature = createSignature(encodedPayload);

  return `${encodedPayload}.${signature}`;
}

function safeEqual(a, b) {
  const first = Buffer.from(String(a));
  const second = Buffer.from(String(b));

  if (first.length !== second.length) {
    return false;
  }

  return crypto.timingSafeEqual(first, second);
}

function readCookie(req, cookieName) {
  const cookieHeader = req.headers.cookie || "";

  for (const part of cookieHeader.split(";")) {
    const trimmed = part.trim();
    const separator = trimmed.indexOf("=");

    if (separator < 0) continue;

    const name = trimmed.slice(0, separator);
    const value = trimmed.slice(separator + 1);

    if (name === cookieName) {
      return decodeURIComponent(value);
    }
  }

  return null;
}

function verifySessionToken(token) {
  if (!token || !SESSION_SECRET) {
    return false;
  }

  const parts = token.split(".");

  if (parts.length !== 2) {
    return false;
  }

  const [encodedPayload, receivedSignature] = parts;
  const expectedSignature = createSignature(encodedPayload);

  if (!safeEqual(receivedSignature, expectedSignature)) {
    return false;
  }

  try {
    const payload = JSON.parse(
      Buffer.from(encodedPayload, "base64url").toString("utf8")
    );

    const now = Math.floor(Date.now() / 1000);

    return (
      payload.authenticated === true &&
      Number(payload.expiresAt) > now
    );
  } catch {
    return false;
  }
}

function setSessionCookie(res) {
  const token = createSessionToken();

  res.cookie(SESSION_COOKIE, token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge: SESSION_MAX_AGE * 1000
  });
}

function clearSessionCookie(res) {
  res.clearCookie(SESSION_COOKIE, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/"
  });
}

function requireLogin(req, res, next) {
  const token = readCookie(req, SESSION_COOKIE);

  if (!verifySessionToken(token)) {
    clearSessionCookie(res);

    return res.status(401).json({
      success: false,
      ok: false,
      error: "Login required."
    });
  }

  next();
}

// --------------------
// Password comparison
// --------------------

function verifyPassword(inputPassword) {
  if (!SITE_PASSWORD || typeof inputPassword !== "string") {
    return false;
  }

  return safeEqual(inputPassword, SITE_PASSWORD);
}

// --------------------
// Email validation
// --------------------

function normalizeEmail(value) {
  if (typeof value !== "string") {
    return "";
  }

  return value.trim().toLowerCase();
}

function isValidEmail(value) {
  return (
    typeof value === "string" &&
    value.length <= 254 &&
    EMAIL_REGEX.test(value)
  );
}

function cleanText(value, maxLength = 500) {
  if (typeof value !== "string") {
    return "";
  }

  return value
    .replace(/[\u0000-\u001F\u007F]/g, " ")
    .trim()
    .slice(0, maxLength);
}

// --------------------
// Turnstile verification
// --------------------

async function verifyTurnstile(token, remoteIp) {
  const secret = process.env.TURNSTILE_SECRET_KEY || "";

  // If Turnstile is configured, a valid token is required.
  if (!secret) {
    return true;
  }

  if (!token || typeof token !== "string") {
    return false;
  }

  try {
    const formData = new URLSearchParams();

    formData.append("secret", secret);
    formData.append("response", token);

    if (remoteIp) {
      formData.append("remoteip", remoteIp);
    }

    const response = await fetch(
      "https://challenges.cloudflare.com/turnstile/v0/siteverify",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: formData,
        signal: AbortSignal.timeout(10000)
      }
    );

    if (!response.ok) {
      return false;
    }

    const result = await response.json();

    return result.success === true;
  } catch {
    return false;
  }
}

// --------------------
// SMTP transporter
// --------------------

function createTransporter(email, appPassword) {
  return nodemailer.createTransport({
    host: SMTP_HOST,
    port: SMTP_PORT,
    secure: false,
    requireTLS: true,

    auth: {
      user: email,
      pass: appPassword
    },

    connectionTimeout: 20000,
    greetingTimeout: 20000,
    socketTimeout: 30000
  });
}

// --------------------
// Login
// --------------------

app.post("/api/auth", (req, res) => {
  const password = req.body?.password;

  if (!verifyPassword(password)) {
    return res.status(401).json({
      success: false,
      ok: false,
      message: "Incorrect password."
    });
  }

  setSessionCookie(res);

  return res.json({
    success: true,
    ok: true,
    message: "Authorized"
  });
});

// --------------------
// Check login status
// --------------------

app.get("/api/session", requireLogin, (req, res) => {
  return res.json({
    success: true,
    ok: true,
    authenticated: true
  });
});

// --------------------
// Logout
// --------------------

app.post("/api/logout", requireLogin, (req, res) => {
  clearSessionCookie(res);

  return res.json({
    success: true,
    ok: true,
    message: "Logged out."
  });
});

// --------------------
// SMTP verification
// --------------------

app.post("/api/verify", requireLogin, async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const appPassword = String(req.body?.appPassword || "");
  const cfToken = req.body?.cfToken || "";

  if (!isValidEmail(email) || !appPassword.trim()) {
    return res.status(400).json({
      success: false,
      ok: false,
      message: "Valid Gmail and App Password are required."
    });
  }

  const clientIp = req.ip;

  const humanVerified = await verifyTurnstile(
    cfToken,
    clientIp
  );

  if (!humanVerified) {
    return res.status(403).json({
      success: false,
      ok: false,
      message: "Security verification failed."
    });
  }

  const transporter = createTransporter(
    email,
    appPassword.replace(/\s+/g, "")
  );

  try {
    await transporter.verify();

    return res.json({
      success: true,
      ok: true,
      message: "SMTP verified successfully."
    });
  } catch {
    return res.status(401).json({
      success: false,
      ok: false,
      message: "SMTP authentication failed. Check Gmail and App Password."
    });
  } finally {
    transporter.close();
  }
});

// --------------------
// Send one consent-based email
// --------------------

app.post("/api/send-stream", requireLogin, async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const appPassword = String(req.body?.appPassword || "");
  const senderName = cleanText(req.body?.senderName, 100);
  const subject = cleanText(req.body?.subject, 200);
  const messageBody = cleanText(req.body?.messageBody, 20000);
  const recipients = req.body?.recipients;
  const cfToken = req.body?.cfToken || "";

  if (!isValidEmail(email) || !appPassword.trim()) {
    return res.status(400).json({
      success: false,
      error: "Valid Gmail and App Password are required."
    });
  }

  // One recipient per request.
  if (!Array.isArray(recipients) || recipients.length !== 1) {
    return res.status(400).json({
      success: false,
      error: "Send to one recipient per request."
    });
  }

  const recipientInput = recipients[0];

  const recipientEmail = normalizeEmail(
    typeof recipientInput === "string"
      ? recipientInput
      : recipientInput?.email
  );

  if (!isValidEmail(recipientEmail)) {
    return res.status(400).json({
      success: false,
      error: "Invalid recipient email."
    });
  }

  if (!subject || !messageBody) {
    return res.status(400).json({
      success: false,
      error: "Subject and message are required."
    });
  }

  if (req.body?.consentConfirmed !== true) {
    return res.status(400).json({
      success: false,
      error: "Confirm that the recipient agreed to receive this email."
    });
  }

  const humanVerified = await verifyTurnstile(
    cfToken,
    req.ip
  );

  if (!humanVerified) {
    return res.status(403).json({
      success: false,
      error: "Security verification failed."
    });
  }

  const transporter = createTransporter(
    email,
    appPassword.replace(/\s+/g, "")
  );

  try {
    await transporter.sendMail({
      from: senderName
        ? `"${senderName}" <${email}>`
        : email,

      to: recipientEmail,
      replyTo: email,
      subject,
      text: messageBody
    });

    return res.json({
      success: true,
      ok: true,
      recipient: recipientEmail,
      message: "SMTP accepted the message."
    });
  } catch {
    return res.status(502).json({
      success: false,
      ok: false,
      recipient: recipientEmail,
      error: "SMTP could not send the message. Check credentials or Gmail limits."
    });
  } finally {
    transporter.close();
  }
});

// --------------------
// Stop endpoint
// --------------------

app.post("/api/stop", requireLogin, (req, res) => {
  return res.json({
    success: true,
    message: "No active single-recipient send is running."
  });
});

// --------------------
// API not found
// --------------------

app.use("/api", (req, res) => {
  res.status(404).json({
    success: false,
    ok: false,
    error: "API endpoint not found."
  });
});

// --------------------
// Page fallback
// --------------------

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

// --------------------
// Error handler
// --------------------

app.use((error, req, res, next) => {
  console.error("Server error:", error.message);

  if (res.headersSent) {
    return next(error);
  }

  res.status(500).json({
    success: false,
    ok: false,
    error: "Internal server error."
  });
});

// --------------------
// Local server / Vercel
// --------------------

if (process.env.VERCEL !== "1") {
  app.listen(PORT, () => {
    console.log(`Secure Mail Console running on port ${PORT}`);
  });
}

export default app;
