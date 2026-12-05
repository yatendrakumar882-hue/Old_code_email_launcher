
import "dotenv/config";
import express from "express";
import nodemailer from "nodemailer";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

const app = express();
const __dirname = path.dirname(fileURLToPath(import.meta.url));

app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(express.json({ limit: "2mb" }));
app.use(express.static(path.join(__dirname, "public")));

const SITE_PASSWORD = process.env.SITE_PASSWORD || "";
const SESSION_SECRET = process.env.SESSION_SECRET || "";
const APP_ORIGIN = process.env.APP_ORIGIN || "";
const COOKIE_NAME = "secure_mail_session";
const SESSION_MS = 60 * 60 * 1000;

function normalizeOrigin(value) {
  try {
    return new URL(value).origin;
  } catch {
    return "";
  }
}

function isAllowedOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return false;

  const requestOrigin = normalizeOrigin(origin);
  if (!requestOrigin) return false;

  const allowed = APP_ORIGIN
    .split(",")
    .map(value => normalizeOrigin(value.trim()))
    .filter(Boolean);

  // Same-host check is also required.
  const host = String(req.headers.host || "").toLowerCase();
  let originHost = "";

  try {
    originHost = new URL(origin).host.toLowerCase();
  } catch {
    return false;
  }

  if (host && originHost === host) {
    return true;
  }

  return allowed.includes(requestOrigin);
}

function requireOrigin(req, res, next) {
  if (!isAllowedOrigin(req)) {
    return res.status(403).json({
      ok: false,
      error: "Invalid request origin."
    });
  }
  next();
}

function sign(value) {
  return crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(value)
    .digest("base64url");
}

function createToken() {
  const payload = Buffer.from(JSON.stringify({
    authenticated: true,
    expires: Date.now() + SESSION_MS
  })).toString("base64url");

  return `${payload}.${sign(payload)}`;
}

function getCookie(req) {
  const header = req.headers.cookie || "";

  for (const item of header.split(";")) {
    const part = item.trim();
    const index = part.indexOf("=");

    if (index < 0) continue;

    if (part.slice(0, index) === COOKIE_NAME) {
      try {
        return decodeURIComponent(part.slice(index + 1));
      } catch {
        return "";
      }
    }
  }

  return "";
}

function verifyToken(token) {
  if (!token || SESSION_SECRET.length < 32) return false;

  const parts = token.split(".");
  if (parts.length !== 2) return false;

  const [payload, received] = parts;
  const expected = sign(payload);

  const a = Buffer.from(received);
  const b = Buffer.from(expected);

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return false;
  }

  try {
    const data = JSON.parse(
      Buffer.from(payload, "base64url").toString("utf8")
    );

    return data.authenticated === true && data.expires > Date.now();
  } catch {
    return false;
  }
}

function setLoginCookie(res) {
  res.cookie(COOKIE_NAME, createToken(), {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge: SESSION_MS
  });
}

function clearLoginCookie(res) {
  res.clearCookie(COOKIE_NAME, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/"
  });
}

function isLoggedIn(req) {
  return verifyToken(getCookie(req));
}

function requireLogin(req, res, next) {
  if (!isLoggedIn(req)) {
    return res.status(401).json({
      ok: false,
      error: "Login required."
    });
  }
  next();
}

function safeEqualStrings(a, b) {
  const first = Buffer.from(String(a));
  const second = Buffer.from(String(b));

  return first.length === second.length &&
    crypto.timingSafeEqual(first, second);
}

function validEmail(value) {
  return typeof value === "string" &&
    value.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

function createTransporter(email, appPassword) {
  return nodemailer.createTransport({
    host: "smtp.gmail.com",
    port: 587,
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

function sanitizeHtml(html) {
  if (typeof html !== "string") return "";

  return html
    .slice(0, 100000)
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, "")
    .replace(/<iframe\b[^>]*>[\s\S]*?<\/iframe>/gi, "")
    .replace(/\s+on\w+\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, "")
    .replace(/javascript\s*:/gi, "");
}

function htmlToText(html) {
  return String(html || "")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/p>/gi, "\n\n")
    .replace(/<[^>]+>/g, "")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .trim();
}

// Origin validation applies to API POST requests.
app.use("/api", (req, res, next) => {
  if (req.method === "POST") return requireOrigin(req, res, next);
  next();
});

app.get("/api/status", (req, res) => {
  res.json({ authenticated: isLoggedIn(req) });
});

app.post("/api/auth", (req, res) => {
  if (!SITE_PASSWORD || SESSION_SECRET.length < 32) {
    return res.status(500).json({
      ok: false,
      error: "Login is not configured on the server."
    });
  }

  const password = String(req.body?.password || "");

  if (!safeEqualStrings(password, SITE_PASSWORD)) {
    return res.status(401).json({
      ok: false,
      error: "Incorrect password."
    });
  }

  setLoginCookie(res);
  res.json({ ok: true });
});

app.post("/api/logout", requireLogin, (req, res) => {
  clearLoginCookie(res);
  res.json({ ok: true });
});

app.post("/api/verify-gmail", requireLogin, async (req, res) => {
  const email = String(req.body?.email || "").trim();
  const appPassword = String(req.body?.appPassword || "")
    .replace(/\s+/g, "");

  if (!validEmail(email) || !appPassword) {
    return res.status(400).json({
      ok: false,
      error: "Enter a valid Gmail and App Password."
    });
  }

  const transporter = createTransporter(email, appPassword);

  try {
    await transporter.verify();
    res.json({
      ok: true,
      message: "Gmail SMTP verified successfully."
    });
  } catch (error) {
    console.error("SMTP verify error:", error.message);
    res.status(401).json({
      ok: false,
      error: "Gmail verification failed. Check your App Password."
    });
  } finally {
    transporter.close();
  }
});

app.post("/api/send", requireLogin, async (req, res) => {
  const email = String(req.body?.email || "").trim();
  const appPassword = String(req.body?.appPassword || "")
    .replace(/\s+/g, "");
  const recipient = String(req.body?.recipient || "").trim();
  const senderName = String(req.body?.senderName || "").trim().slice(0, 120);
  const subject = String(req.body?.subject || "").trim().slice(0, 250);
  const consent = req.body?.consent === true;
  const isHtml = req.body?.isHtml === true;

  if (!validEmail(email) || !validEmail(recipient) ||
      !appPassword || !subject || !consent) {
    return res.status(400).json({
      ok: false,
      error: "Check sender, recipient, subject and recipient consent."
    });
  }

  const rawBody = String(req.body?.body || "").slice(0, 100000);
  const html = isHtml ? sanitizeHtml(rawBody) : "";
  const text = isHtml ? htmlToText(html) : rawBody;

  if (!text.trim()) {
    return res.status(400).json({
      ok: false,
      error: "Message body is empty."
    });
  }

  const transporter = createTransporter(email, appPassword);

  try {
    const result = await transporter.sendMail({
      from: senderName
        ? `"${senderName.replace(/["\\]/g, "")}" <${email}>`
        : email,
      to: recipient,
      subject,
      text,
      ...(isHtml ? { html } : {})
    });

    res.json({
      ok: true,
      message: "SMTP accepted the message. Inbox placement is not guaranteed.",
      messageId: result.messageId
    });
  } catch (error) {
    console.error("SMTP send error:", error.message);
    res.status(502).json({
      ok: false,
      error: "SMTP send failed. Check Gmail credentials or sending limits."
    });
  } finally {
    transporter.close();
  }
});

app.get("/api/health", (req, res) => {
  res.json({ ok: true });
});

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.use((error, req, res, next) => {
  console.error("Unhandled server error:", error.message);

  if (res.headersSent) return next(error);

  res.status(500).json({
    ok: false,
    error: "Internal server error."
  });
});

export default app;

if (process.env.VERCEL !== "1") {
  const port = Number(process.env.PORT || 3000);
  app.listen(port, () => {
    console.log(`Secure Mail Console running on ${port}`);
  });
}
