
import "dotenv/config";
import express from "express";
import nodemailer from "nodemailer";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

const app = express();
const PORT = process.env.PORT || 3000;

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

app.disable("x-powered-by");
app.set("trust proxy", 1);

app.use(express.json({ limit: "200kb" }));
app.use(express.urlencoded({ extended: false, limit: "200kb" }));

app.use(express.static(path.join(__dirname, "public")));

const SITE_PASSWORD = process.env.SITE_PASSWORD || "";
const SESSION_SECRET = process.env.SESSION_SECRET || "";
const APP_ORIGIN = process.env.APP_ORIGIN || "";

const SESSION_COOKIE = "secure_mail_session";
const SESSION_MAX_AGE = 60 * 60 * 1000;

const sessionSecretIsValid =
  Buffer.byteLength(SESSION_SECRET, "utf8") >= 32;

function safeEqual(a, b) {
  const first = Buffer.from(String(a));
  const second = Buffer.from(String(b));

  if (first.length !== second.length) {
    return false;
  }

  return crypto.timingSafeEqual(first, second);
}

function sign(value) {
  return crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(value)
    .digest("base64url");
}

function createSessionToken() {
  const payload = {
    exp: Date.now() + SESSION_MAX_AGE,
    nonce: crypto.randomBytes(16).toString("hex"),
  };

  const encoded = Buffer.from(JSON.stringify(payload)).toString(
    "base64url"
  );

  return `${encoded}.${sign(encoded)}`;
}

function verifySessionToken(token) {
  if (!sessionSecretIsValid || !token) {
    return false;
  }

  const parts = String(token).split(".");

  if (parts.length !== 2) {
    return false;
  }

  const [encoded, signature] = parts;

  if (!safeEqual(sign(encoded), signature)) {
    return false;
  }

  try {
    const payload = JSON.parse(
      Buffer.from(encoded, "base64url").toString("utf8")
    );

    return Number(payload.exp) > Date.now();
  } catch {
    return false;
  }
}

function getCookie(req, name) {
  const cookieHeader = req.headers.cookie || "";

  for (const item of cookieHeader.split(";")) {
    const trimmed = item.trim();
    const index = trimmed.indexOf("=");

    if (index < 0) continue;

    const key = trimmed.slice(0, index);
    const value = trimmed.slice(index + 1);

    if (key === name) {
      return decodeURIComponent(value);
    }
  }

  return "";
}

function setSessionCookie(res, token) {
  const secure = process.env.NODE_ENV === "production";

  res.cookie(SESSION_COOKIE, token, {
    httpOnly: true,
    secure,
    sameSite: "strict",
    path: "/",
    maxAge: SESSION_MAX_AGE,
  });
}

function clearSessionCookie(res) {
  const secure = process.env.NODE_ENV === "production";

  res.clearCookie(SESSION_COOKIE, {
    httpOnly: true,
    secure,
    sameSite: "strict",
    path: "/",
  });
}

function isAuthenticated(req) {
  return verifySessionToken(getCookie(req, SESSION_COOKIE));
}

function requireAuth(req, res, next) {
  if (!isAuthenticated(req)) {
    return res.status(401).json({
      ok: false,
      error: "Please login first.",
    });
  }

  next();
}

function checkOrigin(req, res, next) {
  const origin = req.get("origin");

  // Allow requests without Origin from non-browser clients.
  if (!origin) {
    return next();
  }

  let originUrl;
  try {
    originUrl = new URL(origin);
  } catch {
    return res.status(403).json({
      ok: false,
      error: "Invalid request origin.",
    });
  }

  if (APP_ORIGIN) {
    try {
      const configured = new URL(APP_ORIGIN);

      if (originUrl.origin !== configured.origin) {
        return res.status(403).json({
          ok: false,
          error: "Request origin is not allowed.",
        });
      }
    } catch {
      return res.status(500).json({
        ok: false,
        error: "APP_ORIGIN is not a valid URL.",
      });
    }
  } else {
    const host = req.get("host");

    if (host && originUrl.host !== host) {
      return res.status(403).json({
        ok: false,
        error: "Request origin is not allowed.",
      });
    }
  }

  next();
}

function validEmail(value) {
  if (typeof value !== "string") return false;

  const email = value.trim();

  if (email.length > 254) return false;

  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function cleanHeader(value, maxLength = 180) {
  return String(value || "")
    .replace(/[\r\n]+/g, " ")
    .trim()
    .slice(0, maxLength);
}

function htmlToPlainText(value) {
  return String(value || "")
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, "")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, "")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|li|h[1-6])\s*>/gi, "\n")
    .replace(/<[^>]*>/g, "")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function getSmtpTransport(email, appPassword) {
  return nodemailer.createTransport({
    host: "smtp.gmail.com",
    port: 587,
    secure: false,
    requireTLS: true,
    connectionTimeout: 20000,
    greetingTimeout: 20000,
    socketTimeout: 30000,
    auth: {
      user: email,
      pass: appPassword,
    },
  });
}

// Simple in-memory login attempt limiter.
// Vercel serverless instances may not share this counter.
const loginAttempts = new Map();

function checkLoginLimit(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip);

  if (!entry || now - entry.start > 10 * 60 * 1000) {
    loginAttempts.set(ip, {
      start: now,
      count: 25,
    });
    return true;
  }

  if (entry.count >= 10) {
    return false;
  }

  entry.count += 25;
  return true;
}

// Status
app.get("/api/status", (req, res) => {
  res.set("Cache-Control", "no-store");

  res.json({
    ok: true,
    authenticated: isAuthenticated(req),
    configured: Boolean(
      SITE_PASSWORD && sessionSecretIsValid
    ),
  });
});

// Login
app.post("/api/auth", checkOrigin, (req, res) => {
  const ip = req.ip || "unknown";

  if (!checkLoginLimit(ip)) {
    return res.status(429).json({
      ok: false,
      error: "Too many login attempts. Try again later.",
    });
  }

  if (!SITE_PASSWORD || !sessionSecretIsValid) {
    return res.status(500).json({
      ok: false,
      error:
        "Server configuration missing. Check SITE_PASSWORD and SESSION_SECRET.",
    });
  }

  const password = String(
    req.body?.password || req.body?.sitePassword || ""
  );

  if (!safeEqual(password, SITE_PASSWORD)) {
    return res.status(401).json({
      ok: false,
      error: "Incorrect password.",
    });
  }

  const token = createSessionToken();
  setSessionCookie(res, token);

  res.json({
    ok: true,
    message: "Login successful.",
  });
});

// Logout
app.post("/api/logout", checkOrigin, (req, res) => {
  clearSessionCookie(res);

  res.json({
    ok: true,
    message: "Logged out.",
  });
});

// Verify Gmail SMTP credentials
app.post(
  "/api/verify-gmail",
  checkOrigin,
  requireAuth,
  async (req, res) => {
    const email = String(req.body?.email || "").trim();
    const appPassword = String(
      req.body?.appPassword || ""
    ).replace(/\s/g, "");

    if (!validEmail(email) || !appPassword) {
      return res.status(400).json({
        ok: false,
        error: "Enter a valid Gmail address and App Password.",
      });
    }

    let transporter;

    try {
      transporter = getSmtpTransport(email, appPassword);
      await transporter.verify();

      return res.json({
        ok: true,
        message: "Gmail SMTP connection verified.",
      });
    } catch (error) {
      console.error("Gmail verification failed:", error.message);

      return res.status(400).json({
        ok: false,
        error:
          "Gmail SMTP verification failed. Check the Gmail address and App Password.",
      });
    } finally {
      if (transporter) {
        transporter.close();
      }
    }
  }
);

// Send one email to one recipient.
// Use only for recipients who have explicitly agreed to receive it.
app.post(
  "/api/send",
  checkOrigin,
  requireAuth,
  async (req, res) => {
    const senderName = cleanHeader(req.body?.senderName, 100);
    const email = String(req.body?.email || "").trim();
    const appPassword = String(
      req.body?.appPassword || ""
    ).replace(/\s/g, "");

    const recipient = String(
      req.body?.recipient || ""
    ).trim();

    const subject = cleanHeader(req.body?.subject, 200);
    const rawBody = String(req.body?.body || "");
    const consent = req.body?.consent === true;

    if (!validEmail(email)) {
      return res.status(400).json({
        ok: false,
        error: "Invalid Gmail sender address.",
      });
    }

    if (!appPassword) {
      return res.status(400).json({
        ok: false,
        error: "Gmail App Password is required.",
      });
    }

    if (!validEmail(recipient)) {
      return res.status(400).json({
        ok: false,
        error: "Invalid recipient email address.",
      });
    }

    if (!subject) {
      return res.status(400).json({
        ok: false,
        error: "Email subject is required.",
      });
    }

    if (!rawBody.trim() || rawBody.length > 100000) {
      return res.status(400).json({
        ok: false,
        error: "Email body is empty or too large.",
      });
    }

    if (!consent) {
      return res.status(400).json({
        ok: false,
        error:
          "Confirm that the recipient has agreed to receive this email.",
      });
    }

    const textBody = htmlToPlainText(rawBody);

    if (!textBody) {
      return res.status(400).json({
        ok: false,
        error: "Email body contains no readable text.",
      });
    }

    let transporter;

    try {
      transporter = getSmtpTransport(email, appPassword);

      const info = await transporter.sendMail({
        from: senderName
          ? `"${senderName}" <${email}>`
          : email,
        to: recipient,
        subject,
        text: textBody,
      });

      const accepted = Array.isArray(info.accepted)
        ? info.accepted
        : [];

      const rejected = Array.isArray(info.rejected)
        ? info.rejected
        : [];

      if (
        accepted.length === 0 ||
        rejected.length > 0
      ) {
        return res.status(502).json({
          ok: false,
          error: "SMTP did not accept the recipient.",
          accepted,
          rejected,
        });
      }

      return res.json({
        ok: true,
        message:
          "SMTP accepted the message. Inbox placement is not guaranteed.",
        accepted,
        rejected,
        messageId: info.messageId,
      });
    } catch (error) {
      console.error("Email send failed:", error.message);

      return res.status(502).json({
        ok: false,
        error:
          "Email sending failed. Check Gmail credentials and SMTP settings.",
      });
    } finally {
      if (transporter) {
        transporter.close();
      }
    }
  }
);

// Health check
app.get("/api/health", (req, res) => {
  res.json({
    ok: true,
    status: "running",
  });
});

// Serve the frontend for non-API routes
app.get("*", (req, res, next) => {
  if (req.path.startsWith("/api/")) {
    return next();
  }

  res.sendFile(path.join(__dirname, "public", "index.html"));
});

// Error handler
app.use((error, req, res, next) => {
  console.error("Server error:", error.message);

  if (res.headersSent) {
    return next(error);
  }

  res.status(500).json({
    ok: false,
    error: "Internal server error.",
  });
});

// Vercel imports this Express app.
// Local development starts a server.
if (process.env.NODE_ENV !== "production") {
  app.listen(PORT, () => {
    console.log(`Server running at http://localhost:${PORT}`);
  });
}

export default app;
