
import "dotenv/config";
import express from "express";
import nodemailer from "nodemailer";
import sanitizeHtml from "sanitize-html";
import { convert } from "html-to-text";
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

// --------------------------------------------------
// Origin validation
// --------------------------------------------------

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

  const allowedOrigins = APP_ORIGIN
    .split(",")
    .map(value => normalizeOrigin(value.trim()))
    .filter(Boolean);

  const host = String(req.headers.host || "").toLowerCase();

  let originHost = "";

  try {
    originHost = new URL(origin).host.toLowerCase();
  } catch {
    return false;
  }

  // Allow same-host requests.
  if (host && originHost === host) {
    return true;
  }

  return allowedOrigins.includes(requestOrigin);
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

// --------------------------------------------------
// Session token
// --------------------------------------------------

function sign(value) {
  return crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(value)
    .digest("base64url");
}

function createToken() {
  const payload = Buffer.from(
    JSON.stringify({
      authenticated: true,
      expires: Date.now() + SESSION_MS
    })
  ).toString("base64url");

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
  if (!token || SESSION_SECRET.length < 32) {
    return false;
  }

  const parts = token.split(".");

  if (parts.length !== 2) {
    return false;
  }

  const [payload, received] = parts;
  const expected = sign(payload);

  const receivedBuffer = Buffer.from(received);
  const expectedBuffer = Buffer.from(expected);

  if (
    receivedBuffer.length !== expectedBuffer.length ||
    !crypto.timingSafeEqual(receivedBuffer, expectedBuffer)
  ) {
    return false;
  }

  try {
    const data = JSON.parse(
      Buffer.from(payload, "base64url").toString("utf8")
    );

    return (
      data.authenticated === true &&
      Number.isFinite(data.expires) &&
      data.expires > Date.now()
    );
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

// --------------------------------------------------
// Validation helpers
// --------------------------------------------------

function safeEqualStrings(a, b) {
  const first = Buffer.from(String(a));
  const second = Buffer.from(String(b));

  return (
    first.length === second.length &&
    crypto.timingSafeEqual(first, second)
  );
}

function validEmail(value) {
  if (typeof value !== "string") return false;

  const email = value.trim();

  if (email.length > 254) return false;

  if (/[\r\n\s]/.test(email)) return false;

  const parts = email.split("@");

  if (parts.length !== 2) return false;

  const [local, domain] = parts;

  if (!local || !domain) return false;

  if (local.length > 64 || domain.length > 253) {
    return false;
  }

  if (!domain.includes(".")) {
    return false;
  }

  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function containsHeaderBreak(value) {
  return /[\r\n]/.test(String(value || ""));
}

function cleanSenderName(value) {
  if (typeof value !== "string") return "";

  const name = value.trim().slice(0, 120);

  if (containsHeaderBreak(name)) {
    throw new Error("Sender name contains invalid characters.");
  }

  return name.replace(/["\\]/g, "");
}

function cleanSubject(value) {
  if (typeof value !== "string") return "";

  const subject = value.trim().slice(0, 250);

  if (containsHeaderBreak(subject)) {
    throw new Error("Subject contains invalid characters.");
  }

  return subject;
}

// --------------------------------------------------
// Gmail SMTP
// --------------------------------------------------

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
    socketTimeout: 30000,

    // Prevent Nodemailer from reading local files
    // or fetching remote URLs as message content.
    disableFileAccess: true,
    disableUrlAccess: true
  });
}

// --------------------------------------------------
// HTML sanitization
// --------------------------------------------------

function sanitizeEmailHtml(html) {
  if (typeof html !== "string") {
    return "";
  }

  const limitedHtml = html.slice(0, 100000);

  return sanitizeHtml(limitedHtml, {
    allowedTags: [
      "html",
      "body",
      "div",
      "span",
      "p",
      "br",
      "hr",
      "strong",
      "b",
      "em",
      "i",
      "u",
      "s",
      "blockquote",
      "pre",
      "code",
      "h1",
      "h2",
      "h3",
      "h4",
      "h5",
      "h6",
      "ul",
      "ol",
      "li",
      "table",
      "thead",
      "tbody",
      "tfoot",
      "tr",
      "td",
      "th",
      "a",
      "img"
    ],

    allowedAttributes: {
      a: ["href", "title"],
      img: ["src", "alt", "width", "height"],
      td: ["colspan", "rowspan"],
      th: ["colspan", "rowspan"],
      "*": ["style"]
    },

    allowedSchemes: [
      "http",
      "https",
      "mailto"
    ],

    allowedSchemesByTag: {
      img: ["http", "https"],
      a: ["http", "https", "mailto"]
    },

    allowProtocolRelative: false,

    allowedStyles: {
      "*": {
        "color": [
          /^#[0-9a-fA-F]{3,8}$/,
          /^rgb\([0-9,\s]+\)$/,
          /^rgba\([0-9,\s.]+\)$/
        ],

        "background-color": [
          /^#[0-9a-fA-F]{3,8}$/,
          /^rgb\([0-9,\s]+\)$/,
          /^rgba\([0-9,\s.]+\)$/
        ],

        "font-size": [
          /^\d+(?:px|pt|em|rem|%)$/
        ],

        "font-family": [
          /^[a-zA-Z0-9,\s"'_-]+$/
        ],

        "font-weight": [
          /^(normal|bold|[1-9]00)$/
        ],

        "font-style": [
          /^(normal|italic|oblique)$/
        ],

        "text-align": [
          /^(left|right|center|justify)$/
        ],

        "text-decoration": [
          /^(none|underline|line-through)$/
        ],

        "line-height": [
          /^\d+(?:\.\d+)?(?:px|pt|em|rem|%)?$/
        ],

        "margin": [
          /^[\d.\s-]+(?:px|pt|em|rem|%)?$/
        ],

        "padding": [
          /^[\d.\s]+(?:px|pt|em|rem|%)?$/
        ],

        "width": [
          /^\d+(?:px|%|em|rem)?$/
        ],

        "height": [
          /^\d+(?:px|%|em|rem)?$/
        ]
      }
    },

    transformTags: {
      "a": (tagName, attribs) => {
        const output = { ...attribs };

        delete output.target;

        return {
          tagName,
          attribs: output
        };
      }
    }
  });
}

// --------------------------------------------------
// HTML to readable plain text
// --------------------------------------------------

function htmlToText(html) {
  return convert(String(html || ""), {
    wordwrap: 100,

    selectors: [
      {
        selector: "a",
        options: {
          ignoreHref: true
        }
      },
      {
        selector: "img",
        format: "skip"
      }
    ]
  }).trim();
}

// --------------------------------------------------
// API origin protection
// --------------------------------------------------

app.use("/api", (req, res, next) => {
  if (req.method === "POST") {
    return requireOrigin(req, res, next);
  }

  next();
});

// --------------------------------------------------
// Status
// --------------------------------------------------

app.get("/api/status", (req, res) => {
  res.json({
    authenticated: isLoggedIn(req)
  });
});

// --------------------------------------------------
// Login
// --------------------------------------------------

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

  res.json({
    ok: true
  });
});

// --------------------------------------------------
// Logout
// --------------------------------------------------

app.post("/api/logout", requireLogin, (req, res) => {
  clearLoginCookie(res);

  res.json({
    ok: true
  });
});

// --------------------------------------------------
// Verify Gmail SMTP
// --------------------------------------------------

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

  const transporter = createTransporter(
    email,
    appPassword
  );

  try {
    await transporter.verify();

    return res.json({
      ok: true,
      message: "Gmail SMTP verified successfully."
    });
  } catch (error) {
    console.error("SMTP verify error:", {
      code: error.code || "UNKNOWN",
      responseCode: error.responseCode || null
    });

    return res.status(401).json({
      ok: false,
      error: "Gmail verification failed. Check your App Password."
    });
  } finally {
    transporter.close();
  }
});

// --------------------------------------------------
// Send email
// --------------------------------------------------

app.post("/api/send", requireLogin, async (req, res) => {
  const email = String(req.body?.email || "").trim();

  const appPassword = String(req.body?.appPassword || "")
    .replace(/\s+/g, "");

  const recipient = String(req.body?.recipient || "").trim();

  const consent = req.body?.consent === true;
  const isHtml = req.body?.isHtml === true;

  let senderName = "";
  let subject = "";

  try {
    senderName = cleanSenderName(
      String(req.body?.senderName || "")
    );

    subject = cleanSubject(
      String(req.body?.subject || "")
    );
  } catch (error) {
    return res.status(400).json({
      ok: false,
      error: error.message
    });
  }

  if (
    !validEmail(email) ||
    !validEmail(recipient) ||
    !appPassword ||
    !subject ||
    !consent
  ) {
    return res.status(400).json({
      ok: false,
      error: "Check sender, recipient, subject and recipient consent."
    });
  }

  const rawBody = String(req.body?.body || "")
    .slice(0, 100000);

  let html = "";
  let text = "";

  if (isHtml) {
    html = sanitizeEmailHtml(rawBody);

    try {
      text = htmlToText(html);
    } catch (error) {
      console.error("HTML conversion error:", error.message);

      return res.status(400).json({
        ok: false,
        error: "Unable to convert the HTML message."
      });
    }
  } else {
    text = rawBody;
  }

  if (!text.trim()) {
    return res.status(400).json({
      ok: false,
      error: "Message body is empty."
    });
  }

  if (isHtml && !html.trim()) {
    return res.status(400).json({
      ok: false,
      error: "HTML message is empty after sanitization."
    });
  }

  const transporter = createTransporter(
    email,
    appPassword
  );

  try {
    const messageOptions = {
      from: senderName
        ? `"${senderName}" <${email}>`
        : email,

      to: recipient,
      subject,
      text
    };

    if (isHtml) {
      messageOptions.html = html;
    }

    const result = await transporter.sendMail(
      messageOptions
    );

    const accepted = Array.isArray(result.accepted)
      ? result.accepted
      : [];

    const rejected = Array.isArray(result.rejected)
      ? result.rejected
      : [];

    const recipientAccepted = accepted.some(
      address =>
        String(address).toLowerCase() ===
        recipient.toLowerCase()
    );

    if (!recipientAccepted || rejected.length > 0) {
      return res.status(502).json({
        ok: false,
        error: "SMTP did not accept the recipient.",
        acceptedCount: accepted.length,
        rejectedCount: rejected.length
      });
    }

    return res.json({
      ok: true,
      message: "SMTP accepted the message. Inbox placement is not guaranteed.",
      messageId: result.messageId,
      acceptedCount: accepted.length,
      rejectedCount: rejected.length
    });
  } catch (error) {
    console.error("SMTP send error:", {
      code: error.code || "UNKNOWN",
      responseCode: error.responseCode || null
    });

    return res.status(502).json({
      ok: false,
      error: "SMTP send failed. Check Gmail credentials or sending limits."
    });
  } finally {
    transporter.close();
  }
});

// --------------------------------------------------
// Health check
// --------------------------------------------------

app.get("/api/health", (req, res) => {
  res.json({
    ok: true
  });
});

// --------------------------------------------------
// Frontend fallback
// --------------------------------------------------

app.get("*", (req, res) => {
  res.sendFile(
    path.join(__dirname, "public", "index.html")
  );
});

// --------------------------------------------------
// Error handler
// --------------------------------------------------

app.use((error, req, res, next) => {
  console.error("Unhandled server error:", error.message);

  if (res.headersSent) {
    return next(error);
  }

  res.status(500).json({
    ok: false,
    error: "Internal server error."
  });
});

// --------------------------------------------------
// Export / local server
// --------------------------------------------------

export default app;

if (process.env.VERCEL !== "1") {
  const port = Number(process.env.PORT || 3000);

  app.listen(port, () => {
    console.log(
      `Secure Mail Console running on ${port}`
    );
  });
}
