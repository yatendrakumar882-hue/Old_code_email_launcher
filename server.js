
import express from "express";
import nodemailer from "nodemailer";
import crypto from "crypto";
import path from "path";
import { fileURLToPath } from "url";
import dotenv from "dotenv";

dotenv.config();

const app = express();
const __dirname = path.dirname(fileURLToPath(import.meta.url));

app.use(express.json({ limit: "3mb" }));
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, "public")));

const PORT = process.env.PORT || 3000;
const SITE_PASSWORD = process.env.SITE_PASSWORD || "Y##";
const SESSION_SECRET = process.env.SESSION_SECRET;

if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  console.warn("WARNING: Set SESSION_SECRET to a random value of 32+ characters.");
}

const secret = SESSION_SECRET || crypto.randomBytes(32).toString("hex");
const COOKIE_NAME = "mail_console_session";
const SESSION_MAX_AGE = 60 * 60 * 8;

const sessions = new Map();
const loginAttempts = new Map();

function sign(value) {
  return crypto.createHmac("sha256", secret).update(value).digest("hex");
}

function createSession() {
  const id = crypto.randomBytes(32).toString("hex");
  const expires = Date.now() + SESSION_MAX_AGE * 1000;
  sessions.set(id, expires);
  return `${id}.${sign(id)}`;
}

function readSession(token) {
  if (!token) return null;

  const [id, signature] = token.split(".");
  if (!id || !signature) return null;

  const expected = sign(id);
  const a = Buffer.from(signature);
  const b = Buffer.from(expected);

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }

  const expires = sessions.get(id);
  if (!expires || expires < Date.now()) {
    sessions.delete(id);
    return null;
  }

  return id;
}

function authMiddleware(req, res, next) {
  const token = req.cookies?.[COOKIE_NAME] ||
    parseCookies(req.headers.cookie)[COOKIE_NAME];

  const sessionId = readSession(token);
  if (!sessionId) {
    return res.status(401).json({ ok: false, error: "Please log in again." });
  }

  req.sessionId = sessionId;
  next();
}

function parseCookies(cookieHeader = "") {
  const result = {};
  cookieHeader.split(";").forEach((part) => {
    const index = part.indexOf("=");
    if (index > -1) {
      const key = part.slice(0, index).trim();
      const value = part.slice(index + 1).trim();
      result[key] = decodeURIComponent(value);
    }
  });
  return result;
}

function setSessionCookie(res, token) {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  res.setHeader(
    "Set-Cookie",
    `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_MAX_AGE}${secure}`
  );
}

function clearSessionCookie(res) {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  res.setHeader(
    "Set-Cookie",
    `${COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secure}`
  );
}

function sameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true;

  const allowed = process.env.APP_ORIGIN;
  if (!allowed) {
    return origin === `${req.protocol}://${req.get("host")}`;
  }

  return origin === allowed;
}

app.use("/api", (req, res, next) => {
  if (!sameOrigin(req)) {
    return res.status(403).json({ ok: false, error: "Invalid request origin." });
  }
  next();
});

function getTransporter(email, appPassword) {
  return nodemailer.createTransport({
    host: "smtp.gmail.com",
    port: 465,
    secure: true,
    auth: {
      user: email,
      pass: appPassword
    },
    connectionTimeout: 20000,
    greetingTimeout: 20000,
    socketTimeout: 30000
  });
}

function validEmail(value) {
  return typeof value === "string" &&
    value.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value.trim());
}

function extractInlineImages(html) {
  const attachments = [];
  let output = html;

  const imageRegex = /<img\b([^>]*?)src=["']data:image\/(png|jpeg|jpg|gif);base64,([^"']+)["']([^>]*)>/gi;

  output = output.replace(imageRegex, (match, before, type, data, after) => {
    const content = Buffer.from(data, "base64");

    if (content.length > 1024 * 1024) {
      throw new Error("Each pasted image must be 1 MB or smaller.");
    }

    const cid = `${crypto.randomUUID()}@mail-console`;
    const subtype = type.toLowerCase() === "jpg" ? "jpeg" : type.toLowerCase();

    attachments.push({
      filename: `inline-${attachments.length + 1}.${subtype}`,
      content,
      contentType: `image/${subtype}`,
      cid,
      contentDisposition: "inline"
    });

    return `<img${before}src="cid:${cid}"${after}>`;
  });

  return { html: output, attachments };
}

app.get("/api/status", (req, res) => {
  const token = parseCookies(req.headers.cookie)[COOKIE_NAME];
  res.json({ authenticated: !!readSession(token) });
});

app.post("/api/auth", (req, res) => {
  const ip = req.ip || "unknown";
  const now = Date.now();
  const attempts = loginAttempts.get(ip) || [];

  const recent = attempts.filter((time) => now - time < 10 * 60 * 1000);
  if (recent.length >= 10) {
    return res.status(429).json({
      ok: false,
      error: "Too many login attempts. Try again later."
    });
  }

  const password = String(req.body?.password || "");

  if (!crypto.timingSafeEqual(
    Buffer.from(password.padEnd(256).slice(0, 256)),
    Buffer.from(SITE_PASSWORD.padEnd(256).slice(0, 256))
  ) || password.length !== SITE_PASSWORD.length) {
    recent.push(now);
    loginAttempts.set(ip, recent);
    return res.status(401).json({ ok: false, error: "Incorrect password." });
  }

  const token = createSession();
  setSessionCookie(res, token);
  res.json({ ok: true });
});

app.post("/api/logout", authMiddleware, (req, res) => {
  sessions.delete(req.sessionId);
  clearSessionCookie(res);
  res.json({ ok: true });
});

app.post("/api/verify-gmail", authMiddleware, async (req, res) => {
  const email = String(req.body?.email || "").trim();
  const appPassword = String(req.body?.appPassword || "").replace(/\s/g, "");

  if (!validEmail(email) || !appPassword) {
    return res.status(400).json({ ok: false, error: "Enter Gmail and App Password." });
  }

  let transporter;
  try {
    transporter = getTransporter(email, appPassword);
    await transporter.verify();
    res.json({ ok: true, message: "Gmail SMTP connection verified." });
  } catch (error) {
    res.status(400).json({
      ok: false,
      error: "Gmail verification failed. Check Gmail and App Password."
    });
  } finally {
    transporter?.close();
  }
});

app.post("/api/send", authMiddleware, async (req, res) => {
  const senderName = String(req.body?.senderName || "").trim().slice(0, 120);
  const email = String(req.body?.email || "").trim();
  const appPassword = String(req.body?.appPassword || "").replace(/\s/g, "");
  const recipient = String(req.body?.recipient || "").trim();
  const subject = String(req.body?.subject || "").trim().slice(0, 250);
  const body = String(req.body?.body || "");
  const isHtml = req.body?.isHtml === true;
  const consent = req.body?.consent === true;

  if (!consent) {
    return res.status(400).json({
      ok: false,
      error: "Confirm that the recipient agreed to receive this email."
    });
  }

  if (!validEmail(email) || !appPassword || !validEmail(recipient)) {
    return res.status(400).json({
      ok: false,
      error: "Enter valid Gmail credentials and one recipient email."
    });
  }

  if (!subject || !body.trim()) {
    return res.status(400).json({
      ok: false,
      error: "Subject and message body are required."
    });
  }

  if (body.length > 1500000) {
    return res.status(413).json({ ok: false, error: "Message is too large." });
  }

  let transporter;
  try {
    let html = "";
    let attachments = [];
    let text = "";

    if (isHtml) {
      const result = extractInlineImages(body);
      html = result.html;
      attachments = result.attachments;
      text = html.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim();
    } else {
      text = body;
    }

    transporter = getTransporter(email, appPassword);

    const info = await transporter.sendMail({
      from: senderName ? `"${senderName.replace(/["\\]/g, "")}" <${email}>` : email,
      to: recipient,
      subject,
      text,
      ...(isHtml ? { html, attachments } : {})
    });

    res.json({
      ok: true,
      message: "SMTP accepted the message. Inbox placement is not guaranteed.",
      messageId: info.messageId
    });
  } catch (error) {
    res.status(500).json({
      ok: false,
      error: "Email could not be sent. Check credentials and SMTP response."
    });
  } finally {
    transporter?.close();
  }
});

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

if (process.env.NODE_ENV !== "production") {
  app.listen(PORT, () => {
    console.log(`Secure Mail Console running on port ${PORT}`);
  });
}

export default app;
