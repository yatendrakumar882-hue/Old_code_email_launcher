
import "dotenv/config";
import express from "express";
import nodemailer from "nodemailer";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

const app = express();
const __dirname = path.dirname(fileURLToPath(import.meta.url));

app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(express.json({ limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public")));

const ORIGIN = process.env.APP_ORIGIN || "";
const PASSWORD = process.env.SITE_PASSWORD || "";
const SECRET = process.env.SESSION_SECRET || "";
const COOKIE = "mail_session";

function allowedOrigin(req) {
  const origin = req.headers.origin;
  if (!origin || !ORIGIN) return false;

  try {
    const allowed = ORIGIN.split(",")
      .map(v => new URL(v.trim()).origin);
    return allowed.includes(new URL(origin).origin);
  } catch {
    return false;
  }
}

function sign(value) {
  return crypto.createHmac("sha256", SECRET)
    .update(value)
    .digest("base64url");
}

function makeToken() {
  const data = Buffer.from(JSON.stringify({
    exp: Date.now() + 60 * 60 * 1000
  })).toString("base64url");

  return `${data}.${sign(data)}`;
}

function readCookie(req) {
  const cookies = req.headers.cookie || "";
  const found = cookies.split(";")
    .map(v => v.trim())
    .find(v => v.startsWith(`${COOKIE}=`));

  return found ? decodeURIComponent(found.slice(COOKIE.length + 1)) : "";
}

function loggedIn(req) {
  if (!SECRET || SECRET.length < 32) return false;

  const parts = readCookie(req).split(".");
  if (parts.length !== 2) return false;

  const [data, signature] = parts;
  const expected = sign(data);

  const a = Buffer.from(signature);
  const b = Buffer.from(expected);

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return false;
  }

  try {
    return JSON.parse(Buffer.from(data, "base64url").toString()).exp > Date.now();
  } catch {
    return false;
  }
}

function apiOriginCheck(req, res, next) {
  if (!allowedOrigin(req)) {
    return res.status(403).json({
      ok: false,
      error: "Invalid request origin."
    });
  }
  next();
}

function auth(req, res, next) {
  if (!loggedIn(req)) {
    return res.status(401).json({ ok: false, error: "Login required." });
  }
  next();
}

app.use("/api", (req, res, next) => {
  if (req.method === "POST") return apiOriginCheck(req, res, next);
  next();
});

app.post("/api/auth", (req, res) => {
  if (!PASSWORD || !SECRET || SECRET.length < 32) {
    return res.status(500).json({ ok: false, error: "Server login is not configured." });
  }

  const input = String(req.body?.password || "");
  const a = Buffer.from(input);
  const b = Buffer.from(PASSWORD);

  const match = a.length === b.length && crypto.timingSafeEqual(a, b);

  if (!match) {
    return res.status(401).json({ ok: false, error: "Incorrect password." });
  }

  res.cookie(COOKIE, makeToken(), {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    maxAge: 60 * 60 * 1000,
    path: "/"
  });

  res.json({ ok: true });
});

app.get("/api/session", auth, (req, res) => {
  res.json({ ok: true, authenticated: true });
});

app.post("/api/logout", auth, (req, res) => {
  res.clearCookie(COOKIE, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/"
  });
  res.json({ ok: true });
});

app.post("/api/send", auth, async (req, res) => {
  const email = String(req.body?.gmail || "").trim();
  const appPassword = String(req.body?.appPassword || "").replace(/\s/g, "");
  const to = String(req.body?.to || "").trim();
  const subject = String(req.body?.subject || "").trim();
  const text = String(req.body?.text || "").trim();
  const consent = req.body?.consent === true;

  const emailRe = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

  if (![email, to].every(v => emailRe.test(v)) ||
      !appPassword || !subject || !text || !consent) {
    return res.status(400).json({
      ok: false,
      error: "Enter valid email details and confirm recipient consent."
    });
  }

  const transporter = nodemailer.createTransport({
    host: "smtp.gmail.com",
    port: 587,
    secure: false,
    requireTLS: true,
    auth: { user: email, pass: appPassword },
    connectionTimeout: 20000,
    socketTimeout: 30000
  });

  try {
    await transporter.sendMail({
      from: email,
      to,
      subject,
      text
    });

    res.json({ ok: true, message: "SMTP accepted the message." });
  } catch (error) {
    console.error("SMTP error:", error.message);
    res.status(502).json({
      ok: false,
      error: "SMTP send failed. Check Gmail and App Password."
    });
  } finally {
    transporter.close();
  }
});

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "login.html"));
});

export default app;

if (process.env.VERCEL !== "1") {
  const port = process.env.PORT || 3000;
  app.listen(port, () => console.log(`Running on port ${port}`));
}
