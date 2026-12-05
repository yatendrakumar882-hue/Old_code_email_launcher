
import 'dotenv/config';

import express from 'express';
import http from 'http';
import crypto from 'crypto';
import path from 'path';
import { fileURLToPath } from 'url';
import { Server } from 'socket.io';
import nodemailer from 'nodemailer';
import cors from 'cors';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const server = http.createServer(app);

const PORT = Number(process.env.PORT || 3000);
const SITE_PASSWORD = process.env.SITE_PASSWORD;
const SESSION_SECRET = process.env.SESSION_SECRET;
const APP_ORIGIN = process.env.APP_ORIGIN || `http://localhost:${PORT}`;

const COOKIE_NAME = 'mailer_auth';
const SESSION_MAX_AGE = 8 * 60 * 60;

const allowedRecipients = new Set(
  (process.env.ALLOWED_RECIPIENTS || '')
    .split(',')
    .map(value => value.trim().toLowerCase())
    .filter(Boolean)
);

const io = new Server(server, {
  cors: {
    origin: APP_ORIGIN,
    methods: ['GET', 'POST'],
    credentials: true
  }
});

if (!SITE_PASSWORD || SITE_PASSWORD.length < 12) {
  throw new Error('Set SITE_PASSWORD to a strong password (12+ characters).');
}

if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  throw new Error('Set SESSION_SECRET to a random secret of at least 32 characters.');
}

app.use(cors({
  origin: APP_ORIGIN,
  credentials: true,
  methods: ['GET', 'POST']
}));

app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false, limit: '1mb' }));

app.use(express.static(path.join(__dirname, 'public')));

const sessionState = {
  stopRequested: false
};

const loginAttempts = new Map();
const sendAttempts = new Map();

function safeEqual(a, b) {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));

  if (left.length !== right.length) return false;

  return crypto.timingSafeEqual(left, right);
}

function sign(value) {
  return crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(value)
    .digest('base64url');
}

function createSessionToken() {
  const payload = {
    exp: Math.floor(Date.now() / 1000) + SESSION_MAX_AGE,
    nonce: crypto.randomBytes(16).toString('hex')
  };

  const encoded = Buffer
    .from(JSON.stringify(payload))
    .toString('base64url');

  return `${encoded}.${sign(encoded)}`;
}

function verifySessionToken(token) {
  if (!token || typeof token !== 'string') return false;

  const parts = token.split('.');
  if (parts.length !== 2) return false;

  const [encoded, signature] = parts;

  if (!safeEqual(signature, sign(encoded))) {
    return false;
  }

  try {
    const payload = JSON.parse(
      Buffer.from(encoded, 'base64url').toString('utf8')
    );

    return Number(payload.exp) > Math.floor(Date.now() / 1000);
  } catch {
    return false;
  }
}

function readCookie(req, name) {
  const cookieHeader = req.headers.cookie || '';

  for (const part of cookieHeader.split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0) continue;

    const key = part.slice(0, separator).trim();
    const value = part.slice(separator + 1).trim();

    if (key === name) {
      try {
        return decodeURIComponent(value);
      } catch {
        return '';
      }
    }
  }

  return '';
}

function setSessionCookie(res) {
  const token = createSessionToken();
  const secure = process.env.NODE_ENV === 'production';

  res.setHeader(
    'Set-Cookie',
    `${COOKIE_NAME}=${encodeURIComponent(token)}; ` +
    `HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_MAX_AGE}` +
    (secure ? '; Secure' : '')
  );
}

function clearSessionCookie(res) {
  const secure = process.env.NODE_ENV === 'production';

  res.setHeader(
    'Set-Cookie',
    `${COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0` +
    (secure ? '; Secure' : '')
  );
}

function requireAuth(req, res, next) {
  const token = readCookie(req, COOKIE_NAME);

  if (!verifySessionToken(token)) {
    return res.status(401).json({
      success: false,
      message: 'Please login again.'
    });
  }

  next();
}

function checkOrigin(req, res, next) {
  const origin = req.headers.origin;

  if (origin && origin !== APP_ORIGIN) {
    return res.status(403).json({
      success: false,
      message: 'Invalid request origin.'
    });
  }

  next();
}

function rateLimit(map, key, limit, windowMs) {
  const now = Date.now();
  const current = map.get(key);

  if (!current || now - current.startedAt > windowMs) {
    map.set(key, {
      startedAt: now,
      count: 1
    });
    return true;
  }

  if (current.count >= limit) {
    return false;
  }

  current.count++;
  return true;
}

function getClientIp(req) {
  return req.socket.remoteAddress || 'unknown';
}

function normalizeEmail(value) {
  return String(value || '').trim().toLowerCase();
}

function isValidEmail(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

function createGmailTransporter(email, appPassword) {
  const cleanEmail = normalizeEmail(email);
  const cleanPassword = String(appPassword || '').replace(/\s+/g, '');

  if (!cleanEmail || !cleanPassword) {
    throw new Error('Gmail address and App Password are required.');
  }

  return nodemailer.createTransport({
    host: 'smtp.gmail.com',
    port: 587,
    secure: false,
    requireTLS: true,
    auth: {
      user: cleanEmail,
      pass: cleanPassword
    },
    connectionTimeout: 30000,
    greetingTimeout: 30000,
    socketTimeout: 30000
  });
}

function parseRecipient(input) {
  if (typeof input === 'string') {
    const value = input.trim();
    const match = value.match(/^(.*?)\s*<([^<>]+)>$/);

    if (match) {
      return {
        name: match[1].replace(/^["']|["']$/g, '').trim(),
        email: normalizeEmail(match[2])
      };
    }

    return {
      name: '',
      email: normalizeEmail(value)
    };
  }

  if (input && typeof input === 'object') {
    return {
      name: String(input.name || input.fullName || '').trim(),
      email: normalizeEmail(input.email || input.recipient)
    };
  }

  return {
    name: '',
    email: ''
  };
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function plainTextToHtml(value) {
  return escapeHtml(value).replace(/\r?\n/g, '<br>');
}

function personalize(value, recipient) {
  return String(value || '')
    .replace(/\{Name\}/gi, recipient.name || 'there')
    .replace(/\{FirstName\}/gi, recipient.name.split(/\s+/)[0] || 'there')
    .replace(/\{Email\}/gi, recipient.email);
}

/* Login */
app.post('/api/auth', checkOrigin, (req, res) => {
  const ip = getClientIp(req);

  if (!rateLimit(loginAttempts, ip, 5, 15 * 60 * 1000)) {
    return res.status(429).json({
      success: false,
      message: 'Too many login attempts. Try again later.'
    });
  }

  const password = String(req.body.password || '');

  if (!safeEqual(password, SITE_PASSWORD)) {
    return res.status(401).json({
      success: false,
      message: 'Incorrect password.'
    });
  }

  setSessionCookie(res);

  return res.json({
    success: true,
    message: 'Authorized'
  });
});

/* Logout */
app.post('/api/logout', checkOrigin, requireAuth, (req, res) => {
  clearSessionCookie(res);

  return res.json({
    success: true,
    message: 'Logged out.'
  });
});

/* SMTP verification */
app.post('/api/verify', checkOrigin, requireAuth, async (req, res) => {
  const { email, appPassword } = req.body || {};

  if (!email || !appPassword) {
    return res.status(400).json({
      success: false,
      message: 'Gmail address and App Password are required.'
    });
  }

  let transporter;

  try {
    transporter = createGmailTransporter(email, appPassword);
    await transporter.verify();

    return res.json({
      success: true,
      message: 'SMTP verified successfully.'
    });
  } catch (error) {
    return res.status(401).json({
      success: false,
      message: 'SMTP verification failed. Check Gmail and App Password.'
    });
  } finally {
    if (transporter) {
      transporter.close();
    }
  }
});

/* Send one authorized email */
app.post('/api/send-stream', checkOrigin, requireAuth, async (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');

  const sendEvent = data => {
    if (!res.writableEnded) {
      res.write(`data: ${JSON.stringify(data)}\n\n`);
    }
  };

  const {
    email,
    appPassword,
    senderName,
    subject,
    messageBody,
    recipients
  } = req.body || {};

  if (!email || !appPassword || !Array.isArray(recipients)) {
    sendEvent({
      success: false,
      error: 'Invalid request data.'
    });
    return res.end();
  }

  if (recipients.length !== 1) {
    sendEvent({
      success: false,
      error: 'This server permits one recipient per request.'
    });
    return res.end();
  }

  const recipient = parseRecipient(recipients[0]);

  if (!isValidEmail(recipient.email)) {
    sendEvent({
      success: false,
      error: 'Invalid recipient email.'
    });
    return res.end();
  }

  if (!allowedRecipients.has(recipient.email)) {
    sendEvent({
      success: false,
      error: 'Recipient is not in ALLOWED_RECIPIENTS.'
    });
    return res.end();
  }

  const ip = getClientIp(req);

  if (!rateLimit(sendAttempts, ip, 10, 60 * 60 * 1000)) {
    sendEvent({
      success: false,
      error: 'Sending limit reached. Try again later.'
    });
    return res.end();
  }

  let transporter;
  let keepAlive;

  try {
    sessionState.stopRequested = false;

    keepAlive = setInterval(() => {
      if (!res.writableEnded) {
        res.write(': keep-alive\n\n');
      }
    }, 4000);

    transporter = createGmailTransporter(email, appPassword);

    const cleanSenderName = String(senderName || '')
      .replace(/[\r\n"]/g, '')
      .trim()
      .slice(0, 100);

    const personalizedSubject = personalize(subject, recipient)
      .replace(/[\r\n]/g, '')
      .slice(0, 200);

    const personalizedBody = personalize(messageBody, recipient)
      .slice(0, 100000);

    if (!personalizedSubject || !personalizedBody.trim()) {
      sendEvent({
        success: false,
        recipient: recipient.email,
        error: 'Subject and message are required.'
      });
      return res.end();
    }

    if (sessionState.stopRequested) {
      sendEvent({
        success: false,
        error: 'Stopped by user.'
      });
      return res.end();
    }

    const from = cleanSenderName
      ? `"${cleanSenderName}" <${normalizeEmail(email)}>`
      : normalizeEmail(email);

    const html = plainTextToHtml(personalizedBody);

    const info = await transporter.sendMail({
      from,
      to: recipient.email,
      replyTo: normalizeEmail(email),
      subject: personalizedSubject,
      text: personalizedBody,
      html,
      headers: {
        'X-Mailer': 'Secure Mail Console'
      }
    });

    const payload = {
      success: true,
      recipient: recipient.email,
      messageId: info.messageId
    };

    io.emit('mail_sent', payload);
    sendEvent(payload);

  } catch (error) {
    const payload = {
      success: false,
      recipient: recipient.email,
      error: 'Email could not be sent. Check SMTP settings and Gmail limits.'
    };

    io.emit('mail_error', payload);
    sendEvent(payload);

  } finally {
    if (keepAlive) clearInterval(keepAlive);
    if (transporter) transporter.close();

    if (!res.writableEnded) {
      sendEvent('[DONE]');
      res.end();
    }
  }
});

/* Stop endpoint */
app.post('/api/stop', checkOrigin, requireAuth, (req, res) => {
  sessionState.stopRequested = true;

  return res.json({
    success: true,
    message: 'Stop requested.'
  });
});

/* Socket.IO */
io.on('connection', socket => {
  socket.on('disconnect', () => {});
});

/* Serve frontend */
app.use((req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

server.listen(PORT, () => {
  console.log(`Mailer server listening on port ${PORT}`);
});

export default app;
