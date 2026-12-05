
import 'dotenv/config';
import express from 'express';
import nodemailer from 'nodemailer';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const app = express();
const __dirname = path.dirname(fileURLToPath(import.meta.url));

const SITE_PASSWORD = process.env.SITE_PASSWORD;
const SESSION_SECRET = process.env.SESSION_SECRET;
const PORT = process.env.PORT || 3000;

if (!SITE_PASSWORD || SITE_PASSWORD.length < 12) {
  throw new Error('SITE_PASSWORD must be at least 12 characters.');
}

if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  throw new Error('SESSION_SECRET must be at least 32 characters.');
}

app.disable('x-powered-by');
app.use(express.json({ limit: '4mb' }));
app.use(express.urlencoded({ extended: false, limit: '4mb' }));
app.use(express.static(path.join(__dirname, 'public')));

const SESSION_TTL = 8 * 60 * 60;

function sign(value) {
  return crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(value)
    .digest('base64url');
}

function createSession() {
  const payload = Buffer.from(
    JSON.stringify({
      exp: Math.floor(Date.now() / 1000) + SESSION_TTL,
      nonce: crypto.randomBytes(16).toString('hex')
    })
  ).toString('base64url');

  return `${payload}.${sign(payload)}`;
}

function validSession(token) {
  if (!token || typeof token !== 'string') return false;

  const parts = token.split('.');
  if (parts.length !== 2) return false;

  const [payload, signature] = parts;
  const expected = sign(payload);

  const a = Buffer.from(signature);
  const b = Buffer.from(expected);

  if (a.length !== b.length) return false;
  if (!crypto.timingSafeEqual(a, b)) return false;

  try {
    const data = JSON.parse(
      Buffer.from(payload, 'base64url').toString('utf8')
    );

    return Number(data.exp) > Math.floor(Date.now() / 1000);
  } catch {
    return false;
  }
}

function getCookie(req, name) {
  const cookieHeader = req.headers.cookie || '';

  for (const part of cookieHeader.split(';')) {
    const item = part.trim();
    const index = item.indexOf('=');

    if (index < 0) continue;

    if (item.slice(0, index) === name) {
      return decodeURIComponent(item.slice(index + 1));
    }
  }

  return '';
}

function requireAuth(req, res, next) {
  const token = getCookie(req, 'mailer_session');

  if (!validSession(token)) {
    return res.status(401).json({
      success: false,
      error: 'Please login again.'
    });
  }

  next();
}

function clearSessionCookie(res) {
  const secure = process.env.NODE_ENV === 'production'
    ? '; Secure'
    : '';

  res.setHeader(
    'Set-Cookie',
    `mailer_session=; HttpOnly; Path=/; SameSite=Strict; Max-Age=0${secure}`
  );
}

function setSessionCookie(res) {
  const secure = process.env.NODE_ENV === 'production'
    ? '; Secure'
    : '';

  res.setHeader(
    'Set-Cookie',
    `mailer_session=${encodeURIComponent(createSession())}; HttpOnly; Path=/; SameSite=Strict; Max-Age=${SESSION_TTL}${secure}`
  );
}

function cleanText(value, maxLength = 500) {
  return String(value || '')
    .replace(/[\r\n]/g, ' ')
    .trim()
    .slice(0, maxLength);
}

function validEmail(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

function makeTransporter(email, appPassword) {
  return nodemailer.createTransport({
    host: 'smtp.gmail.com',
    port: 587,
    secure: false,
    auth: {
      user: email,
      pass: appPassword.replace(/\s+/g, '')
    },
    connectionTimeout: 20000,
    greetingTimeout: 20000,
    socketTimeout: 30000
  });
}

function sanitizeHtml(html) {
  return String(html || '')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '')
    .replace(/<iframe\b[^>]*>[\s\S]*?<\/iframe>/gi, '')
    .replace(/\s+on\w+\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, '')
    .replace(/javascript:/gi, '');
}

app.get('/api/health', (req, res) => {
  res.json({ success: true, status: 'running' });
});

app.post('/api/auth', (req, res) => {
  const password = String(req.body?.password || '');

  const a = Buffer.from(password);
  const b = Buffer.from(SITE_PASSWORD);

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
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

app.post('/api/logout', (req, res) => {
  clearSessionCookie(res);
  res.json({ success: true });
});

app.post('/api/verify', requireAuth, async (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const appPassword = String(req.body?.appPassword || '').trim();

  if (!validEmail(email) || !appPassword) {
    return res.status(400).json({
      success: false,
      message: 'Valid Gmail and App Password are required.'
    });
  }

  let transporter;

  try {
    transporter = makeTransporter(email, appPassword);
    await transporter.verify();

    return res.json({
      success: true,
      message: 'SMTP verified successfully.'
    });
  } catch (error) {
    return res.status(401).json({
      success: false,
      message: error.message || 'SMTP verification failed.'
    });
  } finally {
    transporter?.close();
  }
});

app.post('/api/send-stream', requireAuth, async (req, res) => {
  const {
    email,
    appPassword,
    senderName,
    subject,
    messageBody,
    recipients
  } = req.body || {};

  const senderEmail = String(email || '').trim().toLowerCase();
  const password = String(appPassword || '').trim();
  const title = cleanText(subject, 200);
  const sender = cleanText(senderName, 100);

  if (
    !validEmail(senderEmail) ||
    !password ||
    !title ||
    !messageBody ||
    !Array.isArray(recipients) ||
    recipients.length !== 1
  ) {
    return res.status(400).json({
      success: false,
      error: 'Send one recipient per request. Check all fields.'
    });
  }

  const recipientInput = recipients[0];
  const recipientEmail = typeof recipientInput === 'string'
    ? recipientInput.trim().toLowerCase()
    : String(recipientInput?.email || '').trim().toLowerCase();

  if (!validEmail(recipientEmail)) {
    return res.status(400).json({
      success: false,
      error: 'Invalid recipient email.'
    });
  }

  const bodyHtml = sanitizeHtml(String(messageBody));

  if (bodyHtml.length > 150000) {
    return res.status(413).json({
      success: false,
      error: 'Message is too large.'
    });
  }

  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('X-Accel-Buffering', 'no');

  let transporter;

  try {
    transporter = makeTransporter(senderEmail, password);

    await transporter.sendMail({
      from: sender
        ? `"${sender}" <${senderEmail}>`
        : senderEmail,
      to: recipientEmail,
      replyTo: senderEmail,
      subject: title,
      html: bodyHtml,
      text: bodyHtml
        .replace(/<br\s*\/?>/gi, '\n')
        .replace(/<\/p>/gi, '\n')
        .replace(/<[^>]*>/g, '')
        .replace(/&nbsp;/g, ' ')
        .replace(/&amp;/g, '&')
        .replace(/&lt;/g, '<')
        .replace(/&gt;/g, '>')
    });

    res.write(
      `data: ${JSON.stringify({
        success: true,
        recipient: recipientEmail
      })}\n\n`
    );

    res.write('data: [DONE]\n\n');
    return res.end();
  } catch (error) {
    res.write(
      `data: ${JSON.stringify({
        success: false,
        recipient: recipientEmail,
        error: error.message || 'SMTP send failed.'
      })}\n\n`
    );

    res.write('data: [DONE]\n\n');
    return res.end();
  } finally {
    transporter?.close();
  }
});

app.post('/api/stop', requireAuth, (req, res) => {
  res.json({
    success: false,
    message: 'This serverless send operation cannot be stopped after it starts.'
  });
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

export default app;

if (process.env.NODE_ENV !== 'production') {
  app.listen(PORT, () => {
    console.log(`Mailer running on port ${PORT}`);
  });
}
