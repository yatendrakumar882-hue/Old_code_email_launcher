
import 'dotenv/config';
import express from 'express';
import nodemailer from 'nodemailer';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const app = express();
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 3000);
const SITE_PASSWORD = process.env.SITE_PASSWORD || 'Y##';
const SESSION_SECRET = process.env.SESSION_SECRET || '';
const SESSION_COOKIE = 'smc_session';
const SESSION_SECONDS = 8 * 60 * 60;
const MAX_BODY_BYTES = 5 * 1024 * 1024;

app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(express.json({ limit: '6mb' }));
app.use(express.urlencoded({ extended: false, limit: '6mb' }));
app.use(express.static(path.join(__dirname, 'public'), { index: 'index.html' }));

function safeEqual(a, b) {
  const aa = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}

function sign(payload) {
  return crypto.createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
}

function makeSession() {
  const payload = Buffer.from(JSON.stringify({
    exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS,
    nonce: crypto.randomBytes(16).toString('hex')
  })).toString('base64url');

  return `${payload}.${sign(payload)}`;
}

function cookieValue(req) {
  for (const part of (req.headers.cookie || '').split(';')) {
    const [name, ...value] = part.trim().split('=');
    if (name === SESSION_COOKIE) {
      return decodeURIComponent(value.join('='));
    }
  }
  return '';
}

function validSession(token) {
  if (!token || SESSION_SECRET.length < 32) return false;

  const pieces = token.split('.');
  if (pieces.length !== 2) return false;

  const [payload, signature] = pieces;
  if (!safeEqual(signature, sign(payload))) return false;

  try {
    const data = JSON.parse(
      Buffer.from(payload, 'base64url').toString('utf8')
    );
    return Number(data.exp) > Math.floor(Date.now() / 1000);
  } catch {
    return false;
  }
}

function configError() {
  if (!SITE_PASSWORD) {
    return 'Set SITE_PASSWORD in Vercel Environment Variables.';
  }
  if (SESSION_SECRET.length < 32) {
    return 'Set SESSION_SECRET to at least 32 characters in Vercel Environment Variables.';
  }
  return '';
}

function requireAuth(req, res, next) {
  const problem = configError();

  if (problem) {
    return res.status(503).json({
      success: false,
      message: problem
    });
  }

  if (!validSession(cookieValue(req))) {
    return res.status(401).json({
      success: false,
      message: 'Please log in again.'
    });
  }

  next();
}

function setSessionCookie(res, token, maxAge) {
  const secure =
    process.env.NODE_ENV === 'production' || process.env.VERCEL
      ? '; Secure'
      : '';

  res.setHeader(
    'Set-Cookie',
    `${SESSION_COOKIE}=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${maxAge}${secure}`
  );
}

function validEmail(value) {
  return typeof value === 'string' &&
    value.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value.trim());
}

function plainFromHtml(html) {
  return String(html)
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|div|li|h[1-6])>/gi, '\n')
    .replace(/<[^>]*>/g, '')
    .replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .trim();
}

function extractInlineImages(html) {
  const attachments = [];
  let count = 0;

  const output = String(html).replace(
    /src=["'](data:image\/(png|jpeg|jpg|gif|webp);base64,([^"']+))["']/gi,
    (whole, dataUrl, type, encoded) => {
      if (encoded.length > 3_000_000 || count >= 8) {
        return 'src=""';
      }

      const buffer = Buffer.from(encoded, 'base64');
      if (!buffer.length || buffer.length > 2_000_000) {
        return 'src=""';
      }

      const subtype =
        type.toLowerCase() === 'jpg'
          ? 'jpeg'
          : type.toLowerCase();

      const cid = `pasteimg${++count}@securemail.local`;

      attachments.push({
        filename: `image-${count}.${subtype === 'jpeg' ? 'jpg' : subtype}`,
        content: buffer,
        contentType: `image/${subtype}`,
        cid
      });

      return `src="cid:${cid}"`;
    }
  );

  return { html: output, attachments };
}

app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    configured: !configError(),
    message: configError() || 'Application ready'
  });
});

app.post('/api/auth', (req, res) => {
  const problem = configError();

  if (problem) {
    return res.status(503).json({
      success: false,
      message: problem
    });
  }

  const password = req.body?.password ?? '';

  if (!safeEqual(password, SITE_PASSWORD)) {
    return res.status(401).json({
      success: false,
      message: 'Incorrect password.'
    });
  }

  setSessionCookie(res, makeSession(), SESSION_SECONDS);

  res.json({
    success: true,
    message: 'Logged in.'
  });
});

app.get('/api/session', requireAuth, (_req, res) => {
  res.json({ success: true });
});

app.post('/api/logout', (_req, res) => {
  setSessionCookie(res, '', 0);
  res.json({ success: true });
});

app.post('/api/verify', requireAuth, async (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const appPassword = String(req.body?.appPassword || '').replace(/\s/g, '');

  if (!validEmail(email) || !appPassword) {
    return res.status(400).json({
      success: false,
      message: 'Enter a valid Gmail address and App Password.'
    });
  }

  const transporter = nodemailer.createTransport({
    host: 'smtp.gmail.com',
    port: 587,
    secure: false,
    requireTLS: true,
    auth: {
      user: email,
      pass: appPassword
    },
    connectionTimeout: 15000,
    greetingTimeout: 15000,
    socketTimeout: 20000
  });

  try {
    await transporter.verify();
    await transporter.close();

    return res.json({
      success: true,
      message: 'Gmail SMTP verified.'
    });
  } catch (err) {
    try {
      transporter.close();
    } catch {}

    return res.status(401).json({
      success: false,
      message: err.message || 'SMTP verification failed.'
    });
  }
});

app.post('/api/send', requireAuth, async (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const appPassword = String(req.body?.appPassword || '').replace(/\s/g, '');

  const senderName = String(req.body?.senderName || '')
    .replace(/[\r\n"<>]/g, '')
    .trim()
    .slice(0, 100);

  const recipient = String(req.body?.recipient || '').trim().toLowerCase();
  const subject = String(req.body?.subject || '').trim().slice(0, 200);
  const bodyHtml = String(req.body?.bodyHtml || '').trim();
  const consent = req.body?.consent === true;

  if (
    !validEmail(email) ||
    !appPassword ||
    !validEmail(recipient) ||
    !subject ||
    !bodyHtml ||
    !consent
  ) {
    return res.status(400).json({
      success: false,
      message: 'Check sender, recipient, subject, message and recipient consent.'
    });
  }

  if (Buffer.byteLength(bodyHtml, 'utf8') > MAX_BODY_BYTES) {
    return res.status(413).json({
      success: false,
      message: 'Message content is too large.'
    });
  }

  if (recipient === email) {
    return res.status(400).json({
      success: false,
      message: 'Choose a recipient address different from the sender.'
    });
  }

  const inline = extractInlineImages(bodyHtml);

  const transporter = nodemailer.createTransport({
    host: 'smtp.gmail.com',
    port: 587,
    secure: false,
    requireTLS: true,
    auth: {
      user: email,
      pass: appPassword
    },
    connectionTimeout: 15000,
    greetingTimeout: 15000,
    socketTimeout: 25000
  });

  try {
    const info = await transporter.sendMail({
      from: senderName
        ? { name: senderName, address: email }
        : email,
      to: recipient,
      replyTo: email,
      subject,
      html: inline.html,
      text: plainFromHtml(bodyHtml),
      attachments: inline.attachments
    });

    await transporter.close();

    return res.json({
      success: true,
      accepted: Array.isArray(info.accepted) ? info.accepted.length : 1,
      messageId: info.messageId,
      message: 'SMTP accepted the message. Inbox placement is not guaranteed.'
    });
  } catch (err) {
    try {
      transporter.close();
    } catch {}

    return res.status(502).json({
      success: false,
      message: err.message || 'SMTP send failed.'
    });
  }
});

app.use((req, res) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({
      success: false,
      message: 'API route not found.'
    });
  }

  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

if (!process.env.VERCEL) {
  app.listen(PORT, () => {
    console.log(`Secure Mail Console running on port ${PORT}`);
  });
}

export default app;
