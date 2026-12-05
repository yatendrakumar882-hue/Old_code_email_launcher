
import 'dotenv/config';
import express from 'express';
import nodemailer from 'nodemailer';
import crypto from 'crypto';
import path from 'path';
import { fileURLToPath } from 'url';

const app = express();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = process.env.PORT || 3000;

const SITE_PASSWORD = process.env.SITE_PASSWORD || '';
const SESSION_SECRET = process.env.SESSION_SECRET || '';
const APP_ORIGIN = (process.env.APP_ORIGIN || '').replace(/\/+$/, '');

const SESSION_DURATION = 60 * 60 * 1000;
const SMTP_TIMEOUT = 25000;

const loginAttempts = new Map();

app.disable('x-powered-by');
app.set('trust proxy', 1);

app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: false, limit: '2mb' }));

app.use(express.static(path.join(__dirname, 'public')));

/* ---------------- HELPERS ---------------- */

function sendError(res, status, message) {
  return res.status(status).json({
    success: false,
    ok: false,
    error: message
  });
}

function safeEqual(a, b) {
  const left = Buffer.from(String(a || ''));
  const right = Buffer.from(String(b || ''));

  if (left.length !== right.length) {
    return false;
  }

  return crypto.timingSafeEqual(left, right);
}

function validEmail(value) {
  const email = String(value || '').trim();

  return email.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function cleanHeader(value, maxLength = 200) {
  return String(value || '')
    .replace(/[\r\n\0]/g, '')
    .trim()
    .slice(0, maxLength);
}

function getClientIp(req) {
  return String(req.ip || req.socket.remoteAddress || '')
    .slice(0, 100);
}

function checkOrigin(req, res, next) {
  if (!APP_ORIGIN) {
    return sendError(
      res,
      500,
      'APP_ORIGIN is not configured in Vercel.'
    );
  }

  const requestOrigin = req.headers.origin;

  if (requestOrigin) {
    try {
      const expected = new URL(APP_ORIGIN).origin;
      const received = new URL(requestOrigin).origin;

      if (expected !== received) {
        return sendError(
          res,
          403,
          'Request origin does not match APP_ORIGIN.'
        );
      }
    } catch {
      return sendError(res, 403, 'Invalid request origin.');
    }
  }

  next();
}

/* ---------------- SESSION ---------------- */

function sign(value) {
  return crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(value)
    .digest('base64url');
}

function createSessionToken() {
  const payload = {
    expires: Date.now() + SESSION_DURATION
  };

  const encoded = Buffer
    .from(JSON.stringify(payload))
    .toString('base64url');

  return `${encoded}.${sign(encoded)}`;
}

function verifySessionToken(token) {
  if (!token || !SESSION_SECRET) {
    return false;
  }

  const parts = String(token).split('.');

  if (parts.length !== 2) {
    return false;
  }

  const [encoded, signature] = parts;

  if (!safeEqual(signature, sign(encoded))) {
    return false;
  }

  try {
    const payload = JSON.parse(
      Buffer.from(encoded, 'base64url').toString('utf8')
    );

    return Number(payload.expires) > Date.now();
  } catch {
    return false;
  }
}

function getCookie(req, name) {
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

function setSessionCookie(req, res, token) {
  const forwardedProto = String(
    req.headers['x-forwarded-proto'] || ''
  );

  const secure = req.secure || forwardedProto === 'https';

  res.cookie('secure_mail_session', token, {
    httpOnly: true,
    secure,
    sameSite: 'strict',
    path: '/',
    maxAge: SESSION_DURATION
  });
}

function clearSessionCookie(req, res) {
  const forwardedProto = String(
    req.headers['x-forwarded-proto'] || ''
  );

  const secure = req.secure || forwardedProto === 'https';

  res.clearCookie('secure_mail_session', {
    httpOnly: true,
    secure,
    sameSite: 'strict',
    path: '/'
  });
}

function requireAuth(req, res, next) {
  const token = getCookie(req, 'secure_mail_session');

  if (!verifySessionToken(token)) {
    return sendError(res, 401, 'Session expired. Please log in again.');
  }

  next();
}

/* ---------------- SMTP ---------------- */

function createTransporter(email, appPassword) {
  return nodemailer.createTransport({
    host: 'smtp.gmail.com',
    port: 587,
    secure: false,
    requireTLS: true,
    auth: {
      user: email,
      pass: String(appPassword).replace(/\s+/g, '')
    },
    connectionTimeout: SMTP_TIMEOUT,
    greetingTimeout: SMTP_TIMEOUT,
    socketTimeout: SMTP_TIMEOUT,
    tls: {
      minVersion: 'TLSv1.2'
    }
  });
}

function htmlToPlainText(value) {
  return String(value || '')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|div|li|h[1-6])\s*>/gi, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/\r/g, '')
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .replace(/[ \t]{2,}/g, ' ')
    .trim();
}

/* ---------------- LOGIN ---------------- */

app.post('/api/auth', checkOrigin, (req, res) => {
  if (!SITE_PASSWORD || SESSION_SECRET.length < 32) {
    return sendError(
      res,
      500,
      'SITE_PASSWORD or SESSION_SECRET is missing/invalid in Vercel.'
    );
  }

  const ip = getClientIp(req);
  const now = Date.now();

  let attempts = loginAttempts.get(ip);

  if (!attempts || now - attempts.start > 15 * 60 * 1000) {
    attempts = {
      count: 0,
      start: now
    };
  }

  if (attempts.count >= 8) {
    return sendError(
      res,
      429,
      'Too many login attempts. Wait 15 minutes and try again.'
    );
  }

  const password = String(req.body.password || '');

  if (!safeEqual(password, SITE_PASSWORD)) {
    attempts.count++;
    loginAttempts.set(ip, attempts);

    return sendError(res, 401, 'Incorrect password.');
  }

  loginAttempts.delete(ip);

  const token = createSessionToken();

  setSessionCookie(req, res, token);

  return res.json({
    success: true,
    ok: true,
    message: 'Login successful.'
  });
});

/* ---------------- LOGOUT ---------------- */

app.post('/api/logout', checkOrigin, (req, res) => {
  clearSessionCookie(req, res);

  return res.json({
    success: true,
    ok: true,
    message: 'Logged out.'
  });
});

/* ---------------- SESSION STATUS ---------------- */

app.get('/api/status', (req, res) => {
  const token = getCookie(req, 'secure_mail_session');

  return res.json({
    authenticated: verifySessionToken(token)
  });
});

/* ---------------- GMAIL VERIFY ---------------- */
/* Matches public/script.js: /api/verify-gmail */

app.post(
  '/api/verify-gmail',
  checkOrigin,
  requireAuth,
  async (req, res) => {
    const email = String(req.body.email || '')
      .trim()
      .toLowerCase();

    const appPassword = String(
      req.body.appPassword || ''
    ).replace(/\s+/g, '');

    if (!validEmail(email) || !appPassword) {
      return sendError(
        res,
        400,
        'Enter a valid Gmail address and Gmail App Password.'
      );
    }

    let transporter;

    try {
      transporter = createTransporter(email, appPassword);

      await transporter.verify();

      return res.json({
        success: true,
        ok: true,
        message: 'Gmail SMTP verified successfully.'
      });
    } catch (error) {
      const code = String(error?.code || '');

      if (code === 'EAUTH') {
        return sendError(
          res,
          401,
          'Gmail authentication failed. Check your Gmail App Password.'
        );
      }

      return sendError(
        res,
        502,
        'Gmail SMTP verification failed. Check the Gmail account and App Password.'
      );
    } finally {
      transporter?.close();
    }
  }
);

/* ---------------- SEND EMAIL ---------------- */
/* Matches public/script.js: /api/send */

app.post(
  '/api/send',
  checkOrigin,
  requireAuth,
  async (req, res) => {
    const senderName = cleanHeader(req.body.senderName, 100);
    const email = String(req.body.email || '')
      .trim()
      .toLowerCase();

    const appPassword = String(
      req.body.appPassword || ''
    ).replace(/\s+/g, '');

    const recipient = String(req.body.recipient || '')
      .trim()
      .toLowerCase();

    const subject = cleanHeader(req.body.subject, 200);
    const body = String(req.body.body || '');
    const consent = req.body.consent === true;

    if (!validEmail(email)) {
      return sendError(res, 400, 'Invalid Gmail sender address.');
    }

    if (!appPassword) {
      return sendError(res, 400, 'Gmail App Password is required.');
    }

    if (!validEmail(recipient)) {
      return sendError(res, 400, 'Enter a valid recipient email address.');
    }

    if (!consent) {
      return sendError(
        res,
        400,
        'Confirm that this recipient agreed to receive your email.'
      );
    }

    if (!subject) {
      return sendError(res, 400, 'Email subject is required.');
    }

    const textBody = htmlToPlainText(body);

    if (!textBody) {
      return sendError(res, 400, 'Email message body is empty.');
    }

    let transporter;

    try {
      transporter = createTransporter(email, appPassword);

      await transporter.verify();

      const result = await transporter.sendMail({
        from: senderName
          ? `"${senderName}" <${email}>`
          : email,
        to: recipient,
        replyTo: email,
        subject,
        text: textBody
      });

      const accepted = Array.isArray(result.accepted) &&
        result.accepted.some(
          address => String(address).toLowerCase() === recipient
        );

      if (!accepted) {
        return sendError(
          res,
          502,
          'SMTP did not accept the recipient address.'
        );
      }

      return res.json({
        success: true,
        ok: true,
        message: 'SMTP accepted the email. Inbox placement is not guaranteed.',
        messageId: result.messageId || ''
      });
    } catch (error) {
      const code = String(error?.code || '');

      if (code === 'EAUTH') {
        return sendError(
          res,
          401,
          'Gmail authentication failed. Check your App Password.'
        );
      }

      if (code === 'EENVELOPE' || code === 'EINVALIDRECIPIENT') {
        return sendError(
          res,
          400,
          'Gmail rejected the sender or recipient address.'
        );
      }

      if (code === 'ETIMEDOUT' || code === 'ECONNECTION') {
        return sendError(
          res,
          502,
          'Connection to Gmail SMTP timed out. Try again later.'
        );
      }

      console.error('SMTP send error:', {
        code: error?.code || 'UNKNOWN',
        responseCode: error?.responseCode || null,
        command: error?.command || null
      });

      return sendError(
        res,
        502,
        'Email sending failed. Check Vercel Logs for the SMTP error.'
      );
    } finally {
      transporter?.close();
    }
  }
);

/* ---------------- HEALTH ---------------- */

app.get('/api/health', (req, res) => {
  return res.json({
    success: true,
    ok: true,
    status: 'running'
  });
});

/* ---------------- FRONTEND ---------------- */

app.get('*', (req, res) => {
  res.sendFile(
    path.join(__dirname, 'public', 'index.html')
  );
});

/* ---------------- ERROR HANDLER ---------------- */

app.use((error, req, res, next) => {
  console.error('Server request error:', {
    message: error?.message || 'Unknown error',
    path: req.path
  });

  if (res.headersSent) {
    return next(error);
  }

  return sendError(
    res,
    error?.status || 500,
    'Server error. Check Vercel Logs.'
  );
});

/* ---------------- START ---------------- */

if (process.env.VERCEL !== '1') {
  app.listen(PORT, () => {
    console.log(`Secure Mail Console running on port ${PORT}`);
  });
}

export default app;
