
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
const SITE_PASSWORD = process.env.SITE_PASSWORD;
const SESSION_SECRET = process.env.SESSION_SECRET;
const TURNSTILE_SECRET_KEY = process.env.TURNSTILE_SECRET_KEY;
const APP_ORIGIN = process.env.APP_ORIGIN;

const MAX_RECIPIENTS = 5;
const SEND_DELAY_MS = 1500;
const SESSION_DURATION = 60 * 60 * 1000;

const loginAttempts = new Map();
const activeJobs = new Map();
const suppressedCache = new Map();

app.disable('x-powered-by');
app.set('trust proxy', 1);

app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false, limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));

function jsonError(res, status, message) {
  return res.status(status).json({
    success: false,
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

function getClientIp(req) {
  return String(req.ip || req.socket.remoteAddress || '')
    .slice(0, 100);
}

function checkOrigin(req, res, next) {
  if (!APP_ORIGIN) {
    return jsonError(
      res,
      500,
      'APP_ORIGIN environment variable is not configured.'
    );
  }

  const origin = req.headers.origin;

  if (origin && origin !== APP_ORIGIN) {
    return jsonError(res, 403, 'Invalid request origin.');
  }

  next();
}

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

  const parts = token.split('.');

  if (parts.length !== 2) {
    return false;
  }

  const [encoded, signature] = parts;

  if (!safeEqual(signature, sign(encoded))) {
    return false;
  }

  try {
    const payload = JSON.parse(
      Buffer.from(encoded, 'base64url').toString()
    );

    return Number(payload.expires) > Date.now();
  } catch {
    return false;
  }
}

function getCookie(req, name) {
  const cookieHeader = req.headers.cookie || '';

  const cookies = cookieHeader.split(';');

  for (const cookie of cookies) {
    const [key, ...valueParts] = cookie.trim().split('=');

    if (key === name) {
      return decodeURIComponent(valueParts.join('='));
    }
  }

  return '';
}

function requireAuth(req, res, next) {
  const token = getCookie(req, 'secure_mail_session');

  if (!verifySessionToken(token)) {
    return jsonError(res, 401, 'Please login first.');
  }

  next();
}

function setSessionCookie(res, token) {
  res.cookie('secure_mail_session', token, {
    httpOnly: true,
    secure: true,
    sameSite: 'strict',
    path: '/',
    maxAge: SESSION_DURATION
  });
}

function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function cleanHeader(value, maxLength = 200) {
  return String(value || '')
    .replace(/[\r\n\0]/g, '')
    .trim()
    .slice(0, maxLength);
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function stripHtml(value) {
  return String(value || '')
    .replace(/<script[\s\S]*?<\/script>/gi, '')
    .replace(/<style[\s\S]*?<\/style>/gi, '')
    .replace(/<[^>]*>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/\s+/g, ' ')
    .trim();
}

function parseRecipient(input) {
  let email = '';
  let name = '';

  if (typeof input === 'string') {
    const value = input.trim();

    const match = value.match(
      /^(.*?)\s*<([^<>]+)>$/
    );

    if (match) {
      name = cleanHeader(match[1], 100);
      email = match[2].trim();
    } else {
      email = value;
    }
  } else if (input && typeof input === 'object') {
    email = String(
      input.email || input.recipient || ''
    ).trim();

    name = cleanHeader(
      input.name || input.fullName || '',
      100
    );
  }

  email = email.toLowerCase();

  if (!validEmail(email)) {
    return null;
  }

  return {
    email,
    name
  };
}

function personalize(text, recipient) {
  return String(text || '')
    .replace(/\{Name\}/gi, recipient.name || 'there')
    .replace(/\{FirstName\}/gi,
      recipient.name.split(/\s+/)[0] || 'there')
    .replace(/\{Email\}/gi, recipient.email)
    .replace(/\{Domain\}/gi,
      recipient.email.split('@')[1] || '');
}

async function verifyTurnstile(token, remoteIp) {
  if (!TURNSTILE_SECRET_KEY || !token) {
    return false;
  }

  try {
    const form = new URLSearchParams();

    form.set('secret', TURNSTILE_SECRET_KEY);
    form.set('response', token);

    if (remoteIp) {
      form.set('remoteip', remoteIp);
    }

    const response = await fetch(
      'https://challenges.cloudflare.com/turnstile/v0/siteverify',
      {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded'
        },
        body: form
      }
    );

    const result = await response.json();

    return result.success === true;
  } catch {
    return false;
  }
}

function getTransporter(email, appPassword) {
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

/*
 * Upstash Redis REST is used for persistent
 * unsubscribe suppression.
 *
 * Required:
 * UPSTASH_REDIS_REST_URL
 * UPSTASH_REDIS_REST_TOKEN
 */

async function redisCommand(command) {
  const redisUrl = process.env.UPSTASH_REDIS_REST_URL;
  const redisToken = process.env.UPSTASH_REDIS_REST_TOKEN;

  if (!redisUrl || !redisToken) {
    throw new Error(
      'Unsubscribe database is not configured.'
    );
  }

  const response = await fetch(redisUrl, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${redisToken}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(command)
  });

  if (!response.ok) {
    throw new Error('Suppression database unavailable.');
  }

  const result = await response.json();

  if (result.error) {
    throw new Error('Suppression database error.');
  }

  return result.result;
}

function suppressionKey(email) {
  return `mail_suppressed:${email.toLowerCase()}`;
}

async function isSuppressed(email) {
  const cached = suppressedCache.get(email);

  if (cached && cached.expires > Date.now()) {
    return cached.value;
  }

  const result = await redisCommand([
    'GET',
    suppressionKey(email)
  ]);

  const suppressed = result === '1';

  suppressedCache.set(email, {
    value: suppressed,
    expires: Date.now() + 30000
  });

  return suppressed;
}

function unsubscribeToken(email) {
  return crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(email.toLowerCase())
    .digest('hex');
}

function verifyUnsubscribeToken(email, token) {
  return safeEqual(
    token,
    unsubscribeToken(email)
  );
}

async function saveSuppression(email) {
  await redisCommand([
    'SET',
    suppressionKey(email),
    '1'
  ]);

  suppressedCache.set(email, {
    value: true,
    expires: Date.now() + 30000
  });
}

function unsubscribeUrl(email) {
  const token = unsubscribeToken(email);

  return `${APP_ORIGIN}/unsubscribe?email=${
    encodeURIComponent(email)
  }&token=${token}`;
}

function writeEvent(res, data) {
  if (res.writableEnded) {
    return;
  }

  res.write(`data: ${JSON.stringify(data)}\n\n`);
}

/* ---------------- LOGIN ---------------- */

app.post('/api/auth', checkOrigin, (req, res) => {
  if (!SITE_PASSWORD || !SESSION_SECRET) {
    return jsonError(
      res,
      500,
      'Login environment variables are missing.'
    );
  }

  const ip = getClientIp(req);
  const now = Date.now();

  const attempts = loginAttempts.get(ip) || {
    count: 0,
    start: now
  };

  if (now - attempts.start > 15 * 60 * 1000) {
    attempts.count = 0;
    attempts.start = now;
  }

  if (attempts.count >= 5) {
    return jsonError(
      res,
      429,
      'Too many login attempts. Try again later.'
    );
  }

  const password = String(req.body.password || '');

  if (!safeEqual(password, SITE_PASSWORD)) {
    attempts.count++;
    loginAttempts.set(ip, attempts);

    return jsonError(
      res,
      401,
      'Incorrect password.'
    );
  }

  loginAttempts.delete(ip);

  const token = createSessionToken();

  setSessionCookie(res, token);

  return res.json({
    success: true,
    message: 'Authorized'
  });
});

app.post('/api/logout', checkOrigin, (req, res) => {
  res.clearCookie('secure_mail_session', {
    httpOnly: true,
    secure: true,
    sameSite: 'strict',
    path: '/'
  });

  res.json({
    success: true,
    message: 'Logged out'
  });
});

/* ---------------- SMTP VERIFY ---------------- */

app.post(
  '/api/verify',
  checkOrigin,
  requireAuth,
  async (req, res) => {
    const email = String(req.body.email || '')
      .trim()
      .toLowerCase();

    const appPassword = String(
      req.body.appPassword || ''
    ).trim();

    if (!validEmail(email) || !appPassword) {
      return jsonError(
        res,
        400,
        'Valid Gmail and App Password required.'
      );
    }

    const human = await verifyTurnstile(
      req.body.cfToken,
      getClientIp(req)
    );

    if (!human) {
      return jsonError(
        res,
        403,
        'Turnstile verification failed.'
      );
    }

    let transporter;

    try {
      transporter = getTransporter(email, appPassword);

      await transporter.verify();

      return res.json({
        success: true,
        message: 'SMTP verified successfully.'
      });
    } catch {
      return jsonError(
        res,
        401,
        'SMTP verification failed. Check Gmail App Password.'
      );
    } finally {
      transporter?.close();
    }
  }
);

/* ---------------- SEND STREAM ---------------- */

app.post(
  '/api/send-stream',
  checkOrigin,
  requireAuth,
  async (req, res) => {
    const {
      email,
      appPassword,
      senderName,
      subject,
      messageBody,
      recipients,
      cfToken,
      consent
    } = req.body;

    if (!validEmail(String(email || '').trim())) {
      return jsonError(res, 400, 'Invalid sender email.');
    }

    if (!appPassword || !Array.isArray(recipients)) {
      return jsonError(res, 400, 'Invalid request data.');
    }

    if (consent !== true) {
      return jsonError(
        res,
        400,
        'Confirm that every recipient opted in.'
      );
    }

    if (recipients.length === 0 ||
        recipients.length > MAX_RECIPIENTS) {
      return jsonError(
        res,
        400,
        `Send to 1-${MAX_RECIPIENTS} opted-in recipients per request.`
      );
    }

    const human = await verifyTurnstile(
      cfToken,
      getClientIp(req)
    );

    if (!human) {
      return jsonError(
        res,
        403,
        'Turnstile verification failed.'
      );
    }

    const cleanEmail = String(email)
      .trim()
      .toLowerCase();

    const cleanSenderName = cleanHeader(
      senderName,
      100
    );

    const cleanSubject = cleanHeader(
      subject,
      200
    );

    const cleanBody = stripHtml(messageBody);

    if (!cleanSubject || !cleanBody) {
      return jsonError(
        res,
        400,
        'Subject and message are required.'
      );
    }

    const parsedRecipients = recipients
      .map(parseRecipient)
      .filter(Boolean);

    if (parsedRecipients.length !== recipients.length) {
      return jsonError(
        res,
        400,
        'One or more recipient addresses are invalid.'
      );
    }

    const uniqueRecipients = [
      ...new Map(
        parsedRecipients.map(r => [r.email, r])
      ).values()
    ];

    if (uniqueRecipients.length !== parsedRecipients.length) {
      return jsonError(
        res,
        400,
        'Duplicate recipients were found.'
      );
    }

    const jobId = crypto.randomUUID();

    const job = {
      stopRequested: false
    };

    activeJobs.set(jobId, job);

    res.setHeader(
      'Content-Type',
      'text/event-stream; charset=utf-8'
    );

    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');

    res.flushHeaders?.();

    const transporter = getTransporter(
      cleanEmail,
      String(appPassword)
    );

    let acceptedCount = 0;
    let failedCount = 0;
    let skippedCount = 0;

    try {
      await transporter.verify();

      writeEvent(res, {
        type: 'start',
        jobId,
        total: uniqueRecipients.length
      });

      for (let i = 0; i < uniqueRecipients.length; i++) {
        if (job.stopRequested) {
          writeEvent(res, {
            type: 'stopped',
            message: 'Stopped by user.'
          });
          break;
        }

        const recipient = uniqueRecipients[i];

        try {
          if (await isSuppressed(recipient.email)) {
            skippedCount++;

            writeEvent(res, {
              success: false,
              skipped: true,
              recipient: recipient.email,
              error: 'Recipient unsubscribed.'
            });

            continue;
          }

          const personalizedSubject = personalize(
            cleanSubject,
            recipient
          );

          const personalizedBody = personalize(
            cleanBody,
            recipient
          );

          const unsubscribe = unsubscribeUrl(
            recipient.email
          );

          const textBody =
            `${personalizedBody}\n\n` +
            `To stop receiving these emails, unsubscribe here:\n` +
            `${unsubscribe}`;

          const result = await transporter.sendMail({
            from: cleanSenderName
              ? `"${cleanSenderName}" <${cleanEmail}>`
              : cleanEmail,
            to: recipient.email,
            replyTo: cleanEmail,
            subject: personalizedSubject,
            text: textBody,
            headers: {
              'List-Unsubscribe': `<${unsubscribe}>`,
              'List-Unsubscribe-Post':
                'List-Unsubscribe=One-Click'
            }
          });

          const accepted = Array.isArray(result.accepted) &&
            result.accepted.some(
              address => String(address).toLowerCase() === recipient.email
            );

          if (!accepted) {
            failedCount++;

            writeEvent(res, {
              success: false,
              recipient: recipient.email,
              error: 'SMTP did not accept this recipient.'
            });

            continue;
          }

          acceptedCount++;

          writeEvent(res, {
            success: true,
            recipient: recipient.email,
            accepted: true,
            message: 'SMTP accepted. Inbox placement is not guaranteed.'
          });
        } catch {
          failedCount++;

          writeEvent(res, {
            success: false,
            recipient: recipient.email,
            error: 'Sending failed. Check SMTP and suppression service.'
          });
        }

        if (i < uniqueRecipients.length - 1) {
          await new Promise(resolve =>
            setTimeout(resolve, SEND_DELAY_MS)
          );
        }
      }

      writeEvent(res, {
        type: 'summary',
        accepted: acceptedCount,
        failed: failedCount,
        skipped: skippedCount,
        total: uniqueRecipients.length
      });

      writeEvent(res, '[DONE]');
    } catch {
      writeEvent(res, {
        success: false,
        error: 'SMTP or server configuration error.'
      });
    } finally {
      transporter.close();
      activeJobs.delete(jobId);

      if (!res.writableEnded) {
        res.end();
      }
    }
  }
);

/* ---------------- STOP ---------------- */

app.post(
  '/api/stop',
  checkOrigin,
  requireAuth,
  (req, res) => {
    const jobId = String(req.body.jobId || '');

    const job = activeJobs.get(jobId);

    if (!job) {
      return jsonError(
        res,
        404,
        'No active sending job found.'
      );
    }

    job.stopRequested = true;

    return res.json({
      success: true,
      message: 'Stop requested.'
    });
  }
);

/* ---------------- UNSUBSCRIBE ---------------- */

app.get('/unsubscribe', async (req, res) => {
  const email = String(req.query.email || '')
    .trim()
    .toLowerCase();

  const token = String(req.query.token || '');

  if (!validEmail(email) ||
      !verifyUnsubscribeToken(email, token)) {
    return res.status(400).send(
      'Invalid unsubscribe request.'
      );
  }

  try {
    await saveSuppression(email);

    return res.send(
      '<h2>You have been unsubscribed.</h2>' +
      '<p>You will not receive further emails from this sender.</p>'
    );
  } catch {
    return res.status(503).send(
      'Unsubscribe service temporarily unavailable. Please try again.'
    );
  }
});

app.post('/unsubscribe', async (req, res) => {
  const email = String(req.query.email || '')
    .trim()
    .toLowerCase();

  const token = String(req.query.token || '');

  if (!validEmail(email) ||
      !verifyUnsubscribeToken(email, token)) {
    return res.status(400).send('Invalid request.');
  }

  try {
    await saveSuppression(email);

    return res.status(200).send('Unsubscribed');
  } catch {
    return res.status(503).send(
      'Unsubscribe service temporarily unavailable.'
    );
  }
});

/* ---------------- HEALTH ---------------- */

app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    status: 'running'
  });
});

app.get('/api/status', (req, res) => {
  const token = getCookie(req, 'secure_mail_session');

  res.json({
    authenticated: verifySessionToken(token)
  });
});

/* ---------------- FRONTEND FALLBACK ---------------- */

app.get('*', (req, res) => {
  res.sendFile(
    path.join(__dirname, 'public', 'index.html')
  );
});

if (process.env.VERCEL !== '1') {
  app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
  });
}

export default app;
