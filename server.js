
import 'dotenv/config';

import express from 'express';
import nodemailer from 'nodemailer';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const app = express();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);

const SITE_PASSWORD =
  process.env.SITE_PASSWORD ?? '';

const SESSION_SECRET =
  process.env.SESSION_SECRET ?? '';

const COOKIE = 'smc_session';

const SESSION_SECONDS = 8 * 60 * 60;

app.disable('x-powered-by');

app.use(express.json({
  limit: '8mb'
}));

app.use(express.urlencoded({
  extended: false,
  limit: '8mb'
}));

app.use(express.static(
  path.join(__dirname, 'public'),
  {
    index: 'index.html'
  }
));

/*
 * Constant-time string comparison.
 */
function constantTimeEqual(a, b) {
  const aa = Buffer.from(String(a));
  const bb = Buffer.from(String(b));

  return (
    aa.length === bb.length &&
    crypto.timingSafeEqual(aa, bb)
  );
}

/*
 * Sign session payload.
 */
function sign(payload) {
  return crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
}

/*
 * Create a signed login session.
 */
function newSession() {
  const payload = Buffer.from(
    JSON.stringify({
      exp:
        Math.floor(Date.now() / 1000) +
        SESSION_SECONDS,

      nonce:
        crypto.randomBytes(12).toString('hex')
    })
  ).toString('base64url');

  return `${payload}.${sign(payload)}`;
}

/*
 * Read cookie from request.
 */
function readCookie(req, name) {
  const parts = (
    req.headers.cookie || ''
  ).split(';');

  for (const part of parts) {
    const [key, ...rest] =
      part.trim().split('=');

    if (key === name) {
      return decodeURIComponent(
        rest.join('=')
      );
    }
  }

  return '';
}

/*
 * Validate signed session.
 */
function sessionValid(token) {
  if (
    !token ||
    !SESSION_SECRET ||
    SESSION_SECRET.length < 32
  ) {
    return false;
  }

  const pieces = token.split('.');

  if (pieces.length !== 2) {
    return false;
  }

  const [payload, signature] = pieces;

  if (
    !constantTimeEqual(
      signature,
      sign(payload)
    )
  ) {
    return false;
  }

  try {
    const data = JSON.parse(
      Buffer.from(
        payload,
        'base64url'
      ).toString('utf8')
    );

    return (
      Number(data.exp) >
      Math.floor(Date.now() / 1000)
    );
  } catch {
    return false;
  }
}

/*
 * Check required environment configuration.
 */
function configProblem() {
  if (!SITE_PASSWORD) {
    return (
      'Set SITE_PASSWORD in Vercel Environment Variables.'
    );
  }

  if (SESSION_SECRET.length < 32) {
    return (
      'Set SESSION_SECRET to at least 32 characters in Vercel Environment Variables.'
    );
  }

  return '';
}

/*
 * Authentication middleware.
 */
function auth(req, res, next) {
  const problem = configProblem();

  if (problem) {
    return res.status(503).json({
      success: false,
      message: problem
    });
  }

  const token = readCookie(
    req,
    COOKIE
  );

  if (!sessionValid(token)) {
    return res.status(401).json({
      success: false,
      message: 'Please log in again.'
    });
  }

  next();
}

/*
 * Set or clear login cookie.
 */
function setCookie(res, value, maxAge) {
  const secure =
    process.env.NODE_ENV === 'production'
      ? '; Secure'
      : '';

  res.setHeader(
    'Set-Cookie',
    `${COOKIE}=${encodeURIComponent(value)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${maxAge}${secure}`
  );
}

/*
 * Basic email validation.
 */
function emailValid(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(
    String(value || '')
  );
}

/*
 * Clean email header values.
 */
function cleanHeader(value, max = 200) {
  return String(value || '')
    .replace(/[\r\n]+/g, ' ')
    .trim()
    .slice(0, max);
}

/*
 * Convert pasted image data URL into a buffer.
 */
function dataUrlToBuffer(dataUrl) {
  const match =
    /^data:image\/(png|jpeg|gif|webp);base64,([A-Za-z0-9+/=]+)$/i
      .exec(String(dataUrl || ''));

  if (!match) {
    throw new Error(
      'Unsupported image data. Use PNG, JPG, GIF, or WebP.'
    );
  }

  const buffer = Buffer.from(
    match[2],
    'base64'
  );

  if (buffer.length > 2 * 1024 * 1024) {
    throw new Error(
      'Each pasted image must be under 2 MB after resizing.'
    );
  }

  const ext =
    match[1].toLowerCase() === 'jpeg'
      ? 'jpg'
      : match[1].toLowerCase();

  return {
    buffer,
    ext,
    contentType:
      `image/${match[1].toLowerCase()}`
  };
}

/*
 * Health check.
 */
app.get('/api/health', (req, res) => {
  const problem = configProblem();

  res.status(200).json({
    success: true,
    status: 'running',

    configuration:
      problem
        ? 'needs_setup'
        : 'ready',

    message:
      problem ||
      'API is running.'
  });
});

/*
 * Login.
 */
app.post('/api/auth', (req, res) => {
  const problem = configProblem();

  if (problem) {
    return res.status(503).json({
      success: false,
      message: problem
    });
  }

  const password = String(
    req.body?.password ?? ''
  );

  if (
    !constantTimeEqual(
      password,
      SITE_PASSWORD
    )
  ) {
    return res.status(401).json({
      success: false,
      message: 'Incorrect password.'
    });
  }

  setCookie(
    res,
    newSession(),
    SESSION_SECONDS
  );

  res.json({
    success: true,
    message: 'Login successful.'
  });
});

/*
 * Logout.
 */
app.post('/api/logout', (req, res) => {
  setCookie(res, '', 0);

  res.json({
    success: true
  });
});

/*
 * Check login session.
 */
app.get('/api/session', auth, (req, res) => {
  res.json({
    success: true
  });
});

/*
 * Verify Gmail SMTP credentials.
 */
app.post('/api/verify', auth, async (req, res) => {
  const email = String(
    req.body?.email || ''
  ).trim().toLowerCase();

  const appPassword = String(
    req.body?.appPassword || ''
  ).replace(/\s+/g, '');

  if (
    !emailValid(email) ||
    !appPassword
  ) {
    return res.status(400).json({
      success: false,
      message:
        'Enter a valid Gmail and App Password.'
    });
  }

  const transporter =
    nodemailer.createTransport({
      host: 'smtp.gmail.com',
      port: 587,
      secure: false,

      auth: {
        user: email,
        pass: appPassword
      },

      connectionTimeout: 20000,
      greetingTimeout: 20000,
      socketTimeout: 30000
    });

  try {
    await transporter.verify();

    res.json({
      success: true,
      message:
        'SMTP connection verified.'
    });
  } catch (err) {
    console.error(
      'SMTP verify failed:',
      err.message
    );

    res.status(401).json({
      success: false,
      message:
        'SMTP verification failed. Check Gmail and App Password.'
    });
  } finally {
    transporter.close();
  }
});

/*
 * Send one email to one recipient.
 *
 * Pasted images are embedded as inline CID attachments.
 * This endpoint intentionally does not provide bulk
 * dispatch or spam-filter bypass.
 */
app.post('/api/send', auth, async (req, res) => {
  const email = String(
    req.body?.email || ''
  ).trim().toLowerCase();

  const appPassword = String(
    req.body?.appPassword || ''
  ).replace(/\s+/g, '');

  const recipient = String(
    req.body?.recipient || ''
  ).trim().toLowerCase();

  const senderName = cleanHeader(
    req.body?.senderName,
    100
  );

  const subject = cleanHeader(
    req.body?.subject,
    200
  );

  const html = String(
    req.body?.html || ''
  );

  const text = String(
    req.body?.text || ''
  );

  const images = Array.isArray(
    req.body?.images
  )
    ? req.body.images
    : [];

  if (
    !emailValid(email) ||
    !appPassword ||
    !emailValid(recipient) ||
    !subject ||
    (!html && !text)
  ) {
    return res.status(400).json({
      success: false,
      message:
        'Fill in sender Gmail, App Password, recipient, subject and message.'
    });
  }

  if (
    html.length > 3_000_000 ||
    text.length > 500_000 ||
    images.length > 8
  ) {
    return res.status(413).json({
      success: false,
      message:
        'Message is too large or has too many images (maximum 8).'
    });
  }

  /*
   * Prepare inline image attachments.
   */
  let attachments = [];

  try {
    attachments = images.map(
      (item, index) => {
        const parsed =
          dataUrlToBuffer(item.data);

        return {
          filename:
            `inline-image-${index + 1}.${parsed.ext}`,

          content: parsed.buffer,

          contentType:
            parsed.contentType,

          cid: String(
            item.cid ||
            `pasted-image-${index + 1}`
          ),

          contentDisposition: 'inline'
        };
      }
    );
  } catch (err) {
    return res.status(400).json({
      success: false,
      message: err.message
    });
  }

  const transporter =
    nodemailer.createTransport({
      host: 'smtp.gmail.com',
      port: 587,
      secure: false,

      auth: {
        user: email,
        pass: appPassword
      },

      connectionTimeout: 20000,
      greetingTimeout: 20000,
      socketTimeout: 30000
    });

  try {
    const info = await transporter.sendMail({
      from: senderName
        ? `"${senderName}" <${email}>`
        : email,

      to: recipient,

      replyTo: email,

      subject,

      text:
        text ||
        html
          .replace(/<br\s*\/?>/gi, '\n')
          .replace(/<\/p>/gi, '\n')
          .replace(/<[^>]*>/g, ''),

      html: html || undefined,

      attachments
    });

    res.json({
      success: true,

      message:
        'SMTP accepted the message.',

      messageId:
        info.messageId,

      recipient
    });
  } catch (err) {
    console.error(
      'SMTP send failed:',
      err.message
    );

    res.status(502).json({
      success: false,
      message:
        'SMTP send failed. Check credentials, limits and recipient.'
    });
  } finally {
    transporter.close();
  }
});

/*
 * Serve the frontend for normal page requests.
 */
app.get(/.*/, (req, res) => {
  res.sendFile(
    path.join(
      __dirname,
      'public',
      'index.html'
    ),
    err => {
      if (
        err &&
        !res.headersSent
      ) {
        res.status(404).send(
          'public/index.html not found'
        );
      }
    }
  );
});

/*
 * Local development only.
 * Vercel imports the Express app directly.
 */
if (
  process.env.NODE_ENV !== 'production'
) {
  app.listen(PORT, () => {
    console.log(
      `Secure Mail Console listening on ${PORT}`
    );
  });
}

export default app;
