
import 'dotenv/config';

import express from 'express';
import nodemailer from 'nodemailer';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const app = express();
const __dirname = path.dirname(fileURLToPath(import.meta.url));

const PORT = Number(process.env.PORT || 3000);
const SITE_PASSWORD = process.env.SITE_PASSWORD || '';
const SESSION_SECRET = process.env.SESSION_SECRET || '';

const CONFIG_ERROR =
    SITE_PASSWORD.length < 12
        ? 'Vercel Environment Variables: SITE_PASSWORD must be at least 12 characters.'
        : SESSION_SECRET.length < 32
            ? 'Vercel Environment Variables: SESSION_SECRET must be at least 32 characters.'
            : '';

const SESSION_COOKIE = 'mailer_session';
const SESSION_TTL = 8 * 60 * 60;

app.disable('x-powered-by');

app.use(express.json({ limit: '5mb' }));
app.use(express.urlencoded({ extended: false, limit: '5mb' }));

// Static frontend files
app.use(express.static(path.join(__dirname, 'public')));

// --------------------------------------------------
// Helpers
// --------------------------------------------------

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

function getCookie(req, name) {
    const cookieHeader = req.headers.cookie || '';

    for (const part of cookieHeader.split(';')) {
        const item = part.trim();
        const index = item.indexOf('=');

        if (index === -1) continue;

        const key = item.slice(0, index);
        const value = item.slice(index + 1);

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

function validSession(token) {
    if (!token || !SESSION_SECRET) return false;

    const parts = token.split('.');
    if (parts.length !== 2) return false;

    const [payload, signature] = parts;
    const expected = sign(payload);

    if (!safeEqual(signature, expected)) {
        return false;
    }

    try {
        const data = JSON.parse(
            Buffer.from(payload, 'base64url').toString('utf8')
        );

        return Number(data.exp) > Math.floor(Date.now() / 1000);
    } catch {
        return false;
    }
}

function setSessionCookie(res) {
    const secure =
        process.env.NODE_ENV === 'production'
            ? '; Secure'
            : '';

    res.setHeader(
        'Set-Cookie',
        `${SESSION_COOKIE}=${encodeURIComponent(createSession())}; HttpOnly; Path=/; SameSite=Strict; Max-Age=${SESSION_TTL}${secure}`
    );
}

function clearSessionCookie(res) {
    const secure =
        process.env.NODE_ENV === 'production'
            ? '; Secure'
            : '';

    res.setHeader(
        'Set-Cookie',
        `${SESSION_COOKIE}=; HttpOnly; Path=/; SameSite=Strict; Max-Age=0${secure}`
    );
}

function requireAuth(req, res, next) {
    if (CONFIG_ERROR) {
        return res.status(503).json({
            success: false,
            error: CONFIG_ERROR
        });
    }

    const token = getCookie(req, SESSION_COOKIE);

    if (!validSession(token)) {
        return res.status(401).json({
            success: false,
            error: 'Login session expired. Please login again.'
        });
    }

    next();
}

function cleanText(value, maxLength = 200) {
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

function sendSSE(res, data) {
    res.write(`data: ${JSON.stringify(data)}\n\n`);
}

// --------------------------------------------------
// Health check
// --------------------------------------------------

app.get('/api/health', (req, res) => {
    res.status(200).json({
        success: true,
        status: 'running',
        configuration: CONFIG_ERROR ? 'needs_setup' : 'ready',
        message: CONFIG_ERROR || 'API is running.'
    });
});

// --------------------------------------------------
// Login
// --------------------------------------------------

app.post('/api/auth', (req, res) => {
    if (CONFIG_ERROR) {
        return res.status(503).json({
            success: false,
            message: CONFIG_ERROR
        });
    }

    const password = String(req.body?.password || '');

    if (!safeEqual(password, SITE_PASSWORD)) {
        return res.status(401).json({
            success: false,
            message: 'Incorrect password.'
        });
    }

    setSessionCookie(res);

    return res.json({
        success: true,
        message: 'Login successful.'
    });
});

// --------------------------------------------------
// Logout
// --------------------------------------------------

app.post('/api/logout', (req, res) => {
    clearSessionCookie(res);

    return res.json({
        success: true,
        message: 'Logged out.'
    });
});

// --------------------------------------------------
// SMTP verification
// --------------------------------------------------

app.post('/api/verify', requireAuth, async (req, res) => {
    const email = String(req.body?.email || '')
        .trim()
        .toLowerCase();

    const appPassword = String(req.body?.appPassword || '')
        .trim();

    if (!validEmail(email) || !appPassword) {
        return res.status(400).json({
            success: false,
            message: 'Enter a valid Gmail and App Password.'
        });
    }

    let transporter;

    try {
        transporter = makeTransporter(email, appPassword);

        await transporter.verify();

        return res.json({
            success: true,
            message: 'SMTP connection verified.'
        });
    } catch (error) {
        console.error('SMTP verify error:', error.message);

        return res.status(401).json({
            success: false,
            message: 'SMTP verification failed. Check Gmail and App Password.'
        });
    } finally {
        transporter?.close();
    }
});

// --------------------------------------------------
// Send one authorized email
// --------------------------------------------------

app.post('/api/send-stream', requireAuth, async (req, res) => {
    const email = String(req.body?.email || '')
        .trim()
        .toLowerCase();

    const appPassword = String(req.body?.appPassword || '')
        .trim();

    const senderName = cleanText(req.body?.senderName, 100);
    const subject = cleanText(req.body?.subject, 200);
    const messageBody = String(req.body?.messageBody || '');

    const recipients = req.body?.recipients;

    if (
        !validEmail(email) ||
        !appPassword ||
        !subject ||
        !messageBody ||
        !Array.isArray(recipients) ||
        recipients.length !== 1
    ) {
        return res.status(400).json({
            success: false,
            error: 'Required fields missing. Send one recipient per request.'
        });
    }

    const recipientInput = recipients[0];

    const recipient = typeof recipientInput === 'string'
        ? recipientInput.trim().toLowerCase()
        : String(recipientInput?.email || '').trim().toLowerCase();

    if (!validEmail(recipient)) {
        return res.status(400).json({
            success: false,
            error: 'Invalid recipient email.'
        });
    }

    if (messageBody.length > 150000) {
        return res.status(413).json({
            success: false,
            error: 'Message is too large.'
        });
    }

    // This endpoint accepts HTML or plain text.
    // It does not accept image files as inline attachments.
    const isHtml = /<([a-z][\w-]*)\b[^>]*>/i.test(messageBody);

    const plainText = messageBody
        .replace(/<br\s*\/?>/gi, '\n')
        .replace(/<\/p>/gi, '\n')
        .replace(/<[^>]*>/g, '')
        .replace(/&nbsp;/gi, ' ')
        .replace(/&amp;/gi, '&')
        .replace(/&lt;/gi, '<')
        .replace(/&gt;/gi, '>');

    res.setHeader(
        'Content-Type',
        'text/event-stream; charset=utf-8'
    );

    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('X-Accel-Buffering', 'no');

    let transporter;

    try {
        transporter = makeTransporter(email, appPassword);

        const mailOptions = {
            from: senderName
                ? `"${senderName}" <${email}>`
                : email,

            to: recipient,
            replyTo: email,
            subject,
            text: plainText
        };

        if (isHtml) {
            mailOptions.html = messageBody;
        }

        const info = await transporter.sendMail(mailOptions);

        sendSSE(res, {
            success: true,
            recipient,
            messageId: info.messageId
        });

        res.write('data: [DONE]\n\n');
        return res.end();

    } catch (error) {
        console.error('SMTP send error:', error.message);

        sendSSE(res, {
            success: false,
            recipient,
            error: 'SMTP sending failed. Check credentials and Gmail sending limits.'
        });

        res.write('data: [DONE]\n\n');
        return res.end();

    } finally {
        transporter?.close();
    }
});

// --------------------------------------------------
// Stop endpoint
// --------------------------------------------------

app.post('/api/stop', requireAuth, (req, res) => {
    return res.json({
        success: false,
        message: 'A serverless SMTP operation cannot be cancelled after it starts.'
    });
});

// --------------------------------------------------
// Frontend fallback
// Express 5-compatible route pattern
// --------------------------------------------------

app.get(/.*/, (req, res) => {
    res.sendFile(
        path.join(__dirname, 'public', 'index.html'),
        (error) => {
            if (error && !res.headersSent) {
                res.status(404).send('Frontend file not found.');
            }
        }
    );
});

// --------------------------------------------------
// Local development only
// Vercel imports the app as a serverless function.
// --------------------------------------------------

if (process.env.NODE_ENV !== 'production') {
    app.listen(PORT, () => {
        console.log(`Server running on port ${PORT}`);
    });
}

export default app;
