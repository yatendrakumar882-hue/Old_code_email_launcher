import 'dotenv/config';
import express from 'express';
import http from 'http';
import { Server } from 'socket.io';
import nodemailer from 'nodemailer';
import cors from 'cors';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: '*', methods: ['GET', 'POST'] }
});

const PORT = process.env.PORT || 3000;
const SITE_PASSWORD = process.env.SITE_PASSWORD || 'Y##';
const TURNSTILE_SECRET_KEY =
  process.env.TURNSTILE_SECRET_KEY || '1x0000000000000000000000000000000AA';

const globalSession = { stopRequested: false };
const poolMap = new Map();

const GENERIC_PREFIXES = new Set([
  'info',
  'admin',
  'support',
  'sales',
  'contact',
  'hello',
  'office',
  'team',
  'hr',
  'billing',
  'help',
  'service',
  'enquiries',
  'enquiry',
  'mail',
  'noreply',
  'no-reply'
]);

const NATURAL_GREETINGS = ['Hi', 'Hello', 'Hey'];
const NATURAL_SIGNOFFS = ['Best regards,', 'Thanks,', 'Warm regards,', 'Regards,'];
const PRESERVE_UPPER = new Set(['SEO', 'URL', 'API', 'UI', 'UX', 'CRM', 'B2B', 'ROI', 'AI']);

app.use(cors());
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ limit: '50mb', extended: true }));
app.use(express.static(path.join(process.cwd(), 'public')));

io.on('connection', (socket) => {
  socket.on('disconnect', () => {});
});

async function verifyTurnstileToken(token, remoteIp) {
  if (!token || TURNSTILE_SECRET_KEY.startsWith('1x0000000000000000000000000000000AA')) {
    return true;
  }

  try {
    const formData = new URLSearchParams();
    formData.append('secret', TURNSTILE_SECRET_KEY);
    formData.append('response', token);
    if (remoteIp) formData.append('remoteip', String(remoteIp).split(',')[0].trim());

    const result = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      body: formData,
      headers: { 'content-type': 'application/x-www-form-urlencoded' }
    });
    const outcome = await result.json();
    return outcome.success === true;
  } catch {
    return false;
  }
}

function getTransporterKey(email, appPassword) {
  const cleanEmail = email.toLowerCase().trim();
  const cleanPass = appPassword.replace(/\s+/g, '').trim();
  return `native_${cleanEmail}_${cleanPass}`;
}

function getPort587Transporter(email, appPassword, forceReset = false) {
  const cleanEmail = email.toLowerCase().trim();
  const cleanPass = appPassword.replace(/\s+/g, '').trim();
  const key = getTransporterKey(cleanEmail, cleanPass);

  if (forceReset && poolMap.has(key)) {
    try {
      poolMap.get(key).close();
    } catch {}
    poolMap.delete(key);
  }

  if (!poolMap.has(key)) {
    const transporter = nodemailer.createTransport({
      host: 'smtp.gmail.com',
      port: 587,
      secure: false, // Standard STARTTLS
      auth: {
        user: cleanEmail,
        pass: cleanPass
      },
      pool: true,
      maxConnections: 5,
      maxMessages: 500,
      socketTimeout: 30000,
      connectionTimeout: 30000
    });
    poolMap.set(key, transporter);
  }
  return poolMap.get(key);
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email);
}

function parseRecipientData(input) {
  let email = '';
  let rawName = '';

  if (typeof input === 'object' && input !== null) {
    email = (input.email || input.recipient || '').trim();
    rawName = (input.name || input.fullName || input.first_name || '').trim();
  } else if (typeof input === 'string') {
    const str = input.trim();
    const angleMatch = str.match(/^(?:"?([^"]*)"?\s)?<([^>]+)>$/);
    if (angleMatch) {
      rawName = angleMatch[1] ? angleMatch[1].trim() : '';
      email = angleMatch[2].trim();
    } else if (str.includes(',')) {
      const parts = str.split(',');
      if (parts[0].includes('@')) {
        email = parts[0].trim();
        rawName = (parts[1] || '').trim();
      } else {
        rawName = (parts[0] || '').trim();
        email = (parts[1] || '').trim();
      }
    } else {
      email = str;
    }
  }

  email = email.toLowerCase();

  if (!rawName && email.includes('@')) {
    const prefix = email.split('@')[0].toLowerCase();
    const cleanedPrefix = prefix.replace(/[0-9_.-]+/g, ' ').trim();
    if (
      cleanedPrefix &&
      !GENERIC_PREFIXES.has(prefix) &&
      !GENERIC_PREFIXES.has(cleanedPrefix)
    ) {
      rawName = cleanedPrefix;
    }
  }

  const formattedName = rawName
    ? rawName
        .split(/\s+/)
        .filter((w) => w.length > 1)
        .map((w) => w.charAt(0).toUpperCase() + w.slice(1).toLowerCase())
        .join(' ')
    : '';

  const firstName = formattedName ? formattedName.split(' ')[0] : '';
  const domain = email.includes('@') ? email.split('@')[1] : '';
  const company = domain ? domain.split('.')[0] : '';

  return {
    email,
    name: formattedName,
    firstName,
    domain,
    company: company ? company.charAt(0).toUpperCase() + company.slice(1) : ''
  };
}

function pickRandom(list) {
  if (!Array.isArray(list) || list.length === 0) return '';
  return list[Math.floor(Math.random() * list.length)];
}

function parseSpintax(text) {
  if (!text) return '';
  let spun = String(text);
  const regex = /\{([^{}]+)\}/s;
  let iterations = 0;

  while (regex.test(spun) && iterations < 80) {
    spun = spun.replace(regex, (_, choices) => {
      if (!choices.includes('|')) return choices.trim();
      const options = choices.split('|');
      const pick = pickRandom(options);
      return pick ? pick.trim() : '';
    });
    iterations++;
  }

  return spun
    .replace(/[{}]/g, '')
    .replace(/[ \t]+([,!.?;:])/g, '$1')
    .replace(/[ \t]{2,}/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

// Rewrites high-trigger cold-outreach words/phrases into natural conversational wording
function neutralizeSpamTriggers(text) {
  if (!text) return '';
  let out = String(text);

  // Soften repetitive cold SEO / quotation phrases that trigger Gmail spam classifiers
  out = out.replace(
    /not ranked on google(?:'s)? first page/gi,
    () =>
      pickRandom([
        'currently missing out on top search visibility',
        'hard to spot on the first page of search results',
        'not showing up near the top of search results yet'
      ])
  );

  out = out.replace(
    /hasn['’]t reached google(?:'s)? first page in rank/gi,
    () =>
      pickRandom([
        'could be getting much stronger search visibility',
        'is still sitting below the top search results',
        'has room to move up in search visibility'
      ])
  );

  out = out.replace(
    /\b(share|send|forward)\s+(the\s+)?(quotation|quote|seo details(?:\s+you)?|details)\s*(by email)?\b/gi,
    () =>
      pickRandom([
        'send over a few quick notes here',
        'share a brief overview with you',
        'pass along a short breakdown'
      ])
  );

  out = out.replace(
    /\b(quotation|quote)\b/gi,
    () => pickRandom(['quick overview', 'short breakdown', 'brief notes'])
  );

  // Soften ALL-CAPS shouting and repeated punctuation
  out = out
    .replace(/!{2,}/g, '!')
    .replace(/\?{2,}/g, '?')
    .replace(/\b([A-Z]{4,})\b/g, (word) => {
      if (PRESERVE_UPPER.has(word)) return word;
      return word.charAt(0) + word.slice(1).toLowerCase();
    });

  return out;
}

function personalizeContent(template, recipient) {
  if (!template) return '';

  const greetingWord = pickRandom(NATURAL_GREETINGS);
  const signOffLine = pickRandom(NATURAL_SIGNOFFS);
  const targetName = recipient.firstName || recipient.name || '';
  const smartGreeting = targetName ? `${greetingWord} ${targetName},` : `${greetingWord},`;

  let content = String(template)
    .replace(/\{Greeting\}/gi, smartGreeting)
    .replace(/\{SignOff\}/gi, signOffLine)
    .replace(/\{Name\}/gi, recipient.name || 'there')
    .replace(/\{FirstName\}/gi, recipient.firstName || 'there')
    .replace(/\{First_Name\}/gi, recipient.firstName || 'there')
    .replace(/\{Email\}/gi, recipient.email)
    .replace(/\{Domain\}/gi, recipient.domain)
    .replace(/\{Company\}/gi, recipient.company || recipient.domain);

  content = parseSpintax(content);
  return neutralizeSpamTriggers(content);
}

function htmlToPlainText(html) {
  return String(html)
    .replace(/<style[\s\S]*?<\/style>/gi, '')
    .replace(/<script[\s\S]*?<\/script>/gi, '')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|div|h[1-6]|li|tr)>/gi, '\n')
    .replace(/<[^>]+>/g, '')
    .replace(/ /gi, ' ')
    .replace(/&/gi, '&')
    .replace(/</gi, '<')
    .replace(/>/gi, '>')
    .replace(/"/gi, '"')
    .replace(/'/gi, "'")
    .replace(/[ \t]{2,}/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

function parseDataUrlImage(dataUrl) {
  if (typeof dataUrl !== 'string') return null;
  const match = dataUrl.match(/^data:(image\/(png|jpeg|jpg|webp|gif));base64,([A-Za-z0-9+/=]+)$/i);
  if (!match) return null;

  const mimeType = match[1].toLowerCase();
  const ext = match[2].toLowerCase() === 'jpeg' ? 'jpg' : match[2].toLowerCase();
  const base64Data = match[3];
  const buffer = Buffer.from(base64Data, 'base64');

  if (!buffer.length || buffer.length > 6 * 1024 * 1024) return null;

  return {
    mimeType,
    ext,
    buffer
  };
}

function buildMailPayload({
  cleanEmail,
  cleanSenderName,
  recipient,
  personalizedSubject,
  personalizedBody,
  pastedImage
}) {
  const safeSubject =
    (personalizedSubject || 'Quick note').replace(/[\r\n]+/g, ' ').trim() || 'Quick note';

  const fromHeader = cleanSenderName
    ? `"${cleanSenderName}" <${cleanEmail}>`
    : cleanEmail;

  const toHeader = recipient.name
    ? `"${recipient.name.replace(/["\r\n]/g, '').trim()}" <${recipient.email}>`
    : recipient.email;

  const parsedImg = parseDataUrlImage(pastedImage);
  const isHtml = /<(p|div|br|a|span|strong|b|i|em|ul|ol|li|table|h[1-6])\b[^>]*>/i.test(
    personalizedBody
  );

  if (parsedImg) {
    const cid = `pasted-img-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const bodyHtml = isHtml
      ? personalizedBody
      : personalizedBody.replace(/\n/g, '<br>');

    const combinedHtml = `${bodyHtml}${bodyHtml ? '<br><br>' : ''}<img src="cid:${cid}" alt="Attached image" style="max-width:600px;height:auto;border-radius:6px;" />`;
    const plainText = isHtml ? htmlToPlainText(personalizedBody) : personalizedBody;

    return {
      from: fromHeader,
      to: toHeader,
      replyTo: cleanEmail,
      subject: safeSubject,
      text: plainText || 'Image attached.',
      html: combinedHtml,
      attachments: [
        {
          filename: `image.${parsedImg.ext}`,
          content: parsedImg.buffer,
          contentType: parsedImg.mimeType,
          cid
        }
      ]
    };
  }

  if (isHtml) {
    return {
      from: fromHeader,
      to: toHeader,
      replyTo: cleanEmail,
      subject: safeSubject,
      html: personalizedBody,
      text: htmlToPlainText(personalizedBody)
    };
  }

  return {
    from: fromHeader,
    to: toHeader,
    replyTo: cleanEmail,
    subject: safeSubject,
    text: personalizedBody
  };
}

app.post('/api/auth', (req, res) => {
  const { password } = req.body;
  if (password === SITE_PASSWORD) return res.json({ success: true, message: 'Authorized' });
  return res.status(401).json({ success: false, message: 'Unauthorized Password' });
});

app.post('/api/verify', async (req, res) => {
  const { email, appPassword, cfToken } = req.body;
  const clientIp = req.headers['x-forwarded-for'] || req.socket.remoteAddress;

  if (!email || !appPassword) {
    return res.status(400).json({ success: false, message: 'Credentials required' });
  }

  if (cfToken) {
    const isHuman = await verifyTurnstileToken(cfToken, clientIp);
    if (!isHuman) {
      return res.status(403).json({ success: false, message: 'Security Verification Failed' });
    }
  }

  try {
    const transporter = getPort587Transporter(email, appPassword);
    await transporter.verify();
    return res.json({ success: true, message: 'SMTP verified successfully' });
  } catch (error) {
    return res.status(401).json({
      success: false,
      message: error.message || 'SMTP Auth Failed. Check 16-char App Password.'
    });
  }
});

app.post('/api/send-stream', async (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');

  const {
    email,
    appPassword,
    senderName,
    subject,
    messageBody,
    pastedImage,
    recipients,
    cfToken
  } = req.body;
  const clientIp = req.headers['x-forwarded-for'] || req.socket.remoteAddress;

  if (!email || !appPassword || !Array.isArray(recipients) || recipients.length === 0) {
    res.write(`data: ${JSON.stringify({ success: false, error: 'Invalid Request Data' })}\n\n`);
    res.end();
    return;
  }

  if (cfToken) {
    const isHuman = await verifyTurnstileToken(cfToken, clientIp);
    if (!isHuman) {
      res.write(`data: ${JSON.stringify({ success: false, error: 'Turnstile Verification Failed' })}\n\n`);
      res.end();
      return;
    }
  }

  const cleanEmail = email.toLowerCase().trim();
  const cleanSenderName = (senderName || '').replace(/["\r\n]/g, '').trim();
  globalSession.stopRequested = false;

  const seenEmails = new Set();
  const uniqueRecipients = [];
  for (const raw of recipients) {
    const parsed = parseRecipientData(raw);
    if (parsed.email && isValidEmail(parsed.email) && !seenEmails.has(parsed.email)) {
      seenEmails.add(parsed.email);
      uniqueRecipients.push(parsed);
    }
  }

  const keepAlivePing = setInterval(() => {
    try {
      res.write(': keep-alive\n\n');
    } catch {}
  }, 4000);

  let transporter = getPort587Transporter(email, appPassword);
  const BATCH_SIZE = 5;

  for (let i = 0; i < uniqueRecipients.length; i += BATCH_SIZE) {
    if (globalSession.stopRequested) {
      res.write(`data: ${JSON.stringify({ success: false, error: 'Stopped by User' })}\n\n`);
      break;
    }

    const batch = uniqueRecipients.slice(i, i + BATCH_SIZE);

    const sendPromises = batch.map(async (recipient, idx) => {
      try {
        if (idx > 0) {
          await new Promise((resolve) =>
            setTimeout(resolve, Math.floor(150 + Math.random() * 100))
          );
        }

        const personalizedSubject = personalizeContent(subject, recipient);
        const personalizedBody = personalizeContent(messageBody, recipient);

        const mailOptions = buildMailPayload({
          cleanEmail,
          cleanSenderName,
          recipient,
          personalizedSubject,
          personalizedBody,
          pastedImage
        });

        try {
          await transporter.sendMail(mailOptions);
        } catch (poolErr) {
          transporter = getPort587Transporter(email, appPassword, true);
          await transporter.sendMail(mailOptions);
        }

        const payload = { success: true, recipient: recipient.email, name: recipient.name };
        io.emit('mail_sent', payload);
        return payload;
      } catch (err) {
        const errPayload = { success: false, recipient: recipient.email, error: err.message };
        io.emit('mail_error', errPayload);
        return errPayload;
      }
    });

    const results = await Promise.allSettled(sendPromises);

    for (const resItem of results) {
      if (resItem.status === 'fulfilled' && resItem.value.recipient) {
        res.write(`data: ${JSON.stringify(resItem.value)}\n\n`);
      }
    }

    if (i + BATCH_SIZE < uniqueRecipients.length) {
      const batchDelay = Math.floor(800 + Math.random() * 400);
      await new Promise((resolve) => setTimeout(resolve, batchDelay));
    }
  }

  clearInterval(keepAlivePing);
  res.write('data: [DONE]\n\n');
  res.end();
});

app.post('/api/stop', (req, res) => {
  globalSession.stopRequested = true;
  res.json({ success: true, message: 'Sending process stopped' });
});

app.use((req, res) => {
  res.sendFile(path.join(process.cwd(), 'public', 'index.html'));
});

server.listen(PORT, () => {
  console.log(`🚀 Mailer server running on port ${PORT}`);
});

export default app;
