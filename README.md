
# Secure Mail Console

Express + Nodemailer application for sending individual emails to recipients
who have agreed to receive them.

## Files

- `server.js` — Express routes, login session, SMTP verification and sending
- `public/index.html` — login and dashboard
- `public/script.js` — browser behavior
- `public/style.css` — UI styling
- `package.json` — dependencies
- `vercel.json` — Vercel configuration

## Local setup

1. Install Node.js 20 or newer.
2. Run `npm install`.
3. Create a `.env` file using `.env.example` values.
4. Run `npm start`.

## Vercel environment variables

Set these in Vercel → Project → Settings → Environment Variables:

- `SITE_PASSWORD` — strong unique login password
- `SESSION_SECRET` — random secret, at least 32 characters
- `APP_ORIGIN` — your exact deployed origin

Example:

`APP_ORIGIN=https://old-code-email-launcher.vercel.app`

Redeploy after changing environment variables.

## Gmail

Use a Gmail App Password with 2-Step Verification enabled.
Never commit Gmail credentials or session secrets to GitHub.

## Email sending

This application sends one message per send action and requires confirmation
that the recipient agreed to receive it.

SMTP acceptance does not guarantee Inbox or Primary placement.
For opt-in campaigns, use a reputable email provider with unsubscribe,
suppression, bounce and complaint handling.
