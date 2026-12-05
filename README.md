Secure Mail Console
A Node.js + Express email composer for authorized, one-recipient-at-a-time email. The message editor supports pasted images and image resizing; images are embedded in the outgoing HTML message.
Repository files
`server.js` — Express API, login/session protection, SMTP verify and send routes
`public/index.html` — login and dashboard markup
`public/script.js` — frontend behavior, image paste and send flow
`public/style.css` — responsive dashboard styling
`package.json` and `package-lock.json` — Node dependencies
`vercel.json` — Vercel routing
`.gitignore` — ignored local files
`replit` — optional Replit run configuration
`worker` and `wrangler` — optional Cloudflare placeholder files; not used by Vercel
Deploy to Vercel
Commit these files to the repository with the exact paths shown above.
In Vercel → Project → Settings → Environment Variables, set:
`SITE_PASSWORD` — your chosen login password
`SESSION_SECRET` — a random secret of at least 32 characters
Redeploy after changing environment variables.
Open `/api/health` to check the app configuration.
Never put a real Gmail App Password or session secret in GitHub. Rotate any credential that was previously exposed.
Login
The login password is read from `SITE_PASSWORD`; it is not stored in browser JavaScript. Although the requested password `Y##` can be entered as the environment value, it is extremely weak and should not be used on a public site. Choose a longer unique password.
Message editor and images
Paste a copied PNG/JPG image into the message body.
Or use the image picker.
Select an inserted image and adjust its width.
Images are included inline in the message.
Email sending
This version is intentionally restricted to one recipient per send action and requires recipient-consent confirmation. It does not provide bulk dispatch or spam-filter bypass. Gmail's SMTP acceptance does not guarantee inbox placement; Gmail decides whether a message reaches Inbox, Promotions, or Spam.
