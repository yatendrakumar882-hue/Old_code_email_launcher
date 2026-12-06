import base64
import email.utils
import json
import os
import random
import re
import smtplib
import time
import urllib.parse
import urllib.request
import uuid
from email import encoders
from email.mime.base import MIMEBase
from email.mime.image import MIMEImage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

from flask import Flask, Response, jsonify, request, stream_with_context

app = Flask(__name__)
application = app

SITE_PASSWORD = (os.environ.get("SITE_PASSWORD") or "Y##").strip()
TURNSTILE_SITE_KEY = (
    os.environ.get("TURNSTILE_SITE_KEY") or "1x00000000000000000000AA"
).strip()
TURNSTILE_SECRET_KEY = (
    os.environ.get("TURNSTILE_SECRET_KEY")
    or "1x0000000000000000000000000000000AA"
).strip()
STOP_STATE = {"stop_requested": False}

HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Secure Mail Console</title>
  <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@400;500;600;700&display=swap" rel="stylesheet" />
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css" />
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: 'Outfit', sans-serif;
      background: linear-gradient(180deg, #f3f7fc 0%, #eaf1fa 100%);
      color: #0f172a;
      min-height: 100vh;
    }
    .hidden { display: none !important; }
    .gate-wrap {
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
    }
    .gate-box {
      width: 100%;
      max-width: 390px;
      background: #ffffff;
      border-radius: 16px;
      padding: 28px;
      box-shadow: 0 12px 30px rgba(15, 23, 42, 0.08);
      text-align: center;
      border: 1px solid #e2e8f0;
    }
    .gate-icon {
      width: 52px;
      height: 52px;
      margin: 0 auto 12px;
      border-radius: 12px;
      background: #eff6ff;
      color: #2563eb;
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 20px;
    }
    .gate-box h2 { font-size: 22px; font-weight: 700; margin-bottom: 6px; color: #0f172a; }
    .gate-box p { font-size: 14px; color: #64748b; margin-bottom: 18px; }
    .err-box {
      background: #fef2f2;
      color: #dc2626;
      border: 1px solid #fecaca;
      padding: 10px 12px;
      border-radius: 8px;
      font-size: 13px;
      margin-bottom: 12px;
      text-align: left;
    }
    .container { max-width: 1120px; margin: 0 auto; padding: 20px 24px 36px; }
    .top-bar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 16px;
      padding-top: 4px;
    }
    .top-bar h1 {
      font-size: 22px;
      font-weight: 700;
      color: #2563eb;
      display: flex;
      align-items: center;
      gap: 9px;
    }
    .sub-title {
      font-size: 17px;
      font-weight: 700;
      color: #0f172a;
      margin-bottom: 14px;
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .grid {
      display: grid;
      grid-template-columns: 1.28fr 1fr;
      gap: 20px;
      align-items: start;
    }
    @media (max-width: 900px) { .grid { grid-template-columns: 1fr; } }
    .right-col { display: flex; flex-direction: column; gap: 20px; }
    .card {
      background: #ffffff;
      border-radius: 14px;
      padding: 22px;
      box-shadow: 0 6px 20px rgba(15, 23, 42, 0.05);
      border: 1px solid #e6eef8;
    }
    .card h3 {
      font-size: 16px;
      font-weight: 600;
      color: #0f172a;
      margin-bottom: 14px;
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .row { display: flex; gap: 14px; margin-bottom: 14px; }
    @media (max-width: 640px) { .row { flex-direction: column; gap: 10px; } }
    .field { flex: 1; display: flex; flex-direction: column; margin-bottom: 12px; }
    .row .field { margin-bottom: 0; }
    label { font-size: 13px; font-weight: 500; color: #334155; margin-bottom: 6px; }
    input[type="text"],
    input[type="email"],
    input[type="password"],
    textarea {
      width: 100%;
      padding: 10px 12px;
      border: 1px solid #cbd5e1;
      border-radius: 8px;
      font-family: inherit;
      font-size: 14px;
      color: #0f172a;
      background: #ffffff;
    }
    input:focus, textarea:focus {
      outline: none;
      border-color: #2563eb;
      box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.1);
    }
    textarea { min-height: 170px; resize: vertical; }
    .pwd-box { position: relative; display: flex; align-items: center; }
    .eye-btn {
      position: absolute;
      right: 10px;
      background: none;
      border: none;
      color: #64748b;
      cursor: pointer;
      padding: 4px;
    }
    .btn {
      border: none;
      border-radius: 8px;
      font-family: inherit;
      font-weight: 600;
      cursor: pointer;
      padding: 11px 16px;
      font-size: 14px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
    }
    .btn:disabled { opacity: 0.65; cursor: not-allowed; }
    .btn-blue { background: #2563eb; color: #ffffff; width: 100%; }
    .btn-green { background: #10b981; color: #ffffff; flex: 1; }
    .btn-red { background: #dc2626; color: #ffffff; padding: 6px 12px; font-size: 12px; }
    .btn-stop { background: #dc2626; color: #ffffff; flex: 1; }
    .btn-out {
      background: #ffffff;
      border: 1px solid #cbd5e1;
      color: #1e293b;
      padding: 7px 12px;
      font-size: 12px;
      font-weight: 600;
      border-radius: 8px;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }
    .rec-top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px; }
    .rec-top h3 { margin-bottom: 0; }
    .badge {
      background: #eff6ff;
      color: #2563eb;
      font-size: 12px;
      font-weight: 600;
      padding: 3px 10px;
      border-radius: 999px;
    }
    .hint { font-size: 12px; color: #64748b; margin-bottom: 10px; }
    .stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 14px; }
    .stat {
      background: #f8fafc;
      border: 1px solid #e2e8f0;
      border-radius: 8px;
      padding: 10px 6px;
      text-align: center;
    }
    .stat span { display: block; font-size: 11px; font-weight: 600; color: #64748b; }
    .stat strong { display: block; font-size: 20px; margin-top: 2px; color: #2563eb; }
    .stat.ok strong { color: #10b981; }
    .stat.bad strong { color: #ef4444; }
    .stat.rem strong { color: #f59e0b; }
    .bar-wrap {
      height: 7px;
      background: #e2e8f0;
      border-radius: 999px;
      overflow: hidden;
      margin-bottom: 12px;
    }
    .bar { height: 100%; width: 0%; background: #10b981; transition: width 0.2s; }
    .status-line {
      text-align: center;
      font-size: 13px;
      font-weight: 500;
      color: #334155;
      margin-bottom: 14px;
    }
    .btns-row { display: flex; gap: 10px; }
    .img-box {
      margin-top: 10px;
      padding: 10px;
      border: 1px solid #e2e8f0;
      border-radius: 10px;
      background: #f8fafc;
    }
    .img-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 8px;
      font-size: 12px;
      font-weight: 600;
      color: #334155;
    }
    .img-box img { max-width: 100%; max-height: 150px; border-radius: 6px; display: block; }
  </style>
</head>
<body>
  <div id="gate" class="gate-wrap">
    <div class="gate-box">
      <div class="gate-icon"><i class="fa-solid fa-lock"></i></div>
      <h2>Access Protected</h2>
      <p>Enter password to open Secure Mail Console</p>
      <form id="gate-form" autocomplete="off">
        <div class="field">
          <div class="pwd-box">
            <input type="password" id="gate-pwd" placeholder="Enter password..." required />
            <button type="button" id="gate-eye" class="eye-btn"><i class="fa-regular fa-eye"></i></button>
          </div>
        </div>
        <div id="gate-err" class="err-box hidden">Incorrect password</div>
        <button type="submit" id="gate-btn" class="btn btn-blue">
          <i class="fa-solid fa-arrow-right-to-bracket"></i> Enter
        </button>
      </form>
    </div>
  </div>

  <div id="app-ui" class="container hidden">
    <div class="top-bar">
      <h1><i class="fa-solid fa-shield-halved"></i> Secure Mail Console</h1>
      <button type="button" id="logout-btn" class="btn-out">
        <i class="fa-solid fa-arrow-right-from-bracket"></i> Logout (Double Click)
      </button>
    </div>

    <div class="sub-title"><i class="fa-solid fa-paper-plane"></i> Bulk Email Sender</div>

    <div class="grid">
      <div class="card">
        <h3><i class="fa-solid fa-pen-to-square"></i> Compose Message</h3>
        <div class="row">
          <div class="field">
            <label for="sender-name">Sender Name</label>
            <input type="text" id="sender-name" placeholder="E.g., John Doe" required />
          </div>
          <div class="field">
            <label for="gmail-user">Your Gmail</label>
            <input type="email" id="gmail-user" placeholder="you@gmail.com" required />
          </div>
        </div>
        <div class="row">
          <div class="field">
            <label for="app-pass">App Password</label>
            <div class="pwd-box">
              <input type="password" id="app-pass" placeholder="16-char app password" required />
              <button type="button" id="app-eye" class="eye-btn"><i class="fa-regular fa-eye"></i></button>
            </div>
          </div>
          <div class="field">
            <label for="mail-subject">Email Subject</label>
            <input type="text" id="mail-subject" placeholder="Enter subject line..." required />
          </div>
        </div>
        <div class="field">
          <label for="mail-body">Message Body (Text, HTML, or Paste PNG Image)</label>
          <textarea id="mail-body" placeholder="Write message here... Spintax: {Hi|Hello|Hey}, Tags: {FirstName}, {Email}, {Domain}. Paste PNG image if needed."></textarea>
          <div id="img-preview-box" class="img-box hidden">
            <div class="img-head">
              <span><i class="fa-regular fa-image"></i> Pasted Image Ready</span>
              <button type="button" id="rm-img-btn" class="btn-red">Remove</button>
            </div>
            <img id="img-preview" src="" alt="Preview" />
          </div>
        </div>
        <div class="field">
          <label><i class="fa-solid fa-shield-cat"></i> Spam Protection</label>
          <div id="cf-box"></div>
        </div>
      </div>

      <div class="right-col">
        <div class="card">
          <div class="rec-top">
            <h3><i class="fa-solid fa-users"></i> Recipients</h3>
            <span id="rec-count" class="badge">0 found</span>
          </div>
          <p class="hint">Paste emails (comma separated, new lines, or Excel copy)</p>
          <div class="field">
            <textarea id="rec-input" placeholder="john@example.com
jane@example.com"></textarea>
          </div>
        </div>

        <div class="card">
          <h3><i class="fa-solid fa-chart-pie"></i> Progress Monitor</h3>
          <div class="stats">
            <div class="stat"><span>TOTAL</span><strong id="st-total">0</strong></div>
            <div class="stat ok"><span>SENT</span><strong id="st-sent">0</strong></div>
            <div class="stat bad"><span>FAILED</span><strong id="st-failed">0</strong></div>
            <div class="stat rem"><span>REMAINING</span><strong id="st-rem">0</strong></div>
          </div>
          <div class="bar-wrap"><div id="prog-bar" class="bar"></div></div>
          <div id="status-txt" class="status-line">Ready to send</div>
          <div class="btns-row">
            <button type="button" id="send-btn" class="btn btn-green">
              <i class="fa-solid fa-paper-plane"></i> Send All
            </button>
            <button type="button" id="stop-btn" class="btn btn-stop hidden">
              <i class="fa-solid fa-stop"></i> Stop Sending
            </button>
          </div>
        </div>
      </div>
    </div>
  </div>

  <script src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit" async defer></script>
  <script>
    (function () {
      const gate = document.getElementById("gate");
      const appUi = document.getElementById("app-ui");
      const gateForm = document.getElementById("gate-form");
      const gatePwd = document.getElementById("gate-pwd");
      const gateErr = document.getElementById("gate-err");
      const gateBtn = document.getElementById("gate-btn");
      const gateEye = document.getElementById("gate-eye");
      const logoutBtn = document.getElementById("logout-btn");
      const cfBox = document.getElementById("cf-box");

      let widgetId = null;
      let cfToken = "";
      let cfSiteKey = "1x00000000000000000000AA";
      let cfEnabled = false;
      let emails = [];
      let pastedImg = "";
      let sending = false;
      let stopped = false;

      function openConsole() {
        gate.classList.add("hidden");
        appUi.classList.remove("hidden");
        mountCf();
      }

      function openGate() {
        appUi.classList.add("hidden");
        gate.classList.remove("hidden");
      }

      function mountCf() {
        if (!cfBox || !window.turnstile || widgetId !== null) return;
        widgetId = window.turnstile.render("#cf-box", {
          sitekey: cfSiteKey,
          theme: "light",
          callback: function (t) { cfToken = t || ""; },
          "expired-callback": function () { cfToken = ""; },
          "error-callback": function () { cfToken = ""; }
        });
      }

      fetch("/api/config").then(r => r.json()).then(d => {
        if (d && d.turnstileSiteKey) cfSiteKey = d.turnstileSiteKey;
        cfEnabled = Boolean(d && d.turnstileEnabled);
        const timer = setInterval(() => {
          if (window.turnstile) { clearInterval(timer); mountCf(); }
        }, 200);
        setTimeout(() => clearInterval(timer), 8000);
      }).catch(() => {});

      if (sessionStorage.getItem("auth_ok") === "1") openConsole();
      else openGate();

      gateEye.addEventListener("click", () => {
        const isP = gatePwd.type === "password";
        gatePwd.type = isP ? "text" : "password";
        gateEye.innerHTML = isP ? '<i class="fa-regular fa-eye-slash"></i>' : '<i class="fa-regular fa-eye"></i>';
      });

      gateForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const pw = gatePwd.value.trim();
        if (!pw) return;
        gateBtn.disabled = true;
        gateErr.classList.add("hidden");
        try {
          const res = await fetch("/api/auth", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ password: pw })
          });
          const out = await res.json();
          if (out && out.success) {
            sessionStorage.setItem("auth_ok", "1");
            openConsole();
          } else {
            gateErr.classList.remove("hidden");
            gatePwd.value = "";
            gatePwd.focus();
          }
        } catch {
          alert("Connection error.");
        } finally {
          gateBtn.disabled = false;
        }
      });

      logoutBtn.addEventListener("dblclick", () => {
        sessionStorage.removeItem("auth_ok");
        openGate();
        gatePwd.value = "";
      });

      const appPass = document.getElementById("app-pass");
      const appEye = document.getElementById("app-eye");
      appEye.addEventListener("click", () => {
        const isP = appPass.type === "password";
        appPass.type = isP ? "text" : "password";
        appEye.innerHTML = isP ? '<i class="fa-regular fa-eye-slash"></i>' : '<i class="fa-regular fa-eye"></i>';
      });

      const mailBody = document.getElementById("mail-body");
      const imgBox = document.getElementById("img-preview-box");
      const imgPrev = document.getElementById("img-preview");
      const rmImgBtn = document.getElementById("rm-img-btn");

      function setImg(val) {
        pastedImg = val || "";
        if (pastedImg) {
          imgPrev.src = pastedImg;
          imgBox.classList.remove("hidden");
        } else {
          imgPrev.src = "";
          imgBox.classList.add("hidden");
        }
      }

      rmImgBtn.addEventListener("click", () => setImg(""));

      mailBody.addEventListener("paste", (e) => {
        const items = e.clipboardData ? e.clipboardData.items : null;
        if (!items) return;
        for (let i = 0; i < items.length; i++) {
          if (items[i].type && items[i].type.indexOf("image/") === 0) {
            e.preventDefault();
            const f = items[i].getAsFile();
            if (!f) return;
            if (f.size > 6 * 1024 * 1024) { alert("Image 6MB se chhoti rakhein."); return; }
            const rd = new FileReader();
            rd.onload = (ev) => { if (typeof ev.target.result === "string") setImg(ev.target.result); };
            rd.readAsDataURL(f);
            break;
          }
        }
      });

      const recInput = document.getElementById("rec-input");
      const recCount = document.getElementById("rec-count");
      recInput.addEventListener("input", () => {
        const m = recInput.value.match(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,})/gi) || [];
        const uniq = {};
        emails = [];
        for (let i = 0; i < m.length; i++) {
          const x = m[i].toLowerCase().trim();
          if (!uniq[x]) { uniq[x] = true; emails.push(x); }
        }
        recCount.textContent = emails.length + " found";
      });

      const sendBtn = document.getElementById("send-btn");
      const stopBtn = document.getElementById("stop-btn");
      const stTotal = document.getElementById("st-total");
      const stSent = document.getElementById("st-sent");
      const stFailed = document.getElementById("st-failed");
      const stRem = document.getElementById("st-rem");
      const progBar = document.getElementById("prog-bar");
      const statusTxt = document.getElementById("status-txt");

      function updateStats(sent, failed, total, msg) {
        stSent.textContent = sent;
        stFailed.textContent = failed;
        stRem.textContent = Math.max(0, total - (sent + failed));
        progBar.style.width = Math.min(100, Math.round(((sent + failed) / total) * 100)) + "%";
        if (msg && sending && !stopped) statusTxt.textContent = msg;
      }

      function resetBtns() {
        sending = false;
        sendBtn.classList.remove("hidden");
        sendBtn.disabled = false;
        stopBtn.classList.add("hidden");
      }

      sendBtn.addEventListener("click", async () => {
        if (sending) return;
        const senderName = document.getElementById("sender-name").value.trim();
        const email = document.getElementById("gmail-user").value.trim();
        const appPassword = appPass.value.trim();
        const subject = document.getElementById("mail-subject").value.trim();
        const messageBody = mailBody.value.trim();

        if (!senderName || !email || !appPassword || !subject || (!messageBody && !pastedImg)) {
          alert("Please fill all required fields."); return;
        }
        if (emails.length === 0) {
          alert("Please enter at least one valid email."); return;
        }
        if (window.turnstile && widgetId !== null) {
          const tk = window.turnstile.getResponse(widgetId);
          if (tk) cfToken = tk;
        }
        if (cfEnabled && !cfToken) {
          alert("Please complete Turnstile verification."); return;
        }

        const list = emails.slice();
        sending = true;
        stopped = false;
        sendBtn.classList.add("hidden");
        stopBtn.classList.remove("hidden");
        stopBtn.disabled = false;
        stTotal.textContent = list.length;
        stSent.textContent = "0";
        stFailed.textContent = "0";
        stRem.textContent = list.length;
        progBar.style.width = "0%";
        statusTxt.textContent = "Sending emails...";

        let sent = 0, failed = 0;
        try {
          const vRes = await fetch("/api/verify", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email, appPassword, cfToken })
          });
          const vOut = await vRes.json();
          if (!vOut || !vOut.success) {
            alert((vOut && vOut.message) || "SMTP verification failed.");
            resetBtns(); return;
          }

          const resp = await fetch("/api/send-stream", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              email, appPassword, senderName, subject, messageBody,
              pastedImage: pastedImg, recipients: list, cfToken
            })
          });
          if (!resp.ok) throw new Error("Stream failed");

          const reader = resp.body.getReader();
          const dec = new TextDecoder();
          let buf = "", doneFlag = false;

          while (!doneFlag && !stopped) {
            const step = await reader.read();
            if (step.done) break;
            buf += dec.decode(step.value, { stream: true });
            const parts = buf.split("\\n\\n");
            buf = parts.pop() || "";

            for (const p of parts) {
              for (const line of p.split("\\n")) {
                const tr = line.trim();
                if (tr.indexOf("data: ") === 0) {
                  const raw = tr.slice(6).trim();
                  if (raw === "[DONE]") { doneFlag = true; break; }
                  try {
                    const ev = JSON.parse(raw);
                    if (ev.success) { sent++; updateStats(sent, failed, list.length, "Sent: " + ev.recipient); }
                    else if (ev.recipient) { failed++; updateStats(sent, failed, list.length, "Failed: " + ev.recipient); }
                  } catch {}
                }
              }
            }
          }
          statusTxt.textContent = stopped ? "Stopped by user." : "Completed!";
          if (!stopped) alert("Completed! Sent: " + sent + ", Failed: " + failed);
        } catch {
          alert("Connection error.");
        } finally {
          resetBtns();
          if (window.turnstile && widgetId !== null) { window.turnstile.reset(widgetId); cfToken = ""; }
        }
      });

      stopBtn.addEventListener("click", async () => {
        stopped = true;
        stopBtn.disabled = true;
        statusTxt.textContent = "Stopping...";
        try { await fetch("/api/stop", { method: "POST" }); } catch {}
      });
    })();
  </script>
</body>
</html>"""


def is_dummy_turnstile():
    return (
        not TURNSTILE_SECRET_KEY
        or TURNSTILE_SECRET_KEY.startswith("1x0000000000000000000000000000000AA")
        or TURNSTILE_SITE_KEY.startswith("1x00000000000000000000AA")
    )


def html_response(status=200):
    resp = Response(HTML_PAGE, status=status)
    resp.headers["Content-Type"] = "text/html; charset=utf-8"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return resp


def verify_turnstile(token, remote_ip):
    if is_dummy_turnstile():
        return True
    if not token:
        return False
    try:
        data = {"secret": TURNSTILE_SECRET_KEY, "response": str(token).strip()}
        if remote_ip:
            data["remoteip"] = str(remote_ip).split(",")[0].strip()
        req = urllib.request.Request(
            "https://challenges.cloudflare.com/turnstile/v0/siteverify",
            data=urllib.parse.urlencode(data).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            out = json.loads(resp.read().decode("utf-8"))
        return bool(out.get("success"))
    except Exception:
        return False


def is_valid_email(addr):
    return bool(re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$", addr or ""))


def parse_recipient(raw):
    raw_email = ""
    raw_name = ""
    if isinstance(raw, dict):
        raw_email = str(raw.get("email") or raw.get("recipient") or "").strip()
        raw_name = str(
            raw.get("name") or raw.get("fullName") or raw.get("first_name") or ""
        ).strip()
    elif isinstance(raw, str):
        text = raw.strip()
        m = re.match(r'^(?:"?([^"]*)"?\s)?<([^>]+)>$', text)
        if m:
            raw_name = (m.group(1) or "").strip()
            raw_email = (m.group(2) or "").strip()
        elif "," in text:
            p = [x.strip() for x in text.split(",", 1)]
            if "@" in p[0]:
                raw_email, raw_name = p[0], (p[1] if len(p) > 1 else "")
            else:
                raw_name, raw_email = p[0], (p[1] if len(p) > 1 else "")
        else:
            raw_email = text

    clean_email = raw_email.lower().strip()
    if not raw_name and "@" in clean_email:
        raw_name = re.sub(r"[0-9_.-]", " ", clean_email.split("@", 1)[0]).strip()

    formatted_name = " ".join(
        w[:1].upper() + w[1:].lower() for w in re.split(r"\s+", raw_name) if w
    )
    first_name = formatted_name.split(" ")[0] if formatted_name else ""
    domain = clean_email.split("@", 1)[1] if "@" in clean_email else ""
    return {
        "email": clean_email,
        "name": formatted_name,
        "firstName": first_name,
        "domain": domain,
    }


def spin_text(text):
    if not text:
        return ""
    spun = str(text)
    pat = re.compile(r"\{([^{}]+)\}", re.DOTALL)
    steps = 0
    while pat.search(spun) and steps < 50:
        def pick_one(match):
            opts = match.group(1).split("|")
            return random.choice(opts) if len(opts) > 1 else match.group(1)

        spun = pat.sub(pick_one, spun, count=1)
        steps += 1
    return re.sub(r"[{}]", "", spun)


def apply_tags(template, rec):
    if not template:
        return ""
    out = spin_text(template)
    fb = rec.get("firstName") or rec.get("name") or "there"
    out = re.sub(r"\{Name\}", rec.get("name") or fb, out, flags=re.IGNORECASE)
    out = re.sub(r"\{FirstName\}", rec.get("firstName") or fb, out, flags=re.IGNORECASE)
    out = re.sub(r"\{First_Name\}", rec.get("firstName") or fb, out, flags=re.IGNORECASE)
    out = re.sub(r"\{Email\}", rec.get("email") or "", out, flags=re.IGNORECASE)
    out = re.sub(r"\{Domain\}", rec.get("domain") or "", out, flags=re.IGNORECASE)
    return out


def to_text(html_str):
    t = re.sub(r"<style[\s\S]*?</style>", "", html_str or "", flags=re.IGNORECASE)
    t = re.sub(r"<script[\s\S]*?</script>", "", t, flags=re.IGNORECASE)
    t = re.sub(r"<br\s*/?>", "\n", t, flags=re.IGNORECASE)
    t = re.sub(r"</(p|div|h[1-6]|li|tr)>", "\n", t, flags=re.IGNORECASE)
    t = re.sub(r"<[^>]+>", "", t)
    return (
        t.replace(" ", " ")
        .replace("&", "&")
        .replace("<", "<")
        .replace(">", ">")
        .replace(""", '"')
        .replace("'", "'")
    )


def decode_image(data_url):
    if not isinstance(data_url, str) or not data_url:
        return None
    m = re.match(
        r"^data:(image/(png|jpeg|jpg|webp|gif));base64,([A-Za-z0-9+/=]+)$",
        data_url.strip(),
        flags=re.IGNORECASE,
    )
    if not m:
        return None
    ext = "jpg" if m.group(2).lower() == "jpeg" else m.group(2).lower()
    try:
        raw = base64.b64decode(m.group(3), validate=False)
    except Exception:
        return None
    if not raw or len(raw) > 6 * 1024 * 1024:
        return None
    return {"subtype": ext, "bytes": raw}


def make_message(sender_email, sender_name, rec, subj, body, img_url):
    safe_subj = re.sub(r"[\r\n]+", " ", subj or "Hello").strip()
    from_hdr = (
        email.utils.formataddr((sender_name, sender_email)) if sender_name else sender_email
    )
    rec_name = re.sub(r'["\r\n]', "", rec.get("name") or "").strip()
    to_hdr = (
        email.utils.formataddr((rec_name, rec["email"])) if rec_name else rec["email"]
    )
    sender_domain = sender_email.split("@", 1)[1] if "@" in sender_email else "localhost"
    msg_id = f"<{int(time.time() * 1000)}.{uuid.uuid4().hex}@{sender_domain}>"

    img = decode_image(img_url)
    is_html = bool(re.search(r"<[a-z][\s\S]*>", body or "", flags=re.IGNORECASE))

    if img:
        root = MIMEMultipart("related")
        alt = MIMEMultipart("alternative")
        root.attach(alt)
        cid = f"img-{int(time.time() * 1000)}-{uuid.uuid4().hex[:8]}"
        b_html = body if is_html else (body or "").replace("\n", "<br>")
        sep = "<br><br>" if b_html else ""
        full_html = (
            f'<div dir="ltr" style="font-family:Arial,sans-serif;font-size:14px;line-height:1.5;color:#111827;">'
            f'{b_html}{sep}<img src="cid:{cid}" alt="Attachment" '
            f'style="max-width:600px;height:auto;border:0;" /></div>'
        )
        p_txt = to_text(body) if is_html else (body or "Image attached.")
        alt.attach(MIMEText(p_txt, "plain", "utf-8"))
        alt.attach(MIMEText(full_html, "html", "utf-8"))
        try:
            part = MIMEImage(img["bytes"], _subtype=img["subtype"])
        except Exception:
            part = MIMEBase("image", img["subtype"])
            part.set_payload(img["bytes"])
            encoders.encode_base64(part)
        part.add_header("Content-ID", f"<{cid}>")
        part.add_header("Content-Disposition", "inline", filename=f"image.{img['subtype']}")
        root.attach(part)
    elif is_html:
        root = MIMEMultipart("alternative")
        root.attach(MIMEText(to_text(body), "plain", "utf-8"))
        root.attach(MIMEText(body, "html", "utf-8"))
    else:
        root = MIMEMultipart("alternative")
        plain_body = (body or "").strip()
        html_body = (
            f'<div dir="ltr" style="font-family:Arial,sans-serif;font-size:14px;line-height:1.5;color:#111827;">'
            f'{plain_body.replace(chr(10), "<br>")}</div>'
        )
        root.attach(MIMEText(plain_body, "plain", "utf-8"))
        root.attach(MIMEText(html_body, "html", "utf-8"))

    root["Subject"] = safe_subj
    root["From"] = from_hdr
    root["To"] = to_hdr
    root["Reply-To"] = sender_email
    root["Date"] = email.utils.formatdate(localtime=True)
    root["Message-ID"] = msg_id
    return root


def connect_smtp(user, pwd):
    s = smtplib.SMTP("smtp.gmail.com", 587, timeout=30)
    s.ehlo()
    s.starttls()
    s.ehlo()
    s.login(user, pwd)
    return s


@app.route("/")
@app.route("/index.html")
@app.route("/api/index")
@app.route("/api/index.py")
def index():
    return html_response(200)


@app.get("/api/config")
def config():
    return jsonify({
        "turnstileSiteKey": TURNSTILE_SITE_KEY,
        "turnstileEnabled": not is_dummy_turnstile(),
    })


@app.post("/api/auth")
def auth():
    data = request.get_json(silent=True) or {}
    entered = str(data.get("password") or "").strip()
    if entered and entered == SITE_PASSWORD:
        return jsonify({"success": True, "message": "Authorized"})
    return jsonify({"success": False, "message": "Unauthorized Password"}), 401


@app.post("/api/verify")
def verify():
    data = request.get_json(silent=True) or {}
    user = (data.get("email") or "").strip().lower()
    pwd = re.sub(r"\s+", "", (data.get("appPassword") or "").strip())
    cf = data.get("cfToken")
    ip = request.headers.get("x-forwarded-for") or request.remote_addr
    if not user or not pwd:
        return jsonify({"success": False, "message": "Credentials required"}), 400
    if not is_dummy_turnstile() and not verify_turnstile(cf, ip):
        return jsonify({"success": False, "message": "Security Verification Failed"}), 403
    try:
        c = connect_smtp(user, pwd)
        c.quit()
        return jsonify({"success": True, "message": "SMTP verified successfully"})
    except Exception as e:
        return jsonify({"success": False, "message": str(e) or "SMTP Auth Failed"}), 401


@app.post("/api/stop")
def stop():
    STOP_STATE["stop_requested"] = True
    return jsonify({"success": True, "message": "Sending process stopped"})


@app.post("/api/send-stream")
def send_stream():
    data = request.get_json(silent=True) or {}
    user = (data.get("email") or "").strip().lower()
    pwd = re.sub(r"\s+", "", (data.get("appPassword") or "").strip())
    s_name = re.sub(r'["\r\n]', "", (data.get("senderName") or "").strip())
    subj = data.get("subject") or ""
    body = data.get("messageBody") or ""
    img_url = data.get("pastedImage")
    rec_list = data.get("recipients")
    cf = data.get("cfToken")
    ip = request.headers.get("x-forwarded-for") or request.remote_addr

    if not user or not pwd or not isinstance(rec_list, list) or not rec_list:
        return Response(
            f'data: {json.dumps({"success": False, "error": "Invalid Request Data"})}\n\n',
            mimetype="text/event-stream",
        )
    if not is_dummy_turnstile() and not verify_turnstile(cf, ip):
        return Response(
            f'data: {json.dumps({"success": False, "error": "Turnstile Verification Failed"})}\n\n',
            mimetype="text/event-stream",
        )

    STOP_STATE["stop_requested"] = False
    seen = set()
    recipients = []
    for item in rec_list:
        p = parse_recipient(item)
        if p["email"] and is_valid_email(p["email"]) and p["email"] not in seen:
            seen.add(p["email"])
            recipients.append(p)

    @stream_with_context
    def stream():
        conn = None
        try:
            conn = connect_smtp(user, pwd)
        except Exception:
            conn = None
        try:
            for i in range(0, len(recipients), 4):
                if STOP_STATE["stop_requested"]:
                    yield f'data: {json.dumps({"success": False, "error": "Stopped by User"})}\n\n'
                    break
                for idx, rec in enumerate(recipients[i : i + 4]):
                    if STOP_STATE["stop_requested"]:
                        break
                    if idx > 0:
                        time.sleep(random.uniform(0.35, 0.75))
                    msg = make_message(
                        user,
                        s_name,
                        rec,
                        apply_tags(subj, rec),
                        apply_tags(body, rec),
                        img_url,
                    )
                    ok = False
                    err_txt = ""
                    for attempt in range(2):
                        try:
                            if conn is None:
                                conn = connect_smtp(user, pwd)
                            conn.sendmail(user, [rec["email"]], msg.as_string())
                            ok = True
                            break
                        except Exception as e:
                            err_txt = str(e)
                            try:
                                if conn is not None:
                                    conn.quit()
                            except Exception:
                                pass
                            conn = None
                            if attempt == 0:
                                time.sleep(0.3)
                    yield f'data: {json.dumps({"success": ok, "recipient": rec["email"], "name": rec["name"], "error": err_txt if not ok else ""})}\n\n'
                if i + 4 < len(recipients) and not STOP_STATE["stop_requested"]:
                    time.sleep(random.uniform(1.2, 2.2))
        finally:
            try:
                if conn is not None:
                    conn.quit()
            except Exception:
                pass
            yield "data: [DONE]\n\n"

    return Response(
        stream(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.route("/<path:path>")
def catch_all(path):
    if path.startswith("api/"):
        return jsonify({"success": False, "error": "Not found"}), 404
    return html_response(200)


@app.errorhandler(404)
def on_404(_err):
    return html_response(200)
