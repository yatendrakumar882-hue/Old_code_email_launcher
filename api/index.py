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

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATES_DIR = os.path.join(BASE_DIR, "templates")
STATIC_DIR = os.path.join(BASE_DIR, "static")

app = Flask(
    __name__,
    static_folder=STATIC_DIR,
    static_url_path="/static",
    template_folder=TEMPLATES_DIR,
)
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


def is_dummy_turnstile():
    return (
        not TURNSTILE_SECRET_KEY
        or TURNSTILE_SECRET_KEY.startswith("1x0000000000000000000000000000000AA")
        or TURNSTILE_SITE_KEY.startswith("1x00000000000000000000AA")
    )


def html_response(template_name="index.html", status=200):
    file_path = os.path.join(TEMPLATES_DIR, template_name)
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            content = f.read()
    except Exception as e:
        content = f"<html><body><h3>Template error</h3><p>{str(e)}</p></body></html>"
        status = 500
    return Response(
        content,
        status=status,
        mimetype="text/html; charset=utf-8",
        headers={
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
        },
    )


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
def index():
    return html_response("index.html", 200)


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
    return html_response("index.html", 200)


@app.errorhandler(404)
def on_404(_err):
    return html_response("index.html", 200)
