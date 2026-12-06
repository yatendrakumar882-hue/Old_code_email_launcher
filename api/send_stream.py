import base64
import email.utils
import json
import random
import re
import smtplib
import time
import uuid
from email import encoders
from email.mime.base import MIMEBase
from email.mime.image import MIMEImage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from flask import Flask, Response, jsonify, request, stream_with_context

app = Flask(__name__)
application = app


def get_payload():
    data = request.get_json(silent=True)
    if isinstance(data, dict) and data:
        return data
    raw = request.get_data(as_text=True) or ""
    if raw.strip():
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
    if request.form:
        return dict(request.form)
    return {}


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
        match = re.match(r'^(?:"?([^"]*)"?\s)?<([^>]+)>$', text)
        if match:
            raw_name = (match.group(1) or "").strip()
            raw_email = (match.group(2) or "").strip()
        elif "," in text:
            parts = [x.strip() for x in text.split(",", 1)]
            if "@" in parts[0]:
                raw_email, raw_name = parts[0], (parts[1] if len(parts) > 1 else "")
            else:
                raw_name, raw_email = parts[0], (parts[1] if len(parts) > 1 else "")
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
    match = re.match(
        r"^data:(image/(png|jpeg|jpg|webp|gif));base64,([A-Za-z0-9+/=]+)$",
        data_url.strip(),
        flags=re.IGNORECASE,
    )
    if not match:
        return None
    ext = "jpg" if match.group(2).lower() == "jpeg" else match.group(2).lower()
    try:
        raw = base64.b64decode(match.group(3), validate=False)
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
    sender_domain = sender_email.split("@", 1)[1] if "@" in sender_email else "gmail.com"
    msg_id = f"<{int(time.time() * 1000)}.{uuid.uuid4().hex[:12]}@{sender_domain}>"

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
            f'<div dir="ltr" style="font-family:Arial,sans-serif;font-size:14px;line-height:1.6;color:#1f2937;">'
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
            f'<div dir="ltr" style="font-family:Arial,sans-serif;font-size:14px;line-height:1.6;color:#1f2937;">'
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
    root["X-Mailer"] = "SecureMailClient/1.0"
    root["List-Unsubscribe"] = f"<mailto:{sender_email}?subject=unsubscribe>"
    return root


def connect_smtp(user, pwd):
    server = smtplib.SMTP("smtp.gmail.com", 587, timeout=30)
    server.ehlo()
    server.starttls()
    server.ehlo()
    server.login(user, pwd)
    return server


@app.route("/", methods=["POST", "OPTIONS"])
@app.route("/api/send_stream", methods=["POST", "OPTIONS"])
def handle_send_stream():
    if request.method == "OPTIONS":
        return jsonify({"success": True}), 200

    data = get_payload()
    user = str(data.get("email") or "").strip().lower()
    pwd = re.sub(r"\s+", "", str(data.get("appPassword") or "").strip())
    s_name = re.sub(r'["\r\n]', "", str(data.get("senderName") or "").strip())
    subj = str(data.get("subject") or "")
    body = str(data.get("messageBody") or "")
    img_url = data.get("pastedImage")
    rec_list = data.get("recipients")

    if not user or not pwd or not isinstance(rec_list, list) or not rec_list:
        return Response(
            f'data: {json.dumps({"success": False, "error": "Invalid Request Data"})}\n\n',
            mimetype="text/event-stream",
        )

    seen = set()
    recipients = []
    for item in rec_list:
        parsed = parse_recipient(item)
        if parsed["email"] and is_valid_email(parsed["email"]) and parsed["email"] not in seen:
            seen.add(parsed["email"])
            recipients.append(parsed)

    @stream_with_context
    def stream():
        conn = None
        try:
            conn = connect_smtp(user, pwd)
        except Exception:
            conn = None
        try:
            for i in range(0, len(recipients), 4):
                for idx, rec in enumerate(recipients[i : i + 4]):
                    if idx > 0:
                        time.sleep(random.uniform(0.45, 0.95))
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
                        except Exception as exc:
                            err_txt = str(exc)
                            try:
                                if conn is not None:
                                    conn.quit()
                            except Exception:
                                pass
                            conn = None
                            if attempt == 0:
                                time.sleep(0.35)
                    yield f'data: {json.dumps({"success": ok, "recipient": rec["email"], "name": rec["name"], "error": err_txt if not ok else ""})}\n\n'
                if i + 4 < len(recipients):
                    time.sleep(random.uniform(1.4, 2.5))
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
