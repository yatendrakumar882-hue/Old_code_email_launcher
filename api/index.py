import base64
import email.utils
import json
import os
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

import requests
from flask import Flask, Response, jsonify, render_template, request, stream_with_context

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC_DIR = os.path.join(BASE_DIR, "static")
TEMPLATES_DIR = os.path.join(BASE_DIR, "templates")

app = Flask(
    __name__,
    static_folder=STATIC_DIR,
    static_url_path="/static",
    template_folder=TEMPLATES_DIR,
)

SITE_PASSWORD = os.environ.get("SITE_PASSWORD", "Y##")
TURNSTILE_SECRET_KEY = os.environ.get(
    "TURNSTILE_SECRET_KEY", "1x0000000000000000000000000000000AA"
)

STOP_STATE = {"stop_requested": False}


def verify_turnstile_token(token: str, remote_ip: str | None) -> bool:
    if not token or TURNSTILE_SECRET_KEY.startswith("1x0000000000000000000000000000000AA"):
        return True

    try:
        payload = {
            "secret": TURNSTILE_SECRET_KEY,
            "response": token,
        }
        if remote_ip:
            payload["remoteip"] = str(remote_ip).split(",")[0].strip()

        resp = requests.post(
            "https://challenges.cloudflare.com/turnstile/v0/siteverify",
            data=payload,
            timeout=10,
        )
        data = resp.json()
        return bool(data.get("success"))
    except Exception:
        return False


def is_valid_email(addr: str) -> bool:
    return bool(re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$", addr or ""))


def parse_recipient_data(raw) -> dict:
    raw_email = ""
    raw_name = ""

    if isinstance(raw, dict):
        raw_email = str(raw.get("email") or raw.get("recipient") or "").strip()
        raw_name = str(
            raw.get("name") or raw.get("fullName") or raw.get("first_name") or ""
        ).strip()
    elif isinstance(raw, str):
        text = raw.strip()
        angle_match = re.match(r'^(?:"?([^"]*)"?\s)?<([^>]+)>$', text)
        if angle_match:
            raw_name = (angle_match.group(1) or "").strip()
            raw_email = (angle_match.group(2) or "").strip()
        elif "," in text:
            parts = [p.strip() for p in text.split(",", 1)]
            if "@" in parts[0]:
                raw_email = parts[0]
                raw_name = parts[1] if len(parts) > 1 else ""
            else:
                raw_name = parts[0]
                raw_email = parts[1] if len(parts) > 1 else ""
        else:
            raw_email = text

    clean_email = raw_email.lower().strip()

    if not raw_name and "@" in clean_email:
        prefix = clean_email.split("@", 1)[0]
        raw_name = re.sub(r"[0-9_.-]", " ", prefix).strip()

    formatted_name = ""
    if raw_name:
        words = [w for w in re.split(r"\s+", raw_name) if w]
        formatted_name = " ".join(w[:1].upper() + w[1:].lower() for w in words)

    first_name = formatted_name.split(" ")[0] if formatted_name else ""
    domain = clean_email.split("@", 1)[1] if "@" in clean_email else ""

    return {
        "email": clean_email,
        "name": formatted_name,
        "firstName": first_name,
        "domain": domain,
    }


def parse_spintax(text: str) -> str:
    if not text:
        return ""
    spun = str(text)
    pattern = re.compile(r"\{([^{}]+)\}", re.DOTALL)
    iterations = 0

    while pattern.search(spun) and iterations < 50:
        def replacer(match):
            choices_str = match.group(1)
            if "|" not in choices_str:
                return choices_str
            options = choices_str.split("|")
            return random.choice(options)

        spun = pattern.sub(replacer, spun, count=1)
        iterations += 1

    return re.sub(r"[{}]", "", spun)


def personalize_content(template: str, recipient: dict) -> str:
    if not template:
        return ""
    content = parse_spintax(template)
    fallback = recipient.get("firstName") or recipient.get("name") or "there"

    content = re.sub(
        r"\{Name\}", recipient.get("name") or fallback, content, flags=re.IGNORECASE
    )
    content = re.sub(
        r"\{FirstName\}", recipient.get("firstName") or fallback, content, flags=re.IGNORECASE
    )
    content = re.sub(
        r"\{First_Name\}", recipient.get("firstName") or fallback, content, flags=re.IGNORECASE
    )
    content = re.sub(
        r"\{Email\}", recipient.get("email") or "", content, flags=re.IGNORECASE
    )
    content = re.sub(
        r"\{Domain\}", recipient.get("domain") or "", content, flags=re.IGNORECASE
    )

    return content


def html_to_plain_text(html_str: str) -> str:
    text = re.sub(r"<style[\s\S]*?</style>", "", html_str or "", flags=re.IGNORECASE)
    text = re.sub(r"<script[\s\S]*?</script>", "", text, flags=re.IGNORECASE)
    text = re.sub(r"<br\s*/?>", "\n", text, flags=re.IGNORECASE)
    text = re.sub(r"</(p|div|h[1-6]|li|tr)>", "\n", text, flags=re.IGNORECASE)
    text = re.sub(r"<[^>]+>", "", text)
    text = (
        text.replace(" ", " ")
        .replace("&", "&")
        .replace("<", "<")
        .replace(">", ">")
        .replace(""", '"')
        .replace("'", "'")
    )
    return text


def parse_data_url_image(data_url: str | None) -> dict | None:
    if not isinstance(data_url, str) or not data_url:
        return None

    match = re.match(
        r"^data:(image/(png|jpeg|jpg|webp|gif));base64,([A-Za-z0-9+/=]+)$",
        data_url.strip(),
        flags=re.IGNORECASE,
    )
    if not match:
        return None

    mime_type = match.group(1).lower()
    raw_ext = match.group(2).lower()
    ext = "jpg" if raw_ext == "jpeg" else raw_ext
    b64_data = match.group(3)

    try:
        raw_bytes = base64.b64decode(b64_data, validate=False)
    except Exception:
        return None

    if not raw_bytes or len(raw_bytes) > 6 * 1024 * 1024:
        return None

    return {
        "mime_type": mime_type,
        "subtype": ext,
        "bytes": raw_bytes,
    }


def build_mime_message(
    clean_email: str,
    clean_sender_name: str,
    recipient: dict,
    personalized_subject: str,
    personalized_body: str,
    pasted_image: str | None,
) -> MIMEMultipart:
    safe_subject = re.sub(r"[\r\n]+", " ", personalized_subject or "Hello")
    from_header = (
        email.utils.formataddr((clean_sender_name, clean_email))
        if clean_sender_name
        else clean_email
    )
    safe_rec_name = re.sub(r'["\r\n]', "", recipient.get("name") or "").strip()
    to_header = (
        email.utils.formataddr((safe_rec_name, recipient["email"]))
        if safe_rec_name
        else recipient["email"]
    )

    parsed_img = parse_data_url_image(pasted_image)
    is_html = bool(
        re.search(r"<[a-z][\s\S]*>", personalized_body or "", flags=re.IGNORECASE)
    )

    if parsed_img:
        root_msg = MIMEMultipart("related")
        alt_msg = MIMEMultipart("alternative")
        root_msg.attach(alt_msg)

        cid = f"pasted-img-{int(time.time() * 1000)}-{uuid.uuid4().hex[:8]}"
        body_html = (
            personalized_body
            if is_html
            else (personalized_body or "").replace("\n", "<br>")
        )
        sep = "<br><br>" if body_html else ""
        combined_html = (
            f'{body_html}{sep}<img src="cid:{cid}" alt="Attached image" '
            f'style="max-width:600px;height:auto;border-radius:6px;" />'
        )
        plain_text = (
            html_to_plain_text(personalized_body)
            if is_html
            else (personalized_body or "Image attached.")
        )

        alt_msg.attach(MIMEText(plain_text, "plain", "utf-8"))
        alt_msg.attach(MIMEText(combined_html, "html", "utf-8"))

        try:
            img_part = MIMEImage(parsed_img["bytes"], _subtype=parsed_img["subtype"])
        except Exception:
            img_part = MIMEBase("image", parsed_img["subtype"])
            img_part.set_payload(parsed_img["bytes"])
            encoders.encode_base64(img_part)

        img_part.add_header("Content-ID", f"<{cid}>")
        img_part.add_header(
            "Content-Disposition", "inline", filename=f"image.{parsed_img['subtype']}"
        )
        root_msg.attach(img_part)

    elif is_html:
        root_msg = MIMEMultipart("alternative")
        root_msg.attach(MIMEText(html_to_plain_text(personalized_body), "plain", "utf-8"))
        root_msg.attach(MIMEText(personalized_body, "html", "utf-8"))
    else:
        root_msg = MIMEMultipart("alternative")
        formatted_html = (
            f'<div dir="ltr">{(personalized_body or "").replace(chr(10), "<br>")}</div>'
        )
        root_msg.attach(MIMEText(personalized_body or "", "plain", "utf-8"))
        root_msg.attach(MIMEText(formatted_html, "html", "utf-8"))

    root_msg["Subject"] = safe_subject
    root_msg["From"] = from_header
    root_msg["To"] = to_header
    root_msg["Reply-To"] = clean_email
    root_msg["Date"] = email.utils.formatdate(localtime=True)
    return root_msg


def open_smtp_connection(clean_email: str, clean_pass: str) -> smtplib.SMTP:
    server = smtplib.SMTP("smtp.gmail.com", 587, timeout=30)
    server.ehlo()
    server.starttls()
    server.ehlo()
    server.login(clean_email, clean_pass)
    return server


@app.get("/")
def home_page():
    return render_template("index.html")


@app.get("/login")
def login_page():
    return render_template("login.html")


@app.post("/api/auth")
def api_auth():
    data = request.get_json(silent=True) or {}
    password = data.get("password")
    if password == SITE_PASSWORD:
        return jsonify({"success": True, "message": "Authorized"})
    return jsonify({"success": False, "message": "Unauthorized Password"}), 401


@app.post("/api/verify")
def api_verify():
    data = request.get_json(silent=True) or {}
    email_val = (data.get("email") or "").strip()
    app_pass_val = (data.get("appPassword") or "").strip()
    cf_token = data.get("cfToken")
    client_ip = request.headers.get("x-forwarded-for") or request.remote_addr

    if not email_val or not app_pass_val:
        return jsonify({"success": False, "message": "Credentials required"}), 400

    if cf_token and not verify_turnstile_token(cf_token, client_ip):
        return jsonify({"success": False, "message": "Security Verification Failed"}), 403

    clean_email = email_val.lower()
    clean_pass = re.sub(r"\s+", "", app_pass_val)

    try:
        conn = open_smtp_connection(clean_email, clean_pass)
        conn.quit()
        return jsonify({"success": True, "message": "SMTP verified successfully"})
    except Exception as exc:
        return (
            jsonify(
                {
                    "success": False,
                    "message": str(exc) or "SMTP Auth Failed. Check 16-char App Password.",
                }
            ),
            401,
        )


@app.post("/api/stop")
def api_stop():
    STOP_STATE["stop_requested"] = True
    return jsonify({"success": True, "message": "Sending process stopped"})


@app.post("/api/send-stream")
def api_send_stream():
    data = request.get_json(silent=True) or {}
    email_val = (data.get("email") or "").strip()
    app_pass_val = (data.get("appPassword") or "").strip()
    sender_name_val = (data.get("senderName") or "").strip()
    subject_val = data.get("subject") or ""
    message_body_val = data.get("messageBody") or ""
    pasted_image_val = data.get("pastedImage")
    recipients_raw = data.get("recipients")
    cf_token = data.get("cfToken")
    client_ip = request.headers.get("x-forwarded-for") or request.remote_addr

    if not email_val or not app_pass_val or not isinstance(recipients_raw, list) or not recipients_raw:
        return Response(
            f'data: {json.dumps({"success": False, "error": "Invalid Request Data"})}\n\n',
            mimetype="text/event-stream",
        )

    if cf_token and not verify_turnstile_token(cf_token, client_ip):
        return Response(
            f'data: {json.dumps({"success": False, "error": "Turnstile Verification Failed"})}\n\n',
            mimetype="text/event-stream",
        )

    clean_email = email_val.lower()
    clean_pass = re.sub(r"\s+", "", app_pass_val)
    clean_sender_name = re.sub(r'["\r\n]', "", sender_name_val).strip()
    STOP_STATE["stop_requested"] = False

    seen_emails = set()
    unique_recipients = []
    for raw in recipients_raw:
        parsed = parse_recipient_data(raw)
        if parsed["email"] and is_valid_email(parsed["email"]) and parsed["email"] not in seen_emails:
            seen_emails.add(parsed["email"])
            unique_recipients.append(parsed)

    @stream_with_context
    def generate():
        batch_size = 5
        conn = None
        try:
            conn = open_smtp_connection(clean_email, clean_pass)
        except Exception:
            conn = None

        try:
            for i in range(0, len(unique_recipients), batch_size):
                if STOP_STATE["stop_requested"]:
                    yield f'data: {json.dumps({"success": False, "error": "Stopped by User"})}\n\n'
                    break

                batch = unique_recipients[i : i + batch_size]

                for idx, recipient in enumerate(batch):
                    if STOP_STATE["stop_requested"]:
                        break

                    if idx > 0:
                        time.sleep(random.uniform(0.15, 0.25))

                    personalized_subject = personalize_content(subject_val, recipient)
                    personalized_body = personalize_content(message_body_val, recipient)

                    msg = build_mime_message(
                        clean_email=clean_email,
                        clean_sender_name=clean_sender_name,
                        recipient=recipient,
                        personalized_subject=personalized_subject,
                        personalized_body=personalized_body,
                        pasted_image=pasted_image_val,
                    )

                    sent_ok = False
                    err_msg = ""

                    for attempt in range(2):
                        try:
                            if conn is None:
                                conn = open_smtp_connection(clean_email, clean_pass)
                            conn.sendmail(clean_email, [recipient["email"]], msg.as_string())
                            sent_ok = True
                            break
                        except Exception as exc:
                            err_msg = str(exc)
                            try:
                                if conn is not None:
                                    conn.quit()
                            except Exception:
                                pass
                            conn = None
                            if attempt == 0:
                                time.sleep(0.2)

                    if sent_ok:
                        payload = {
                            "success": True,
                            "recipient": recipient["email"],
                            "name": recipient["name"],
                        }
                    else:
                        payload = {
                            "success": False,
                            "recipient": recipient["email"],
                            "error": err_msg or "Failed to send",
                        }

                    yield f"data: {json.dumps(payload)}\n\n"

                if i + batch_size < len(unique_recipients) and not STOP_STATE["stop_requested"]:
                    time.sleep(random.uniform(0.8, 1.2))
        finally:
            try:
                if conn is not None:
                    conn.quit()
            except Exception:
                pass
            yield "data: [DONE]\n\n"

    return Response(
        generate(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.errorhandler(404)
def fallback_404(_err):
    return render_template("index.html")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 3000))
    app.run(host="0.0.0.0", port=port, debug=False)
