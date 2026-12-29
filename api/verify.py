import base64
import email.utils
import html as html_lib
import os
import random
import re
import smtplib
import ssl
import sys
import time
import uuid
from email.header import Header
from email.message import EmailMessage
from flask import Flask, jsonify, request

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

try:
    from api.auth import verify_session_token
except Exception:
    from auth import verify_session_token

app = Flask(__name__)

MAX_BATCH_SIZE = 25
MAX_IMAGE_BYTES = int(2.5 * 1024 * 1024)
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
HEADER_INJ_RE = re.compile(r"[\r\n\x00]+")


def clean_header(value, max_len=240):
    return HEADER_INJ_RE.sub(" ", str(value or "")).strip()[:max_len]


def is_valid_email(addr):
    if not addr or len(addr) > 254:
        return False
    if HEADER_INJ_RE.search(addr):
        return False
    return bool(EMAIL_RE.match(addr))


def encode_addr(display_name, email_addr):
    safe_name = clean_header(display_name, 120).replace('"', "")
    if not safe_name:
        return email_addr
    try:
        safe_name.encode("ascii")
        return email.utils.formataddr((safe_name, email_addr))
    except UnicodeEncodeError:
        return email.utils.formataddr((str(Header(safe_name, "utf-8")), email_addr))


def encode_subject(subject):
    safe = clean_header(subject, 250) or "Hello"
    try:
        safe.encode("ascii")
        return safe
    except UnicodeEncodeError:
        return str(Header(safe, "utf-8"))


def parse_recipient(raw):
    raw_email = ""
    raw_name = ""
    if isinstance(raw, dict):
        raw_email = str(raw.get("email") or raw.get("recipient") or "").strip()
        raw_name = str(
            raw.get("name") or raw.get("fullName") or raw.get("firstName") or raw.get("first_name") or ""
        ).strip()
    elif isinstance(raw, str):
        text = raw.strip()
        m = re.match(r'^(?:"?([^"]*)"?\s)?<([^>]+)>$', text)
        if m:
            raw_name = (m.group(1) or "").strip()
            raw_email = (m.group(2) or "").strip()
        elif "\t" in text or "," in text:
            sep = "\t" if "\t" in text else ","
            parts = [x.strip() for x in text.split(sep, 1)]
            if "@" in parts[0]:
                raw_email, raw_name = parts[0], (parts[1] if len(parts) > 1 else "")
            else:
                raw_name, raw_email = parts[0], (parts[1] if len(parts) > 1 else "")
        else:
            raw_email = text

    clean_email = clean_header(raw_email, 254).lower()
    supplied_name = clean_header(raw_name, 120)

    # Keep headerName strictly to REAL names supplied by the user.
    # Never inject a guessed name like "Riyabsr <riyabsr882@gmail.com>" in To: header!
    supplied_words = [w for w in re.split(r"\s+", supplied_name) if w]
    header_name = " ".join(w[:1].upper() + w[1:].lower() for w in supplied_words) if supplied_words else ""

    # Fallback name ONLY for {FirstName} merge tag inside message body if needed
    tag_source = supplied_name
    if not tag_source and "@" in clean_email:
        local = clean_email.split("@", 1)[0]
        tag_source = re.sub(r"[0-9_.\-+]+", " ", local).strip()

    tag_words = [w for w in re.split(r"\s+", tag_source) if w]
    formatted_name = header_name or " ".join(w[:1].upper() + w[1:].lower() for w in tag_words)
    first_name = tag_words[0][:1].upper() + tag_words[0][1:].lower() if tag_words else ""
    last_name = tag_words[-1][:1].upper() + tag_words[-1][1:].lower() if len(tag_words) > 1 else ""
    domain = clean_email.split("@", 1)[1] if "@" in clean_email else ""
    company_raw = domain.split(".")[0] if domain else ""
    company = company_raw[:1].upper() + company_raw[1:] if company_raw else ""

    return {
        "email": clean_email,
        "headerName": header_name,
        "name": formatted_name,
        "firstName": first_name,
        "lastName": last_name,
        "domain": domain,
        "company": company,
    }


def apply_merge_tags(template, rec):
    if not template:
        return ""
    fallback = rec.get("firstName") or rec.get("name") or "there"
    replacements = [
        (r"\{\{\s*(?:FirstName|First_Name|fname)\s*\}\}|\{\s*(?:FirstName|First_Name|fname)\s*\}", rec.get("firstName") or fallback),
        (r"\{\{\s*(?:LastName|Last_Name|lname)\s*\}\}|\{\s*(?:LastName|Last_Name|lname)\s*\}", rec.get("lastName") or ""),
        (r"\{\{\s*(?:FullName|Full_Name|Name)\s*\}\}|\{\s*(?:FullName|Full_Name|Name)\s*\}", rec.get("name") or fallback),
        (r"\{\{\s*Email\s*\}\}|\{\s*Email\s*\}", rec.get("email") or ""),
        (r"\{\{\s*Domain\s*\}\}|\{\s*Domain\s*\}", rec.get("domain") or ""),
        (r"\{\{\s*Company\s*\}\}|\{\s*Company\s*\}", rec.get("company") or rec.get("domain") or ""),
    ]
    out = str(template)
    for pattern, val in replacements:
        out = re.sub(pattern, lambda _m, v=val: v, out, flags=re.IGNORECASE)
    return out


def spin_spintax_segment(segment):
    pat = re.compile(r"\{([^{}]*\|[^{}]*)\}", re.DOTALL)
    spun = segment
    steps = 0
    while pat.search(spun) and steps < 60:
        spun = pat.sub(lambda m: random.choice(m.group(1).split("|")), spun, count=1)
        steps += 1
    return spun


def spin_text(text):
    if not text or "|" not in text:
        return str(text or "")
    protected = re.split(r"(<style[\s\S]*?</style>|<script[\s\S]*?</script>)", str(text), flags=re.IGNORECASE)
    out = []
    for idx, chunk in enumerate(protected):
        out.append(chunk if idx % 2 == 1 else spin_spintax_segment(chunk))
    return "".join(out)


def render_template(template, rec):
    return spin_text(apply_merge_tags(template, rec))


def html_to_plain(html_str):
    if not html_str:
        return ""
    t = str(html_str)
    t = re.sub(r"<style[\s\S]*?</style>", "", t, flags=re.IGNORECASE)
    t = re.sub(r"<script[\s\S]*?</script>", "", t, flags=re.IGNORECASE)
    t = re.sub(
        r'<a[^>]*href=["\']([^"\']+)["\'][^>]*>([\s\S]*?)</a>',
        lambda m: f"{re.sub(r'<[^>]+>', '', m.group(2)).strip()} ({m.group(1).strip()})"
        if m.group(1).strip() not in m.group(2)
        else m.group(1).strip(),
        t,
        flags=re.IGNORECASE,
    )
    t = re.sub(r"<br\s*/?>", "\n", t, flags=re.IGNORECASE)
    t = re.sub(r"</(p|div|h[1-6]|li|tr|blockquote)>", "\n", t, flags=re.IGNORECASE)
    t = re.sub(r"<li[^>]*>", "- ", t, flags=re.IGNORECASE)
    t = re.sub(r"<[^>]+>", "", t)
    t = html_lib.unescape(t)
    t = re.sub(r"[ \t]+\n", "\n", t)
    t = re.sub(r"\n{3,}", "\n\n", t)
    return t.strip()


def decode_image(data_url):
    if not isinstance(data_url, str) or not data_url:
        return None
    m = re.match(
        r"^data:(image/(png|jpeg|jpg|webp|gif));base64,([A-Za-z0-9+/=\s]+)$",
        data_url.strip(),
        flags=re.IGNORECASE,
    )
    if not m:
        return None
    raw_ext = m.group(2).lower()
    ext = "jpeg" if raw_ext == "jpg" else raw_ext
    b64_clean = re.sub(r"\s+", "", m.group(3))
    try:
        raw = base64.b64decode(b64_clean, validate=True)
    except Exception:
        return None
    if not raw or len(raw) > MAX_IMAGE_BYTES:
        return None
    return {"subtype": ext, "bytes": raw}


def choose_text_cte(text):
    """Use 7bit for clean ASCII and quoted-printable for UTF-8/long lines — NEVER base64."""
    try:
        text.encode("ascii")
        if all(len(line) <= 950 for line in text.splitlines()):
            return "7bit"
    except UnicodeEncodeError:
        pass
    return "quoted-printable"


def make_message(
    sender_email,
    sender_name,
    rec,
    subj,
    body,
    img_url=None,
    send_mode="text",
    include_unsubscribe=False,
):
    sender_domain = sender_email.split("@", 1)[1] if "@" in sender_email else "gmail.com"
    img = decode_image(img_url)
    has_html_tags = bool(re.search(r"<(p|div|br|a|b|strong|i|em|u|ul|ol|li|table|tr|td|h[1-6]|span|img)\b", body or "", flags=re.IGNORECASE))

    msg = EmailMessage()
    msg["From"] = encode_addr(sender_name, sender_email)
    msg["To"] = encode_addr(rec.get("headerName") or "", rec["email"])
    msg["Subject"] = encode_subject(subj)
    # Intentionally omit Message-ID and custom Date so smtp.gmail.com injects
    # Google's own authentic @mail.gmail.com Message-ID and server Date.

    if include_unsubscribe:
        msg["List-Unsubscribe"] = f"<mailto:{sender_email}?subject=unsubscribe>"

    if send_mode == "text":
        use_html = False
        plain_body = html_to_plain(body) if has_html_tags else (body or "").strip()
        html_body = ""
    elif send_mode == "html" or (send_mode == "auto" and has_html_tags):
        use_html = True
        raw_html = (body or "").strip()
        html_body = raw_html if re.search(r"<html\b", raw_html, flags=re.IGNORECASE) else f'<div dir="ltr">{raw_html}</div>'
        plain_body = html_to_plain(raw_html) or "Please view this message in an HTML-compatible email client."
    else:
        use_html = True
        plain_body = (body or "").strip()
        escaped = html_lib.escape(plain_body).replace("\r\n", "\n").replace("\n", "<br>")
        html_body = f'<div dir="ltr">{escaped}</div>'

    if img:
        cid = f"inline-{uuid.uuid4().hex[:12]}@{sender_domain}"
        plain_text = plain_body or "See attached image."
        msg.set_content(plain_text, charset="utf-8", cte=choose_text_cte(plain_text))
        sep = "<br><br>" if (plain_body or html_body) else ""
        base_html = html_body if use_html else f'<div dir="ltr">{html_lib.escape(plain_body).replace(chr(10), "<br>")}</div>'
        img_tag = f'{sep}<img src="cid:{cid}" alt="" style="max-width:100%;height:auto;display:block;border:0;" />'
        if base_html.endswith("</div>"):
            full_html = base_html[:-6] + img_tag + "</div>"
        elif re.search(r"</body>", base_html, flags=re.IGNORECASE):
            full_html = re.sub(r"</body>", img_tag + "</body>", base_html, count=1, flags=re.IGNORECASE)
        else:
            full_html = base_html + img_tag
        msg.add_alternative(full_html, subtype="html", charset="utf-8", cte=choose_text_cte(full_html))
        ext_label = "jpg" if img["subtype"] == "jpeg" else img["subtype"]
        msg.get_payload()[1].add_related(
            img["bytes"],
            maintype="image",
            subtype=img["subtype"],
            cid=f"<{cid}>",
            filename=f"inline.{ext_label}",
            disposition="inline",
        )
    elif use_html:
        msg.set_content(plain_body, charset="utf-8", cte=choose_text_cte(plain_body))
        msg.add_alternative(html_body, subtype="html", charset="utf-8", cte=choose_text_cte(html_body))
    else:
        msg.set_content(plain_body, charset="utf-8", cte=choose_text_cte(plain_body))

    return msg


def format_smtp_error(exc):
    msg = str(exc) or exc.__class__.__name__
    low = msg.lower()
    if "535" in msg or "username and password not accepted" in low or "badcredentials" in low:
        return "Gmail login failed: Turn on 2-Step Verification and use a fresh 16-char App Password."
    if "5.4.5" in msg or "daily user sending limit" in low or "daily sending quota" in low:
        return "Gmail daily sending limit reached. Wait 24 hours before sending more."
    if "421" in msg or "454" in msg or "too many" in low or "try again later" in low:
        return "Gmail temporarily rate-limited this account. Pause and retry later."
    return msg[:220]


def is_rate_limit_error(exc):
    msg = str(exc).lower()
    if isinstance(exc, smtplib.SMTPDataError) and exc.smtp_code in (421, 450, 451, 452, 454):
        return True
    return any(k in msg for k in ("5.4.5", "daily user sending limit", "daily sending quota", "rate limit", "try again later", "421 ", "454 "))


def connect_smtp(user, pwd):
    context = ssl.create_default_context()
    try:
        server = smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=18, context=context)
        server.ehlo()
        server.login(user, pwd)
        return server
    except smtplib.SMTPAuthenticationError:
        raise
    except Exception:
        server = smtplib.SMTP("smtp.gmail.com", 587, timeout=18)
        server.ehlo()
        server.starttls(context=context)
        server.ehlo()
        server.login(user, pwd)
        return server


def prepare_send_context(data):
    user = clean_header(data.get("email"), 254).lower()
    pwd = re.sub(r"\s+", "", str(data.get("appPassword") or "").strip())
    if not user or not is_valid_email(user):
        return None, ("Please enter a valid Gmail address.", 400)
    if not pwd or len(pwd) < 8:
        return None, ("Please enter your 16-character Gmail App Password.", 400)

    rec_list = data.get("recipients")
    if not isinstance(rec_list, list) or not rec_list:
        return {"mode": "verify", "user": user, "pwd": pwd}, None

    s_name = clean_header(data.get("senderName"), 120).replace('"', "")
    subj = str(data.get("subject") or "")
    body = str(data.get("messageBody") or "")
    img_url = data.get("pastedImage")
    send_mode = str(data.get("sendMode") or "text").lower()
    if send_mode not in ("auto", "text", "html"):
        send_mode = "text"
    include_unsubscribe = bool(data.get("includeUnsubscribe", False))

    if not body.strip() and not img_url:
        return None, ("Message body or image is required.", 400)

    if img_url and decode_image(img_url) is None:
        return None, ("Image invalid or too large (keep under 2.5 MB).", 400)

    try:
        delay_sec = float(data.get("delaySeconds", 0))
    except Exception:
        delay_sec = 0.0
    delay_sec = max(0.0, min(delay_sec, 4.0))

    seen = set()
    recipients = []
    for item in rec_list[:MAX_BATCH_SIZE]:
        p = parse_recipient(item)
        if p["email"] and is_valid_email(p["email"]) and p["email"] not in seen:
            seen.add(p["email"])
            recipients.append(p)

    if not recipients:
        return None, ("No valid recipients in this batch.", 400)

    return {
        "mode": "send",
        "user": user,
        "pwd": pwd,
        "sender_name": s_name,
        "subject": subj,
        "body": body,
        "img_url": img_url,
        "send_mode": send_mode,
        "include_unsubscribe": include_unsubscribe,
        "delay_sec": delay_sec,
        "recipients": recipients,
    }, None


def iter_send_events(ctx):
    conn = None
    try:
        conn = connect_smtp(ctx["user"], ctx["pwd"])
    except Exception as exc:
        yield {
            "type": "error",
            "message": format_smtp_error(exc),
            "rateLimited": is_rate_limit_error(exc),
            "statusCode": 401,
        }
        return

    sent_count = 0
    failed_count = 0
    rate_limited = False
    total = len(ctx["recipients"])

    try:
        for idx, rec in enumerate(ctx["recipients"]):
            if idx > 0 and ctx["delay_sec"] > 0:
                time.sleep(random.uniform(ctx["delay_sec"] * 0.8, ctx["delay_sec"] * 1.2))

            subj = render_template(ctx["subject"], rec)
            body = render_template(ctx["body"], rec)
            msg = make_message(
                sender_email=ctx["user"],
                sender_name=ctx["sender_name"],
                rec=rec,
                subj=subj,
                body=body,
                img_url=ctx["img_url"],
                send_mode=ctx["send_mode"],
                include_unsubscribe=ctx["include_unsubscribe"],
            )

            error_text = ""
            status = "failed"
            for attempt in range(2):
                try:
                    conn.send_message(msg, from_addr=ctx["user"], to_addrs=[rec["email"]])
                    status = "sent"
                    sent_count += 1
                    break
                except smtplib.SMTPServerDisconnected:
                    if attempt == 0:
                        try:
                            conn = connect_smtp(ctx["user"], ctx["pwd"])
                            continue
                        except Exception as re_exc:
                            error_text = format_smtp_error(re_exc)
                            if is_rate_limit_error(re_exc):
                                rate_limited = True
                            break
                    error_text = "SMTP connection dropped unexpectedly."
                except Exception as exc:
                    error_text = format_smtp_error(exc)
                    if is_rate_limit_error(exc):
                        rate_limited = True
                    break

            if status == "failed":
                failed_count += 1

            yield {
                "type": "progress",
                "email": rec["email"],
                "status": status,
                "error": error_text,
                "sent": sent_count,
                "failed": failed_count,
                "index": idx + 1,
                "total": total,
                "rateLimited": rate_limited,
            }

            if rate_limited:
                break
    finally:
        if conn is not None:
            try:
                conn.quit()
            except Exception:
                pass

    yield {
        "type": "done",
        "success": True,
        "sent": sent_count,
        "failed": failed_count,
        "rateLimited": rate_limited,
    }


@app.route("/", methods=["GET", "POST", "OPTIONS"])
@app.route("/api/verify", methods=["GET", "POST", "OPTIONS"])
def verify_and_send():
    if request.method in ("GET", "OPTIONS"):
        return jsonify({"success": True}), 200

    if not verify_session_token(request):
        return jsonify({"success": False, "message": "Session expired. Please log in again."}), 401

    data = request.get_json(silent=True) or {}
    ctx, err = prepare_send_context(data)
    if err:
        return jsonify({"success": False, "message": err[0]}), err[1]

    if ctx["mode"] == "verify":
        try:
            server = connect_smtp(ctx["user"], ctx["pwd"])
            server.quit()
            return jsonify({"success": True, "message": "Gmail SMTP connected successfully."}), 200
        except Exception as exc:
            return jsonify({"success": False, "message": format_smtp_error(exc)}), 401

    results = []
    sent_count = 0
    failed_count = 0
    rate_limited = False

    for ev in iter_send_events(ctx):
        if ev["type"] == "error":
            return jsonify({
                "success": False,
                "message": ev["message"],
                "rateLimited": ev.get("rateLimited", False),
            }), ev.get("statusCode", 401)
        elif ev["type"] == "progress":
            results.append({
                "email": ev["email"],
                "status": ev["status"],
                "error": ev["error"],
            })
        elif ev["type"] == "done":
            sent_count = ev["sent"]
            failed_count = ev["failed"]
            rate_limited = ev["rateLimited"]

    return jsonify({
        "success": True,
        "sent": sent_count,
        "failed": failed_count,
        "rateLimited": rate_limited,
        "results": results,
    }), 200
