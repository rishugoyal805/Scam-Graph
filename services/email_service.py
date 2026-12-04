"""Gmail SMTP email service (STARTTLS on port 587) using Python smtplib.

Loads SMTP credentials from .env and attaches generated PDF case reports.
Sending is strictly manual (triggered only by explicit user action).
"""
from email.message import EmailMessage
import os
import re
import smtplib
import socket
import ssl

try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_ENV_PATH = os.path.join(ROOT_DIR, ".env")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def _fallback_load_env(env_path):
    """Parse KEY=VALUE lines from .env into os.environ when python-dotenv is absent."""
    if not os.path.exists(env_path):
        return
    with open(env_path, encoding="utf-8") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val


def load_smtp_config(env_path=None):
    """Load SMTP settings from .env and environment variables."""
    target_env = env_path or DEFAULT_ENV_PATH
    if load_dotenv is not None and os.path.exists(target_env):
        load_dotenv(dotenv_path=target_env, override=False)
    else:
        _fallback_load_env(target_env)

    host = os.environ.get("SMTP_HOST", "smtp.gmail.com").strip()
    port_raw = os.environ.get("SMTP_PORT", "587").strip()
    try:
        port = int(port_raw)
    except ValueError:
        port = 587

    user = os.environ.get("SMTP_USER", "").strip()
    password = os.environ.get("SMTP_PASS", "").strip()
    secure_raw = os.environ.get("SMTP_SECURE", "false").strip().lower()
    use_ssl = secure_raw in ("true", "1", "yes")

    return {
        "host": host,
        "port": port,
        "user": user,
        "password": password,
        "use_ssl": use_ssl,
        "env_loaded": os.path.exists(target_env),
    }


def _open_smtp_client(cfg, timeout=20):
    """Create, upgrade (STARTTLS when SMTP_SECURE=false), and authenticate an SMTP client."""
    context = ssl.create_default_context()
    if cfg["use_ssl"]:
        server = smtplib.SMTP_SSL(cfg["host"], cfg["port"], timeout=timeout, context=context)
        server.ehlo()
    else:
        server = smtplib.SMTP(cfg["host"], cfg["port"], timeout=timeout)
        server.ehlo()
        server.starttls(context=context)
        server.ehlo()

    # Gmail App Passwords may be stored with spaces; smtplib sends them verbatim or stripped.
    try:
        server.login(cfg["user"], cfg["password"])
    except smtplib.SMTPAuthenticationError:
        compact_pw = cfg["password"].replace(" ", "")
        if compact_pw and compact_pw != cfg["password"]:
            server.login(cfg["user"], compact_pw)
        else:
            raise
    return server


def verify_smtp_connection(env_path=None, timeout=20):
    """Verify SMTP connectivity and authentication without sending an email."""
    cfg = load_smtp_config(env_path)
    if not cfg["user"] or not cfg["password"]:
        return {
            "ok": False,
            "error": "SMTP_USER or SMTP_PASS is missing. Check your .env file.",
        }
    try:
        with _open_smtp_client(cfg, timeout=timeout):
            pass
        mode = "SSL" if cfg["use_ssl"] else "STARTTLS"
        return {
            "ok": True,
            "message": f"SMTP authentication succeeded for {cfg['user']} via {cfg['host']}:{cfg['port']} ({mode}).",
        }
    except smtplib.SMTPAuthenticationError as exc:
        return {"ok": False, "error": f"SMTP authentication failed for {cfg['user']}: {exc.smtp_error or exc}"}
    except (smtplib.SMTPException, socket.error, OSError) as exc:
        return {"ok": False, "error": f"SMTP connection failed ({cfg['host']}:{cfg['port']}): {exc}"}


def send_case_report_email(
    recipient_email,
    subject,
    body,
    pdf_bytes=None,
    pdf_filename="case_report.pdf",
    pdf_path=None,
    env_path=None,
    timeout=25,
):
    """Send a generated PDF case report as an attachment via Gmail SMTP STARTTLS."""
    recipient = (recipient_email or "").strip()
    if not recipient or not EMAIL_RE.match(recipient):
        return {"ok": False, "error": f"Invalid recipient email address: '{recipient_email}'."}

    cfg = load_smtp_config(env_path)
    if not cfg["host"] or not cfg["user"] or not cfg["password"]:
        return {
            "ok": False,
            "error": "SMTP configuration is incomplete. Ensure SMTP_HOST, SMTP_USER, and SMTP_PASS are set in .env.",
        }

    attachment_bytes = pdf_bytes
    attachment_name = pdf_filename or "case_report.pdf"
    if attachment_bytes is None and pdf_path:
        if not os.path.exists(pdf_path):
            return {"ok": False, "error": f"PDF file not found: {pdf_path}"}
        with open(pdf_path, "rb") as f:
            attachment_bytes = f.read()
        attachment_name = os.path.basename(pdf_path)

    if not attachment_bytes:
        return {"ok": False, "error": "No PDF attachment data was provided."}
    if not attachment_name.lower().endswith(".pdf"):
        attachment_name += ".pdf"

    msg = EmailMessage()
    msg["From"] = cfg["user"]
    msg["To"] = recipient
    msg["Subject"] = (subject or "Scam Graph Investigation Case Report").strip()
    msg.set_content(body or "Attached is the Scam Graph investigation PDF case report.")
    msg.add_attachment(
        attachment_bytes,
        maintype="application",
        subtype="pdf",
        filename=attachment_name,
    )

    try:
        with _open_smtp_client(cfg, timeout=timeout) as server:
            server.send_message(msg)
        return {
            "ok": True,
            "message": f"Case report PDF '{attachment_name}' ({len(attachment_bytes):,} bytes) sent successfully to {recipient}.",
            "recipient": recipient,
            "attachment": attachment_name,
            "bytes": len(attachment_bytes),
        }
    except smtplib.SMTPAuthenticationError as exc:
        return {"ok": False, "error": f"Gmail SMTP authentication failed: {exc.smtp_error or exc}"}
    except smtplib.SMTPRecipientsRefused as exc:
        return {"ok": False, "error": f"Recipient refused by SMTP server: {exc}"}
    except (smtplib.SMTPException, socket.error, OSError) as exc:
        return {"ok": False, "error": f"Failed to send email via {cfg['host']}:{cfg['port']}: {exc}"}
