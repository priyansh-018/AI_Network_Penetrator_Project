import os
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from dotenv import load_dotenv

load_dotenv()

# Only log sensitive values (OTP codes, tokens) when DEBUG_MODE is explicitly enabled
_DEBUG_MODE = os.getenv("DEBUG_MODE", "false").lower() == "true"


def _get_smtp_config():
    """Returns SMTP config tuple and whether it's a real config or placeholder."""
    smtp_server = os.getenv("SMTP_SERVER", "smtp.gmail.com")
    smtp_port = int(os.getenv("SMTP_PORT", 587))
    sender_email = os.getenv("SMTP_EMAIL", "")
    sender_password = os.getenv("SMTP_PASSWORD", "")

    is_placeholder = (
        not sender_email
        or not sender_password
        or "your_email" in sender_email
        or "your_app_password" in sender_password
    )
    return smtp_server, smtp_port, sender_email, sender_password, is_placeholder


def _send_email(receiver_email, subject, html_content):
    """
    Low-level SMTP send. Returns (success: bool, message: str).
    Never logs email content or sensitive data in production.
    """
    smtp_server, smtp_port, sender_email, sender_password, is_placeholder = _get_smtp_config()

    if is_placeholder:
        if _DEBUG_MODE:
            print(f"[ARGUS Dev] Email would be sent to {receiver_email} (SMTP not configured)", flush=True)
        return True, "Dev Mode: Email simulated."

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = f"ARGUS Security <{sender_email}>"
        msg["To"] = receiver_email

        part = MIMEText(html_content, "html")
        msg.attach(part)

        server = smtplib.SMTP(smtp_server, smtp_port, timeout=10)
        server.starttls()
        server.login(sender_email, sender_password)
        server.sendmail(sender_email, receiver_email, msg.as_string())
        server.quit()

        # Never log the content of the email — only that it was sent
        print(f"[Email Success]: Email sent to {receiver_email}", flush=True)
        return True, "Email sent successfully."
    except Exception as e:
        print(f"[Email Error]: Failed to send email to {receiver_email}: {e}", flush=True)
        return False, f"Failed to send email: {e}"


def send_otp_email(receiver_email, otp_code, user_name="User"):
    """
    Sends 6-digit OTP verification email via SMTP.
    Falls back gracefully if SMTP is not configured.
    SECURITY: Never logs the OTP code unless DEBUG_MODE is explicitly set.
    """
    # Only log OTP in debug mode — never in production
    if _DEBUG_MODE:
        print(f"[ARGUS DEBUG OTP]: {otp_code} for {receiver_email}", flush=True)

    subject = "ARGUS - Verify Your Email (OTP)"

    html_content = f"""
    <div style="font-family: Arial, sans-serif; background-color: #0f172a; padding: 40px; color: #f8fafc; text-align: center;">
        <div style="max-width: 500px; margin: auto; background: #1e293b; padding: 30px; border-radius: 12px; border: 1px solid #334155;">
            <h1 style="color: #6366f1; margin-bottom: 10px;">🛡️ ARGUS</h1>
            <p style="font-size: 16px; color: #94a3b8;">Hello <b>{user_name}</b>,</p>
            <p style="font-size: 15px; color: #cbd5e1;">Your One-Time Password (OTP) for account verification is:</p>
            <div style="font-size: 32px; font-weight: bold; letter-spacing: 8px; color: #38bdf8; margin: 25px 0; background: #0f172a; padding: 15px; border-radius: 8px; display: inline-block;">
                {otp_code}
            </div>
            <p style="font-size: 13px; color: #64748b;">This OTP is valid for 10 minutes. If you did not request this, please ignore this email.</p>
        </div>
    </div>
    """

    return _send_email(receiver_email, subject, html_content)


def send_reset_email(receiver_email, reset_url, user_name="User"):
    """
    Sends password reset email with a secure one-time link.
    SECURITY: Never logs the reset URL or token.
    """
    # Never log the reset URL — it contains the raw token
    if _DEBUG_MODE:
        print(f"[ARGUS DEBUG RESET]: Reset link generated for {receiver_email}", flush=True)

    subject = "ARGUS - Reset Your Password"

    html_content = f"""
    <div style="font-family: Arial, sans-serif; background-color: #0f172a; padding: 40px; color: #f8fafc; text-align: center;">
        <div style="max-width: 500px; margin: auto; background: #1e293b; padding: 30px; border-radius: 12px; border: 1px solid #334155;">
            <h1 style="color: #6366f1; margin-bottom: 10px;">🛡️ ARGUS</h1>
            <p style="font-size: 16px; color: #94a3b8;">Hello <b>{user_name}</b>,</p>
            <p style="font-size: 15px; color: #cbd5e1;">We received a request to reset your password. Click the button below to set a new password:</p>
            <div style="margin: 25px 0;">
                <a href="{reset_url}"
                   style="display: inline-block; padding: 14px 36px; background: linear-gradient(135deg, #6366f1, #3b82f6); color: #fff; text-decoration: none; border-radius: 10px; font-size: 16px; font-weight: bold;">
                    Reset Password
                </a>
            </div>
            <p style="font-size: 13px; color: #64748b;">This link expires in 1 hour and can only be used once.</p>
            <p style="font-size: 13px; color: #64748b;">If you did not request a password reset, please ignore this email. Your password will remain unchanged.</p>
        </div>
    </div>
    """

    return _send_email(receiver_email, subject, html_content)


def send_contact_email(sender_name, sender_email, user_message):
    """
    Sends user's contact form inquiry/problem report to the admin support email.
    """
    admin_email = os.getenv("SMTP_EMAIL", "pp1982820@gmail.com")
    subject = f"ARGUS Support Request from {sender_name}"

    html_content = f"""
    <div style="font-family: Arial, sans-serif; background-color: #0f172a; padding: 40px; color: #f8fafc;">
        <div style="max-width: 600px; margin: auto; background: #1e293b; padding: 30px; border-radius: 12px; border: 1px solid #334155;">
            <h2 style="color: #6366f1; margin-top: 0;">📩 New Contact / Support Request</h2>
            <p style="font-size: 14px; color: #cbd5e1;"><b>From Name:</b> {sender_name}</p>
            <p style="font-size: 14px; color: #cbd5e1;"><b>From Email:</b> {sender_email}</p>
            <hr style="border: 0; border-top: 1px solid #334155; margin: 20px 0;">
            <p style="font-size: 15px; color: #f8fafc; line-height: 1.6; white-space: pre-wrap;"><b>Message / Problem Details:</b><br>{user_message}</p>
        </div>
    </div>
    """

    return _send_email(admin_email, subject, html_content)
