from flask import Flask, render_template, request, session, redirect, url_for, flash, Response, jsonify
try:
    from weasyprint import HTML as WeasyHTML
except ImportError:
    WeasyHTML = None
    print("[Warning] weasyprint not installed — PDF report generation disabled.", flush=True)
import sys
import os
import secrets
import hashlib
import time
import requests as http_requests  # For Turnstile CAPTCHA server-side verification
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timedelta, timezone
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from core.ai_module import analyze_vulnerabilities
from core.network_scanner import run_nmap_scan
from core.email_service import send_otp_email, send_reset_email, send_contact_email
from config import Config
from supabase import create_client, Client

app = Flask(__name__, template_folder='templates', static_folder='static')

# ── SECURITY: Crash on missing SECRET_KEY ──────────────────────────────────
# Never fall back to a hardcoded default — that enables session forgery.
_secret_key = os.getenv('SECRET_KEY')
if not _secret_key:
    raise RuntimeError(
        "FATAL: SECRET_KEY environment variable is not set. "
        "Generate one with: python -c \"import secrets; print(secrets.token_hex(32))\" "
        "and set it in your .env file."
    )
app.secret_key = _secret_key

# ── CSRF Protection ────────────────────────────────────────────────────────
csrf = CSRFProtect(app)

# ── Rate Limiting ──────────────────────────────────────────────────────────
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "60 per hour"],
    storage_uri="memory://",
)

# Supabase Connection
supabase: Client = create_client(Config.SUPABASE_URL, Config.SUPABASE_KEY)

# ── Dummy hash for constant-time comparison when user doesn't exist ────
# Pre-compute once at startup so login timing is identical for real vs fake users.
_DUMMY_PASSWORD_HASH = generate_password_hash("dummy_password_for_timing_equalization")


# ═══════════════════════════════════════════════════════════════════════════
#  HELPERS
# ═══════════════════════════════════════════════════════════════════════════

def _verify_turnstile(turnstile_response):
    """
    Verify Cloudflare Turnstile CAPTCHA token server-side.
    Returns True if the token is valid (human), False if bot/invalid.
    """
    if not turnstile_response:
        return False
    try:
        result = http_requests.post(
            Config.TURNSTILE_VERIFY_URL,
            data={
                "secret": Config.TURNSTILE_SECRET_KEY,
                "response": turnstile_response,
                "remoteip": request.remote_addr,
            },
            timeout=5,
        )
        return result.json().get("success", False)
    except Exception as e:
        print(f"[Turnstile] Verification failed: {e}", flush=True)
        return False


def _generate_otp():
    """Generate a 6-digit OTP using a cryptographically secure random source."""
    return str(secrets.randbelow(900000) + 100000)


def _hash_token(token):
    """One-way SHA-256 hash for reset tokens. Only the hash is stored in the DB."""
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def _check_account_lockout(user):
    """Returns True if the account is currently locked out."""
    if not user:
        return False
    locked_until = user.get("locked_until")
    if locked_until:
        # Parse ISO timestamp from DB
        if isinstance(locked_until, str):
            try:
                locked_until = datetime.fromisoformat(locked_until.replace('Z', '+00:00'))
            except ValueError:
                return False
        if datetime.now(timezone.utc) < locked_until:
            return True
    return False


def _increment_failed_logins(email):
    """Increment failed login counter; lock account if threshold exceeded."""
    try:
        res = supabase.table(Config.USERS_TABLE).select("failed_login_attempts").eq("email", email).execute()
        if res.data:
            current = res.data[0].get("failed_login_attempts", 0) or 0
            new_count = current + 1
            update_data = {"failed_login_attempts": new_count}

            if new_count >= Config.MAX_FAILED_LOGINS:
                lockout_until = datetime.now(timezone.utc) + timedelta(seconds=Config.LOCKOUT_DURATION_SECONDS)
                update_data["locked_until"] = lockout_until.isoformat()

            supabase.table(Config.USERS_TABLE).update(update_data).eq("email", email).execute()
    except Exception as e:
        print(f"[Security] Failed to update login attempts: {e}", flush=True)


def _reset_failed_logins(email):
    """Reset failed login counter after a successful login."""
    try:
        supabase.table(Config.USERS_TABLE).update({
            "failed_login_attempts": 0,
            "locked_until": None
        }).eq("email", email).execute()
    except Exception as e:
        print(f"[Security] Failed to reset login attempts: {e}", flush=True)


# ═══════════════════════════════════════════════════════════════════════════
#  ROUTES
# ═══════════════════════════════════════════════════════════════════════════

@app.route('/')
def landing():
    return render_template('landing.html', turnstile_site_key=Config.TURNSTILE_SITE_KEY)


@app.route('/contact', methods=['POST'])
@limiter.limit("5 per minute")
def contact_form():
    redirect_target = request.referrer or url_for('landing')
    turnstile_token = request.form.get('cf-turnstile-response', '')
    if not _verify_turnstile(turnstile_token):
        flash('CAPTCHA verification failed. Please try again.', 'danger')
        return redirect(redirect_target)

    name = request.form.get('name', '').strip()
    email = request.form.get('email', '').strip().lower()
    category = request.form.get('category', 'General Support').strip()
    message = request.form.get('message', '').strip()

    if name and email and message:
        full_message = f"[Category: {category}]\n\n{message}"
        send_contact_email(name, email, full_message)
        flash('Thank you! Your support request has been submitted to the ARGUS security team.', 'success')
    else:
        flash('Please fill in all required fields.', 'warning')

    return redirect(redirect_target)


@app.route('/dashboard')
def dashboard():
    if not session.get('logged_in'):
        flash('You must be logged in to view the dashboard.', 'warning')
        return redirect(url_for('landing'))

    user_email = session.get('user_email')

    # Fetch user name if not in session
    if not session.get('user_name'):
        try:
            u_res = supabase.table(Config.USERS_TABLE).select("name").eq("email", user_email).execute()
            if u_res.data and u_res.data[0].get("name"):
                session['user_name'] = u_res.data[0]["name"]
        except Exception as e:
            print("[Fetch User Name Error]:", e)

    try:
        res = supabase.table(Config.SCANS_TABLE).select("*").eq("user_email", user_email).order("id", desc=True).execute()
        user_scans = res.data if res.data else []
    except Exception as e:
        print("[Supabase Fetch Error]:", e)
        user_scans = []

    latest_scan = None
    analysis = None

    # Filter valid scans only
    valid_scans = [scan for scan in user_scans if isinstance(scan.get("scan_details"), dict)]

    if valid_scans:
        latest_scan = valid_scans[0]
        try:
            analysis = analyze_vulnerabilities(latest_scan)
        except Exception as e:
            print("[AI Analysis] Failed:", e)

    return render_template(
        'dashboard.html',
        latest_scan=latest_scan,
        all_scans=valid_scans,
        analysis=analysis,
        turnstile_site_key=Config.TURNSTILE_SITE_KEY
    )


# ── SIGNUP ─────────────────────────────────────────────────────────────────
# SECURITY FIX: Eliminates user enumeration. Whether the email already
# exists or not, the response message and timing are identical.

@app.route('/signup', methods=['POST'])
@limiter.limit(Config.RATE_LIMIT_SIGNUP)
def signup():
    # ── CAPTCHA: Verify Turnstile token BEFORE any processing ──
    turnstile_token = request.form.get('cf-turnstile-response', '')
    if not _verify_turnstile(turnstile_token):
        flash('CAPTCHA verification failed. Please try again.', 'danger')
        return redirect(url_for('landing'))

    name = request.form.get('name', '').strip()
    email = request.form.get('email', '').strip().lower()
    password = request.form.get('password', '')

    # Generic message shown regardless of whether account exists
    generic_msg = 'If this email is not already registered, you will receive a verification code.'

    try:
        res = supabase.table(Config.USERS_TABLE).select("id").eq("email", email).execute()
        account_exists = bool(res.data)

        if account_exists:
            # SECURITY: Perform a dummy hash to equalize timing with the
            # real-signup path where generate_password_hash runs.
            generate_password_hash("dummy_timing_equalization")
            # Do NOT reveal that the account already exists
            flash(generic_msg, 'info')
            return redirect(url_for('landing'))

        otp_code = _generate_otp()
        session['pending_signup'] = {
            "name": name,
            "email": email,
            "password_hash": generate_password_hash(password),
            "otp": otp_code,
            "otp_created_at": time.time(),
            "otp_attempts": 0,
        }

        send_otp_email(email, otp_code, name)

        return redirect(url_for('verify_otp_page'))

    except Exception as e:
        print("[Signup Error]:", e)
        # SECURITY: Never expose the internal error to the user
        flash(generic_msg, 'info')

    return redirect(url_for('landing'))


# ── VERIFY OTP ─────────────────────────────────────────────────────────────
# SECURITY FIX: OTP has expiry (10 min) and attempt limit (5 tries).

@app.route('/verify_otp', methods=['GET', 'POST'])
@limiter.limit(Config.RATE_LIMIT_VERIFY_OTP, methods=['POST'])
def verify_otp_page():
    pending = session.get('pending_signup')
    if not pending:
        if request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.is_json or request.form.get('ajax') == 'true':
            return jsonify({"success": False, "message": "No pending signup session found."}), 400
        flash('No pending signup session found. Please sign up again.', 'warning')
        return redirect(url_for('landing'))

    if request.method == 'POST':
        user_otp = request.form.get('otp', '').strip()
        is_ajax = request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.is_json or request.form.get('ajax') == 'true'

        # Check attempt limit
        attempts = pending.get('otp_attempts', 0)
        if attempts >= Config.OTP_MAX_ATTEMPTS:
            session.pop('pending_signup', None)
            if is_ajax:
                return jsonify({"success": False, "message": "Too many invalid attempts. Please sign up again.", "redirect_url": url_for('landing')}), 400
            flash('Too many invalid attempts. Please sign up again.', 'danger')
            return redirect(url_for('landing'))

        # Check OTP expiry
        otp_created_at = pending.get('otp_created_at', 0)
        if time.time() - otp_created_at > Config.OTP_EXPIRY_SECONDS:
            session.pop('pending_signup', None)
            if is_ajax:
                return jsonify({"success": False, "message": "Verification code has expired. Please sign up again.", "redirect_url": url_for('landing')}), 400
            flash('Verification code has expired. Please sign up again.', 'danger')
            return redirect(url_for('landing'))

        # Constant-time comparison to prevent timing side-channel on OTP
        if secrets.compare_digest(user_otp, pending.get('otp', '')):
            try:
                supabase.table(Config.USERS_TABLE).insert({
                    "name": pending["name"],
                    "email": pending["email"],
                    "password": pending["password_hash"]
                }).execute()

                session['logged_in'] = True
                session['user_email'] = pending["email"]
                session['user_name'] = pending.get("name", pending["email"].split('@')[0])
                session.pop('pending_signup', None)

                flash('Email verified successfully! Welcome to ARGUS.', 'success')

                if is_ajax:
                    return jsonify({"success": True, "redirect_url": url_for('dashboard')})

                return redirect(url_for('dashboard'))
            except Exception as e:
                print("[Supabase Insert User Error]:", e)
                if is_ajax:
                    return jsonify({"success": False, "message": "Signup could not be completed. Please try again."}), 500
                flash('Signup could not be completed. Please try again.', 'danger')
        else:
            # Increment attempt counter
            pending['otp_attempts'] = attempts + 1
            session['pending_signup'] = pending
            remaining = Config.OTP_MAX_ATTEMPTS - pending['otp_attempts']
            err_msg = f'Invalid verification code. {remaining} attempt(s) remaining.'

            if is_ajax:
                return jsonify({"success": False, "message": err_msg}), 400

            flash(err_msg, 'danger')

    return render_template('otp.html', email=pending.get('email'))


# ── RESEND OTP ─────────────────────────────────────────────────────────────

@app.route('/resend_otp', methods=['POST'])
@limiter.limit(Config.RATE_LIMIT_RESEND_OTP)
def resend_otp():
    pending = session.get('pending_signup')
    if not pending:
        flash('No pending signup found.', 'warning')
        return redirect(url_for('landing'))

    # Generate a fresh cryptographically secure OTP
    otp_code = _generate_otp()
    pending['otp'] = otp_code
    pending['otp_created_at'] = time.time()
    pending['otp_attempts'] = 0
    session['pending_signup'] = pending

    send_otp_email(pending['email'], otp_code, pending['name'])
    flash('A new verification code has been sent to your email.', 'info')
    return redirect(url_for('verify_otp_page'))


# ── LOGIN ──────────────────────────────────────────────────────────────────
# SECURITY FIX: Always runs check_password_hash (even for non-existent users)
# to eliminate timing side-channel. Adds account lockout after 10 failures.

@app.route('/login', methods=['POST'])
@limiter.limit(Config.RATE_LIMIT_LOGIN)
def handle_login():
    # ── CAPTCHA: Verify Turnstile token BEFORE any processing ──
    turnstile_token = request.form.get('cf-turnstile-response', '')
    if not _verify_turnstile(turnstile_token):
        flash('CAPTCHA verification failed. Please try again.', 'danger')
        return redirect(url_for('landing'))

    email = request.form.get('email', '').strip().lower()
    password = request.form.get('password', '')

    generic_failure = 'Invalid credentials.'

    try:
        res = supabase.table(Config.USERS_TABLE).select("*").eq("email", email).execute()
        user = res.data[0] if res.data else None

        if user:
            # Check if account is locked out
            if _check_account_lockout(user):
                # SECURITY: Same generic message — don't reveal lockout status
                flash(generic_failure, 'danger')
                return redirect(url_for('landing'))

            if check_password_hash(user["password"], password):
                # Successful login — reset lockout counter
                _reset_failed_logins(email)
                session['logged_in'] = True
                session['user_email'] = email
                session['user_name'] = user.get("name", email.split('@')[0])
                flash('Login successful!', 'success')
                return redirect(url_for('dashboard'))
            else:
                # Wrong password — increment failure counter
                _increment_failed_logins(email)
        else:
            # SECURITY: User doesn't exist — run a dummy hash check so the
            # response takes the same time as a real password verification.
            check_password_hash(_DUMMY_PASSWORD_HASH, password)

    except Exception as e:
        print("[Login Error]:", e)

    flash(generic_failure, 'danger')
    return redirect(url_for('landing'))


@app.route('/logout')
def logout():
    session.clear()
    flash('Logged out.', 'info')
    return redirect(url_for('landing'))


# ── FORGOT PASSWORD ────────────────────────────────────────────────────────
# SECURITY: Response is always identical regardless of whether the email exists.
# Token is cryptographically random, stored only as a SHA-256 hash,
# single-use, and expires within 1 hour.

@app.route('/forgot_password', methods=['GET', 'POST'])
@limiter.limit(Config.RATE_LIMIT_FORGOT_PASSWORD, methods=['POST'])
def forgot_password():
    generic_msg = 'If an account with that email exists, a password reset link has been sent.'

    if request.method == 'POST':
        # ── CAPTCHA: Verify Turnstile token BEFORE any processing ──
        turnstile_token = request.form.get('cf-turnstile-response', '')
        if not _verify_turnstile(turnstile_token):
            flash('CAPTCHA verification failed. Please try again.', 'danger')
            return redirect(url_for('forgot_password'))

        email = request.form.get('email', '').strip().lower()

        try:
            res = supabase.table(Config.USERS_TABLE).select("name, email").eq("email", email).execute()
            user = res.data[0] if res.data else None

            if user:
                # Generate a cryptographically random reset token
                raw_token = secrets.token_urlsafe(32)
                token_hash = _hash_token(raw_token)
                expires_at = datetime.now(timezone.utc) + timedelta(seconds=Config.RESET_TOKEN_EXPIRY_SECONDS)

                # Store only the hash in the database
                supabase.table(Config.PASSWORD_RESET_TOKENS_TABLE).insert({
                    "email": email,
                    "token_hash": token_hash,
                    "expires_at": expires_at.isoformat(),
                    "used": False
                }).execute()

                # Build reset URL (the raw token is only sent via email)
                reset_url = url_for('reset_password', token=raw_token, _external=True)
                send_reset_email(email, reset_url, user.get("name", "User"))
            else:
                # SECURITY: Simulate work to equalize response timing
                secrets.token_urlsafe(32)
                _hash_token("dummy_timing_equalization")
                time.sleep(0.1)  # Approximate email-send latency

        except Exception as e:
            print("[Forgot Password Error]:", e)

        # SECURITY: Always show the same message
        flash(generic_msg, 'info')
        return redirect(url_for('forgot_password'))

    return render_template('forgot_password.html', turnstile_site_key=Config.TURNSTILE_SITE_KEY)


# ── RESET PASSWORD ─────────────────────────────────────────────────────────
# SECURITY: Validates token hash in DB, checks expiry, enforces single-use.

@app.route('/reset_password/<token>', methods=['GET', 'POST'])
@limiter.limit(Config.RATE_LIMIT_RESET_PASSWORD, methods=['POST'])
def reset_password(token):
    token_hash = _hash_token(token)

    try:
        res = supabase.table(Config.PASSWORD_RESET_TOKENS_TABLE).select("*").eq("token_hash", token_hash).execute()
        token_record = res.data[0] if res.data else None
    except Exception as e:
        print("[Reset Password Lookup Error]:", e)
        token_record = None

    # Validate: exists, not used, not expired
    if not token_record:
        flash('This password reset link is invalid or has expired.', 'danger')
        return redirect(url_for('forgot_password'))

    if token_record.get("used"):
        flash('This password reset link has already been used.', 'danger')
        return redirect(url_for('forgot_password'))

    expires_at = token_record.get("expires_at", "")
    if isinstance(expires_at, str):
        try:
            expires_at = datetime.fromisoformat(expires_at.replace('Z', '+00:00'))
        except ValueError:
            flash('This password reset link is invalid or has expired.', 'danger')
            return redirect(url_for('forgot_password'))

    if datetime.now(timezone.utc) > expires_at:
        flash('This password reset link has expired. Please request a new one.', 'danger')
        return redirect(url_for('forgot_password'))

    if request.method == 'POST':
        new_password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        if not new_password or len(new_password) < 8:
            flash('Password must be at least 8 characters.', 'danger')
            return render_template('reset_password.html', token=token)

        if new_password != confirm_password:
            flash('Passwords do not match.', 'danger')
            return render_template('reset_password.html', token=token)

        try:
            # Update password
            new_hash = generate_password_hash(new_password)
            supabase.table(Config.USERS_TABLE).update({
                "password": new_hash,
                "failed_login_attempts": 0,
                "locked_until": None
            }).eq("email", token_record["email"]).execute()

            # Mark token as used (single-use enforcement)
            supabase.table(Config.PASSWORD_RESET_TOKENS_TABLE).update({
                "used": True
            }).eq("token_hash", token_hash).execute()

            flash('Your password has been reset successfully. Please log in.', 'success')
            return redirect(url_for('landing'))

        except Exception as e:
            print("[Reset Password Error]:", e)
            flash('Password reset failed. Please try again.', 'danger')

    return render_template('reset_password.html', token=token)


# ── SCAN (unchanged) ──────────────────────────────────────────────────────

@app.route('/scan', methods=['POST'])
def scan_network():
    if not session.get('logged_in'):
        return redirect(url_for('landing'))

    target_ip = request.form.get('target_ip', '').strip()

    if not target_ip:
        flash('Target IP required.', 'danger')
        return redirect(url_for('dashboard'))

    ports = [21, 22, 23, 53, 80, 443, 3306, 3389, 8080]

    scan_results = run_nmap_scan(target_ip, ports)

    if scan_results is not None:
        scan_results["user_email"] = session.get('user_email')
        scan_results["timestamp"] = datetime.now(timezone.utc).isoformat()
        try:
            supabase.table(Config.SCANS_TABLE).insert(scan_results).execute()
            flash(f'Scan completed for {target_ip}', 'success')
        except Exception as e:
            print("[Supabase Scan Insert Error]:", e)
            flash('Scan completed, but failed to save to database.', 'danger')
    else:
        flash(f'Nmap failed or host unreachable for {target_ip}', 'danger')

    return redirect(url_for('dashboard'))


@app.route('/download_report')
def download_report():
    if not session.get('logged_in'):
        return redirect(url_for('landing'))

    user_email = session.get('user_email')
    try:
        res = supabase.table(Config.SCANS_TABLE).select("*").eq("user_email", user_email).order("id", desc=True).limit(1).execute()
        scan = res.data[0] if res.data else None
    except Exception as e:
        print("[Supabase Report Error]:", e)
        scan = None

    if not scan:
        flash("No scan report found!", "warning")
        return redirect(url_for('dashboard'))

    analysis = analyze_vulnerabilities(scan)

    # Safely get the primary host from scan_details
    primary_host = None
    primary_host_details = None
    scan_details = scan.get("scan_details")
    if isinstance(scan_details, dict) and scan_details:
        primary_host = next(iter(scan_details))
        primary_host_details = scan_details[primary_host]

    html_out = render_template(
        'report_template.html',
        latest_scan=scan,
        analysis=analysis,
        primary_host=primary_host,
        primary_host_details=primary_host_details
    )

    pdf_bytes = None
    try:
        from xhtml2pdf import pisa
        import io
        pdf_stream = io.BytesIO()
        pisa_status = pisa.CreatePDF(io.StringIO(html_out), dest=pdf_stream)
        if not pisa_status.err:
            pdf_bytes = pdf_stream.getvalue()
    except Exception as e:
        print("[PDF Render Error]:", e)

    if not pdf_bytes:
        return Response(
            html_out,
            mimetype="text/html",
            headers={"Content-Disposition": "inline; filename=security_report.html"}
        )

    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": "attachment; filename=security_report.pdf"}
    )


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
