import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    # Supabase Credentials
    SUPABASE_URL = os.getenv("SUPABASE_URL", os.getenv("VITE_SUPABASE_URL", ""))
    SUPABASE_KEY = os.getenv("SUPABASE_KEY", os.getenv("VITE_SUPABASE_ANON_KEY", ""))

    # Tables
    USERS_TABLE = "users"
    SCANS_TABLE = "scans"
    PASSWORD_RESET_TOKENS_TABLE = "password_reset_tokens"

    # Security Settings
    DEBUG_MODE = os.getenv("DEBUG_MODE", "false").lower() == "true"

    # OTP Settings
    OTP_EXPIRY_SECONDS = int(os.getenv("OTP_EXPIRY_SECONDS", "600"))  # 10 minutes
    OTP_MAX_ATTEMPTS = int(os.getenv("OTP_MAX_ATTEMPTS", "5"))

    # Password Reset Token Settings
    RESET_TOKEN_EXPIRY_SECONDS = int(os.getenv("RESET_TOKEN_EXPIRY_SECONDS", "3600"))  # 1 hour

    # Login Lockout Settings
    MAX_FAILED_LOGINS = int(os.getenv("MAX_FAILED_LOGINS", "10"))
    LOCKOUT_DURATION_SECONDS = int(os.getenv("LOCKOUT_DURATION_SECONDS", "900"))  # 15 minutes

    # Rate Limit Defaults (per IP)
    RATE_LIMIT_LOGIN = "5 per minute"
    RATE_LIMIT_SIGNUP = "3 per minute"
    RATE_LIMIT_VERIFY_OTP = "5 per minute"
    RATE_LIMIT_RESEND_OTP = "2 per minute"
    RATE_LIMIT_FORGOT_PASSWORD = "3 per minute"
    RATE_LIMIT_RESET_PASSWORD = "5 per minute"

    # Cloudflare Turnstile CAPTCHA
    TURNSTILE_SITE_KEY = os.getenv("TURNSTILE_SITE_KEY", "1x00000000000000000000AA")
    TURNSTILE_SECRET_KEY = os.getenv("TURNSTILE_SECRET_KEY", "1x0000000000000000000000000000000AA")
    TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
