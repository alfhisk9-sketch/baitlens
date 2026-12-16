"""
config/rules.py

Centralized rule definitions, keywords, domain lists, thresholds,
and scoring weights for BaitLens ("See the bait before you click.").
"""

# ==============================================================================
# 1. RISK WEIGHTS
# ==============================================================================

# URL and domain-level risk weights
IP_ADDRESS_URL = 20
PUNYCODE_DOMAIN = 20
SUSPICIOUS_TLD = 15
URL_SHORTENER = 10
EXCESSIVE_SUBDOMAINS = 10
AT_SYMBOL_IN_URL = 10
LONG_URL = 10
SUSPICIOUS_URL_KEYWORD = 10
EXTRA_URL_KEYWORD_BONUS = 5
MAX_URL_KEYWORD_POINTS = 25
MISSING_HTTPS = 15
MULTIPLE_HYPHENS = 10
TYPOSQUATTING = 20

# Message and social-engineering risk weights
MESSAGE_URGENCY = 15
ACCOUNT_THREAT = 20
CREDENTIAL_REQUEST = 25
OTP_REQUEST = 25
BANKING_SCAM = 20
LOTTERY_SCAM = 20
PRIZE_SCAM = 15
CRYPTO_SCAM = 20
GENERIC_GREETING = 5
BRAND_LINK_MISMATCH = 20
PHISHING_TRIAD_BONUS = 25

# Consolidated lookup table of all risk weights
RISK_WEIGHTS = {
    "IP_ADDRESS_URL": IP_ADDRESS_URL,
    "PUNYCODE_DOMAIN": PUNYCODE_DOMAIN,
    "SUSPICIOUS_TLD": SUSPICIOUS_TLD,
    "URL_SHORTENER": URL_SHORTENER,
    "EXCESSIVE_SUBDOMAINS": EXCESSIVE_SUBDOMAINS,
    "AT_SYMBOL_IN_URL": AT_SYMBOL_IN_URL,
    "LONG_URL": LONG_URL,
    "SUSPICIOUS_URL_KEYWORD": SUSPICIOUS_URL_KEYWORD,
    "EXTRA_URL_KEYWORD_BONUS": EXTRA_URL_KEYWORD_BONUS,
    "MAX_URL_KEYWORD_POINTS": MAX_URL_KEYWORD_POINTS,
    "MISSING_HTTPS": MISSING_HTTPS,
    "MULTIPLE_HYPHENS": MULTIPLE_HYPHENS,
    "TYPOSQUATTING": TYPOSQUATTING,
    "MESSAGE_URGENCY": MESSAGE_URGENCY,
    "ACCOUNT_THREAT": ACCOUNT_THREAT,
    "CREDENTIAL_REQUEST": CREDENTIAL_REQUEST,
    "OTP_REQUEST": OTP_REQUEST,
    "BANKING_SCAM": BANKING_SCAM,
    "LOTTERY_SCAM": LOTTERY_SCAM,
    "PRIZE_SCAM": PRIZE_SCAM,
    "CRYPTO_SCAM": CRYPTO_SCAM,
    "GENERIC_GREETING": GENERIC_GREETING,
    "BRAND_LINK_MISMATCH": BRAND_LINK_MISMATCH,
    "PHISHING_TRIAD_BONUS": PHISHING_TRIAD_BONUS,
}


# ==============================================================================
# 2. SUSPICIOUS TLDS
# ==============================================================================

SUSPICIOUS_TLDS = (
    ".tk",
    ".top",
    ".xyz",
    ".click",
    ".gq",
    ".cf",
    ".ml",
    ".zip",
    ".review",
    ".work",
)


# ==============================================================================
# 3. URL SHORTENERS
# ==============================================================================

URL_SHORTENERS = (
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "cutt.ly",
    "ow.ly",
    "shorturl.at",
)


# ==============================================================================
# 4. SUSPICIOUS URL KEYWORDS
# ==============================================================================

SUSPICIOUS_URL_KEYWORDS = (
    "login",
    "verify",
    "verification",
    "secure",
    "account",
    "banking",
    "update",
    "password",
    "reset",
    "wallet",
    "crypto",
    "claim",
    "prize",
    "reward",
)


# ==============================================================================
# 5. URGENCY KEYWORDS
# ==============================================================================

URGENCY_KEYWORDS = (
    "urgent",
    "immediately",
    "act now",
    "limited time",
    "final warning",
    "expire",
    "expires today",
    "within 24 hours",
)


# ==============================================================================
# 6. ACCOUNT THREAT KEYWORDS
# ==============================================================================

ACCOUNT_THREAT_KEYWORDS = (
    "suspended",
    "locked",
    "terminated",
    "blocked",
    "restricted",
    "disabled",
)


# ==============================================================================
# 7. CREDENTIAL KEYWORDS
# ==============================================================================

CREDENTIAL_KEYWORDS = (
    "password",
    "username",
    "login details",
    "credentials",
    "verification code",
    "security code",
)


# ==============================================================================
# 8. OTP KEYWORDS
# ==============================================================================

OTP_KEYWORDS = (
    "otp",
    "one time password",
    "pin",
    "cvv",
    "authentication code",
)


# ==============================================================================
# 9. BANKING SCAM KEYWORDS
# ==============================================================================

BANKING_SCAM_KEYWORDS = (
    "bank",
    "payment",
    "transaction",
    "credit card",
    "debit card",
    "upi",
    "net banking",
)


# ==============================================================================
# 10. LOTTERY / PRIZE KEYWORDS
# ==============================================================================

LOTTERY_PRIZE_KEYWORDS = (
    "winner",
    "won",
    "lottery",
    "free gift",
    "reward",
    "congratulations",
    "jackpot",
    "claim now",
)


# ==============================================================================
# 11. CRYPTO SCAM KEYWORDS
# ==============================================================================

CRYPTO_SCAM_KEYWORDS = (
    "bitcoin",
    "crypto",
    "blockchain",
    "wallet recovery",
    "seed phrase",
    "airdrop",
)


# ==============================================================================
# 12. TRUSTED BRANDS
# ==============================================================================

TRUSTED_BRANDS = (
    "Google",
    "Microsoft",
    "PayPal",
    "Amazon",
    "Facebook",
    "Instagram",
    "LinkedIn",
    "GitHub",
    "State Bank of India",
    "ICICI",
    "HDFC",
)

TRUSTED_BRAND_DOMAINS = {
    "Google": ("google.com",),
    "Microsoft": ("microsoft.com", "live.com", "outlook.com"),
    "PayPal": ("paypal.com",),
    "Amazon": ("amazon.com", "amazon.in"),
    "Facebook": ("facebook.com", "fb.com"),
    "Instagram": ("instagram.com",),
    "LinkedIn": ("linkedin.com",),
    "GitHub": ("github.com",),
    "State Bank of India": ("sbi.co.in", "onlinesbi.sbi"),
    "ICICI": ("icicibank.com",),
    "HDFC": ("hdfcbank.com",),
}


# ==============================================================================
# 13. KNOWN SAFE DOMAINS
# ==============================================================================

KNOWN_SAFE_DOMAINS = (
    "google.com",
    "github.com",
    "microsoft.com",
    "amazon.com",
    "paypal.com",
    "linkedin.com",
)


# ==============================================================================
# 14. VERDICT THRESHOLDS & HEURISTIC LIMITS
# ==============================================================================

MIN_RISK_SCORE = 0
MAX_RISK_SCORE = 100

SAFE = (0, 20)
LOW_RISK = (21, 40)
SUSPICIOUS = (41, 60)
HIGH_RISK = (61, 80)
LIKELY_SCAM = (81, 100)

VERDICT_THRESHOLDS = {
    "Safe": SAFE,
    "Low Risk": LOW_RISK,
    "Suspicious": SUSPICIOUS,
    "High Risk": HIGH_RISK,
    "Likely Scam": LIKELY_SCAM,
}

MAX_SAFE_URL_LENGTH = 75
MAX_SAFE_SUBDOMAINS = 2
MAX_SAFE_HYPHENS = 2
TYPOSQUATTING_SIMILARITY_THRESHOLD = 0.80

GENERIC_GREETINGS = (
    "dear customer",
    "dear user",
    "dear member",
    "dear account holder",
    "valued customer",
    "hello user",
)
