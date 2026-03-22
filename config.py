ANALYST_NAME = "Musthaq Rasooldeen"
ORGANISATION = "SOC Operations"

MALICIOUS_IPS = [
    "185.220.101.45",
    "45.33.32.156",
    "198.20.69.74",
    "89.248.165.100",
]

MALICIOUS_DOMAINS = [
    "malicious-domain.ru",
    "paypa1-support.com",
    "secure-login-verify.tk",
    "account-suspended.ml",
    "login-verify.ga",
    "update-security.cf",
]

PHISHING_KEYWORDS = [
    "verify your account", "suspended", "urgent", "action required",
    "click here", "confirm your identity", "unusual activity",
    "your account will be closed", "update your information",
    "failure to respond", "time sensitive", "immediately",
    "winner", "prize", "claim now", "limited time", "act now",
    "free gift", "you have been selected", "congratulations",
]

TRUSTED_DOMAINS = [
    "github.com", "microsoft.com", "google.com",
    "amazon.com", "apple.com", "outlook.com",
]

REPORT_OUTPUT = "reports/phishing_report.html"
