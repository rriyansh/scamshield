import re

MONEY = re.compile(
    r"\b(?:pay|payments?|fees?|deposits?|registration|processing charge|"
    r"send money|transfers?|refunds?)\b|₹\s?\d|\brs\.?\s?\d"
)
FREE_EMAIL = re.compile(
    r"(?<![\w@.+-])[\w.+-]+@(?:gmail|yahoo|outlook|hotmail)\.com\b(?![.-][\w-])"
)
URGENCY = re.compile(
    r"\b(?:urgent(?:ly)?|immediately|within 24 hours|last chance|blocked|suspended|"
    r"expir(?:e|es|ed|ing)|act now|today only)\b"
)
SENSITIVE_DETAILS = re.compile(
    r"\b(?:kyc|otp|pin|cvv|passwords?|aadhaar|pan card|verify your account)\b"
)


def run_rules(text):
    t = text.lower()
    findings = []

    if MONEY.search(t):
        findings.append("Asks for payment or mentions money")

    if FREE_EMAIL.search(t):
        findings.append("Uses a free email (Gmail/Yahoo) instead of a company email")

    if re.search(r"(bit\.ly|tinyurl|t\.co|goo\.gl|cutt\.ly|is\.gd|\.xyz|\.top|\.click)", t):
        findings.append("Contains a shortened or suspicious link")

    if URGENCY.search(t):
        findings.append("Uses urgency or threats")

    if SENSITIVE_DETAILS.search(t):
        findings.append("Asks for sensitive details (KYC/OTP/PIN/ID)")

    if re.search(r"\b(?:earn|salary|stipend|income)\b.{0,30}(\d{2,3},?\d{3}).{0,30}(per day|daily|weekly|work from home)", t) or re.search(r"\bno experience\b", t):
        findings.append("Unrealistic pay or no-experience job claim")

    if re.search(r"\b(?:parcel|courier|customs|package)\b.{0,40}\b(?:held|stuck|pending|fees?)\b", t):
        findings.append("Parcel/courier fee claim")

    return findings


if __name__ == "__main__":
    print(run_rules("URGENT: Your KYC is expired. Pay Rs 10 at bit.ly/xyz or account blocked"))
