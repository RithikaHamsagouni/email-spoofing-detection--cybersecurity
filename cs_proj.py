import email
import dns.resolver
import dkim
import re

# ==========================
# Helper Functions
# ==========================

def extract_headers(raw_email):
    """Extract headers from raw email string"""
    msg = email.message_from_string(raw_email)
    headers = {}
    for header in ["From", "Reply-To", "Return-Path", "Received", "DKIM-Signature"]:
        headers[header] = msg[header] if header in msg else None
    return headers


def check_header_mismatch(headers):
    """Check for mismatched From, Reply-To, and Return-Path"""
    issues = []
    from_addr = headers.get("From", "")
    reply_to = headers.get("Reply-To", "")
    return_path = headers.get("Return-Path", "")

    def extract_domain(addr):
        match = re.search(r'@([A-Za-z0-9.-]+)', addr)
        return match.group(1).lower() if match else None

    from_domain = extract_domain(from_addr)
    reply_domain = extract_domain(reply_to)
    return_domain = extract_domain(return_path)

    if reply_to and reply_domain != from_domain:
        issues.append("Mismatch between From and Reply-To")
    if return_path and return_domain != from_domain:
        issues.append("Mismatch between From and Return-Path")

    return issues


def check_spf(domain):
    """Check if SPF record exists for a domain"""
    try:
        answers = dns.resolver.resolve(domain, 'TXT')
        for rdata in answers:
            if "v=spf1" in str(rdata):
                return True
    except Exception:
        return False
    return False


def check_dkim(raw_email, headers):
    """Validate DKIM signature if present"""
    if not headers.get("DKIM-Signature"):
        return False
    try:
        return dkim.verify(raw_email.encode("utf-8"))
    except Exception:
        return False


def check_dmarc(domain):
    """Check DMARC record for a domain"""
    try:
        dmarc_domain = "_dmarc." + domain
        answers = dns.resolver.resolve(dmarc_domain, 'TXT')
        for rdata in answers:
            if "v=DMARC1" in str(rdata):
                return True
    except Exception:
        return False
    return False


# ==========================
# Main Detection Function
# ==========================

def detect_spoofing(raw_email):
    headers = extract_headers(raw_email)
    report = {"headers": headers, "issues": []}

    # 1. Header mismatch check
    header_issues = check_header_mismatch(headers)
    report["issues"].extend(header_issues)

    # 2. SPF, DKIM, DMARC check
    from_addr = headers.get("From", "")
    match = re.search(r'@([A-Za-z0-9.-]+)', from_addr)
    if match:
        domain = match.group(1).lower()

        if not check_spf(domain):
            report["issues"].append("No valid SPF record found")

        if not check_dkim(raw_email, headers):
            report["issues"].append("DKIM validation failed or missing")

        if not check_dmarc(domain):
            report["issues"].append("No valid DMARC record found")

    # Final result
    if report["issues"]:
        report["result"] = "⚠️ Likely Spoofed"
    else:
        report["result"] = "✅ Legitimate Email"

    return report


# ==========================
# Example Usage
# ==========================

if __name__ == "__main__":
    # Example email string (normally load from .eml file or raw headers)
    raw_email = """From: "Fake Bank" <support@bank-secure.com>
Reply-To: scammer@gmail.com
Return-Path: hacker@evil.com
Received: from mail.evil.com by example.com
Subject: Urgent: Verify Your Account

This is a test email.
"""

    result = detect_spoofing(raw_email)

    print("\n===== Email Spoofing Analysis =====")
    print("From       :", result["headers"].get("From"))
    print("Reply-To   :", result["headers"].get("Reply-To"))
    print("Return-Path:", result["headers"].get("Return-Path"))
    print("\n⚠️ Issues Found:")
    for issue in result["issues"]:
        print(" -", issue)
    print("\n✅ Final Verdict:", result["result"])
