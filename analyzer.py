
from urllib.parse import urlparse
import ipaddress
import re
from difflib import SequenceMatcher


# 1. Normalize URL
def normalize_url(url):
    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    return url


# 2. Parse URL
def parse_url(url):
    try:
        url = normalize_url(url)
        parsed = urlparse(url)

        if not parsed.hostname:
            return None

        return {
            "scheme": parsed.scheme,
            "hostname": parsed.hostname.lower(),
            "username": parsed.username,
            "path": parsed.path,
            "full_url": url
        }

    except ValueError:
        return None


# 3. Check IP address
def check_ip(hostname):
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


# 4. Check suspicious keywords
def check_keywords(url):
    keywords = [
        "login",
        "verify",
        "password",
        "account",
        "signin",
        "banking",
        "update"
    ]

    found = []
    url = url.lower()

    for word in keywords:
        if word in url:
            found.append(word)

    return found


# 5. Check URL length
def check_length(url):
    return len(url) > 100


# 6. Check domain patterns
def check_domain(hostname):
    findings = []

    if hostname.count("-") >= 2:
        findings.append("Domain contains multiple hyphens")

    if len(hostname) > 30:
        findings.append("Unusually long domain name")

    if re.search(r"\d{5,}", hostname):
        findings.append("Domain contains a long numeric sequence")

    return findings


# 7. Check suspicious characters
def check_characters(url):
    findings = []

    if "@" in url:
        findings.append("URL contains an @ symbol")

    return findings


# 8. Check domain similarity
def check_similarity(hostname):
    brands = [
        "google",
        "paypal",
        "amazon",
        "microsoft",
        "apple"
    ]

    findings = []

    parts = hostname.split(".")

    if len(parts) < 2:
        return findings

    # Compare the main domain label
    domain = parts[-2].lower()

    for brand in brands:
        similarity = SequenceMatcher(
            None, domain, brand
        ).ratio()

        if 0.65 <= similarity < 1.0:
            findings.append(
                f"Domain resembles the brand {brand}"
            )

    return findings


# 9. Check suspicious subdomains
def check_subdomains(hostname):
    findings = []

    brands = [
        "google",
        "paypal",
        "amazon",
        "microsoft",
        "apple"
    ]

    parts = hostname.split(".")

    if len(parts) < 3:
        return findings

    # Everything before the last two labels
    subdomains = parts[:-2]
    main_domain = parts[-2]

    # Too many subdomain levels
    if len(subdomains) >= 3:
        findings.append(
            "Domain contains an unusually large number of subdomains"
        )

    # Brand name used in a subdomain
    for subdomain in subdomains:
        if subdomain in brands and main_domain not in brands:
            findings.append(
                f"Brand name '{subdomain}' appears in a subdomain"
            )

    return findings


# 10. Main URL analyzer
def analyze_url(url):
    parsed = parse_url(url)

    if parsed is None:
        return {
            "valid": False,
            "message": "Invalid URL"
        }

    hostname = parsed["hostname"]

    findings = []
    score = 0

    # Check 1: IP address
    if check_ip(hostname):
        findings.append(
            "URL uses an IP address instead of a domain"
        )
        score += 30

    # Check 2: Suspicious keywords
    keywords = check_keywords(parsed["full_url"])

    if keywords:
        findings.append(
            "Suspicious keywords found: " + ", ".join(keywords)
        )
        score += min(len(keywords) * 10, 30)

    # Check 3: URL length
    if check_length(parsed["full_url"]):
        findings.append("Unusually long URL")
        score += 15

    # Check 4: Domain patterns
    domain_findings = check_domain(hostname)

    for finding in domain_findings:
        findings.append(finding)
        score += 15

    # Check 5: Suspicious characters
    character_findings = check_characters(parsed["full_url"])

    for finding in character_findings:
        findings.append(finding)
        score += 20

    # Check 6: Embedded username
    if parsed["username"]:
        findings.append(
            "URL contains embedded user information"
        )
        score += 15

    # Check 7: Domain similarity
    similarity_findings = check_similarity(hostname)

    for finding in similarity_findings:
        findings.append(finding)
        score += 25

    # Check 8: Suspicious subdomains
    subdomain_findings = check_subdomains(hostname)

    for finding in subdomain_findings:
        findings.append(finding)
        score += 20

    # Risk category
    score = min(score, 100)

    if score >= 50:
        risk = "HIGH"
    elif score >= 25:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    return {
        "valid": True,
        "url": parsed["full_url"],
        "hostname": hostname,
        "score": score,
        "risk": risk,
        "findings": findings
    }
