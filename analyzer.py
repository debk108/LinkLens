
from urllib.parse import urlparse
import ipaddress
import re
from difflib import SequenceMatcher


BRANDS = [
    "google",
    "paypal",
    "amazon",
    "microsoft",
    "apple"
]

# Common multi-part public suffixes
MULTI_PART_SUFFIXES = [
    "co.uk",
    "org.uk",
    "com.au",
    "co.in",
    "com.in",
    "co.jp",
    "com.br"
]


# 1. Normalize URL
def normalize_url(url):
    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    return url


# 2. Validate and parse URL
def parse_url(url):
    if not isinstance(url, str) or not url.strip():
        return None

    try:
        url = normalize_url(url)

        # Reject whitespace
        if re.search(r"\s", url):
            return None

        parsed = urlparse(url)

        # Only allow HTTP and HTTPS
        if parsed.scheme not in ("http", "https"):
            return None

        if not parsed.netloc or not parsed.hostname:
            return None

        hostname = parsed.hostname.lower().rstrip(".")

        # Validate port if one is present
        if parsed.port is not None:
            if not 1 <= parsed.port <= 65535:
                return None

        # Validate hostname
        try:
            ipaddress.ip_address(hostname)
            is_ip = True
        except ValueError:
            is_ip = False

        if not is_ip:
            try:
                ascii_hostname = hostname.encode("idna").decode("ascii")
            except UnicodeError:
                return None

            if len(ascii_hostname) > 253:
                return None

            labels = ascii_hostname.split(".")

            for label in labels:
                if (
                    not label
                    or len(label) > 63
                    or not re.fullmatch(
                        r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
                        label
                    )
                ):
                    return None

            # A domain must have at least two labels
            if len(labels) < 2:
                return None

            # Reject numeric-only final labels
            if labels[-1].isdigit():
                return None

        return {
            "scheme": parsed.scheme,
            "hostname": hostname,
            "username": parsed.username,
            "path": parsed.path,
            "full_url": url
        }

    except (ValueError, UnicodeError):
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


# 8. Get the main domain label
def get_domain_label(hostname):
    parts = hostname.split(".")

    if len(parts) < 2:
        return ""

    suffix = ".".join(parts[-2:])

    if suffix in MULTI_PART_SUFFIXES:
        return parts[-3] if len(parts) >= 3 else ""

    return parts[-2]


# 9. Check domain similarity
def check_similarity(hostname):
    findings = []

    domain = get_domain_label(hostname)

    if not domain:
        return findings

    for brand in BRANDS:
        similarity = SequenceMatcher(
            None, domain, brand
        ).ratio()

        if 0.75 <= similarity < 1.0:
            findings.append(
                f"Domain resembles the brand {brand}"
            )

    return findings


# 10. Check suspicious subdomains
def check_subdomains(hostname):
    findings = []

    parts = hostname.split(".")
    domain = get_domain_label(hostname)

    if not domain:
        return findings

    # Identify labels before the main domain
    domain_index = len(parts) - 2

    if ".".join(parts[-2:]) in MULTI_PART_SUFFIXES:
        domain_index = len(parts) - 3

    subdomains = parts[:domain_index]

    if len(subdomains) >= 3:
        findings.append(
            "Domain contains an unusually large number of subdomains"
        )

    for subdomain in subdomains:
        if subdomain in BRANDS and domain not in BRANDS:
            findings.append(
                f"Brand name '{subdomain}' appears in a subdomain"
            )

    return findings


# 11. Main URL analyzer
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
    for finding in check_domain(hostname):
        findings.append(finding)
        score += 15

    # Check 5: Suspicious characters
    for finding in check_characters(parsed["full_url"]):
        findings.append(finding)
        score += 20

    # Check 6: Embedded username
    if parsed["username"]:
        findings.append(
            "URL contains embedded user information"
        )
        score += 15

    # Check 7: Domain similarity
    for finding in check_similarity(hostname):
        findings.append(finding)
        score += 25

    # Check 8: Suspicious subdomains
    for finding in check_subdomains(hostname):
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
