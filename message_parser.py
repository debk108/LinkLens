
import re
from analyzer import analyze_url


# 1. Extract URLs from a message
def extract_urls(message):
    pattern = r'https?://[^\s]+|www\.[^\s]+'
    urls = re.findall(pattern, message)

    cleaned_urls = []

    for url in urls:
        url = url.rstrip(".,!?;:)]}\"'")
        cleaned_urls.append(url)

    return cleaned_urls


# 2. Detect suspicious phrases and classify them
def check_suspicious_phrases(message):
    phrase_categories = {
        "urgency": [
            "urgent action required",
            "act immediately",
            "limited time",
            "within 24 hours",
            "immediate action"
        ],
        "threats": [
            "account will be blocked",
            "account has been suspended",
            "account will be suspended",
            "access will be restricted",
            "account deactivated"
        ],
        "verification": [
            "verify immediately",
            "verify your account",
            "confirm your identity",
            "update your details",
            "validate your account"
        ],
        "action_requests": [
            "click here",
            "login now",
            "sign in immediately",
            "open this link"
        ],
        "financial": [
            "claim your reward",
            "you have won",
            "prize waiting",
            "refund available"
        ]
    }

    found = {}

    message = message.lower()

    for category, phrases in phrase_categories.items():
        matches = []

        for phrase in phrases:
            if phrase in message:
                matches.append(phrase)

        if matches:
            found[category] = matches

    return found


# 3. Analyse all URLs found in a message
def analyze_message_urls(urls):
    results = []

    for url in urls:
        result = analyze_url(url)
        results.append(result)

    return results


# 4. Calculate overall message risk
def calculate_message_risk(url_results, phrases):
    score = 0

    # Use the highest valid URL score
    for result in url_results:
        if result["valid"]:
            score = max(score, result["score"])

    # Add points for suspicious phrase categories
    phrase_count = sum(len(items) for items in phrases.values())
    score += min(phrase_count * 10, 30)

    score = min(score, 100)

    if score >= 50:
        risk = "HIGH"
    elif score >= 20:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    return score, risk


# 5. Main message analysis function
def analyze_message(message):

    if not message or not message.strip():
        return {
            "valid": False,
            "message": "No message provided"
        }

    # Extract URLs
    urls = extract_urls(message)

    # Detect suspicious phrases
    phrases = check_suspicious_phrases(message)

    # Analyse extracted URLs
    url_results = analyze_message_urls(urls)

    # Calculate overall risk
    score, risk = calculate_message_risk(url_results, phrases)

    return {
        "valid": True,
        "message": message,
        "urls_found": urls,
        "suspicious_phrases": phrases,
        "url_analysis": url_results,
        "message_score": score,
        "message_risk": risk
    }
