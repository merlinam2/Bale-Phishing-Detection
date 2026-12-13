
import re
import ipaddress
from urllib.parse import urlsplit


FEATURE_NAMES = [
    "URLLength",
    "DomainLength",
    "IsDomainIP",
    "TLDLength",
    "NoOfSubDomain",
    "HasObfuscation",
    "NoOfObfuscatedChar",
    "ObfuscationRatio",
    "NoOfLettersInURL",
    "LetterRatioInURL",
    "NoOfDegitsInURL",
    "DegitRatioInURL",
    "NoOfEqualsInURL",
    "NoOfQMarkInURL",
    "NoOfAmpersandInURL",
    "NoOfOtherSpecialCharsInURL",
    "SpacialCharRatioInURL",
    "IsHTTPS"
]


def extract_url_features(url):

    raw_url = url.strip()

    if not raw_url:
        raise ValueError("URL cannot be empty")

    # Parse URL without changing the original string
    if re.match(r"^https?://", raw_url, re.IGNORECASE):
        parsed = urlsplit(raw_url)
    else:
        parsed = urlsplit("//" + raw_url)

    hostname = (parsed.hostname or "").lower()

    # IP address detection
    try:
        ipaddress.ip_address(hostname)
        is_ip = 1
    except ValueError:
        is_ip = 0

    # Domain information
    parts = hostname.split(".") if hostname else []

    if is_ip or len(parts) < 2:
        tld_length = 0
        subdomain_count = 0
    else:
        tld_length = len(parts[-1])
        subdomain_count = max(0, len(parts) - 2)

    # URL statistics based on the original URL
    url_length = len(raw_url)

    letters = sum(c.isalpha() for c in raw_url)
    digits = sum(c.isdigit() for c in raw_url)

    encoded = re.findall(
        r"%[0-9a-fA-F]{2}",
        raw_url
    )

    obfuscated_count = len(encoded) + raw_url.count("@")

    special_count = sum(
        not c.isalnum()
        for c in raw_url
    )

    other_special_count = sum(
        not c.isalnum() and c not in "=?&"
        for c in raw_url
    )

    features = {
        "URLLength": url_length,
        "DomainLength": len(hostname),
        "IsDomainIP": is_ip,
        "TLDLength": tld_length,
        "NoOfSubDomain": subdomain_count,

        "HasObfuscation": int(obfuscated_count > 0),
        "NoOfObfuscatedChar": obfuscated_count,
        "ObfuscationRatio": obfuscated_count / max(url_length, 1),

        "NoOfLettersInURL": letters,
        "LetterRatioInURL": letters / max(url_length, 1),

        "NoOfDegitsInURL": digits,
        "DegitRatioInURL": digits / max(url_length, 1),

        "NoOfEqualsInURL": raw_url.count("="),
        "NoOfQMarkInURL": raw_url.count("?"),
        "NoOfAmpersandInURL": raw_url.count("&"),

        "NoOfOtherSpecialCharsInURL": other_special_count,
        "SpacialCharRatioInURL": special_count / max(url_length, 1),

        "IsHTTPS": int(parsed.scheme.lower() == "https")
    }

    return features
