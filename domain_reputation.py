
from urllib.parse import urlsplit


# Initial local list of well-known domains.
# This list is only a reference, not proof of safety.
TRUSTED_DOMAINS = {
    "google.com",
    "microsoft.com",
    "apple.com",
    "github.com",
    "wikipedia.org",
    "amazon.com",
    "youtube.com",
    "cloudflare.com",
    "mozilla.org",
    "python.org",
}


def check_domain(url):
    try:
        parsed = urlsplit(
            url if "://" in url else "https://" + url
        )

        hostname = (parsed.hostname or "").lower().strip(".")

        if not hostname:
            return {
                "domain": None,
                "status": "unknown",
                "message": "Invalid or missing domain"
            }

        # Exact domain or a genuine subdomain.
        for trusted in TRUSTED_DOMAINS:
            if hostname == trusted or hostname.endswith("." + trusted):
                return {
                    "domain": hostname,
                    "status": "known",
                    "message": "Domain is in the local trusted list"
                }

        return {
            "domain": hostname,
            "status": "unknown",
            "message": "Domain is not in the local trusted list"
        }

    except Exception:
        return {
            "domain": None,
            "status": "unknown",
            "message": "Could not analyze domain"
        }
