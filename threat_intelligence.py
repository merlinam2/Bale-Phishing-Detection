
from pathlib import Path
from urllib.parse import urlsplit


BASE_DIR = Path(__file__).resolve().parent

FEED_FILE = (
    BASE_DIR
    / "data"
    / "threat_intel"
    / "openphish_feed.txt"
)


def normalize_url(url):
    url = url.strip()

    if "://" not in url:
        url = "https://" + url

    return url.rstrip("/").lower()


def load_threat_feed():
    if not FEED_FILE.exists():
        return set()

    urls = set()

    with open(FEED_FILE, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()

            if line:
                urls.add(normalize_url(line))

    return urls


def check_threat(url):
    feed = load_threat_feed()

    normalized = normalize_url(url)

    if normalized in feed:
        return {
            "status": "malicious",
            "message": "URL found in OpenPhish threat feed"
        }

    return {
        "status": "not_found",
        "message": "URL not found in OpenPhish threat feed"
    }
