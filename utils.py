import re
import ipaddress
from urllib.parse import urlparse

def extract_features(url):
    url = str(url).strip()

    try:
        parsed = urlparse(url if "://" in url else "//" + url)
        hostname = parsed.hostname or ""
        path = parsed.path or ""
        scheme = parsed.scheme or ""
        query = parsed.query or ""
    except ValueError:
        # Fallback values if the URL has malformed IPv6 brackets
        hostname = ""
        path = ""
        scheme = ""
        query = ""

    try:
        ipaddress.ip_address(hostname)
        has_ip = 1
    except ValueError:
        has_ip = 0

    suspicious_words = [
        "login", "verify", "account",
        "secure", "update", "password",
        "bank", "confirm", "signin",
        "download"
    ]

    features = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_digits": sum(c.isdigit() for c in url),
        "num_special_chars": len(re.findall(r"[^a-zA-Z0-9]", url)),
        "num_subdomains": max(len(hostname.split(".")) - 2, 0),
        "has_https": int(scheme.lower() == "https"),
        "has_ip": has_ip,
        "num_suspicious_words": sum(
            word in url.lower() for word in suspicious_words
        ),
        "has_at_symbol": int("@" in url),
        "has_double_slash": int(
            "//" in url[7:] if url.startswith("http") else "//" in url
        ),
        "query_length": len(query)
    }
    return features
