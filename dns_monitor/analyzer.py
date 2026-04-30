import re
from urllib.parse import urlparse
from dns_monitor.paths import DATA_DIR

DEFAULT_BLACKLIST = ["malware", "phishing", "hack", "attack"]
DEFAULT_SUSPICIOUS_KEYWORDS = ["login", "verify", "secure", "update", "bank"]

DOH_PROVIDERS = [
    "dns.google",
    "cloudflare-dns.com",
    "dns.quad9.net"
]


def normalize_domain(value):
    value = value.strip().lower()
    if not value or value.startswith("#"):
        return ""

    markdown_match = re.search(r"\((https?://[^)]+)\)", value)
    if markdown_match:
        value = markdown_match.group(1)

    if "://" not in value and "/" not in value:
        domain = value
    else:
        parsed = urlparse(value if "://" in value else f"http://{value}")
        domain = parsed.netloc or parsed.path.split("/", 1)[0]

    domain = domain.split("@")[-1].split(":", 1)[0].strip(".")
    if domain.startswith("www."):
        domain = domain[4:]

    return domain


def load_list(*filenames, defaults=None, normalize=True):
    items = set(defaults or [])

    for filename in filenames:
        path = DATA_DIR / filename
        if not path.exists():
            continue

        with path.open("r", encoding="utf-8", errors="ignore") as file:
            for line in file:
                value = normalize_domain(line) if normalize else line.strip().lower()
                if value and not value.startswith("#"):
                    items.add(value)

    return items


MALICIOUS_DOMAINS = load_list(
    "malicious_domain.txt",
    "malicious_domains.txt",
    defaults=DEFAULT_BLACKLIST
)
SUSPICIOUS_KEYWORDS = load_list(
    "suspicious_keywords.txt",
    "suspicious_wordlist.txt",
    defaults=DEFAULT_SUSPICIOUS_KEYWORDS,
    normalize=False
)
WHITELIST = load_list("whitelist.txt", "whitelist.t")


def domain_matches(domain, entries):
    domain = normalize_domain(domain)
    return any(domain == entry or domain.endswith(f".{entry}") for entry in entries)


def detect_doh(domain):
    return domain_matches(domain, DOH_PROVIDERS)


def check_domain(domain):
    domain = normalize_domain(domain)

    if domain_matches(domain, WHITELIST):
        return "Normal"

    if domain_matches(domain, MALICIOUS_DOMAINS):
        return "ALERT"

    for word in SUSPICIOUS_KEYWORDS:
        if word and word in domain:
            return "ALERT"

    return "Normal"


def analyze_domain(domain):
    domain = normalize_domain(domain)
    first_label = domain.split(".", 1)[0]

    if not domain:
        return "Normal"

    # Whitelist wins first to reduce false alerts for known safe domains.
    if domain_matches(domain, WHITELIST):
        return "Normal"

    if detect_doh(domain):
        return "DoH Traffic"

    if check_domain(domain) == "ALERT":
        return "ALERT"

    # Very long domains can be DNS tunneling or generated tracking names.
    if len(domain) > 50:
        return "ALERT"

    # Random-looking first label, such as a generated malware hostname.
    if (
        len(first_label) >= 16
        and re.match(r"^[a-z0-9]+$", first_label)
        and re.search(r"[a-z]", first_label)
        and re.search(r"\d", first_label)
    ):
        return "ALERT"

    return "Normal"
