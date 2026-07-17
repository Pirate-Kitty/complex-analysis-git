"""IOC (indicator of compromise) type inference and value normalization."""

import re

_IPV4_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
_MD5_RE = re.compile(r"^[a-f0-9]{32}$", re.IGNORECASE)
_SHA1_RE = re.compile(r"^[a-f0-9]{40}$", re.IGNORECASE)
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$", re.IGNORECASE)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_URL_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$", re.IGNORECASE
)


def _is_valid_ipv4(value: str) -> bool:
    if not _IPV4_RE.match(value):
        return False
    return all(0 <= int(octet) <= 255 for octet in value.split("."))


def infer_ioc_type(value: str) -> str:
    """Infer the IOC type of a raw indicator value. Returns 'other' if no pattern matches."""
    candidate = value.strip()

    if _is_valid_ipv4(candidate):
        return "ip"
    if _URL_RE.match(candidate):
        return "url"
    if _EMAIL_RE.match(candidate):
        return "email"
    if _SHA256_RE.match(candidate):
        return "hash_sha256"
    if _SHA1_RE.match(candidate):
        return "hash_sha1"
    if _MD5_RE.match(candidate):
        return "hash_md5"
    if _DOMAIN_RE.match(candidate):
        return "domain"
    return "other"


def normalize_value(value: str) -> str:
    """Canonicalize a raw indicator value for equality-based matching/dedup."""
    return value.strip().lower()
