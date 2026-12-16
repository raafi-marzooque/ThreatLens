import ipaddress
import re
from urllib.parse import urlparse

MAX_IOC_LENGTH = 2048

# Regex for valid domain labels: 1-63 chars, alphanumeric + hyphens, cannot start/end with hyphen
_DOMAIN_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
# Regex for valid hexadecimal strings
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
# Heuristic for strings that look like dotted IPv4 attempts (e.g., 999.1.1.1 or 192.168.1)
_IPV4_LIKE_RE = re.compile(r"^\d+(?:\.\d+){2,4}$")
# Control characters check (ASCII 0x00-0x1F and 0x7F)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

HASH_LENGTH_MAP = {
    32: "MD5",
    40: "SHA-1",
    64: "SHA-256",
}

ALLOWED_IOC_TYPES = {"auto", "ip", "domain", "url", "hash"}


def _build_result(
    valid,
    raw_input,
    ioc_category,
    detected_type,
    message,
    requested_type="auto",
    subtype=None,
):
    """Build a standardized validation response dictionary."""
    return {
        "valid": valid,
        "input": raw_input,
        "requested_type": requested_type,
        "ioc_category": ioc_category,
        "detected_type": detected_type,
        "subtype": subtype,
        "message": message,
    }


def validate_ipv4(value):
    """Validate whether the given string is a properly formatted IPv4 address."""
    if not value or any(ch.isspace() for ch in value):
        return _build_result(
            False, value, "ip", "IPv4 Address",
            "Invalid IPv4 address: value cannot be empty or contain whitespace."
        )

    # Reject CIDR notation or ports (e.g., 192.168.1.1/24 or 192.168.1.1:80)
    if "/" in value or ":" in value:
        return _build_result(
            False, value, "ip", "IPv4 Address",
            "Invalid IPv4 address: provide a plain IPv4 address without CIDR masks or ports."
        )

    octets = value.split(".")
    if len(octets) != 4:
        return _build_result(
            False, value, "ip", "IPv4 Address",
            "Invalid IPv4 address: expected four dot-separated octets (e.g., 8.8.8.8)."
        )

    # Reject leading zeros like 01.02.03.04 to prevent ambiguity
    for octet in octets:
        if not octet.isdigit():
            return _build_result(
                False, value, "ip", "IPv4 Address",
                "Invalid IPv4 address: each octet must contain digits only."
            )
        if len(octet) > 1 and octet.startswith("0"):
            return _build_result(
                False, value, "ip", "IPv4 Address",
                "Invalid IPv4 address: octets must not have leading zeros."
            )

    try:
        ip_obj = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        return _build_result(
            False, value, "ip", "IPv4 Address",
            "Invalid IPv4 address: each octet must be between 0 and 255."
        )

    notes = []
    if ip_obj.is_private:
        notes.append("private/internal network range")
    elif ip_obj.is_loopback:
        notes.append("loopback address")
    elif ip_obj.is_reserved or ip_obj.is_multicast:
        notes.append("reserved/special-purpose range")

    detail = f" ({', '.join(notes)})" if notes else ""
    return _build_result(
        True, str(ip_obj), "ip", "IPv4 Address",
        f"Valid IPv4 address{detail}. Passed format validation."
    )


def validate_domain(value):
    """Validate whether the given string is a well-formed domain name."""
    if not value or any(ch.isspace() for ch in value):
        return _build_result(
            False, value, "domain", "Domain",
            "Invalid domain: value cannot be empty or contain whitespace."
        )

    if "://" in value or "/" in value or "@" in value or ":" in value:
        return _build_result(
            False, value, "domain", "Domain",
            "Invalid domain: enter only the hostname without schemes (http://), paths, or ports."
        )

    # Strip a single trailing dot if FQDN notation is used, then verify non-empty
    normalized = value[:-1] if value.endswith(".") else value
    if not normalized or len(normalized) > 253:
        return _build_result(
            False, value, "domain", "Domain",
            "Invalid domain: domain length must be between 1 and 253 characters."
        )

    if ".." in normalized:
        return _build_result(
            False, value, "domain", "Domain",
            "Invalid domain: consecutive dots are not permitted."
        )

    # Do not accept IPv4 addresses as domain names
    if _IPV4_LIKE_RE.match(normalized):
        return _build_result(
            False, value, "domain", "Domain",
            "Invalid domain: numeric dotted values are not valid domain names."
        )

    labels = normalized.split(".")
    if len(labels) < 2:
        return _build_result(
            False, value, "domain", "Domain",
            "Invalid domain: must include at least a domain name and a top-level domain (e.g., example.com)."
        )

    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            return _build_result(
                False, value, "domain", "Domain",
                f"Invalid domain label '{label}': use letters, digits, and internal hyphens only."
            )

    tld = labels[-1]
    if len(tld) < 2 or tld.isdigit():
        return _build_result(
            False, value, "domain", "Domain",
            "Invalid domain: top-level domain (TLD) must be at least 2 characters and not all-numeric."
        )

    return _build_result(
        True, normalized.lower(), "domain", "Domain",
        "Valid domain name format. Passed format validation."
    )


def validate_url(value):
    """Validate whether the given string is a well-formed HTTP or HTTPS URL."""
    if not value or any(ch.isspace() for ch in value):
        return _build_result(
            False, value, "url", "URL",
            "Invalid URL: value cannot be empty or contain whitespace."
        )

    parsed = urlparse(value)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return _build_result(
            False, value, "url", "URL",
            "Invalid URL: URL must begin with 'http://' or 'https://'."
        )

    if not parsed.netloc:
        return _build_result(
            False, value, "url", "URL",
            "Invalid URL: missing host/domain after the scheme."
        )

    # Reject credentials embedded in URLs as suspicious/malformed unless strictly standard
    if parsed.username is not None or parsed.password is not None:
        return _build_result(
            False, value, "url", "URL",
            "Invalid URL: embedded userinfo credentials are not permitted."
        )

    try:
        port = parsed.port
    except ValueError:
        return _build_result(
            False, value, "url", "URL",
            "Invalid URL: port number must be an integer between 1 and 65535."
        )

    if port is not None and not (1 <= port <= 65535):
        return _build_result(
            False, value, "url", "URL",
            "Invalid URL: port number must be between 1 and 65535."
        )

    hostname = parsed.hostname
    if not hostname:
        return _build_result(
            False, value, "url", "URL",
            "Invalid URL: unable to extract a valid hostname."
        )

    # Hostname inside URL must be a valid IPv4 address or valid domain name
    is_valid_host = (
        validate_ipv4(hostname)["valid"] or validate_domain(hostname)["valid"]
    )
    if not is_valid_host:
        return _build_result(
            False, value, "url", "URL",
            f"Invalid URL: hostname '{hostname}' is not a valid domain or IPv4 address."
        )

    return _build_result(
        True, value, "url", "URL",
        f"Valid {scheme.upper()} URL targeting host '{hostname}'. Passed format validation."
    )


def validate_file_hash(value):
    """Validate and classify a file hash (MD5, SHA-1, or SHA-256) by length and hex format."""
    if not value or any(ch.isspace() for ch in value):
        return _build_result(
            False, value, "hash", "File Hash",
            "Invalid file hash: value cannot be empty or contain whitespace."
        )

    if not _HEX_RE.match(value):
        return _build_result(
            False, value, "hash", "File Hash",
            "Invalid file hash: hash must contain hexadecimal characters (0-9, a-f) only."
        )

    hash_type = HASH_LENGTH_MAP.get(len(value))
    if not hash_type:
        return _build_result(
            False, value, "hash", "File Hash",
            f"Invalid file hash length ({len(value)} characters). Expected MD5 (32), SHA-1 (40), or SHA-256 (64)."
        )

    return _build_result(
        True,
        value.lower(),
        "hash",
        f"File Hash ({hash_type})",
        f"Valid {hash_type} file hash ({len(value)} hex characters). Passed format validation.",
        subtype=hash_type,
    )


def detect_ioc_type(value):
    """Automatically infer the most likely IOC category for a trimmed input string."""
    lowered = value.lower()

    if "://" in value or lowered.startswith(("http:", "https:")):
        return "url"

    if _IPV4_LIKE_RE.match(value) or re.match(r"^\d+(?:\.\d+){3}[/:].*$", value):
        return "ip"

    # Check valid IPv4 directly before domain/hash
    if validate_ipv4(value)["valid"]:
        return "ip"

    # Pure hex string matching standard hash lengths or long hex digests (>= 16 chars)
    if _HEX_RE.match(value) and (len(value) in HASH_LENGTH_MAP or len(value) >= 16):
        return "hash"

    # If it contains dots and no schemes, treat as a domain candidate
    if "." in value:
        return "domain"

    return "unknown"


def validate_ioc(raw_value, expected_type="auto"):
    """
    Validate an IOC string, either using automatic detection or an explicit IOC type.

    Args:
        raw_value: The user-supplied indicator string.
        expected_type: One of 'auto', 'ip', 'domain', 'url', or 'hash'.

    Returns:
        A dictionary containing validation status, detected IOC type, and a user-facing message.
    """
    if not isinstance(raw_value, str):
        return _build_result(
            False, "", "unknown", "Unknown",
            "Invalid input: indicator value must be text.",
            requested_type=expected_type,
        )

    cleaned = raw_value.strip()
    requested = (expected_type or "auto").strip().lower()
    if requested not in ALLOWED_IOC_TYPES:
        requested = "auto"

    if not cleaned:
        return _build_result(
            False, "", requested if requested != "auto" else "unknown",
            "None",
            "Empty input: please enter an IPv4 address, domain, URL, or file hash.",
            requested_type=requested,
        )

    if len(cleaned) > MAX_IOC_LENGTH:
        return _build_result(
            False, cleaned[:80] + "...", "unknown", "Unknown",
            f"Input rejected: indicator exceeds the maximum allowed length of {MAX_IOC_LENGTH} characters.",
            requested_type=requested,
        )

    if _CONTROL_CHAR_RE.search(cleaned):
        return _build_result(
            False, "", "unknown", "Unknown",
            "Input rejected: control characters are not allowed in an IOC.",
            requested_type=requested,
        )

    validators = {
        "ip": validate_ipv4,
        "domain": validate_domain,
        "url": validate_url,
        "hash": validate_file_hash,
    }

    inferred = detect_ioc_type(cleaned)

    # Automatic detection mode
    if requested == "auto":
        if inferred == "unknown":
            return _build_result(
                False, cleaned, "unknown", "Unrecognized Format",
                "Could not recognize input as a valid IPv4 address, domain, URL, or MD5/SHA-1/SHA-256 hash.",
                requested_type="auto",
            )
        result = validators[inferred](cleaned)
        result["requested_type"] = "auto"
        return result

    # Explicit category selected by the user
    result = validators[requested](cleaned)
    result["requested_type"] = requested

    # If invalid for the requested type, check if it matches another IOC type to give helpful feedback
    if not result["valid"] and inferred != requested and inferred in validators:
        other_result = validators[inferred](cleaned)
        if other_result["valid"]:
            result["detected_type"] = f"{other_result['detected_type']} (Selected: {result['detected_type']})"
            result["message"] = (
                f"{result['message']} Note: this input matches a valid {other_result['detected_type']}."
            )

    return result
