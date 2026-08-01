import hashlib, os, re
from typing import Dict, List, Set

# Regular expressions to extract readable strings from binary files
ASCII_BYTE_PATTERN = re.compile(b"[\x20-\x7e]{4,}")
UNICODE_BYTE_PATTERN = re.compile(b"(?:[\x20-\x7e][\x00]){4,}")

# Suspicious string patterns commonly found in malware payloads
SUSPICIOUS_STRING_PATTERNS = [
    re.compile(r"http[s]?://[^\s]+", re.IGNORECASE),  # URLs / C2 callbacks
    re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),       # Raw IPv4 addresses
    re.compile(r"cmd\.exe", re.IGNORECASE),          # Command shell invocation
    re.compile(r"powershell\.exe", re.IGNORECASE),   # PowerShell execution
    re.compile(r"reg(edit)?\.exe", re.IGNORECASE),   # Registry modification
    re.compile(r"software\\microsoft\\windows\\currentversion\\run", re.IGNORECASE) # Persistence registry keys
]


def compute_hashes(filepath: str) -> Dict[str, str]:
    """
    Computes MD5, SHA-1, and SHA-256 hashes of a file using streaming 
    chunks to safely handle large binaries without high memory usage.
    """
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"File not found: {filepath}")

    md5_hash = hashlib.md5()
    sha1_hash = hashlib.sha1()
    sha256_hash = hashlib.sha256()

    # Read file in 64KB chunks
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            md5_hash.update(chunk)
            sha1_hash.update(chunk)
            sha256_hash.update(chunk)

    return {
        "md5": md5_hash.hexdigest(),
        "sha1": sha1_hash.hexdigest(),
        "sha256": sha256_hash.hexdigest()
    }


def extract_strings(filepath: str, min_length: int = 4) -> List[str]:
    """
    Extracts human-readable ASCII and UTF-16 Unicode strings from a binary file.
    Similar to the standard Linux/Sysinternals `strings` utility.
    """
    if not os.path.exists(filepath):
        return []

    strings: Set[str] = set()

    try:
        with open(filepath, "rb") as f:
            data = f.read()

        # Extract ASCII strings
        for match in ASCII_BYTE_PATTERN.finditer(data):
            string_val = match.group().decode("ascii", errors="ignore").strip()
            if len(string_val) >= min_length:
                strings.add(string_val)

        # Extract Unicode (UTF-16LE) strings
        for match in UNICODE_BYTE_PATTERN.finditer(data):
            try:
                string_val = match.group().decode("utf-16le", errors="ignore").strip()
                if len(string_val) >= min_length:
                    strings.add(string_val)
            except Exception:
                continue

    except Exception:
        pass

    return sorted(list(strings))


def analyze_suspicious_strings(extracted_strings: List[str]) -> Dict[str, List[str]]:
    """
    Scans a list of extracted binary strings against threat indicators 
    (URLs, hardcoded IPs, registry persistence paths, shell commands).
    """
    flagged: Dict[str, List[str]] = {
        "urls": [],
        "ip_addresses": [],
        "commands": [],
        "registry_keys": []
    }

    for string in extracted_strings:
        # Check URLs
        if SUSPICIOUS_STRING_PATTERNS[0].search(string):
            flagged["urls"].append(string)
        # Check IPs
        elif SUSPICIOUS_STRING_PATTERNS[1].search(string):
            flagged["ip_addresses"].append(string)
        # Check Shell commands
        elif SUSPICIOUS_STRING_PATTERNS[2].search(string) or SUSPICIOUS_STRING_PATTERNS[3].search(string):
            flagged["commands"].append(string)
        # Check Registry Persistence
        elif SUSPICIOUS_STRING_PATTERNS[5].search(string):
            flagged["registry_keys"].append(string)

    return flagged


def sanitize_filename(filename: str) -> str:
    """Removes path traversal attempts and invalid path characters."""
    clean_name = os.path.basename(filename)
    return re.sub(r"[^\w\.-]", "_", clean_name)


# Quick verification
if __name__ == "__main__":
    import sys
    import json

    if len(sys.argv) > 1:
        target = sys.argv[1]
        print(f"[*] Computing hashes for: {target}")
        hashes = compute_hashes(target)
        print(json.dumps(hashes, indent=2))

        print("\n[*] Extracting strings & scanning indicators...")
        extracted = extract_strings(target)
        indicators = analyze_suspicious_strings(extracted)
        print(f"Total Strings Extracted: {len(extracted)}")
        print("Flagged Suspicious Indicators:")
        print(json.dumps(indicators, indent=2))
    else:
        print("Usage: python src/utils.py <file_path>")