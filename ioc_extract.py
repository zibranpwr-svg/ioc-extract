#!/usr/bin/env python3
"""ioc-extract: extract and defang IOCs (IPv4, domains, URLs, emails, hashes) from text."""
import argparse
import ipaddress
import json
import re
import sys

__version__ = "0.1.0"

FILE_EXT_BLOCKLIST = {
    "exe", "dll", "txt", "log", "py", "js", "json", "png", "jpg", "jpeg", "gif",
    "pdf", "doc", "docx", "xls", "xlsx", "zip", "html", "htm", "css", "md", "csv",
    "sh", "bat", "ps1", "eml", "msg", "tmp", "bin", "sys",
}

URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'\)\]]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
DOMAIN_RE = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")


def refang(text: str) -> str:
    """Convert common defanged notations back to normal form."""
    text = re.sub(r"\bhxxp(s?)://", r"http\1://", text, flags=re.IGNORECASE)
    text = re.sub(r"\bfxp://", "ftp://", text, flags=re.IGNORECASE)
    text = re.sub(r"\[\s*:\s*\]|\(\s*:\s*\)", ":", text)
    text = re.sub(r"\[\s*@\s*\]|\(\s*at\s*\)|\[\s*at\s*\]", "@", text, flags=re.IGNORECASE)
    text = re.sub(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[\s*dot\s*\]|\(\s*dot\s*\)",
                  ".", text, flags=re.IGNORECASE)
    return text


def defang(value: str) -> str:
    """Defang an indicator so it is safe to paste into tickets or chat."""
    value = re.sub(r"^http", "hxxp", value, flags=re.IGNORECASE)
    value = re.sub(r"^ftp://", "fxp://", value, flags=re.IGNORECASE)
    value = value.replace("@", "[@]")
    return value.replace(".", "[.]")


def _valid_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def extract(text: str) -> dict:
    """Return a dict of sorted, deduplicated indicators (refanged form)."""
    text = refang(text)
    found = {k: set() for k in ("urls", "emails", "ipv4", "domains", "sha256", "sha1", "md5")}

    for m in URL_RE.findall(text):
        found["urls"].add(m.rstrip(".,;:"))
    for m in EMAIL_RE.findall(text):
        found["emails"].add(m.lower())

    remainder = EMAIL_RE.sub(" ", URL_RE.sub(" ", text))
    url_hosts = set()
    for url in found["urls"]:
        host = re.sub(r"^[a-z]+://", "", url, flags=re.IGNORECASE).split("/")[0].split(":")[0]
        host = host.split("@")[-1]
        if _valid_ipv4(host):
            found["ipv4"].add(host)
        else:
            url_hosts.add(host.lower())

    for m in SHA256_RE.findall(remainder):
        found["sha256"].add(m.lower())
    remainder = SHA256_RE.sub(" ", remainder)
    for m in SHA1_RE.findall(remainder):
        found["sha1"].add(m.lower())
    remainder = SHA1_RE.sub(" ", remainder)
    for m in MD5_RE.findall(remainder):
        found["md5"].add(m.lower())
    remainder = MD5_RE.sub(" ", remainder)

    for m in IPV4_RE.findall(remainder):
        if _valid_ipv4(m):
            found["ipv4"].add(m)
    remainder = IPV4_RE.sub(" ", remainder)

    domains = set(url_hosts)
    for email in found["emails"]:
        domains.add(email.split("@")[1])
    for m in DOMAIN_RE.findall(remainder):
        domains.add(m.lower())
    found["domains"] = {d for d in domains
                        if d.rsplit(".", 1)[-1] not in FILE_EXT_BLOCKLIST and not _valid_ipv4(d)}

    return {k: sorted(v) for k, v in found.items()}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Extract and defang IOCs from text.")
    parser.add_argument("file", nargs="?", help="input file (default: stdin)")
    parser.add_argument("--json", action="store_true", help="output as JSON")
    parser.add_argument("--no-defang", action="store_true", help="print indicators as-is")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)

    if args.file:
        with open(args.file, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    else:
        text = sys.stdin.read()

    result = extract(text)
    if not args.no_defang:
        result = {k: [defang(v) if k in ("urls", "emails", "ipv4", "domains") else v
                      for v in vals] for k, vals in result.items()}

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for kind, vals in result.items():
            if vals:
                print(f"# {kind}")
                print("\n".join(vals))
                print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
