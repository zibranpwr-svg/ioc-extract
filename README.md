# ioc-extract

A small, dependency-free CLI that pulls indicators of compromise (IOCs) out of
raw text such as logs, alerts and phishing emails, and outputs them
deduplicated and defanged, ready to paste into tickets or chat.

## Features
- Extracts IPv4 addresses, domains, URLs, emails, and MD5/SHA1/SHA256 hashes
- Handles already-defanged input (hxxp://, [.], (dot))
- Deduplicates and sorts output
- Output as plain text or JSON
- No external dependencies

## Usage
    python ioc_extract.py alert.txt
    cat email.eml | python ioc_extract.py --json

## Roadmap
- IPv6 support
- Allowlist for known-good domains
- Optional enrichment hooks

## Contributing
Issues and pull requests are welcome.

## License
MIT