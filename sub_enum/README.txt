# Dual-Mode Subdomain Enumerator (`subdomain_enum.py`)

A Python subdomain enumeration script built to satisfy a baseline internship requirement while providing a portfolio-ready CLI recon workflow in the same codebase.

## Modes

1. **Legacy Mode (Default / `--legacy`)**
   - Prompts interactively for an authorized target domain.
   - Checks `http://` responses with status codes `< 400`.
   - Appends discovered URLs to `discovered_subdomains.txt`.

2. **CLI Mode (`-d` / `--cli`)**
   - Uses `argparse` for scriptable flags and `--help`.
   - Deduplicates wordlists, strips whitespace, and ignores `#` comments.
   - Resolves DNS records (`socket.getaddrinfo`) and runs random-UUID wildcard DNS detection.
   - Probes `https://` before `http://`, captures redirects, status codes, content length, and HTML `<title>` tags.
   - Uses bounded concurrency via `ThreadPoolExecutor` and exports `.txt`, `.json`, and `.csv` reports.

## Folder Structure

```text
sub_enum/
├── subdomain_enum.py
├── subdomains.txt
├── README.md
├── requirements.txt
├── .gitignore
└── discovered_subdomains.txt              # Created in Legacy Mode
