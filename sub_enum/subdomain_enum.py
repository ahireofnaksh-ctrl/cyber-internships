import argparse
import csv
import json
import re
import socket
import sys
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests


LEGACY_OUTPUT_FILE = "discovered_subdomains.txt"


def load_subdomains(filename, deduplicate=True):
    try:
        with open(filename, "r", encoding="utf-8") as f:
            items = []
            for line in f:
                cleaned = line.strip()
                if not cleaned:
                    continue
                if deduplicate:
                    if cleaned.startswith("#"):
                        continue
                    cleaned = cleaned.lower()
                items.append(cleaned)
            return sorted(set(items)) if deduplicate else items
    except FileNotFoundError:
        print(f"[!] Wordlist not found: {filename}")
        return []


def resolve_dns(hostname):
    try:
        infos = socket.getaddrinfo(hostname, None)
        return sorted({info[4][0] for info in infos if info and info[4]})
    except socket.gaierror:
        return []


def extract_title(html_text):
    match = re.search(r"<title>(.*?)</title>", html_text, re.IGNORECASE | re.DOTALL)
    if not match:
        return "No Title"
    cleaned = " ".join(match.group(1).split())
    return cleaned[:100]


def run_legacy_mode(wordlist="subdomains.txt", output_file=LEGACY_OUTPUT_FILE):
    domain = input("Enter the target domain (e.g., example.com): ").strip()
    if not domain:
        print("[!] Target domain cannot be empty.")
        return

    subdomains = load_subdomains(wordlist, deduplicate=False)
    if not subdomains:
        return

    lock = threading.Lock()
    discovered = []

    def check_legacy(sub):
        url = f"http://{sub}.{domain}"
        try:
            response = requests.get(url, timeout=3)
            if response.status_code < 400:
                line = f"[+] Found: {url}"
                with lock:
                    print(line)
                    discovered.append(url)
        except requests.RequestException:
            pass

    threads = [threading.Thread(target=check_legacy, args=(sub,)) for sub in subdomains]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    with open(output_file, "a", encoding="utf-8") as f:
        for url in discovered:
            f.write(url + "\n")

    print(f"Scan complete. Results saved to {output_file}")


def detect_wildcard(domain, timeout=3.0):
    probe_host = f"wildcard-check-{uuid.uuid4().hex[:10]}.{domain}"
    ips = resolve_dns(probe_host)
    if not ips:
        return None

    signatures = set()
    for scheme in ("https", "http"):
        try:
            resp = requests.get(
                f"{scheme}://{probe_host}",
                timeout=timeout,
                allow_redirects=True,
                headers={"User-Agent": "SubEnumPortfolio/1.0"},
            )
            signatures.add((resp.status_code, len(resp.content), extract_title(resp.text)))
        except requests.RequestException:
            continue

    return {"ips": ips, "signatures": signatures}


def probe_http(subdomain, domain, wildcard, timeout=3.0):
    host = f"{subdomain}.{domain}"
    ips = resolve_dns(host)
    if not ips:
        return None

    for scheme in ("https", "http"):
        url = f"{scheme}://{host}"
        try:
            resp = requests.get(
                url,
                timeout=timeout,
                allow_redirects=True,
                headers={"User-Agent": "SubEnumPortfolio/1.0"},
            )
            title = extract_title(resp.text)
            content_len = len(resp.content)
            is_wildcard = False

            if wildcard:
                same_ips = bool(set(ips) & set(wildcard["ips"]))
                same_sig = (resp.status_code, content_len, title) in wildcard["signatures"]
                is_wildcard = same_ips and same_sig

            return {
                "subdomain": host,
                "ips": ips,
                "url": url,
                "final_url": resp.url,
                "status": resp.status_code,
                "content_length": content_len,
                "title": title,
                "wildcard_suspect": is_wildcard,
            }
        except requests.RequestException:
            continue

    return {
        "subdomain": host,
        "ips": ips,
        "url": None,
        "final_url": None,
        "status": None,
        "content_length": 0,
        "title": "DNS Only",
        "wildcard_suspect": bool(wildcard and set(ips) & set(wildcard["ips"])),
    }


def save_outputs(results, base_output):
    txt_path = f"{base_output}.txt"
    json_path = f"{base_output}.json"
    csv_path = f"{base_output}.csv"

    with open(txt_path, "w", encoding="utf-8") as f:
        for r in results:
            tag = " [WILDCARD?]" if r["wildcard_suspect"] else ""
            status = r["status"] if r["status"] is not None else "DNS"
            target = r["final_url"] or r["subdomain"]
            f.write(
                f"{r['subdomain']} | IPs={','.join(r['ips'])} | {status} | "
                f"{target} | {r['title']}{tag}\n"
            )

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "subdomain",
                "ips",
                "url",
                "final_url",
                "status",
                "content_length",
                "title",
                "wildcard_suspect",
            ],
        )
        writer.writeheader()
        for r in results:
            row = dict(r)
            row["ips"] = ";".join(r["ips"])
            writer.writerow(row)

    return txt_path, json_path, csv_path


def run_cli_mode(args):
    subdomains = load_subdomains(args.wordlist, deduplicate=True)
    if not subdomains:
        return

    print(f"[*] Checking wildcard DNS on {args.domain}...")
    wildcard = detect_wildcard(args.domain, timeout=args.timeout)
    if wildcard:
        print(f"[!] Wildcard detected (IPs: {', '.join(wildcard['ips'])}). Flagging matching responses.")
    else:
        print("[+] No wildcard DNS detected.")

    print(f"[*] Enumerating {len(subdomains)} unique subdomains with {args.threads} threads...\n")
    results = []

    try:
        with ThreadPoolExecutor(max_workers=args.threads) as executor:
            futures = {
                executor.submit(probe_http, sub, args.domain, wildcard, args.timeout): sub
                for sub in subdomains
            }
            for future in as_completed(futures):
                res = future.result()
                if not res:
                    continue
                if args.hide_wildcards and res["wildcard_suspect"]:
                    continue
                results.append(res)
                flag = " [WILDCARD?]" if res["wildcard_suspect"] else ""
                status = res["status"] if res["status"] is not None else "DNS"
                print(f"[+] {res['subdomain']} ({','.join(res['ips'])}) -> {status} | {res['title']}{flag}")
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user. Saving partial results...")

    results.sort(key=lambda x: x["subdomain"])
    txt_path, json_path, csv_path = save_outputs(results, args.output)
    print(f"\n[*] Done. Saved {len(results)} records to {txt_path}, {json_path}, and {csv_path}.")


def main():
    parser = argparse.ArgumentParser(
        description="Subdomain Enumerator with legacy internship mode and upgraded CLI mode"
    )
    parser.add_argument("--legacy", action="store_true", help="Run original interactive prompt & append mode")
    parser.add_argument("--cli", action="store_true", help="Force upgraded CLI recon mode")
    parser.add_argument("-d", "--domain", help="Authorized target domain (enables CLI mode)")
    parser.add_argument("-w", "--wordlist", default="subdomains.txt", help="Path to subdomain wordlist")
    parser.add_argument(
        "-o",
        "--output",
        default="discovered_subdomains_report",
        help="Output base name for CLI mode (writes .txt, .json, .csv)",
    )
    parser.add_argument("-t", "--threads", type=int, default=20, help="Max worker threads in CLI mode")
    parser.add_argument("--timeout", type=float, default=3.0, help="Request timeout in seconds")
    parser.add_argument("--hide-wildcards", action="store_true", help="Filter out suspected wildcard responses")
    args = parser.parse_args()

    # Default to legacy mode when no args or --legacy is passed; switch to CLI mode if -d or --cli is set.
    use_cli = args.cli or bool(args.domain)
    if args.legacy or not use_cli:
        if len(sys.argv) > 1 and not args.legacy and args.output != "discovered_subdomains_report":
            run_legacy_mode(wordlist=args.wordlist, output_file=args.output)
        else:
            run_legacy_mode(wordlist=args.wordlist)
        return

    run_cli_mode(args)


if __name__ == "__main__":
    main()
