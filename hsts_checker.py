cat hsts_bulk_checker.py 
import requests
import sys

def banner():
    print("Note: Program checks HSTS headers in bulk from a list of domains.")
    print("Reference and idea from https://github.com/SP1037/hsts-checker same tool but for bulk inputs")
    print("Make sure to use clean domain names (without https://).")
    print()


def check_HSTS(domain):
    try:
        response = requests.get("https://" + domain, timeout=10)
        hsts = response.headers.get("strict-transport-security")
        return {
            "domain": domain,
            "hsts": bool(hsts),
            "status_code": response.status_code
        }
    except requests.exceptions.SSLError:
        return {
            "domain": domain,
            "hsts": False,
            "status_code": "SSL_ERROR"
        }
    except requests.exceptions.RequestException:
        return {
            "domain": domain,
            "hsts": False,
            "status_code": "REQUEST_ERROR"
        }


def main():
    banner()
    
    try:
        with open("targets.txt", "r") as f:
            domains = [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print("[!] Error: targets.txt not found.")
        sys.exit(1)

    print("Scanning %d domains...\n" % len(domains))
    print("="*60)
    print(f"{'Domain':30} {'HSTS':10} {'Status Code'}")
    print("="*60)

    for domain in domains:
        result = check_HSTS(domain)
        hsts_status = "Yes" if result["hsts"] else "No"
        print(f"{result['domain']:30} {hsts_status:10} {result['status_code']}")

    print("="*60)
    print("Scan complete.")

if __name__ == "__main__":
    main()