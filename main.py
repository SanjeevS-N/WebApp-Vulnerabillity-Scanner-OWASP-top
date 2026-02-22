from urllib.parse import urlparse
from core.http_engine import HTTPEngine
from core.crawler import Crawler
from modules.injection.sqli import SQLInjectionScanner
from modules.injection.xss import XSSScanner


def normalize_url(url):
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "http://" + url
    return url


def validate_url(url):
    parsed = urlparse(url)
    return bool(parsed.netloc)


def main():
    print("=== OWASP Top 10 Scanner (Core Engine Test) ===")
    print("Scan only authorized systems.\n")

    target = input("Enter Target URL: ").strip()
    target = normalize_url(target)

    if not validate_url(target):
        print("Invalid URL format.")
        return

    engine = HTTPEngine()
    crawler = Crawler(target, engine, max_depth=2)

    print("\nCrawling target...")
    crawler.crawl()

    attack_surface = crawler.get_attack_surface()

    print("\n=== Attack Surface ===")
    for item in attack_surface:
        print(item)
	
    sqli = SQLInjectionScanner()
    sqli_results = sqli.scan(attack_surface)

    print("\n=== SQL Injection Results ===")
    for finding in sqli_results:
        print(finding)


    xss = XSSScanner()
    xss_results = xss.scan(attack_surface)

    print("\n=== XSS Results ===")
    for finding in xss_results:
      print(finding)



if __name__ == "__main__":
    main()