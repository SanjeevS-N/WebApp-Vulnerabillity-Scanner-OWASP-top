from core.http_engine import HTTPEngine
from core.crawler import Crawler
from core.report import ReportGenerator
from core.auth import AuthManager
from core.plugin_loader import PluginLoader

from concurrent.futures import ThreadPoolExecutor, as_completed


def main():

    # --------------------------------
    # TARGET INPUT
    # --------------------------------
    target = input("Enter Target URL: ").strip()

    if not target.startswith("http"):
        target = "http://" + target

    # --------------------------------
    # INITIALIZE ENGINE
    # --------------------------------
    engine = HTTPEngine()
    auth = AuthManager(engine)

    # --------------------------------
    # OPTIONAL AUTHENTICATION
    # --------------------------------
    use_auth = input("Login required? (y/n): ").strip().lower()

    if use_auth == "y":
        login_url = input("Login URL: ").strip()
        username = input("Username: ").strip()
        password = input("Password: ").strip()
        username_field = input("Username field name (default: username): ").strip() or "username"
        password_field = input("Password field name (default: password): ").strip() or "password"

        auth.login(
            login_url,
            username,
            password,
            username_field=username_field,
            password_field=password_field
        )

    # --------------------------------
    # CRAWLING
    # --------------------------------
    print("\nCrawling target...\n")

    crawler = Crawler(target, engine)
    crawler.crawl()

    attack_surface = crawler.get_attack_surface()

    print(f"Discovered {len(attack_surface)} attack points.\n")

    # --------------------------------
    # LOAD PLUGINS
    # --------------------------------
    print("Loading scanner modules...\n")

    loader = PluginLoader(engine)
    plugins = loader.load_plugins()

    print(f"Loaded {len(plugins)} scanner modules.\n")
    print("Starting vulnerability scan...\n")

    findings = []

    # --------------------------------
    # MULTI-THREADED SCANNING
    # --------------------------------
    with ThreadPoolExecutor(max_workers=8) as executor:

        futures = []

        for plugin in plugins:

            plugin_name = plugin.__class__.__name__

            # Some modules scan the target directly
            if plugin_name in ["ReconScanner",
                               "SecurityMisconfigurationScanner"]:
                futures.append(executor.submit(plugin.scan, target))
            else:
                futures.append(executor.submit(plugin.scan, attack_surface))

        for future in as_completed(futures):
            try:
                results = future.result()
                if results:
                    findings.extend(results)
            except Exception as e:
                print(f"[Scanner Error] {e}")

    # --------------------------------
    # REPORTING
    # --------------------------------
    report = ReportGenerator(target, findings)
    report.generate_console_report()


if __name__ == "__main__":
    main()