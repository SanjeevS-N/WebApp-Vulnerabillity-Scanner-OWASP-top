

from core.http_engine import HTTPEngine
from core.crawler import Crawler
from modules.auth import AuthManager
from core.plugin_loader import PluginLoader
from core.scan_profile import ScanProfile
from core.session_manager import SessionManager
from reporting.reporter import ReportGenerator
from concurrent.futures import ThreadPoolExecutor, as_completed


import sys
import os

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

def main():

    # --------------------------------
    # TARGET INPUT
    # --------------------------------
    target = input("Enter Target URL: ").strip()

    if not target.startswith("http"):
        target = "http://" + target

    # --------------------------------
    # PROFILE SELECTION
    # --------------------------------
    print("\nSelect Scan Profile:")
    print("1. Fast")
    print("2. Balanced (Recommended)")
    print("3. Aggressive")
    print("4. Stealth")

    profile_choice = input("Choose profile (1-4): ").strip()

    profile_map = {
        "1": "fast",
        "2": "balanced",
        "3": "aggressive",
        "4": "stealth"
    }

    profile_name = profile_map.get(profile_choice, "balanced")
    profile = ScanProfile.get_profile(profile_name)

    print(f"\nUsing profile: {profile_name.upper()}\n")

    # --------------------------------
    # SESSION MANAGEMENT
    # --------------------------------
    resume_option = input("Resume previous session? (y/n): ").strip().lower()

    if resume_option == "y":
        session_file = input("Enter session file name: ").strip()
        previous_session = SessionManager.resume(session_file)

        if previous_session:
            print("Session loaded successfully.")
        else:
            print("Session not found. Starting new session.")

    session = SessionManager(target)

    # --------------------------------
    # INITIALIZE ENGINE
    # --------------------------------
    engine = HTTPEngine(profile)
    auth = AuthManager(engine)

    # --------------------------------
    # OPTIONAL AUTHENTICATION
    # --------------------------------
    use_auth = input("Login required? (y/n): ").strip().lower()

    if use_auth == "y":
        login_url = input("Login URL: ").strip()
        username = input("Username: ").strip()
        password = input("Password: ").strip()
        username_field = input(
            "Username field name (default: username): "
        ).strip() or "username"

        password_field = input(
            "Password field name (default: password): "
        ).strip() or "password"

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

    crawler = Crawler(engine, target)
    attack_surface = crawler.crawl()

    print(f"Discovered {len(attack_surface)} attack points.\n")

    # --------------------------------
    # LOAD PLUGINS
    # --------------------------------
    loader = PluginLoader(engine)
    plugins = loader.load_plugins()

    print(f"Loaded {len(plugins)} scanner modules.\n")
    print("Starting vulnerability scan...\n")

    findings = []

    # --------------------------------
    # MULTI-THREADED SCANNING
    # --------------------------------
    with ThreadPoolExecutor(max_workers=profile["threads"]) as executor:

        futures = []

        for plugin in plugins:

            plugin_name = plugin.__class__.__name__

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
                    session.add_findings(results)
            except Exception as e:
                print(f"[Scanner Error] {e}")

    # --------------------------------
    # REPORTING
    # --------------------------------
    report = ReportGenerator(target, findings)
    report.generate_console_report()

    # --------------------------------
    # COMPLETE SESSION
    # --------------------------------
    session.complete()
    print("\nSession completed and saved.")


if __name__ == "__main__":
    main()
