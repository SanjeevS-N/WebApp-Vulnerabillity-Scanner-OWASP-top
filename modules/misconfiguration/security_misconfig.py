import re


class SecurityMisconfigurationScanner:

    def __init__(self, engine):
        self.http = engine

    # -----------------------------------
    # MAIN SCAN
    # -----------------------------------
    def scan(self, target):

        findings = []

        response = self.http.send("GET", target)
        if not response:
            return findings

        findings += self._check_headers(response)
        findings += self._check_server_leakage(response)
        findings += self._check_http_methods(target)
        findings += self._check_sensitive_files(target)
        findings += self._check_directory_listing(target)
        findings += self._check_cookie_flags(response)

        return findings

    # -----------------------------------
    # SECURITY HEADERS
    # -----------------------------------
    def _check_headers(self, response):

        findings = []
        headers = response.headers

        required_headers = [
            "Content-Security-Policy",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Strict-Transport-Security"
        ]

        for header in required_headers:
            if header not in headers:
                findings.append({
                    "name": "Missing Security Header",
                    "owasp_category": "A05 – Security Misconfiguration",
                    "severity": "Medium",
                    "confidence": "High",
                    "details": f"{header} header is missing"
                })

        return findings

    # -----------------------------------
    # SERVER INFO LEAKAGE
    # -----------------------------------
    def _check_server_leakage(self, response):

        findings = []
        headers = response.headers

        if "Server" in headers:
            findings.append({
                "name": "Server Version Disclosure",
                "owasp_category": "A05 – Security Misconfiguration",
                "severity": "Low",
                "confidence": "High",
                "details": f"Server header exposed: {headers['Server']}"
            })

        if "X-Powered-By" in headers:
            findings.append({
                "name": "Technology Disclosure",
                "owasp_category": "A05 – Security Misconfiguration",
                "severity": "Low",
                "confidence": "High",
                "details": f"X-Powered-By exposed: {headers['X-Powered-By']}"
            })

        return findings

    # -----------------------------------
    # HTTP METHODS
    # -----------------------------------
    def _check_http_methods(self, target):

        findings = []

        response = self.http.send("OPTIONS", target)
        if not response:
            return findings

        allow = response.headers.get("Allow", "")

        dangerous_methods = ["PUT", "DELETE", "TRACE"]

        for method in dangerous_methods:
            if method in allow:
                findings.append({
                    "name": "Dangerous HTTP Method Enabled",
                    "owasp_category": "A05 – Security Misconfiguration",
                    "severity": "High",
                    "confidence": "Medium",
                    "details": f"{method} method is allowed"
                })

        return findings

    # -----------------------------------
    # SENSITIVE FILES
    # -----------------------------------
    def _check_sensitive_files(self, target):

        findings = []

        sensitive_paths = [
            "/.env",
            "/.git/config",
            "/config.php",
            "/backup.zip",
            "/phpinfo.php"
        ]

        for path in sensitive_paths:
            url = target.rstrip("/") + path
            response = self.http.send("GET", url)

            if response and response.status_code == 200:
                findings.append({
                    "name": "Sensitive File Exposed",
                    "owasp_category": "A05 – Security Misconfiguration",
                    "severity": "High",
                    "confidence": "High",
                    "url": url
                })

        return findings

    # -----------------------------------
    # DIRECTORY LISTING
    # -----------------------------------
    def _check_directory_listing(self, target):

        findings = []

        response = self.http.send("GET", target)
        if not response:
            return findings

        if "Index of /" in response.text:
            findings.append({
                "name": "Directory Listing Enabled",
                "owasp_category": "A05 – Security Misconfiguration",
                "severity": "Medium",
                "confidence": "High",
                "url": target
            })

        return findings

    # -----------------------------------
    # COOKIE FLAGS
    # -----------------------------------
    def _check_cookie_flags(self, response):

        findings = []

        cookies = response.headers.get("Set-Cookie", "")

        if cookies:
            if "Secure" not in cookies:
                findings.append({
                    "name": "Cookie Missing Secure Flag",
                    "owasp_category": "A05 – Security Misconfiguration",
                    "severity": "Medium",
                    "confidence": "Medium"
                })

            if "HttpOnly" not in cookies:
                findings.append({
                    "name": "Cookie Missing HttpOnly Flag",
                    "owasp_category": "A05 – Security Misconfiguration",
                    "severity": "Medium",
                    "confidence": "Medium"
                })

        return findings