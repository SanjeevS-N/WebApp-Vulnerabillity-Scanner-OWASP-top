import re


class ReconScanner:

    def __init__(self, engine):
        self.http = engine

    # --------------------------------
    # MAIN SCAN
    # --------------------------------
    def scan(self, target):

        findings = []

        response = self.http.send("GET", target)
        if not response:
            return findings

        findings += self._analyze_headers(response)
        findings += self._analyze_body(response)
        findings += self._detect_cms(response.text)

        return findings

    # --------------------------------
    # HEADER ANALYSIS
    # --------------------------------
    def _analyze_headers(self, response):

        findings = []
        headers = response.headers

        if "Server" in headers:
            findings.append({
                "name": "Web Server Identified",
                "owasp_category": "Passive Reconnaissance",
                "severity": "Info",
                "confidence": "High",
                "details": headers["Server"]
            })

        if "X-Powered-By" in headers:
            findings.append({
                "name": "Backend Technology Identified",
                "owasp_category": "Passive Reconnaissance",
                "severity": "Info",
                "confidence": "High",
                "details": headers["X-Powered-By"]
            })

        return findings

    # --------------------------------
    # BODY ANALYSIS
    # --------------------------------
    def _analyze_body(self, response):

        findings = []
        body = response.text.lower()

        tech_patterns = {
            "Laravel Framework Detected": "laravel",
            "Django Framework Detected": "csrfmiddlewaretoken",
            "ASP.NET Detected": "__viewstate",
            "Node.js Detected": "express",
            "React Detected": "react"
        }

        for name, pattern in tech_patterns.items():
            if pattern.lower() in body:
                findings.append({
                    "name": name,
                    "owasp_category": "Passive Reconnaissance",
                    "severity": "Info",
                    "confidence": "Medium"
                })

        return findings

    # --------------------------------
    # CMS DETECTION
    # --------------------------------
    def _detect_cms(self, body):

        findings = []
        lower_body = body.lower()

        cms_patterns = {
            "WordPress Detected": "wp-content",
            "Joomla Detected": "joomla",
            "Drupal Detected": "drupal"
        }

        for name, pattern in cms_patterns.items():
            if pattern in lower_body:
                findings.append({
                    "name": name,
                    "owasp_category": "Passive Reconnaissance",
                    "severity": "Info",
                    "confidence": "High"
                })

        return findings