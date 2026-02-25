import re
import math


class CSRFScanner:

    def __init__(self, engine):
        self.http = engine

    # --------------------------------
    # MAIN SCAN
    # --------------------------------
    def scan(self, attack_surface):

        findings = []

        for endpoint in attack_surface:

            if endpoint["method"].upper() != "POST":
                continue

            findings += self._analyze_form(endpoint)

        return findings

    # --------------------------------
    # FORM ANALYSIS
    # --------------------------------
    def _analyze_form(self, endpoint):

        findings = []

        url = endpoint["url"]
        params = endpoint["parameters"]

        response = self.http.send("GET", url)
        if not response:
            return findings

        token_candidates = self._detect_token_fields(params)

        if not token_candidates:
            findings.append({
                "name": "Possible CSRF – No Anti-CSRF Token Detected",
                "owasp_category": "A08 – Software and Data Integrity Failures",
                "severity": "High",
                "confidence": "Medium",
                "url": url
            })
            return findings

        # Check token randomness
        for token in token_candidates:
            entropy_score = self._estimate_entropy(token)

            if entropy_score < 3.5:
                findings.append({
                    "name": "Weak CSRF Token Detected",
                    "owasp_category": "A08 – Software and Data Integrity Failures",
                    "severity": "Medium",
                    "confidence": "Medium",
                    "url": url,
                    "details": f"Token '{token}' appears predictable"
                })

        # Check SameSite cookie protection
        cookies = response.headers.get("Set-Cookie", "")
        if "SameSite" not in cookies:
            findings.append({
                "name": "Session Cookie Missing SameSite Attribute",
                "owasp_category": "A08 – Software and Data Integrity Failures",
                "severity": "Medium",
                "confidence": "Medium",
                "url": url
            })

        return findings

    # --------------------------------
    # TOKEN FIELD DETECTION
    # --------------------------------
    def _detect_token_fields(self, parameters):

        token_like = []

        patterns = [
            "csrf",
            "token",
            "authenticity",
            "_csrf",
            "__RequestVerificationToken"
        ]

        for param in parameters:
            for pattern in patterns:
                if pattern.lower() in param.lower():
                    token_like.append(param)

        return token_like

    # --------------------------------
    # ENTROPY ESTIMATION
    # --------------------------------
    def _estimate_entropy(self, token_name):

        # We estimate entropy based on token name length and randomness characteristics
        unique_chars = len(set(token_name))
        length = len(token_name)

        if length == 0:
            return 0

        entropy = (unique_chars / length) * math.log2(length)
        return entropy