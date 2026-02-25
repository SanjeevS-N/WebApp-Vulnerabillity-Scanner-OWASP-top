class OpenRedirectScanner:

    def __init__(self, engine):
        self.http = engine
        self.payload = "https://evil.com"

    # --------------------------------
    # MAIN SCAN
    # --------------------------------
    def scan(self, attack_surface):

        findings = []

        for endpoint in attack_surface:

            url = endpoint["url"]
            method = endpoint["method"].upper()
            parameters = endpoint["parameters"]

            for param in parameters:
                if self._is_redirect_param(param):
                    result = self._test_redirect(url, method, param)
                    if result:
                        findings.append(result)

        return findings

    # --------------------------------
    # PARAMETER FILTER
    # --------------------------------
    def _is_redirect_param(self, param):

        redirect_keywords = [
            "redirect",
            "url",
            "next",
            "return",
            "continue",
            "dest",
            "callback"
        ]

        return any(keyword in param.lower() for keyword in redirect_keywords)

    # --------------------------------
    # TEST LOGIC
    # --------------------------------
    def _test_redirect(self, url, method, param):

        if method == "GET":
            response = self.http.send(
                "GET",
                url,
                params={param: self.payload}
            )
        elif method == "POST":
            response = self.http.send(
                "POST",
                url,
                data={param: self.payload}
            )
        else:
            return None

        if not response:
            return None

        # Check redirect via status code
        if response.status_code in [301, 302, 303, 307, 308]:
            location = response.headers.get("Location", "")
            if "evil.com" in location:
                return self._build_finding(url, param)

        # Check if automatic redirect followed
        if response.url.startswith(self.payload):
            return self._build_finding(url, param)

        return None

    # --------------------------------
    # BUILD FINDING
    # --------------------------------
    def _build_finding(self, url, param):

        return {
            "name": "Open Redirect Vulnerability",
            "owasp_category": "Unvalidated Redirects",
            "severity": "Medium",
            "confidence": "High",
            "url": url,
            "parameter": param,
            "payload": self.payload
        }