class WAFDetector:

    def __init__(self):
        self.waf_signatures = [
            "cloudflare",
            "sucuri",
            "akamai",
            "modsecurity",
            "incapsula",
            "f5 big-ip"
        ]

        self.block_patterns = [
            "access denied",
            "request blocked",
            "forbidden",
            "security policy violation"
        ]

    # --------------------------------
    # Detect WAF presence
    # --------------------------------
    def detect(self, response):

        if not response:
            return False, None

        # Header inspection
        for header, value in response.headers.items():
            for signature in self.waf_signatures:
                if signature in value.lower():
                    return True, signature

        # Body inspection
        body = response.text.lower()
        for pattern in self.block_patterns:
            if pattern in body:
                return True, "Generic WAF"

        # Status code inspection
        if response.status_code in [403, 406, 501]:
            return True, "Status-Code-Based WAF"

        return False, None