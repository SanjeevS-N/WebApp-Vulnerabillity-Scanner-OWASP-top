from core.payload_engine import PayloadEngine
from core.analyzer import ResponseAnalyzer, ResponseData


class XSSScanner:

    def __init__(self, engine):
        self.http = engine
        self.analyzer = ResponseAnalyzer()
        self.payload_engine = PayloadEngine()

    # --------------------------------
    # MAIN SCAN
    # --------------------------------
    def scan(self, attack_surface):

        findings = []

        payloads = self.payload_engine.generate("xss")

        for endpoint in attack_surface:

            url = endpoint["url"]
            method = endpoint["method"].upper()
            parameters = endpoint["parameters"]

            if not parameters:
                continue

            for param in parameters:
                for payload in payloads:

                    response = self._inject(url, method, param, payload)
                    if not response:
                        continue

                    if self.analyzer.detect_reflection(payload, response.text):
                        findings.append({
                            "name": "Cross-Site Scripting (XSS)",
                            "owasp_category": "A03 – Injection",
                            "severity": "High",
                            "confidence": "High",
                            "technique": "Reflected",
                            "url": url,
                            "parameter": param,
                            "payload": payload
                        })

        return findings

    # --------------------------------
    # INJECTION LOGIC
    # --------------------------------
    def _inject(self, url, method, param, payload):

        if method == "GET":
            return self.http.send("GET", url, params={param: payload})

        if method == "POST":
            return self.http.send("POST", url, data={param: payload})


        return None
