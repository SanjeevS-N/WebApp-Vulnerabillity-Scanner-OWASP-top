# modules/injection/xss.py

import random
import string
from core.http_engine import HTTPEngine
from core.analyzer import ResponseAnalyzer, ResponseData


class XSSScanner:

    def __init__(self):
        self.http = HTTPEngine()
        self.analyzer = ResponseAnalyzer()

    def scan(self, attack_surface):
        findings = []

        for endpoint in attack_surface:
            url = endpoint["url"]
            method = endpoint["method"]
            parameters = endpoint["parameters"]

            if not parameters:
                continue

            print(f"[XSS] Testing {url}")

            baseline_response, baseline_time = self.http.send_request(
                url,
                method=method,
                params={p: "test" for p in parameters} if method == "GET" else None,
                data={p: "test" for p in parameters} if method == "POST" else None
            )

            if not baseline_response:
                continue

            baseline_data = ResponseData(baseline_response, baseline_time)

            for param in parameters:
                findings += self._test_parameter(
                    url,
                    method,
                    param,
                    baseline_data
                )

        return findings

    def _generate_payload(self):
        token = ''.join(random.choices(string.ascii_letters, k=6))
        return f"<script>alert('{token}')</script>", token

    def _test_parameter(self, url, method, param, baseline_data):
        results = []

        payload, token = self._generate_payload()

        injected = self._inject(url, method, param, payload)

        if not injected:
            return results

        test_response, test_time = injected
        test_data = ResponseData(test_response, test_time)

        # 1️⃣ Direct Reflection Check
        if payload in test_data.body:
            results.append(self._build_finding(
                url, param, payload,
                "Reflected",
                "High"
            ))
            return results

        # 2️⃣ Token Reflection (less strict)
        if token in test_data.body:
            results.append(self._build_finding(
                url, param, payload,
                "Reflected (Partial)",
                "Medium"
            ))
            return results

        # 3️⃣ Behavioral Difference Check
        analysis = self.analyzer.compare(baseline_data, test_data)

        if analysis["anomaly_score"] >= 70:
            results.append(self._build_finding(
                url, param, payload,
                "Behavioral Suspicion",
                "Low"
            ))

        return results

    def _inject(self, url, method, param, payload):
        if method == "GET":
            params = {param: payload}
            return self.http.send_request(url, method="GET", params=params)

        elif method == "POST":
            data = {param: payload}
            return self.http.send_request(url, method="POST", data=data)

        return None

    def _build_finding(self, url, param, payload, technique, confidence):
        return {
            "name": "Cross-Site Scripting (XSS)",
            "owasp_category": "A03 – Injection",
            "severity": "High",
            "confidence": confidence,
            "technique": technique,
            "url": url,
            "parameter": param,
            "payload": payload
        }