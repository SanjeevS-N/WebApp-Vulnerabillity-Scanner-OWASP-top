import time
from core.payload_engine import PayloadEngine
from core.analyzer import ResponseAnalyzer, ResponseData
from core.validator import ValidationEngine
from core.waf_detector import WAFDetector

class SQLInjectionScanner:

    def __init__(self, engine):
        self.http = engine
        self.analyzer = ResponseAnalyzer()
        self.payload_engine = PayloadEngine()
        self.validator = ValidationEngine(engine)
        self.waf_detector = WAFDetector()


    # --------------------------------
    # MAIN SCAN
    # --------------------------------
    def scan(self, attack_surface):

        findings = []
        payloads = self.payload_engine.generate("sqli")

        for endpoint in attack_surface:

            url = endpoint["url"]
            method = endpoint["method"].upper()
            parameters = endpoint["parameters"]

            if not parameters:
                continue

            for param in parameters:

                baseline_response = self._inject(url, method, param, "1")
                if not baseline_response:
                    continue

                baseline_data = ResponseData(
                    baseline_response,
                    baseline_response.elapsed
                )

                baseline_time = baseline_response.elapsed.total_seconds()

                for payload in payloads:

                    test_response = self._inject(url, method, param, payload)
                    if not test_response:
                        continue

                    test_time = test_response.elapsed.total_seconds()

                    # -------------------------
                    # Time-Based Validation
                    # -------------------------
                    if test_time - baseline_time > 4:

                        is_valid = self.validator.validate_time_delay(
                            self._inject,
                            url, method, param, payload
                        )

                        if is_valid:
                            findings.append({
                                "name": "Blind SQL Injection (Time-Based)",
                                "owasp_category": "A03 – Injection",
                                "severity": "High",
                                "confidence": "High",
                                "technique": "Time Delay",
                                "url": url,
                                "parameter": param,
                                "payload": payload,
                                "response_delay":
                                    round(test_time - baseline_time, 2)
                            })

                    # -------------------------
                    # Content-Based Validation
                    # -------------------------
                    test_data = ResponseData(
                        test_response,
                        test_response.elapsed
                    )

                    is_valid = self.validator.validate_content_difference(
                        baseline_data,
                        test_data,
                        self.analyzer
                    )

                    if is_valid:
                        findings.append({
                            "name": "SQL Injection",
                            "owasp_category": "A03 – Injection",
                            "severity": "High",
                            "confidence": "Medium",
                            "url": url,
                            "parameter": param,
                            "payload": payload
                        })

        return findings

    # --------------------------------
    # INJECTION
    # --------------------------------
        def _inject(self, url, method, param, payload):

        response = None

        if method == "GET":
            response = self.http.send("GET", url, params={param: payload})
        elif method == "POST":
            response = self.http.send("POST", url, data={param: payload})

        # Detect WAF
        is_waf, waf_name = self.waf_detector.detect(response)

        if is_waf:
            # Try mutated payloads
            mutated_payloads = self.payload_engine.mutate_for_waf(payload)

            for mutated in mutated_payloads:
                if method == "GET":
                    response = self.http.send(
                        "GET", url, params={param: mutated}
                    )
                elif method == "POST":
                    response = self.http.send(
                        "POST", url, data={param: mutated}
                    )

                is_waf_again, _ = self.waf_detector.detect(response)

                if not is_waf_again:
                    return response

        return response