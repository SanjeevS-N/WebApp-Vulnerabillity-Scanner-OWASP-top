import re
from core.analyzer import ResponseAnalyzer, ResponseData


class IDORScanner:

    def __init__(self, engine):
        self.http = engine
        self.analyzer = ResponseAnalyzer()

    # --------------------------------
    # MAIN SCAN
    # --------------------------------
    def scan(self, attack_surface):

        findings = []

        for endpoint in attack_surface:

            url = endpoint["url"]
            method = endpoint["method"].upper()
            parameters = endpoint["parameters"]

            if not parameters:
                continue

            for param in parameters:
                findings += self._test_parameter(url, method, param)

        return findings

    # --------------------------------
    # PARAMETER TEST
    # --------------------------------
    def _test_parameter(self, url, method, param):

        results = []

        baseline_response = self._inject(url, method, param, "1")
        if not baseline_response:
            return results

        baseline_data = ResponseData(
            baseline_response,
            baseline_response.elapsed
        )

        numeric_candidates = self._generate_numeric_variants("1")

        for value in numeric_candidates:

            test_response = self._inject(url, method, param, value)
            if not test_response:
                continue

            test_data = ResponseData(
                test_response,
                test_response.elapsed
            )

            analysis = self.analyzer.compare(baseline_data, test_data)

            if self._is_significant_change(analysis):
                results.append(self._build_finding(
                    url,
                    param,
                    value,
                    analysis["anomaly_score"]
                ))

        return results

    # --------------------------------
    # VARIANTS
    # --------------------------------
    def _generate_numeric_variants(self, base):

        try:
            base_int = int(base)
        except:
            return []

        return [
            str(base_int + 1),
            str(base_int + 2),
            str(base_int + 10),
            str(base_int - 1)
        ]

    # --------------------------------
    # INJECTION
    # --------------------------------
    def _inject(self, url, method, param, value):

        if method == "GET":
            return self.http.send("GET", url, params={param: value})

        if method == "POST":
            return self.http.send("POST", url, data={param: value})

        return None

    # --------------------------------
    # SIGNIFICANCE CHECK
    # --------------------------------
    def _is_significant_change(self, analysis):

        if analysis["similarity"] < 60:
            return True

        if analysis["length_difference"] > 300:
            return True

        if analysis["anomaly_score"] > 70:
            return True

        return False

    # --------------------------------
    # BUILD FINDING
    # --------------------------------
    def _build_finding(self, url, param, value, score):

        confidence = "Medium"

        if score > 80:
            confidence = "High"

        return {
            "name": "Possible IDOR (Insecure Direct Object Reference)",
            "owasp_category": "A01 – Broken Access Control",
            "severity": "High",
            "confidence": confidence,
            "url": url,
            "parameter": param,
            "tampered_value": value
        }