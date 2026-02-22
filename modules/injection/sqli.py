# modules/injection/sqli.py

import re
from core.http_engine import HTTPEngine
from core.analyzer import ResponseAnalyzer, ResponseData


class SQLInjectionScanner:

    def __init__(self):
        self.http = HTTPEngine()
        self.analyzer = ResponseAnalyzer()

        # Basic payload sets
        self.error_payloads = ["'", "\"", "' OR '1'='1"]
        self.boolean_payloads = [
            ("' OR 1=1--", "' OR 1=2--")
        ]
        self.time_payloads = ["' OR SLEEP(5)--"]

        self.sql_error_patterns = [
            r"SQL syntax",
            r"mysql_fetch",
            r"ORA-",
            r"SQLite error",
            r"PostgreSQL",
            r"ODBC",
            r"SQLSTATE"
        ]

    def scan(self, attack_surface):
        findings = []

        for endpoint in attack_surface:
            url = endpoint["url"]
            method = endpoint["method"]
            parameters = endpoint["parameters"]

            if not parameters:
                continue

            print(f"[SQLi] Testing {url}")

            # Create baseline request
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

    def _test_parameter(self, url, method, param, baseline_data):
        results = []

        # 1️⃣ Error-Based Testing
        for payload in self.error_payloads:
            injected = self._inject(url, method, param, payload)

            if not injected:
                continue

            test_response, test_time = injected
            test_data = ResponseData(test_response, test_time)

            # Check SQL error patterns
            if self._detect_sql_error(test_data.body):
                results.append(self._build_finding(
                    url, param, payload,
                    "Error-Based",
                    "High"
                ))
                continue

            analysis = self.analyzer.compare(baseline_data, test_data)

            if analysis["anomaly_score"] >= 70:
                results.append(self._build_finding(
                    url, param, payload,
                    "Error-Based (Behavioral)",
                    "Medium"
                ))

        # 2️⃣ Boolean-Based Testing
        for true_payload, false_payload in self.boolean_payloads:
            true_test = self._inject(url, method, param, true_payload)
            false_test = self._inject(url, method, param, false_payload)

            if not true_test or not false_test:
                continue

            true_data = ResponseData(true_test[0], true_test[1])
            false_data = ResponseData(false_test[0], false_test[1])

            analysis = self.analyzer.compare(true_data, false_data)

            if analysis["anomaly_score"] >= 60:
                results.append(self._build_finding(
                    url, param, true_payload,
                    "Boolean-Based",
                    "High"
                ))

        # 3️⃣ Time-Based Testing
        for payload in self.time_payloads:
            injected = self._inject(url, method, param, payload)

            if not injected:
                continue

            test_response, test_time = injected

            if test_time > 4:
                results.append(self._build_finding(
                    url, param, payload,
                    "Time-Based",
                    "High"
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

    def _detect_sql_error(self, content):
        for pattern in self.sql_error_patterns:
            if re.search(pattern, content, re.IGNORECASE):
                return True
        return False

    def _build_finding(self, url, param, payload, technique, confidence):
        return {
            "name": "SQL Injection",
            "owasp_category": "A03 – Injection",
            "severity": "High",
            "confidence": confidence,
            "technique": technique,
            "url": url,
            "parameter": param,
            "payload": payload
        }