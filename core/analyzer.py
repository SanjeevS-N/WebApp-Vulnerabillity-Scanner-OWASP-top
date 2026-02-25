import hashlib
import re
from difflib import SequenceMatcher


class ResponseData:

    def __init__(self, response, elapsed):

        self.status_code = response.status_code
        self.text = response.text
        self.length = len(response.text)
        self.elapsed = elapsed
        self.headers = response.headers

        self.hash = self._hash_content(response.text)

    # --------------------------------
    # CONTENT HASHING
    # --------------------------------
    def _hash_content(self, content):
        return hashlib.md5(content.encode(errors="ignore")).hexdigest()


class ResponseAnalyzer:

    ERROR_PATTERNS = [
        "sql syntax",
        "mysql_fetch",
        "warning:",
        "unclosed quotation mark",
        "pg_query",
        "fatal error",
        "odbc",
        "ORA-"
    ]

    # --------------------------------
    # MAIN COMPARISON
    # --------------------------------
    def compare(self, baseline: ResponseData,
                test: ResponseData):

        similarity = self._similarity_ratio(
            baseline.text,
            test.text
        )

        length_difference = abs(
            baseline.length - test.length
        )

        status_changed = baseline.status_code != test.status_code

        hash_changed = baseline.hash != test.hash

        error_detected = self._detect_errors(test.text)

        reflection_detected = False  # will be handled separately

        anomaly_score = self._calculate_anomaly(
            similarity,
            length_difference,
            status_changed,
            hash_changed,
            error_detected
        )

        return {
            "similarity": similarity,
            "length_difference": length_difference,
            "status_changed": status_changed,
            "hash_changed": hash_changed,
            "error_detected": error_detected,
            "reflection_detected": reflection_detected,
            "anomaly_score": anomaly_score
        }

    # --------------------------------
    # SIMILARITY
    # --------------------------------
    def _similarity_ratio(self, a, b):

        return int(
            SequenceMatcher(None, a, b).ratio() * 100
        )

    # --------------------------------
    # ERROR DETECTION
    # --------------------------------
    def _detect_errors(self, text):

        text_lower = text.lower()

        for pattern in self.ERROR_PATTERNS:
            if pattern.lower() in text_lower:
                return True

        return False

    # --------------------------------
    # ANOMALY SCORE
    # --------------------------------
    def _calculate_anomaly(self,
                           similarity,
                           length_difference,
                           status_changed,
                           hash_changed,
                           error_detected):

        score = 0

        if similarity < 70:
            score += 25

        if length_difference > 200:
            score += 25

        if status_changed:
            score += 20

        if hash_changed:
            score += 15

        if error_detected:
            score += 30

        return score

    # --------------------------------
    # REFLECTION CHECK
    # --------------------------------
    def detect_reflection(self, payload, response_text):

        if payload in response_text:
            return True

        # Encoded reflection check
        encoded = re.escape(payload)
        if re.search(encoded, response_text):
            return True

        return False
