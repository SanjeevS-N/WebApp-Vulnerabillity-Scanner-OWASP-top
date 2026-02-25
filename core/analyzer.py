import hashlib
from difflib import SequenceMatcher


class ResponseData:
    def __init__(self, response, response_time):
        self.status_code = response.status_code
        self.body = response.text
        self.headers = response.headers
        self.response_time = response_time
        self.length = len(response.text)
        self.hash = self._generate_hash()

    def _generate_hash(self):
        return hashlib.sha256(self.body.encode(errors="ignore")).hexdigest()


class ResponseAnalyzer:

    def compare(self, baseline: ResponseData, test: ResponseData):

        similarity = self._content_similarity(
            baseline.body,
            test.body
        )

        length_diff = abs(test.length - baseline.length)

        time_diff = abs(test.response_time - baseline.response_time)

        status_changed = baseline.status_code != test.status_code

        header_diff = self._header_difference(
            baseline.headers,
            test.headers
        )

        keyword_flag = self._keyword_anomaly(test.body)

        anomaly_score = self._calculate_score(
            similarity,
            length_diff,
            time_diff,
            status_changed,
            header_diff,
            keyword_flag
        )

        return {
            "similarity": similarity,
            "length_difference": length_diff,
            "time_difference": time_diff,
            "status_changed": status_changed,
            "header_changed": header_diff,
            "keyword_detected": keyword_flag,
            "anomaly_score": anomaly_score
        }

    # ----------------------------
    # Similarity
    # ----------------------------
    def _content_similarity(self, text1, text2):
        return SequenceMatcher(None, text1, text2).ratio() * 100

    # ----------------------------
    # Header comparison
    # ----------------------------
    def _header_difference(self, headers1, headers2):
        return headers1 != headers2

    # ----------------------------
    # Error keyword detection
    # ----------------------------
    def _keyword_anomaly(self, body):
        suspicious_keywords = [
            "error",
            "exception",
            "warning",
            "stack trace",
            "fatal",
            "syntax",
            "sql",
            "undefined"
        ]

        body_lower = body.lower()

        for keyword in suspicious_keywords:
            if keyword in body_lower:
                return True

        return False

    # ----------------------------
    # Weighted scoring system
    # ----------------------------
    def _calculate_score(
        self,
        similarity,
        length_diff,
        time_diff,
        status_changed,
        header_diff,
        keyword_flag
    ):

        score = 0

        # Major content change
        if similarity < 70:
            score += 40

        # Large response size difference
        if length_diff > 200:
            score += 15

        # Time anomaly
        if time_diff > 3:
            score += 25

        # HTTP status changed
        if status_changed:
            score += 10

        # Headers changed
        if header_diff:
            score += 5

        # Error keyword found
        if keyword_flag:
            score += 20

        return score