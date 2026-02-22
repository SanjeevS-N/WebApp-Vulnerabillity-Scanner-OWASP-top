import time
import hashlib
from difflib import SequenceMatcher


class ResponseData:
    """
    Structured response container.
    Stores important fingerprinting data.
    """

    def __init__(self, response, elapsed_time):
        self.status_code = response.status_code
        self.headers = dict(response.headers)
        self.body = response.text
        self.length = len(response.text)
        self.hash = self._generate_hash(response.text)
        self.response_time = elapsed_time

    def _generate_hash(self, content):
        return hashlib.sha256(content.encode()).hexdigest()


class ResponseAnalyzer:
    """
    Compares baseline and test responses.
    Returns structured anomaly intelligence.
    """

    def compare(self, baseline: ResponseData, test: ResponseData):
        signals = {}

        # 1️⃣ Status code change
        signals["status_changed"] = baseline.status_code != test.status_code

        # 2️⃣ Content length difference
        signals["length_difference"] = abs(baseline.length - test.length)

        # 3️⃣ Similarity score (0–100)
        similarity = SequenceMatcher(None, baseline.body, test.body).ratio()
        signals["similarity_score"] = round(similarity * 100, 2)

        # 4️⃣ Response time difference
        signals["time_difference"] = round(test.response_time - baseline.response_time, 3)

        # 5️⃣ Header difference
        signals["header_changed"] = baseline.headers != test.headers

        # Calculate anomaly score
        anomaly_score = self._calculate_score(signals)

        return {
            "anomaly_score": anomaly_score,
            "signals": signals
        }

    def _calculate_score(self, signals):
        score = 0

        # Strong signals
        if signals["status_changed"]:
            score += 30

        if signals["length_difference"] > 500:
            score += 20

        if signals["similarity_score"] < 70:
            score += 25

        if signals["time_difference"] > 3:
            score += 30

        if signals["header_changed"]:
            score += 10

        return score