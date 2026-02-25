import statistics
import time


class ValidationEngine:

    def __init__(self, http_engine):
        self.http = http_engine

    # --------------------------------
    # VALIDATE TIME-BASED SQLI
    # --------------------------------
    def validate_time_delay(self, inject_function,
                            url, method, param, payload,
                            attempts=3, threshold=4):

        delays = []

        for _ in range(attempts):
            start = time.time()
            response = inject_function(url, method, param, payload)
            if not response:
                return False
            end = time.time()
            delays.append(end - start)

        avg_delay = statistics.mean(delays)

        return avg_delay > threshold

    # --------------------------------
    # VALIDATE CONTENT DIFFERENCE
    # --------------------------------
    def validate_content_difference(self,
                                    baseline_data,
                                    test_data,
                                    analyzer,
                                    attempts=2):

        confirmations = 0

        for _ in range(attempts):

            analysis = analyzer.compare(
                baseline_data,
                test_data
            )

            if analysis["similarity"] < 60 \
               or analysis["length_difference"] > 300 \
               or analysis["anomaly_score"] > 70:
                confirmations += 1

        return confirmations >= attempts