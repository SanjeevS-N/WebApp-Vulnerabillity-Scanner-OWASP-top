import requests
import time
import random
import threading


class HTTPEngine:

    def __init__(self, profile):

        self.profile = profile

        self.session = requests.Session()

        self.session.headers.update({
            "User-Agent": self._random_user_agent()
        })

        # Profile-based rate control
        self.min_delay = profile["min_delay"]
        self.max_delay = profile["max_delay"]

        self.backoff_factor = 2
        self.max_retries = 2

        self.lock = threading.Lock()

    # --------------------------------
    # MAIN REQUEST METHOD
    # --------------------------------
    def send(self, method, url, params=None, data=None):

        for attempt in range(self.max_retries + 1):

            self._throttle()

            try:
                response = self.session.request(
                    method=method,
                    url=url,
                    params=params,
                    data=data,
                    timeout=10,
                    allow_redirects=True
                )

                # Rate limit detection
                if response.status_code == 429:
                    self._apply_backoff(attempt)
                    continue

                return response

            except requests.RequestException:
                self._apply_backoff(attempt)

        return None

    # --------------------------------
    # THROTTLING
    # --------------------------------
    def _throttle(self):

        delay = random.uniform(self.min_delay, self.max_delay)
        time.sleep(delay)

    # --------------------------------
    # BACKOFF LOGIC
    # --------------------------------
    def _apply_backoff(self, attempt):

        sleep_time = (self.backoff_factor ** attempt)
        time.sleep(sleep_time)

    # --------------------------------
    # RANDOM USER AGENT
    # --------------------------------
    def _random_user_agent(self):

        user_agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "Mozilla/5.0 (X11; Linux x86_64)",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 14_0 like Mac OS X)"
        ]

        return random.choice(user_agents)