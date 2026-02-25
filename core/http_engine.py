import requests
import time


class HTTPResponse:
    def __init__(self, url, status_code, headers, text, elapsed):
        self.url = url
        self.status_code = status_code
        self.headers = headers
        self.text = text
        self.elapsed = elapsed
        self.length = len(text)


class HTTPEngine:
    def __init__(self, timeout=8, max_retries=2):
        self.session = requests.Session()
        self.timeout = timeout
        self.max_retries = max_retries

        self.session.headers.update({
            "User-Agent": "OWASP-Top10-Scanner/1.0",
            "Accept": "*/*",
            "Connection": "close"
        })

    def send(self, method, url, params=None, data=None):
        attempt = 0

        while attempt <= self.max_retries:
            try:
                start = time.time()

                response = self.session.request(
                    method=method.upper(),
                    url=url,
                    params=params,
                    data=data,
                    timeout=self.timeout,
                    allow_redirects=True
                )

                elapsed = time.time() - start

                return HTTPResponse(
                    url=response.url,
                    status_code=response.status_code,
                    headers=response.headers,
                    text=response.text,
                    elapsed=elapsed
                )

            except requests.RequestException:
                attempt += 1

        return None