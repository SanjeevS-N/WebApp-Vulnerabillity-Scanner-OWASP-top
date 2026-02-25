from urllib.parse import urljoin, urlparse, parse_qs
from bs4 import BeautifulSoup
import re


class Crawler:

    def __init__(self, base_url, engine, max_depth=2):
        self.base_url = base_url.rstrip("/")
        self.engine = engine
        self.max_depth = max_depth

        self.visited = set()
        self.attack_surface = []

        self.parsed_base = urlparse(self.base_url)
        self.domain = self.parsed_base.netloc

        self.ignored_extensions = (
            ".jpg", ".jpeg", ".png", ".gif",
            ".css", ".js", ".svg", ".ico",
            ".woff", ".woff2", ".ttf"
        )

    # --------------------------
    # MAIN CRAWL
    # --------------------------
    def crawl(self):
        self._crawl_recursive(self.base_url, 0)
        self._parse_robots()
        self._parse_sitemap()

    # --------------------------
    # RECURSIVE CRAWL
    # --------------------------
    def _crawl_recursive(self, url, depth):

        if depth > self.max_depth:
            return

        normalized = self._normalize_url(url)

        if normalized in self.visited:
            return

        if not self._is_valid_url(normalized):
            return

        self.visited.add(normalized)

        response = self.engine.send("GET", normalized)
        if not response:
            return

        soup = BeautifulSoup(response.text, "html.parser")

        self._extract_forms(soup, normalized)
        self._extract_parameters_from_url(normalized)
        self._extract_js_endpoints(response.text)

        for link in soup.find_all("a", href=True):
            full_url = urljoin(self.base_url, link["href"])
            self._crawl_recursive(full_url, depth + 1)

    # --------------------------
    # FORM EXTRACTION
    # --------------------------
    def _extract_forms(self, soup, page_url):

        for form in soup.find_all("form"):

            action = form.get("action") or page_url
            method = form.get("method", "GET").upper()

            inputs = form.find_all(["input", "textarea", "select"])
            parameters = []

            for inp in inputs:
                name = inp.get("name")
                if name:
                    parameters.append(name)

            full_action = urljoin(self.base_url, action)

            if parameters:
                self.attack_surface.append({
                    "url": full_action,
                    "method": method,
                    "parameters": list(set(parameters))
                })

    # --------------------------
    # URL PARAM EXTRACTION
    # --------------------------
    def _extract_parameters_from_url(self, url):

        parsed = urlparse(url)
        query_params = parse_qs(parsed.query)

        if query_params:
            self.attack_surface.append({
                "url": url,
                "method": "GET",
                "parameters": list(query_params.keys())
            })

    # --------------------------
    # JS ENDPOINT DISCOVERY
    # --------------------------
    def _extract_js_endpoints(self, body):

        patterns = [
            r"\/api\/[a-zA-Z0-9_\-\/]+",
            r"\/[a-zA-Z0-9_\-]+\.php",
            r"\/[a-zA-Z0-9_\-]+\.asp"
        ]

        for pattern in patterns:
            matches = re.findall(pattern, body)
            for match in matches:
                full_url = urljoin(self.base_url, match)
                self._extract_parameters_from_url(full_url)

    # --------------------------
    # ROBOTS.TXT
    # --------------------------
    def _parse_robots(self):

        robots_url = urljoin(self.base_url, "/robots.txt")
        response = self.engine.send("GET", robots_url)

        if response and response.status_code == 200:
            lines = response.text.splitlines()
            for line in lines:
                if line.lower().startswith("disallow:"):
                    path = line.split(":")[1].strip()
                    full_url = urljoin(self.base_url, path)
                    self._crawl_recursive(full_url, 1)

    # --------------------------
    # SITEMAP.XML
    # --------------------------
    def _parse_sitemap(self):

        sitemap_url = urljoin(self.base_url, "/sitemap.xml")
        response = self.engine.send("GET", sitemap_url)

        if response and response.status_code == 200:
            urls = re.findall(r"<loc>(.*?)</loc>", response.text)
            for url in urls:
                self._crawl_recursive(url, 1)

    # --------------------------
    # URL VALIDATION
    # --------------------------
    def _is_valid_url(self, url):

        parsed = urlparse(url)

        if parsed.netloc != self.domain:
            return False

        if any(url.lower().endswith(ext) for ext in self.ignored_extensions):
            return False

        return True

    def _normalize_url(self, url):
        return url.split("#")[0]

    # --------------------------
    # OUTPUT
    # --------------------------
    def get_attack_surface(self):

        unique = []
        seen = set()

        for item in self.attack_surface:
            key = (item["url"], item["method"], tuple(sorted(item["parameters"])))
            if key not in seen:
                seen.add(key)
                unique.append(item)

        return unique