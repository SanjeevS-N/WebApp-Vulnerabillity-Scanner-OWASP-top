import re
from urllib.parse import urljoin, urlparse, parse_qs
from bs4 import BeautifulSoup


class Crawler:

    def __init__(self, engine, target, max_depth=2):

        self.engine = engine
        self.target = target.rstrip("/")
        self.visited = set()
        self.to_visit = [(self.target, 0)]
        self.max_depth = max_depth

        self.attack_surface = []

    # ------------------------------------------------
    # MAIN CRAWL
    # ------------------------------------------------
    def crawl(self):

        while self.to_visit:

            url, depth = self.to_visit.pop(0)

            if depth > self.max_depth:
                continue

            if url in self.visited:
                continue

            self.visited.add(url)

            try:
                response = self.engine.send_request("GET", url)
                html = response.text
            except:
                continue

            self._extract_links(html, url, depth)
            self._extract_forms(html, url)
            self._extract_js_endpoints(html, url)
            self._extract_url_parameters(url)

        self._crawl_robots()
        self._crawl_sitemap()

        return self.attack_surface

    # ------------------------------------------------
    # LINK EXTRACTION
    # ------------------------------------------------
    def _extract_links(self, html, base_url, depth):

        soup = BeautifulSoup(html, "html.parser")

        for tag in soup.find_all("a", href=True):

            href = tag["href"]
            full_url = urljoin(base_url, href)

            if self._is_same_domain(full_url):
                self.to_visit.append((full_url, depth + 1))

    # ------------------------------------------------
    # FORM EXTRACTION
    # ------------------------------------------------
    def _extract_forms(self, html, base_url):

        soup = BeautifulSoup(html, "html.parser")

        for form in soup.find_all("form"):

            action = form.get("action")
            method = form.get("method", "GET").upper()

            form_url = urljoin(base_url, action) if action else base_url

            inputs = []

            for input_tag in form.find_all("input"):
                name = input_tag.get("name")
                if name:
                    inputs.append(name)

            if inputs:
                self.attack_surface.append({
                    "type": "form",
                    "url": form_url,
                    "method": method,
                    "parameters": inputs
                })

    # ------------------------------------------------
    # JS ENDPOINT EXTRACTION
    # ------------------------------------------------
    def _extract_js_endpoints(self, html, base_url):

        js_pattern = r"(\/[a-zA-Z0-9_\-\/]+\.php|\.asp|\.aspx|\.json)"

        matches = re.findall(js_pattern, html)

        for match in matches:

            full_url = urljoin(base_url, match)

            if self._is_same_domain(full_url):
                self.attack_surface.append({
                    "type": "endpoint",
                    "url": full_url,
                    "method": "GET",
                    "parameters": []
                })

    # ------------------------------------------------
    # URL PARAMETER EXTRACTION
    # ------------------------------------------------
    def _extract_url_parameters(self, url):

        parsed = urlparse(url)

        if parsed.query:
            params = list(parse_qs(parsed.query).keys())

            self.attack_surface.append({
                "type": "url_param",
                "url": url,
                "method": "GET",
                "parameters": params
            })

    # ------------------------------------------------
    # ROBOTS.TXT
    # ------------------------------------------------
    def _crawl_robots(self):

        robots_url = urljoin(self.target, "/robots.txt")

        try:
            response = self.engine.send_request("GET", robots_url)

            for line in response.text.splitlines():

                if line.lower().startswith("disallow"):

                    path = line.split(":")[1].strip()
                    full_url = urljoin(self.target, path)

                    self.attack_surface.append({
                        "type": "robots",
                        "url": full_url,
                        "method": "GET",
                        "parameters": []
                    })

        except:
            pass

    # ------------------------------------------------
    # SITEMAP.XML
    # ------------------------------------------------
    def _crawl_sitemap(self):

        sitemap_url = urljoin(self.target, "/sitemap.xml")

        try:
            response = self.engine.send_request("GET", sitemap_url)

            urls = re.findall(r"<loc>(.*?)</loc>", response.text)

            for url in urls:

                if self._is_same_domain(url):
                    self.attack_surface.append({
                        "type": "sitemap",
                        "url": url,
                        "method": "GET",
                        "parameters": []
                    })

        except:
            pass

    # ------------------------------------------------
    # DOMAIN FILTER
    # ------------------------------------------------
    def _is_same_domain(self, url):

        target_domain = urlparse(self.target).netloc
        url_domain = urlparse(url).netloc

        return target_domain == url_domain
