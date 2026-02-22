from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse


class Crawler:
    def __init__(self, base_url, engine, max_depth=2):
        self.base_url = base_url
        self.engine = engine
        self.max_depth = max_depth
        self.visited = set()
        self.attack_surface = []

    def is_internal_link(self, link):
        base_domain = urlparse(self.base_url).netloc
        link_domain = urlparse(link).netloc
        return base_domain == link_domain

    def normalize_url(self, url):
        parsed = urlparse(url)
        scheme = parsed.scheme
        netloc = parsed.netloc
        path = parsed.path if parsed.path else "/"
        normalized = f"{scheme}://{netloc}{path}"
        return normalized.rstrip("/")

    def extract_forms(self, soup, url):
        forms = []

        for form in soup.find_all("form"):
            action = form.get("action")
            method = form.get("method", "get").lower()
            inputs = []

            for input_tag in form.find_all("input"):
                name = input_tag.get("name")
                if name:
                    inputs.append(name)

            # Skip empty forms
            if not inputs:
                continue

            forms.append({
                "url": urljoin(url, action) if action else url,
                "method": method,
                "parameters": inputs,
                "type": "form"
            })

        return forms

    def extract_links(self, soup, current_url):
        links = []

        for link_tag in soup.find_all("a", href=True):
            link = urljoin(current_url, link_tag["href"])
            link = self.normalize_url(link)

            if self.is_internal_link(link):
                links.append(link)

        return links

    def crawl(self, url=None, depth=0):
        if depth > self.max_depth:
            return

        if url is None:
            url = self.base_url

        url = self.normalize_url(url)

        if url in self.visited:
            return

        self.visited.add(url)

        response = self.engine.send("GET", url)
        if response is None:
            return

        soup = BeautifulSoup(response.text, "html.parser")

        # Extract forms
        forms = self.extract_forms(soup, url)
        self.attack_surface.extend(forms)

        # Extract links
        links = self.extract_links(soup, url)
        for link in links:
            self.crawl(link, depth + 1)

    def get_attack_surface(self):
        unique = []
        seen = set()

        for item in self.attack_surface:
            key = (item["url"], item["method"], tuple(item["parameters"]))
            if key not in seen:
                seen.add(key)
                unique.append(item)

        return unique