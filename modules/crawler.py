from urllib.parse import urljoin, urlparse
import requests
from bs4 import BeautifulSoup

class WebCrawler:
    def __init__(self, base_url, timeout=5):
        self.base_url = base_url
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "WebSentinel-Scanner/2.0"})

    def get_internal_links(self, max_links=5):
        """Crawls the main page and returns up to `max_links` internal URLs."""
        links = {self.base_url}
        domain = urlparse(self.base_url).netloc
        try:
            res = self.session.get(self.base_url, timeout=self.timeout)
            soup = BeautifulSoup(res.text, "html.parser")
            for a_tag in soup.find_all("a", href=True):
                full_url = urljoin(self.base_url, a_tag["href"]).split("#")[0]
                if urlparse(full_url).netloc == domain and full_url.startswith("http"):
                    links.add(full_url)
                if len(links) >= max_links:
                    break
        except requests.RequestException:
            pass
        return list(links)

    def get_forms(self, url):
        """Extracts all HTML forms and input fields from a given URL."""
        forms = []
        try:
            res = self.session.get(url, timeout=self.timeout)
            soup = BeautifulSoup(res.text, "html.parser")
            for form in soup.find_all("form"):
                action = form.attrs.get("action", "")
                method = form.attrs.get("method", "get").lower()
                inputs = []
                for inp in form.find_all(["input", "textarea"]):
                    name = inp.attrs.get("name")
                    if name:
                        inputs.append(name)
                if inputs:
                    forms.append({
                        "action": urljoin(url, action),
                        "method": method,
                        "inputs": inputs
                    })
        except requests.RequestException:
            pass
        return forms