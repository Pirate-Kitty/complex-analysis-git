"""Best-effort HTML-to-text extraction, stdlib only.

Not a readability/boilerplate-removal implementation -- nav/ad/footer text
stays mixed in with the article body. Downstream LLM extraction already
tolerates noisy free-form input (see `subagents/endpoint_agent.py`'s event
payloads), so this trades extraction quality for zero new dependency surface.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser

_SKIP_TAGS = {"script", "style"}


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._chunks: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _SKIP_TAGS:
            self._skip_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag in _SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._chunks.append(data)

    def get_text(self) -> str:
        return " ".join(self._chunks)


def extract_text_from_html(html: str) -> str:
    """Strip tags/scripts/styles, collapse whitespace, return best-effort
    visible text. Malformed HTML is tolerated -- html.parser recovers rather
    than raising.
    """
    parser = _TextExtractor()
    parser.feed(html)
    parser.close()
    text = parser.get_text()
    return re.sub(r"\s+", " ", text).strip()
