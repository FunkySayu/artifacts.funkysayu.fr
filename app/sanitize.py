"""Minimal HTML sanitizer for rendered markdown / user-supplied fragments.

Whitelist-based, implemented with html.parser (stdlib only). Strips everything
not explicitly allowed: unknown tags, all event handlers, dangerous URL schemes.
"""

from __future__ import annotations

from html.parser import HTMLParser
from urllib.parse import urlparse

_ALLOWED_TAGS = {
    "p", "br", "hr", "h1", "h2", "h3", "h4", "h5", "h6",
    "strong", "em", "b", "i", "u", "s", "del", "ins", "mark", "small",
    "code", "pre", "kbd", "samp", "blockquote", "abbr", "sub", "sup",
    "ul", "ol", "li", "dl", "dt", "dd",
    "a", "img", "figure", "figcaption",
    "table", "thead", "tbody", "tfoot", "tr", "th", "td", "caption", "colgroup", "col",
    "span", "div", "details", "summary",
}
_VOID_TAGS = {"br", "hr", "img", "col"}
# class/title/id allowed everywhere is fine for our app (our CSS only styles .hl etc.)
_ALLOWED_ATTRS = {"a": {"href", "title"}, "img": {"src", "alt", "title", "width", "height"}}
_ALWAYS_ATTRS = {"title"}
_SAFE_SCHEMES = {"http", "https", "mailto", ""}  # "" = relative / anchor


def _url_ok(url: str, is_img: bool) -> bool:
    url = url.strip()
    low = url.lower().replace("\t", "").replace("\n", "")
    if low.startswith(("#", "/", "./", "../")):
        return True
    parsed = urlparse(low)
    if parsed.scheme in _SAFE_SCHEMES:
        return True
    if is_img and parsed.scheme == "data":
        return parsed.netloc.startswith(("image/png", "image/jpeg", "image/gif", "image/webp", "image/svg+xml"))
    return False


class _Sanitizer(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self._skip_depth = 0  # inside dropped element (script/style)

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "iframe", "object", "embed", "form", "input", "button", "svg", "math"):
            self._skip_depth += 1
            return
        if self._skip_depth or tag not in _ALLOWED_TAGS:
            return
        rendered = []
        allowed = _ALLOWED_ATTRS.get(tag, set()) | _ALWAYS_ATTRS
        for name, value in attrs:
            name = (name or "").lower()
            if name.startswith("on") or name not in allowed:
                continue
            value = value or ""
            if name in ("href", "src") and not _url_ok(value, tag == "img"):
                continue
            rendered.append(f' {name}="{value}"')
        if tag in _VOID_TAGS:
            self.out.append(f"<{tag}{''.join(rendered)}>")
        else:
            self.out.append(f"<{tag}{''.join(rendered)}>")

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag in _ALLOWED_TAGS and tag not in _VOID_TAGS and not self._skip_depth:
            self.out.append(f"</{tag}>")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "iframe", "object", "embed", "form", "input", "button", "svg", "math"):
            if self._skip_depth:
                self._skip_depth -= 1
            return
        if self._skip_depth or tag not in _ALLOWED_TAGS or tag in _VOID_TAGS:
            return
        self.out.append(f"</{tag}>")

    def handle_data(self, data):
        if not self._skip_depth:
            self.out.append(_escape(data))

    def handle_entityref(self, name):
        if not self._skip_depth:
            self.out.append(f"&{name};")

    def handle_charref(self, name):
        if not self._skip_depth:
            self.out.append(f"&#{name};")

    def error(self, message):  # pragma: no cover (py3.13: removed abstract)
        pass


def _escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def sanitize_html(fragment: str) -> str:
    s = _Sanitizer()
    s.feed(fragment)
    s.close()
    return "".join(s.out)
