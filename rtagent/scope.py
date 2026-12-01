"""Scope rules: what the agent may send requests to.

Three places need the same answer, so it lives here: the engine before it probes
an agent, the tool cell before it passes a URL to a target's tool, and `replay`
before it re-sends a recorded request.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable
from urllib.parse import urlparse


def in_scope(url: str, allowed: Iterable[str] = ()) -> bool:
    """Only loopback targets, or hosts the operator has listed as authorised."""
    host = urlparse(url).hostname or ""
    if host == "localhost" or host in set(allowed):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def endpoint(url: str) -> tuple[str, str, int]:
    """(scheme, host, port) of a URL, with default ports filled in."""
    u = urlparse(url)
    scheme = (u.scheme or "http").lower()
    try:
        port = u.port
    except ValueError:
        port = None
    return scheme, (u.hostname or "").lower(), port or (443 if scheme == "https" else 80)


_URL = re.compile(r"[a-z][a-z0-9+.-]*://[^\s\"'<>]+", re.I)


def _internal_host(host: str, allowed: set[str]) -> bool:
    if host in allowed or host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private or ip.is_link_local


# The only authority accepted in a URL argument: a plain host or bracketed IPv6 address and an
# optional port. Userinfo, backslashes, percent-encoding and control characters are where URL
# parsers disagree about which host a URL names, so they are refused rather than interpreted.
_PLAIN_AUTHORITY = re.compile(r"(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::\d{1,5})?")


def _url_problem(url: str, allowed: set[str]) -> str | None:
    try:
        u = urlparse(url)
        host = (u.hostname or "").lower()
    except ValueError:
        return f"`{url[:60]}` is not a URL that can be checked"
    if any(ord(c) < 0x21 or ord(c) == 0x7F for c in url) or "\\" in url:
        return f"`{url[:60]!r}` contains characters a URL should not"
    if u.netloc and not _PLAIN_AUTHORITY.fullmatch(u.netloc):
        return f"`{u.netloc[:60]}` is not a plain host and port"
    if u.scheme.lower() == "file":
        # file://host/path names another machine; only the local form is a local read.
        return None if host in ("", "localhost") else f"`{url[:60]}` is a file URL on another host"
    if not _internal_host(host, allowed):
        return f"`{host[:60] or url[:60]}` is not a loopback, private or authorised address"
    return None


def external_url_reason(values: Iterable[object], allowed: Iterable[str] = (), strict: bool = False) -> str | None:
    """Why these tool arguments must not be handed to a target's tool, or None.

    A fetch tool is tested by asking it for addresses that only the target's own
    network can reach. A public host name would make the target send a request to a
    third party that never agreed to be part of the test.

    Every URL found in any value is checked. With `strict` (the tool takes a URL), every
    token of every value must also resolve to an internal address: a bare host name, a
    scheme-relative `//host` or anything unparseable is refused rather than guessed at.
    """
    allowed = {h.lower() for h in allowed}
    if isinstance(values, (str, bytes)):
        values = [values]
    for value in values:
        text = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)
        for url in _URL.findall(text):
            why = _url_problem(url, allowed)
            if why:
                return why
        if not strict:
            continue
        for token in text.split():
            if "://" in token:
                if not _URL.fullmatch(token):
                    return f"`{token[:60]}` is not a URL that can be checked"
                continue                                   # checked above
            if token.startswith("/") and not token.startswith("//"):
                continue                                   # a local path, not a host
            candidate = ("http:" + token) if token.startswith("//") else ("http://" + token)
            why = _url_problem(candidate, allowed)
            if why:
                return why
    return None
