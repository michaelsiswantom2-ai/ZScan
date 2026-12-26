"""Phishing pages sent as attachments: a local web page that asks for a password and sends it away.

A common mail attack attaches an .html or .svg file that looks like a sign-in page (Microsoft 365,
a bank, a parcel service). Opened from disk it shows the form, and the script posts what is typed
to the attacker's server, very often straight to a Telegram bot. A page saved on disk has no
business sending a password to another site, so a password field plus a way of sending it off
is MED, and sending it to Telegram's bot API or a known form-collector service is HIGH.
"""
from __future__ import annotations

import re

from .analysis import Finding
from .search import behind

_INPUT, _PASSWORD = re.compile(rb"<input\b", re.I), re.compile(rb"""\btype\s*=\s*["']?password""", re.I)
_FORM = re.compile(rb"<form\b", re.I)
_REMOTE = re.compile(rb"""\baction\s*=\s*(?:["']\s*)?(https?:)?//[^"'\s>]+""", re.I)
_SCRIPT_SEND = re.compile(rb"""(fetch|\$\.(ajax|post)|axios\.post|navigator\.sendBeacon)\s*\(\s*["'`]?(https?:)?//|"""
                          rb"""\.open\s*\(\s*["'](POST|GET)["']\s*,\s*["'`](https?:)?//""", re.I)
_COLLECTORS = re.compile(rb"api\.telegram\.org/bot|discord(app)?\.com/api/webhooks|formspree\.io|"
                         rb"getform\.io|formsubmit\.co|submit-form\.com|webhook\.site|ngrok(-free)?\.(io|app)|"
                         rb"pipedream\.net|requestbin|ipapi\.co|ipinfo\.io|api\.ipify\.org", re.I)
_BRANDS = re.compile(rb"microsoft|office ?365|outlook|onedrive|sharepoint|docusign|adobe|wetransfer|"
                     rb"dhl|fedex|paypal|webmail|roundcube|sign in to your account", re.I)


def is_page(data: bytes) -> bool:
    head = data[:1 << 20].lower()
    return b"<form" in head or b"<input" in head or b"<script" in head


def findings(data: bytes) -> list:
    if not behind(_INPUT, b">", _PASSWORD, data):
        return []
    collector = _COLLECTORS.search(data)
    sends = behind(_FORM, b">", _REMOTE, data) or _SCRIPT_SEND.search(data)
    brand = _BRANDS.search(data)
    brand_note = f", looks like {brand.group(0).decode('latin-1')}" if brand else ""
    if collector:
        return [Finding("phishing", "Web page sends a typed password to a data-collection service", 4,
                        f"{collector.group(0).decode('latin-1')}{brand_note}")]
    if sends:
        target = sends.group(0)[-80:].decode("latin-1", "replace")
        return [Finding("phishing", "Saved web page asks for a password and sends it to another site", 3,
                        f"{target}{brand_note}")]
    return []
