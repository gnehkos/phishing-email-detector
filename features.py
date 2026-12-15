"""
features.py - turns an email into
  1. numbers the machine learning model can learn from, and
  2. red flags a person can read.

Both come from the same checks, so what the page shows is what the model saw.
"""
import math
import re
from email import policy
from email.parser import Parser
from email.utils import parseaddr
from html import unescape
from urllib.parse import urlparse

import numpy as np

MAX_CHARS = 20000  # very long emails are cut here so training stays fast

# ---------------------------------------------------------------------------
# Brands that phishing emails often pretend to be, and their real domains
# ---------------------------------------------------------------------------
BRANDS = {
    "paypal": ["paypal.com"],
    "apple": ["apple.com", "icloud.com"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"],
    "amazon": ["amazon.com", "amazon.co.uk"],
    "netflix": ["netflix.com"],
    "google": ["google.com", "gmail.com", "youtube.com"],
    "facebook": ["facebook.com", "fb.com", "meta.com"],
    "instagram": ["instagram.com"],
    "ebay": ["ebay.com"],
    "dhl": ["dhl.com"],
    "fedex": ["fedex.com"],
    "chase": ["chase.com"],
    "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com"],
    "linkedin": ["linkedin.com"],
    "dropbox": ["dropbox.com"],
    "docusign": ["docusign.com", "docusign.net"],
    "aba": ["ababank.com"],
    "acleda": ["acledabank.com.kh"],
}
BRAND_LABELS = {"bankofamerica": "Bank of America", "wellsfargo": "Wells Fargo", "aba": "ABA",
                "dhl": "DHL", "acleda": "ACLEDA", "paypal": "PayPal", "ebay": "eBay",
                "linkedin": "LinkedIn", "docusign": "DocuSign", "fedex": "FedEx"}

SHORTENERS = {"bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
              "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "t.ly"}
SUSPICIOUS_TLDS = {"xyz", "top", "club", "online", "site", "info", "ru", "cn", "tk", "ml", "ga",
                   "cf", "gq", "buzz", "work", "click", "link", "live", "icu", "cyou", "rest", "zip"}

# Letters attackers swap to make a fake domain look real: paypa1 -> paypal
HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("4", "a"),
              ("5", "s"), ("7", "t"), ("@", "a"), ("$", "s")]

URGENCY = [r"within \d+ ?(?:hours|hrs|days)", r"\burgent", r"\bimmediately\b", r"\bact now\b",
           r"final (?:notice|warning|reminder)", r"\bsuspend", r"\blocked\b", r"\bdeactivat",
           r"unusual (?:activity|sign.?in|login)", r"\bexpire", r"as soon as possible",
           r"limited time", r"failure to", r"will be (?:closed|terminated|deleted|disabled)"]
CREDENTIALS = [r"\bpassword", r"\blog ?in\b", r"\bsign ?in\b", r"\busername", r"social security",
               r"\bssn\b", r"credit card", r"card (?:number|details)", r"\bcvv\b", r"\bpin\b",
               r"bank account", r"account (?:number|details|information)", r"\botp\b",
               r"verification code", r"verify your (?:account|identity|information|details)",
               r"confirm your (?:account|identity|information|details)",
               r"update your (?:account|payment|billing)"]
MONEY = [r"\bwinner\b", r"\byou (?:have )?won\b", r"\bprize\b", r"\blottery\b", r"\bclaim\b",
         r"\binheritance\b", r"\bbeneficiary\b", r"\brefund\b", r"gift ?card", r"\bbitcoin\b",
         r"wire transfer", r"\bmillion (?:dollars|usd)\b", r"\$\s?\d[\d,]*\s*million"]
ATTACHMENT = re.compile(r"\b[\w-]+\.(?:exe|scr|zip|rar|7z|js|vbs|bat|cmd|iso|img|html?|docm|xlsm|lnk)\b", re.I)

URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"'()\[\]{}]+")
ANCHOR_RE = re.compile(r"(?is)<a\s[^>]*href\s*=\s*[\"']?([^\"' >]+)[^>]*>(.*?)</a>")
TAG_RE = re.compile(r"(?s)<[^>]+>")
DOMAIN_IN_TEXT = re.compile(r"(?i)(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})")
IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

FEATURE_NAMES = [
    "number of links", "link uses IP address", "@ inside link", "link shortener",
    "unusual domain ending", "links without https", "brand name on wrong domain",
    "lookalike domain", "link text does not match target", "brand mentioned, links go elsewhere",
    "longest link length", "most dots in a link host", "hyphens in link host",
    "urgent language", "asks for credentials", "money or prize language",
    "risky attachment name", "exclamation marks", "HTML form or script",
]


# ---------------------------------------------------------------------------
# Cleaning
# ---------------------------------------------------------------------------
def normalize(text):
    """Put every email into the same shape. Part of the dataset is stored as
    'http : / / site . com' and 'do n't', the rest as normal text."""
    if text is None or (isinstance(text, float) and math.isnan(text)):
        text = ""
    text = unescape(str(text)[:MAX_CHARS])
    text = re.sub(r"(?i)\b(https?)\s*:\s*/\s*/\s*", lambda m: m.group(1).lower() + "://", text)
    text = re.sub(r"(?i)\bwww\s+\.\s*", "www.", text)
    # rejoin links that were split by spaces: http://site . tzo . com
    text = re.sub(r"(?:https?://|www\.)[\w-]+(?: ?[./\-?=&] ?[\w-]+)*",
                  lambda m: m.group(0).replace(" ", ""), text)
    text = re.sub(r"[ \t]+([,.;:!?%)])", r"\1", text)
    text = re.sub(r"([($])[ \t]+", r"\1", text)
    text = re.sub(r"(\w) n't\b", r"\1n't", text)
    text = re.sub(r"(\w) '(s|re|ve|ll|d|m)\b", r"\1'\2", text)
    text = re.sub(r"[ \t]{2,}", " ", text)
    return text


def normalize_batch(texts):
    return [normalize(t) for t in texts]


# ---------------------------------------------------------------------------
# Domain helpers
# ---------------------------------------------------------------------------
def host_of(url):
    if not re.match(r"(?i)https?://", url):
        url = "http://" + url
    try:
        parsed = urlparse(url)
        return (parsed.hostname or "").lower(), parsed
    except ValueError:
        return "", None


def registered_domain(host):
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in {"co", "com", "org", "net", "gov", "edu", "ac"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_official(host, brand):
    return any(host == d or host.endswith("." + d) for d in BRANDS[brand])


def unglyph(s):
    for fake, real in HOMOGLYPHS:
        s = s.replace(fake, real)
    return s


def brand_tokens(host):
    """Brand names that appear as a whole part of a host: paypal.secure-login.xyz -> paypal"""
    tokens = re.split(r"[.\-]", host)
    return {b for b in BRANDS if b in tokens or (len(b) >= 5 and any(b in t for t in tokens))}


def lookalike_brand(host):
    """paypa1.com or rnicrosoft-support.com: looks like a brand only after swapping letters."""
    reg = registered_domain(host)
    label = reg.split(".")[0]
    if not label:
        return None
    for brand in BRANDS:
        if is_official(host, brand):
            continue
        fixed = unglyph(label)
        if fixed != label and (fixed == brand or (len(brand) >= 5 and brand in fixed)):
            return brand
    return None


def brand_label(brand):
    return BRAND_LABELS.get(brand, brand.capitalize())


def mentioned_brands(text, min_times=1):
    low = text.lower()
    found = set()
    for brand in BRANDS:
        if brand == "bankofamerica":
            hits = low.count("bank of america")
        elif brand == "wellsfargo":
            hits = low.count("wells fargo")
        else:
            hits = len(re.findall(r"\b" + brand + r"\b", low))
        if hits >= min_times:
            found.add(brand)
    return found


def count(patterns, text):
    return sum(len(re.findall(p, text)) for p in patterns)


def matches(patterns, text, limit=4):
    out = []
    for p in patterns:
        for m in re.finditer(p, text):
            phrase = m.group(0).strip()
            if phrase not in out:
                out.append(phrase)
            if len(out) >= limit:
                return out
    return out


# ---------------------------------------------------------------------------
# Main analysis
# ---------------------------------------------------------------------------
def analyze(text):
    """Return the numeric features and a list of readable red flags for one email.
    Each flag is (group, severity, message); severity is 'high' or 'medium'."""
    text = normalize(text)
    low = text.lower()
    flags = []

    def flag(group, severity, msg):
        if (group, severity, msg) not in flags:
            flags.append((group, severity, msg))

    anchors = ANCHOR_RE.findall(text)
    urls = [u.rstrip(".,;:!?") for u in URL_RE.findall(text)]
    urls += [href for href, _ in anchors if re.match(r"(?i)https?://", href)]
    urls = list(dict.fromkeys(urls))

    f = dict.fromkeys(FEATURE_NAMES, 0.0)
    f["number of links"] = math.log1p(len(urls))
    links = []

    for url in urls:
        host, parsed = host_of(url)
        notes = []
        if not host:
            continue
        if IP_RE.match(host):
            f["link uses IP address"] = 1
            notes.append("IP address instead of a name")
            flag("Links", "high", f"Link uses an IP address instead of a domain name: {url[:70]}")
        if parsed is not None and "@" in parsed.netloc:
            f["@ inside link"] = 1
            notes.append("@ hides the real destination")
            flag("Links", "high", f"Link contains @, the real destination is {host}")
        reg = registered_domain(host)
        if reg in SHORTENERS or host in SHORTENERS:
            f["link shortener"] = 1
            notes.append("shortened link")
            flag("Links", "medium", f"Shortened link hides the real address: {host}")
        tld = host.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            f["unusual domain ending"] = 1
            notes.append(f".{tld} ending")
            flag("Links", "medium", f"Domain ends in .{tld}, common in throwaway phishing sites: {host}")
        if url.lower().startswith("http://"):
            f["links without https"] += 1
        for brand in brand_tokens(host):
            if not is_official(host, brand):
                f["brand name on wrong domain"] = 1
                notes.append(f"{brand_label(brand)} name, not {brand_label(brand)}'s domain")
                flag("Links", "high", f"{brand_label(brand)} appears in the link, but the site is {reg}, "
                                      f"not {BRANDS[brand][0]}")
        fake = lookalike_brand(host)
        if fake:
            f["lookalike domain"] = 1
            notes.append(f"looks like {brand_label(fake)}")
            flag("Links", "high", f"Lookalike domain {reg} imitates {BRANDS[fake][0]}")
        f["longest link length"] = max(f["longest link length"], min(len(url), 300) / 100)
        f["most dots in a link host"] = max(f["most dots in a link host"], host.count("."))
        f["hyphens in link host"] = max(f["hyphens in link host"], host.count("-"))
        if host.count(".") >= 4:
            notes.append("many subdomains")
        links.append({"url": url, "host": host, "notes": notes})
    f["links without https"] = math.log1p(f["links without https"])

    # Link text that shows one site but points to another: <a href="evil">paypal.com</a>
    for href, inner in anchors:
        shown = DOMAIN_IN_TEXT.search(TAG_RE.sub(" ", inner))
        target, _ = host_of(href)
        if shown and target and registered_domain(shown.group(1)) != registered_domain(target):
            f["link text does not match target"] = 1
            flag("Links", "high", f"Link text shows {shown.group(1)} but actually goes to {target}")

    # Mentions a brand but none of its links go to that brand
    hosts = [l["host"] for l in links]
    for brand in mentioned_brands(URL_RE.sub(" ", TAG_RE.sub(" ", text)), min_times=2):
        if hosts and not any(is_official(h, brand) for h in hosts):
            f["brand mentioned, links go elsewhere"] = 1
            flag("Links", "medium", f"Mentions {brand_label(brand)}, but no link goes to {BRANDS[brand][0]}")

    plain = URL_RE.sub(" ", TAG_RE.sub(" ", low))
    n = count(URGENCY, plain)
    f["urgent language"] = math.log1p(n)
    if n:
        flag("Content", "medium", "Urgent or threatening language: " + ", ".join(f'"{p}"' for p in matches(URGENCY, plain)))
    n = count(CREDENTIALS, plain)
    f["asks for credentials"] = math.log1p(n)
    if n:
        flag("Content", "medium", "Asks for login or payment details: " + ", ".join(f'"{p}"' for p in matches(CREDENTIALS, plain)))
    n = count(MONEY, plain)
    f["money or prize language"] = math.log1p(n)
    if n:
        flag("Content", "medium", "Money, prize or refund bait: " + ", ".join(f'"{p}"' for p in matches(MONEY, plain)))
    att = ATTACHMENT.findall(plain)
    if att:
        f["risky attachment name"] = 1
        flag("Content", "high", "Mentions a risky file type: " + ", ".join(dict.fromkeys(att[:3])))
    f["exclamation marks"] = math.log1p(text.count("!"))
    if re.search(r"(?i)<form\b|<script\b|<input\b", text):
        f["HTML form or script"] = 1
        flag("Content", "high", "Contains an HTML form or script inside the email")

    return {"vector": [float(f[k]) for k in FEATURE_NAMES], "flags": flags, "links": links}


def extract_batch(texts):
    """Used inside the model pipeline: one row of numbers per email."""
    return np.array([analyze(t)["vector"] for t in texts], dtype=float)


# ---------------------------------------------------------------------------
# Full email source (headers), e.g. Gmail > More > Show original
# ---------------------------------------------------------------------------
KNOWN_HEADERS = {"from", "to", "subject", "date", "received", "return-path", "message-id",
                 "authentication-results", "reply-to", "mime-version", "dkim-signature",
                 "content-type", "received-spf", "delivered-to"}


def looks_like_source(raw):
    head = raw.lstrip().split("\n\n", 1)[0].replace("\r", "")
    names = {m.group(1).lower() for m in re.finditer(r"(?m)^([A-Za-z][A-Za-z0-9-]*):", head)}
    return "from" in names and len(names & KNOWN_HEADERS) >= 3


def domain_of(address):
    return address.rsplit("@", 1)[-1].lower().strip("> ") if "@" in address else ""


def split_source(raw):
    """If the pasted text is a full email source, check the headers and return the body.
    Returns (body, header_flags, header_info); header_info is None for plain text."""
    if not looks_like_source(raw):
        return raw, [], None
    msg = Parser(policy=policy.default).parsestr(raw.lstrip())
    try:
        part = msg.get_body(preferencelist=("plain", "html"))
        body = part.get_content() if part is not None else ""
        if part is not None and part.get_content_type() == "text/plain":
            html = msg.get_body(preferencelist=("html",))
            if html is not None:  # keep the HTML links too, they are often where the trick is
                body += "\n" + "\n".join(f'<a href="{h}">{t}</a>' for h, t in ANCHOR_RE.findall(html.get_content()))
    except Exception:
        payload = msg.get_payload(decode=True)
        body = payload.decode("utf-8", "replace") if isinstance(payload, bytes) else str(msg.get_payload())

    flags = []
    auth_text = " ".join(str(v) for v in (msg.get_all("Authentication-Results") or [])).lower()
    spf_header = " ".join(str(v) for v in (msg.get_all("Received-SPF") or [])).lower()
    auth = {}
    meaning = {"spf": "the sending server is not allowed to send email for this domain",
               "dkim": "the digital signature is missing or invalid, so the email may have been forged or changed",
               "dmarc": "the domain owner's policy says this email did not really come from them"}
    for check in ("spf", "dkim", "dmarc"):
        m = re.search(check + r"=(\w+)", auth_text)
        result = m.group(1) if m else "none"
        if check == "spf" and result == "none" and spf_header:
            result = spf_header.split()[0]
        auth[check] = result
        if result in ("fail", "softfail", "permerror"):
            flags.append(("Sender", "high", f"{check.upper()} {result.upper()}: {meaning[check]}"))

    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    _, reply_addr = parseaddr(str(msg.get("Reply-To", "")))
    _, return_addr = parseaddr(str(msg.get("Return-Path", "")))
    from_dom, reply_dom, return_dom = domain_of(from_addr), domain_of(reply_addr), domain_of(return_addr)

    if reply_dom and from_dom and registered_domain(reply_dom) != registered_domain(from_dom):
        flags.append(("Sender", "high", f"Replies go to {reply_addr}, not to the sender {from_addr}"))
    if return_dom and from_dom and registered_domain(return_dom) != registered_domain(from_dom):
        flags.append(("Sender", "medium", f"Return-Path domain {return_dom} differs from the From domain {from_dom}"))
    if from_dom:
        for brand in mentioned_brands(from_name):
            if not is_official(from_dom, brand):
                flags.append(("Sender", "high", f'Sender name says "{from_name}" but the address is {from_addr}'))
        fake = lookalike_brand(from_dom)
        if fake:
            flags.append(("Sender", "high", f"Sender domain {from_dom} imitates {BRANDS[fake][0]}"))

    info = {"from": f"{from_name} <{from_addr}>" if from_name else from_addr,
            "reply_to": reply_addr, "subject": str(msg.get("Subject", "")), "auth": auth}
    subject = str(msg.get("Subject", ""))
    return (subject + "\n" + body if subject else body), flags, info
