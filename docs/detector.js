/*
 * detector.js - the phishing detector running in the browser.
 *
 * The model was trained in Python (train.py) and exported to model.json (export_web.py).
 * This file repeats the same steps as the Python code, so it gives the same answers:
 *   1. clean the text              (features.py: normalize)
 *   2. words and letter chunks     (scikit-learn TfidfVectorizer)
 *   3. link and security signals   (features.py: analyze)
 *   4. weighted sum -> probability (scikit-learn LogisticRegression)
 */
(function (root) {
  "use strict";

  const MAX_CHARS = 20000;
  const WC = "\\p{L}\\p{N}_"; // Python's \w (letters, digits, underscore) inside [...]
  // Python's \b knows non-English letters; JavaScript's \b does not. py() swaps in a Python-style \b.
  const UB = `(?:(?<=[${WC}])(?![${WC}])|(?<![${WC}])(?=[${WC}]))`;
  const py = (src, flags) => new RegExp(src.split("\\b").join(UB), flags.includes("u") ? flags : flags + "u");
  const PY_SPACE = new RegExp("[\\t\\n\\v\\f\\r \\x1c-\\x1f\\x85\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000]+", "u");

  // ---------------------------------------------------------------------------
  // Brands and lists (same as features.py)
  // ---------------------------------------------------------------------------
  const BRANDS = {
    paypal: ["paypal.com"], apple: ["apple.com", "icloud.com"],
    microsoft: ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"],
    amazon: ["amazon.com", "amazon.co.uk"], netflix: ["netflix.com"],
    google: ["google.com", "gmail.com", "youtube.com"], facebook: ["facebook.com", "fb.com", "meta.com"],
    instagram: ["instagram.com"], ebay: ["ebay.com"], dhl: ["dhl.com"], fedex: ["fedex.com"],
    chase: ["chase.com"], wellsfargo: ["wellsfargo.com"], bankofamerica: ["bankofamerica.com"],
    linkedin: ["linkedin.com"], dropbox: ["dropbox.com"], docusign: ["docusign.com", "docusign.net"],
    aba: ["ababank.com"], acleda: ["acledabank.com.kh"],
  };
  const BRAND_LABELS = {
    bankofamerica: "Bank of America", wellsfargo: "Wells Fargo", aba: "ABA", dhl: "DHL",
    acleda: "ACLEDA", paypal: "PayPal", ebay: "eBay", linkedin: "LinkedIn", docusign: "DocuSign",
    fedex: "FedEx",
  };
  const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "t.ly"]);
  const SUSPICIOUS_TLDS = new Set(["xyz", "top", "club", "online", "site", "info", "ru", "cn", "tk", "ml",
    "ga", "cf", "gq", "buzz", "work", "click", "link", "live", "icu", "cyou", "rest", "zip"]);
  const HOMOGLYPHS = [["rn", "m"], ["vv", "w"], ["0", "o"], ["1", "l"], ["3", "e"], ["4", "a"],
    ["5", "s"], ["7", "t"], ["@", "a"], ["$", "s"]];

  const URGENCY = ["within \\d+ ?(?:hours|hrs|days)", "\\burgent", "\\bimmediately\\b", "\\bact now\\b",
    "final (?:notice|warning|reminder)", "\\bsuspend", "\\blocked\\b", "\\bdeactivat",
    "unusual (?:activity|sign.?in|login)", "\\bexpire", "as soon as possible",
    "limited time", "failure to", "will be (?:closed|terminated|deleted|disabled)"];
  const CREDENTIALS = ["\\bpassword", "\\blog ?in\\b", "\\bsign ?in\\b", "\\busername", "social security",
    "\\bssn\\b", "credit card", "card (?:number|details)", "\\bcvv\\b", "\\bpin\\b",
    "bank account", "account (?:number|details|information)", "\\botp\\b",
    "verification code", "verify your (?:account|identity|information|details)",
    "confirm your (?:account|identity|information|details)",
    "update your (?:account|payment|billing)"];
  const MONEY = ["\\bwinner\\b", "\\byou (?:have )?won\\b", "\\bprize\\b", "\\blottery\\b", "\\bclaim\\b",
    "\\binheritance\\b", "\\bbeneficiary\\b", "\\brefund\\b", "gift ?card", "\\bbitcoin\\b",
    "wire transfer", "\\bmillion (?:dollars|usd)\\b", "\\$\\s?\\d[\\d,]*\\s*million"];
  const ATTACHMENT = py(`\\b[${WC}-]+\\.(?:exe|scr|zip|rar|7z|js|vbs|bat|cmd|iso|img|html?|docm|xlsm|lnk)\\b`, "gi");

  const URL_RE = () => py("\\b(?:https?://|www\\.)[^\\s<>\"'()\\[\\]{}]+", "gi");
  const ANCHOR_RE = () => /<a\s[^>]*href\s*=\s*["']?([^"' >]+)[^>]*>([\s\S]*?)<\/a>/gi;
  const TAG_RE = () => /<[^>]+>/g;
  const DOMAIN_IN_TEXT = /(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})/i;
  const IP_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

  // ---------------------------------------------------------------------------
  // Cleaning (features.py: normalize)
  // ---------------------------------------------------------------------------
  const ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: "\u00a0", copy: "\u00a9", reg: "\u00ae" };
  const LEGACY = ["amp", "lt", "gt", "quot", "nbsp", "copy", "reg"];
  const CP1252 = { 0x80: 0x20ac, 0x82: 0x201a, 0x83: 0x0192, 0x84: 0x201e, 0x85: 0x2026, 0x86: 0x2020,
    0x87: 0x2021, 0x88: 0x02c6, 0x89: 0x2030, 0x8a: 0x0160, 0x8b: 0x2039, 0x8c: 0x0152, 0x8e: 0x017d,
    0x91: 0x2018, 0x92: 0x2019, 0x93: 0x201c, 0x94: 0x201d, 0x95: 0x2022, 0x96: 0x2013, 0x97: 0x2014,
    0x98: 0x02dc, 0x99: 0x2122, 0x9a: 0x0161, 0x9b: 0x203a, 0x9c: 0x0153, 0x9e: 0x017e, 0x9f: 0x0178 };

  function unescapeHtml(s) {
    if (s.indexOf("&") < 0) return s;
    return s.replace(/&(#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[A-Za-z][A-Za-z0-9]*;?)/g, (m, body) => {
      if (body[0] === "#") {
        const hex = body[1] === "x" || body[1] === "X";
        const num = parseInt(body.replace(/^#[xX]?/, "").replace(";", ""), hex ? 16 : 10);
        if (CP1252[num]) return String.fromCodePoint(CP1252[num]);
        if (num === 0 || num > 0x10ffff || (num >= 0xd800 && num <= 0xdfff)) return "\ufffd";
        return String.fromCodePoint(num);
      }
      const name = body.replace(";", "");
      if (body.endsWith(";") && ENTITIES[name]) return ENTITIES[name];
      for (const legacy of LEGACY) {
        if (name.startsWith(legacy)) return ENTITIES[legacy] + body.slice(legacy.length);
      }
      return m;
    });
  }

  function normalize(text) {
    if (text == null) text = "";
    text = String(text);
    if (text.length > MAX_CHARS) text = Array.from(text).slice(0, MAX_CHARS).join("");
    text = unescapeHtml(text);
    text = text.replace(py("\\b(https?)\\s*:\\s*/\\s*/\\s*", "gi"), (m, p) => p.toLowerCase() + "://");
    text = text.replace(py("\\bwww\\s+\\.\\s*", "gi"), "www.");
    text = text.replace(new RegExp(`(?:https?://|www\\.)[${WC}-]+(?: ?[./\\-?=&] ?[${WC}-]+)*`, "gu"),
      (m) => m.split(" ").join(""));
    text = text.replace(/[ \t]+([,.;:!?%)])/g, "$1");
    text = text.replace(/([($])[ \t]+/g, "$1");
    text = text.replace(py(`([${WC}]) n't\\b`, "g"), "$1n't");
    text = text.replace(py(`([${WC}]) '(s|re|ve|ll|d|m)\\b`, "g"), "$1'$2");
    text = text.replace(/[ \t]{2,}/g, " ");
    return text;
  }

  // ---------------------------------------------------------------------------
  // Domain helpers
  // ---------------------------------------------------------------------------
  function hostOf(url) {
    if (!/^https?:\/\//i.test(url)) url = "http://" + url;
    const rest = url.slice(url.indexOf("://") + 3);
    const netloc = rest.split(/[/?#]/)[0];
    let host = netloc.slice(netloc.lastIndexOf("@") + 1);
    if (host.includes("[") !== host.includes("]")) return { host: "", netloc };
    if (host.startsWith("[")) host = host.slice(1, host.indexOf("]"));
    else host = host.split(":")[0];
    return { host: host.toLowerCase(), netloc };
  }

  function registeredDomain(host) {
    const parts = host.toLowerCase().replace(/^\.+|\.+$/g, "").split(".");
    if (parts.length >= 3 && parts[parts.length - 1].length === 2 &&
        ["co", "com", "org", "net", "gov", "edu", "ac"].includes(parts[parts.length - 2])) {
      return parts.slice(-3).join(".");
    }
    return parts.slice(-2).join(".");
  }

  const isOfficial = (host, brand) => BRANDS[brand].some((d) => host === d || host.endsWith("." + d));
  const brandLabel = (b) => BRAND_LABELS[b] || b.charAt(0).toUpperCase() + b.slice(1);

  function unglyph(s) {
    for (const [fake, real] of HOMOGLYPHS) s = s.split(fake).join(real);
    return s;
  }

  function brandTokens(host) {
    const tokens = host.split(/[.\-]/);
    return Object.keys(BRANDS).filter((b) => tokens.includes(b) || (b.length >= 5 && tokens.some((t) => t.includes(b))));
  }

  function lookalikeBrand(host) {
    const label = registeredDomain(host).split(".")[0];
    if (!label) return null;
    for (const brand of Object.keys(BRANDS)) {
      if (isOfficial(host, brand)) continue;
      const fixed = unglyph(label);
      if (fixed !== label && (fixed === brand || (brand.length >= 5 && fixed.includes(brand)))) return brand;
    }
    return null;
  }

  function mentionedBrands(text, minTimes = 1) {
    const low = text.toLowerCase();
    const found = [];
    for (const brand of Object.keys(BRANDS)) {
      let hits;
      if (brand === "bankofamerica") hits = low.split("bank of america").length - 1;
      else if (brand === "wellsfargo") hits = low.split("wells fargo").length - 1;
      else hits = (low.match(py(`\\b${brand}\\b`, "g")) || []).length;
      if (hits >= minTimes) found.push(brand);
    }
    return found;
  }

  const count = (patterns, text) => patterns.reduce((n, p) => n + (text.match(py(p, "g")) || []).length, 0);

  function matches(patterns, text, limit = 4) {
    const out = [];
    for (const p of patterns) {
      for (const m of text.matchAll(py(p, "g"))) {
        const phrase = m[0].trim();
        if (!out.includes(phrase)) out.push(phrase);
        if (out.length >= limit) return out;
      }
    }
    return out;
  }

  // ---------------------------------------------------------------------------
  // Link and security signals (features.py: analyze)
  // ---------------------------------------------------------------------------
  function analyze(text, featureNames) {
    text = normalize(text);
    const low = text.toLowerCase();
    const flags = [];
    const flag = (group, severity, msg) => {
      if (!flags.some((f) => f[0] === group && f[1] === severity && f[2] === msg)) flags.push([group, severity, msg]);
    };

    const anchors = [...text.matchAll(ANCHOR_RE())].map((m) => [m[1], m[2]]);
    let urls = (text.match(URL_RE()) || []).map((u) => u.replace(/[.,;:!?]+$/, ""));
    urls = urls.concat(anchors.map((a) => a[0]).filter((h) => /^https?:\/\//i.test(h)));
    urls = [...new Set(urls)];

    const f = {};
    for (const k of featureNames) f[k] = 0;
    f["number of links"] = Math.log1p(urls.length);
    const links = [];
    let noHttps = 0;

    for (const url of urls) {
      const { host, netloc } = hostOf(url);
      const notes = [];
      if (!host) continue;
      if (IP_RE.test(host)) {
        f["link uses IP address"] = 1;
        notes.push("IP address instead of a name");
        flag("Links", "high", `Link uses an IP address instead of a domain name: ${url.slice(0, 70)}`);
      }
      if (netloc.includes("@")) {
        f["@ inside link"] = 1;
        notes.push("@ hides the real destination");
        flag("Links", "high", `Link contains @, the real destination is ${host}`);
      }
      const reg = registeredDomain(host);
      if (SHORTENERS.has(reg) || SHORTENERS.has(host)) {
        f["link shortener"] = 1;
        notes.push("shortened link");
        flag("Links", "medium", `Shortened link hides the real address: ${host}`);
      }
      const tld = host.split(".").pop();
      if (SUSPICIOUS_TLDS.has(tld)) {
        f["unusual domain ending"] = 1;
        notes.push(`.${tld} ending`);
        flag("Links", "medium", `Domain ends in .${tld}, common in throwaway phishing sites: ${host}`);
      }
      if (url.toLowerCase().startsWith("http://")) noHttps += 1;
      for (const brand of brandTokens(host)) {
        if (!isOfficial(host, brand)) {
          f["brand name on wrong domain"] = 1;
          notes.push(`${brandLabel(brand)} name, not ${brandLabel(brand)}'s domain`);
          flag("Links", "high", `${brandLabel(brand)} appears in the link, but the site is ${reg}, not ${BRANDS[brand][0]}`);
        }
      }
      const fake = lookalikeBrand(host);
      if (fake) {
        f["lookalike domain"] = 1;
        notes.push(`looks like ${brandLabel(fake)}`);
        flag("Links", "high", `Lookalike domain ${reg} imitates ${BRANDS[fake][0]}`);
      }
      f["longest link length"] = Math.max(f["longest link length"], Math.min(Array.from(url).length, 300) / 100);
      f["most dots in a link host"] = Math.max(f["most dots in a link host"], host.split(".").length - 1);
      f["hyphens in link host"] = Math.max(f["hyphens in link host"], host.split("-").length - 1);
      links.push({ url, host, notes });
    }
    f["links without https"] = Math.log1p(noHttps);

    for (const [href, inner] of anchors) {
      const shown = inner.replace(TAG_RE(), " ").match(DOMAIN_IN_TEXT);
      const target = hostOf(href).host;
      if (shown && target && registeredDomain(shown[1]) !== registeredDomain(target)) {
        f["link text does not match target"] = 1;
        flag("Links", "high", `Link text shows ${shown[1]} but actually goes to ${target}`);
      }
    }

    const hosts = links.map((l) => l.host);
    for (const brand of mentionedBrands(text.replace(TAG_RE(), " ").replace(URL_RE(), " "), 2)) {
      if (hosts.length && !hosts.some((h) => isOfficial(h, brand))) {
        f["brand mentioned, links go elsewhere"] = 1;
        flag("Links", "medium", `Mentions ${brandLabel(brand)}, but no link goes to ${BRANDS[brand][0]}`);
      }
    }

    const plain = low.replace(TAG_RE(), " ").replace(URL_RE(), " ");
    const quote = (list) => list.map((p) => `"${p}"`).join(", ");
    let n = count(URGENCY, plain);
    f["urgent language"] = Math.log1p(n);
    if (n) flag("Content", "medium", "Urgent or threatening language: " + quote(matches(URGENCY, plain)));
    n = count(CREDENTIALS, plain);
    f["asks for credentials"] = Math.log1p(n);
    if (n) flag("Content", "medium", "Asks for login or payment details: " + quote(matches(CREDENTIALS, plain)));
    n = count(MONEY, plain);
    f["money or prize language"] = Math.log1p(n);
    if (n) flag("Content", "medium", "Money, prize or refund bait: " + quote(matches(MONEY, plain)));
    const att = plain.match(ATTACHMENT) || [];
    if (att.length) {
      f["risky attachment name"] = 1;
      flag("Content", "high", "Mentions a risky file type: " + [...new Set(att.slice(0, 3))].join(", "));
    }
    f["exclamation marks"] = Math.log1p(text.split("!").length - 1);
    if (py("<form\\b|<script\\b|<input\\b", "i").test(text)) {
      f["HTML form or script"] = 1;
      flag("Content", "high", "Contains an HTML form or script inside the email");
    }
    return { vector: featureNames.map((k) => f[k]), flags, links };
  }

  // ---------------------------------------------------------------------------
  // Full email source with headers (features.py: split_source)
  // ---------------------------------------------------------------------------
  const KNOWN_HEADERS = new Set(["from", "to", "subject", "date", "received", "return-path", "message-id",
    "authentication-results", "reply-to", "mime-version", "dkim-signature", "content-type",
    "received-spf", "delivered-to"]);

  function looksLikeSource(raw) {
    const head = raw.replace(/^\s+/, "").split("\n\n")[0].replace(/\r/g, "");
    const names = new Set([...head.matchAll(/^([A-Za-z][A-Za-z0-9-]*):/gm)].map((m) => m[1].toLowerCase()));
    let known = 0;
    for (const n of names) if (KNOWN_HEADERS.has(n)) known++;
    return names.has("from") && known >= 3;
  }

  function decodeWords(value) { // =?utf-8?B?...?= and =?utf-8?Q?...?=
    return value.replace(/=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g, (m, charset, enc, data) => {
      try {
        let bytes;
        if (enc.toUpperCase() === "B") bytes = Uint8Array.from(atob(data), (c) => c.charCodeAt(0));
        else bytes = qpBytes(data.replace(/_/g, " "));
        return new TextDecoder(charset.toLowerCase()).decode(bytes);
      } catch (e) { return m; }
    });
  }

  function qpBytes(s) {
    s = s.replace(/=\r?\n/g, "");
    const out = [];
    for (let i = 0; i < s.length; i++) {
      if (s[i] === "=" && /^[0-9A-Fa-f]{2}$/.test(s.slice(i + 1, i + 3))) { out.push(parseInt(s.slice(i + 1, i + 3), 16)); i += 2; }
      else { const b = new TextEncoder().encode(s[i]); out.push(...b); }
    }
    return Uint8Array.from(out);
  }

  function parseMessage(text) {
    text = text.replace(/\r\n/g, "\n");
    const cut = text.indexOf("\n\n");
    const headPart = cut < 0 ? text : text.slice(0, cut);
    const body = cut < 0 ? "" : text.slice(cut + 2);
    const headers = {};
    let last = null;
    for (const line of headPart.split("\n")) {
      if (/^[ \t]/.test(line) && last) { headers[last][headers[last].length - 1] += " " + line.trim(); continue; }
      const m = line.match(/^([^:\s]+):\s*(.*)$/);
      if (!m) continue;
      last = m[1].toLowerCase();
      (headers[last] = headers[last] || []).push(m[2]);
    }
    const get = (name) => (headers[name] ? decodeWords(headers[name][0]) : "");
    const all = (name) => (headers[name] || []).map(decodeWords);
    return { headers, body, get, all };
  }

  function partContent(part) {
    const ctype = part.get("content-type").toLowerCase();
    const charset = (ctype.match(/charset="?([^";\s]+)/) || [])[1] || "utf-8";
    const enc = part.get("content-transfer-encoding").toLowerCase().trim();
    let bytes = null;
    try {
      if (enc === "base64") bytes = Uint8Array.from(atob(part.body.replace(/\s+/g, "")), (c) => c.charCodeAt(0));
      else if (enc === "quoted-printable") bytes = qpBytes(part.body);
      return bytes ? new TextDecoder(charset).decode(bytes) : part.body;
    } catch (e) { return part.body; }
  }

  function findPart(msg, wanted) {
    const ctype = (msg.get("content-type") || "text/plain").toLowerCase();
    if (ctype.startsWith("multipart/")) {
      const boundary = (msg.get("content-type").match(/boundary="?([^";]+)"?/i) || [])[1];
      if (!boundary) return null;
      const pieces = msg.body.split("--" + boundary).slice(1);
      for (const piece of pieces) {
        if (piece.startsWith("--")) break;
        const found = findPart(parseMessage(piece.replace(/^\n/, "")), wanted);
        if (found) return found;
      }
      return null;
    }
    if (/attachment/i.test(msg.get("content-disposition"))) return null;
    return ctype.startsWith("text/" + wanted) ? msg : null;
  }

  function parseaddr(value) {
    const m = value.match(/^\s*(.*?)\s*<([^>]*)>/);
    if (m) return [m[1].replace(/^"|"$/g, "").trim(), m[2].trim()];
    return ["", value.trim()];
  }
  const domainOf = (a) => (a.includes("@") ? a.split("@").pop().toLowerCase().replace(/^[> ]+|[> ]+$/g, "") : "");

  function splitSource(raw) {
    if (!looksLikeSource(raw)) return { body: raw, flags: [], info: null };
    const msg = parseMessage(raw.replace(/^\s+/, ""));
    const plainPart = findPart(msg, "plain");
    const htmlPart = findPart(msg, "html");
    let body = "";
    if (plainPart) {
      body = partContent(plainPart);
      if (htmlPart) {
        const anchors = [...partContent(htmlPart).matchAll(ANCHOR_RE())];
        body += "\n" + anchors.map((a) => `<a href="${a[1]}">${a[2]}</a>`).join("\n");
      }
    } else if (htmlPart) {
      body = partContent(htmlPart);
    }

    const flags = [];
    const authText = msg.all("authentication-results").join(" ").toLowerCase();
    const spfHeader = msg.all("received-spf").join(" ").toLowerCase();
    const meaning = {
      spf: "the sending server is not allowed to send email for this domain",
      dkim: "the digital signature is missing or invalid, so the email may have been forged or changed",
      dmarc: "the domain owner's policy says this email did not really come from them",
    };
    const auth = {};
    for (const check of ["spf", "dkim", "dmarc"]) {
      const m = authText.match(new RegExp(check + "=(\\w+)"));
      let result = m ? m[1] : "none";
      if (check === "spf" && result === "none" && spfHeader) result = spfHeader.trim().split(/\s+/)[0];
      auth[check] = result;
      if (["fail", "softfail", "permerror"].includes(result)) {
        flags.push(["Sender", "high", `${check.toUpperCase()} ${result.toUpperCase()}: ${meaning[check]}`]);
      }
    }
    const [fromName, fromAddr] = parseaddr(msg.get("from"));
    const replyAddr = parseaddr(msg.get("reply-to"))[1];
    const returnAddr = parseaddr(msg.get("return-path"))[1];
    const fromDom = domainOf(fromAddr), replyDom = domainOf(replyAddr), returnDom = domainOf(returnAddr);
    if (replyDom && fromDom && registeredDomain(replyDom) !== registeredDomain(fromDom)) {
      flags.push(["Sender", "high", `Replies go to ${replyAddr}, not to the sender ${fromAddr}`]);
    }
    if (returnDom && fromDom && registeredDomain(returnDom) !== registeredDomain(fromDom)) {
      flags.push(["Sender", "medium", `Return-Path domain ${returnDom} differs from the From domain ${fromDom}`]);
    }
    if (fromDom) {
      for (const brand of mentionedBrands(fromName)) {
        if (!isOfficial(fromDom, brand)) flags.push(["Sender", "high", `Sender name says "${fromName}" but the address is ${fromAddr}`]);
      }
      const fake = lookalikeBrand(fromDom);
      if (fake) flags.push(["Sender", "high", `Sender domain ${fromDom} imitates ${BRANDS[fake][0]}`]);
    }
    const subject = msg.get("subject");
    return { body: subject ? subject + "\n" + body : body, flags, info: { from: fromAddr, auth } };
  }

  // ---------------------------------------------------------------------------
  // Attached files inside a pasted email source (check_file.py: attachments_of_eml)
  // ---------------------------------------------------------------------------
  function filenameOf(part) {
    const pick = (header, key) => {
      const value = part.get(header);
      const star = value.match(new RegExp(key + "\\*=(?:[^']*'[^']*')?\"?([^\";]+)\"?", "i"));
      if (star) { try { return decodeURIComponent(star[1]); } catch (e) { return star[1]; } }
      const m = value.match(new RegExp("(?:^|;)\\s*" + key + "=\"?([^\";]+)\"?", "i"));
      return m ? m[1].trim() : "";
    };
    return pick("content-disposition", "filename") || pick("content-type", "name");
  }

  function collectAttachments(msg, out) {
    const ctype = (msg.get("content-type") || "text/plain").toLowerCase();
    if (ctype.startsWith("multipart/")) {
      const boundary = (msg.get("content-type").match(/boundary="?([^";]+)"?/i) || [])[1];
      if (!boundary) return;
      for (const piece of msg.body.split("--" + boundary).slice(1)) {
        if (piece.startsWith("--")) break;
        collectAttachments(parseMessage(piece.replace(/^\n/, "")), out);
      }
      return;
    }
    const name = filenameOf(msg);
    if (!name) return;
    const enc = msg.get("content-transfer-encoding").toLowerCase().trim();
    let bytes;
    try {
      if (enc === "base64") bytes = Uint8Array.from(atob(msg.body.replace(/\s+/g, "")), (c) => c.charCodeAt(0));
      else if (enc === "quoted-printable") bytes = qpBytes(msg.body);
      else bytes = new TextEncoder().encode(msg.body);
    } catch (e) { bytes = new Uint8Array(0); }
    out.push({ name, bytes });
  }

  function attachmentsOf(raw) {
    if (!looksLikeSource(raw)) return [];
    const out = [];
    collectAttachments(parseMessage(raw.replace(/^\s+/, "")), out);
    return out.slice(0, 20);
  }

  // Add the file reports (filecheck.js) to an email result. A dangerous attachment makes the
  // whole email dangerous, whatever its wording says.
  function addAttachments(r, reports) {
    r.attachments = reports;
    for (const a of reports) {
      for (const [sev, msg] of a.findings) if (sev !== "info") r.flags.push(["Attachments", sev, `${a.name}: ${msg}`]);
    }
    if (reports.some((a) => a.verdict === "dangerous")) {
      r.verdict = "phishing";
      r.explanation = "An attachment is dangerous. Do not open it.";
    } else if (reports.some((a) => a.verdict === "suspicious") && (r.verdict === "legitimate" || r.verdict === "unclear")) {
      r.verdict = "suspicious";
      r.explanation = "An attachment has warning signs. Only open it if you expected it.";
    }
    return r;
  }

  // ---------------------------------------------------------------------------
  // The model: TF-IDF words + letter chunks + signals -> logistic regression
  // ---------------------------------------------------------------------------
  function prepare(model) {
    for (const key of ["word", "char"]) {
      const block = model[key];
      block.index = new Map(block.terms.map((t, i) => [t, i]));
    }
    model.stop = new Set(model.stop_words);
    return model;
  }

  function wordGrams(text, model) {
    const tokens = (text.toLowerCase().match(new RegExp(`[${WC}]{2,}`, "gu")) || []).filter((t) => !model.stop.has(t));
    const [lo, hi] = model.word.ngram;
    const grams = [];
    for (let n = lo; n <= hi; n++) {
      for (let i = 0; i + n <= tokens.length; i++) grams.push(tokens.slice(i, i + n).join(" "));
    }
    return grams;
  }

  function charGrams(text, model) {
    const [lo, hi] = model.char.ngram;
    const grams = [];
    for (const word of text.toLowerCase().split(PY_SPACE)) {
      if (!word) continue;
      const w = Array.from(" " + word + " ");
      for (let n = lo; n <= hi; n++) {
        let offset = 0;
        grams.push(w.slice(offset, offset + n).join(""));
        while (offset + n < w.length) { offset += 1; grams.push(w.slice(offset, offset + n).join("")); }
        if (offset === 0) break;
      }
    }
    return grams;
  }

  // TF-IDF exactly like scikit-learn: count -> 1 + log(count) -> x idf -> scale to length 1
  function tfidf(grams, block) {
    const counts = new Map();
    for (const g of grams) {
      const i = block.index.get(g);
      if (i !== undefined) counts.set(i, (counts.get(i) || 0) + 1);
    }
    const values = new Map();
    let norm = 0;
    for (const [i, c] of counts) {
      const v = (block.sublinear ? 1 + Math.log(c) : c) * block.idf[i];
      values.set(i, v);
      norm += v * v;
    }
    norm = Math.sqrt(norm);
    if (norm > 0) for (const [i, v] of values) values.set(i, v / norm);
    return values;
  }

  function predict(body, model) {
    const clean = normalize(body);
    let z = model.intercept;
    const words = tfidf(wordGrams(clean, model), model.word);
    const contrib = [];
    for (const [i, v] of words) {
      z += v * model.word.coef[i];
      contrib.push([model.word.terms[i], v * model.word.coef[i], i]);
    }
    for (const [i, v] of tfidf(charGrams(clean, model), model.char)) z += v * model.char.coef[i];
    if (model.signals) {
      const s = model.signals;
      const vec = analyze(clean, s.names).vector;
      vec.forEach((x, k) => { z += ((x - s.mean[k]) / s.scale[k]) * s.coef[k]; });
    }
    const prob = 1 / (1 + Math.exp(-z));
    const suspiciousWords = contrib.filter((c) => c[1] > 0).sort((a, b) => b[1] - a[1] || a[2] - b[2]).slice(0, 8).map((c) => c[0]);
    const safeWords = contrib.filter((c) => c[1] < 0).sort((a, b) => a[1] - b[1] || a[2] - b[2]).slice(0, 8).map((c) => c[0]);
    return { prob, suspiciousWords, safeWords };
  }

  // ---------------------------------------------------------------------------
  // Verdict (app.py: decide / check)
  // ---------------------------------------------------------------------------
  const MIN_WORDS = 15;

  function countWords(text) {
    return text.replace(URL_RE(), " ").split(PY_SPACE).filter((w) => (w.match(/\p{L}/gu) || []).length >= 2).length;
  }

  function decide(prob, flags, nWords, hasLinks) {
    const high = flags.filter((f) => f[1] === "high");
    if (nWords < MIN_WORDS && !hasLinks && !flags.length) {
      return ["unclear", `${nWords} word${nWords === 1 ? "" : "s"} is too little to judge. ` +
        `Paste the whole email (at least ${MIN_WORDS} words, or one with a link).`];
    }
    if (prob >= 0.7) return ["phishing", "The model is confident this email is phishing."];
    if (prob >= 0.4) return ["suspicious", "The model is unsure. Check the reasons below before trusting it."];
    if (high.length) return ["suspicious", "The wording looks normal to the model, but the security checks found high-risk signs. Do not click the links."];
    return ["legitimate", "No strong signs of phishing were found."];
  }

  function check(raw, model) {
    const src = splitSource(raw);
    const { prob, suspiciousWords, safeWords } = predict(src.body, model);
    const found = analyze(src.body, model.signals ? model.signals.names : []);
    const order = { Sender: 0, Links: 1, Content: 2 };
    const flags = src.flags.concat(found.flags).sort((a, b) => order[a[0]] - order[b[0]]);
    const [verdict, explanation] = decide(prob, src.flags.concat(found.flags), countWords(src.body), found.links.length > 0);
    return { verdict, explanation, prob, flags, suspiciousWords, safeWords, links: found.links, header: src.info };
  }


  // ---------------------------------------------------------------------------
  // Plain-language explanation: one summary sentence + every check and its result
  // status: ok | warn | bad | info
  // ---------------------------------------------------------------------------
  function explain(r) {
    const pct = Math.round(r.prob * 1000) / 10;
    const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
    const group = (g) => r.flags.filter((f) => f[0] === g);
    const worst = (list) => (list.some((f) => f[1] === "high") ? "bad" : "warn");
    const signs = r.flags.length;
    const high = r.flags.filter((f) => f[1] === "high").length;
    const checks = [];

    // 1. the machine learning model
    const wording = { title: "Wording (machine learning model)", items: [] };
    if (r.prob >= 0.7) {
      wording.status = "bad";
      wording.detail = `Reads like the phishing emails the model learned from (${pct}% phishing score).`;
    } else if (r.prob >= 0.4) {
      wording.status = "warn";
      wording.detail = `Mixed: partly like phishing, partly like normal email (${pct}% phishing score).`;
    } else {
      wording.status = "ok";
      wording.detail = `Reads like normal email (${pct}% phishing score).`;
    }
    // show the words that support the verdict (the other direction confuses more than it explains)
    if (r.prob >= 0.4 && r.suspiciousWords.length) {
      wording.items.push("Words that made it look like phishing: " + r.suspiciousWords.slice(0, 6).join(", "));
    } else if (r.prob < 0.4 && r.safeWords.length) {
      wording.items.push("Words that made it look like normal email: " + r.safeWords.slice(0, 6).join(", "));
    }
    checks.push(wording);

    // 2. links
    const linkFlags = group("Links");
    const hosts = [...new Set(r.links.map((l) => l.host))];
    if (!hosts.length) {
      checks.push({ title: "Links", status: "ok", detail: "No links in the email.", items: [] });
    } else if (!linkFlags.length) {
      checks.push({ title: "Links", status: "ok",
        detail: `${plural(hosts.length, "link")}, nothing suspicious found: ${hosts.join(", ")}.`, items: [] });
    } else {
      checks.push({ title: "Links", status: worst(linkFlags),
        detail: `${plural(hosts.length, "link")}, problems found:`, items: linkFlags.map((f) => f[2]) });
    }

    // 3. wording rules: pressure, requests, bait, files
    const content = group("Content");
    if (!content.length) {
      checks.push({ title: "Pressure and requests", status: "ok", items: [],
        detail: "No urgent threats, no requests for passwords or payment, no prize or money bait, no risky file names in the text." });
    } else {
      checks.push({ title: "Pressure and requests", status: worst(content), detail: "Found:", items: content.map((f) => f[2]) });
    }

    // 4. sender headers
    const sender = group("Sender");
    if (!r.header) {
      checks.push({ title: "Sender", status: "info", items: [],
        detail: "Not checked. Paste the full email source (in Gmail: More > Show original) to check SPF, DKIM, DMARC and the reply address." });
    } else {
      const a = r.header.auth;
      const auth = `SPF ${a.spf}, DKIM ${a.dkim}, DMARC ${a.dmarc}`.toUpperCase();
      const unverified = a.spf === "none" && a.dkim === "none" && a.dmarc === "none";
      if (!sender.length && unverified) {
        checks.push({ title: "Sender", status: "info", items: [],
          detail: `${auth}. The headers have no authentication results, so the sender ${r.header.from} cannot be verified.` });
      } else if (!sender.length) {
        checks.push({ title: "Sender", status: "ok", items: [], detail: `${auth}. The sender ${r.header.from} looks genuine.` });
      } else {
        checks.push({ title: "Sender", status: worst(sender), detail: `${auth}. Problems found:`, items: sender.map((f) => f[2]) });
      }
    }

    // 5. attached files (filecheck.js)
    const files = r.attachments || [];
    const fileWord = { dangerous: "dangerous", suspicious: "warning signs", clean: "no threats found" };
    if (!files.length) {
      checks.push({ title: "Attachments", status: "info", items: [],
        detail: "No attachment. Use Attach file, or paste the full email source with its attachments." });
    } else {
      const status = files.some((a) => a.verdict === "dangerous") ? "bad"
        : files.some((a) => a.verdict === "suspicious") ? "warn" : "ok";
      checks.push({ title: "Attachments", status, detail: `${plural(files.length, "file")} checked (details below):`,
        items: files.map((a) => `${a.name} (${a.type}): ${fileWord[a.verdict]}`) });
    }

    // summary sentence
    const badFiles = files.filter((a) => a.verdict === "dangerous").map((a) => a.name);
    const warnFiles = files.filter((a) => a.verdict === "suspicious").map((a) => a.name);
    const emailHigh = r.flags.filter((f) => f[1] === "high" && f[0] !== "Attachments").length;
    let summary;
    if (badFiles.length) {
      summary = `The attachment ${badFiles.join(", ")} ${badFiles.length === 1 ? "is" : "are"} dangerous. Do not open ${badFiles.length === 1 ? "it" : "them"}.` +
        (r.prob >= 0.7 ? " The wording also matches phishing emails." : "");
    } else if (r.verdict === "suspicious" && r.prob < 0.4 && !emailHigh && warnFiles.length) {
      summary = `The wording looks normal, but the attachment ${warnFiles.join(", ")} has warning signs. Only open it if you expected it.`;
    } else if (r.verdict === "phishing") {
      summary = "The wording strongly matches phishing emails" + (signs ? ` and ${plural(signs, "warning sign")} ${signs === 1 ? "was" : "were"} found.` : ".");
    } else if (r.verdict === "suspicious" && r.prob >= 0.4) {
      summary = "The model is unsure about the wording" + (signs ? ` and ${plural(signs, "warning sign")} ${signs === 1 ? "was" : "were"} found.` : ". Be careful with it.");
    } else if (r.verdict === "suspicious") {
      summary = `The wording looks normal, but ${plural(emailHigh, "high-risk sign")} ${emailHigh === 1 ? "was" : "were"} found. Do not click the links.`;
    } else {
      summary = "The wording reads like normal email and " + (signs ? "only minor warnings were found." : "no warning signs were found.");
    }
    return { summary, checks };
  }

  const API = { prepare, normalize, analyze, splitSource, predict, check, explain, countWords, attachmentsOf, addAttachments };
  if (typeof module !== "undefined" && module.exports) module.exports = API;
  else root.Detector = API;
})(typeof window !== "undefined" ? window : globalThis);
