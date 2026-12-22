/*
 * filecheck.js - checks an attached file without opening or running it.
 *
 * The file never leaves the browser. It is read as raw bytes and inspected:
 *   1. the file name       (double extension, program endings, hidden characters)
 *   2. the real file type  (from the first bytes, not from the name)
 *   3. what is inside      (macros, JavaScript, hidden files, auto-run actions, links)
 * check_file.py does exactly the same in Python and gives the same answers.
 * This is not a virus scanner: it looks for the tricks attackers use, not for known viruses.
 */
(function (root) {
  "use strict";

  const PROGRAM = new Set(["exe", "scr", "com", "pif", "bat", "cmd", "msi", "dll", "cpl", "jar", "js", "jse",
    "vbs", "vbe", "wsf", "wsh", "hta", "ps1", "lnk", "reg", "sct", "chm", "appx", "msix"]);
  const DISK = new Set(["iso", "img", "vhd", "vhdx"]);
  const MACRO = new Set(["docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "sldm"]);
  const ARCHIVE = new Set(["zip", "rar", "7z", "gz", "tgz", "tar", "cab"]);
  const WEB = new Set(["html", "htm", "shtml", "xhtml", "svg", "mht", "mhtml"]);
  const BAIT = new Set(["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg",
    "png", "gif", "bmp", "mp3", "mp4", "mov", "wav"]);

  const TYPE_LABEL = {
    exe: "Windows program", elf: "Linux program", pdf: "PDF document", zip: "ZIP archive",
    office: "Office document", jar: "Java program", ole: "old Office document or installer",
    rar: "RAR archive", "7z": "7-Zip archive", gzip: "GZIP archive", lnk: "Windows shortcut",
    iso: "disk image", jpeg: "JPEG image", png: "PNG image", gif: "GIF image", webp: "WEBP image",
    rtf: "RTF document", text: "text file", unknown: "unknown data", empty: "empty file",
  };
  // which real types are normal for each file ending
  const EXPECT = {};
  const expect = (exts, types) => exts.split(" ").forEach((e) => { EXPECT[e] = types.split(" "); });
  expect("pdf", "pdf");
  expect("doc", "ole rtf");
  expect("xls ppt msi", "ole");
  expect("docx xlsx pptx docm dotm xlsm xltm xlam pptm potm ppam sldm", "office");
  expect("zip", "zip office jar");
  expect("jar", "jar zip");
  expect("rar", "rar");
  expect("7z", "7z");
  expect("gz tgz", "gzip");
  expect("exe dll scr com cpl", "exe");
  expect("lnk", "lnk");
  expect("iso", "iso");
  expect("jpg jpeg", "jpeg");
  expect("png", "png");
  expect("gif", "gif");
  expect("webp", "webp");
  expect("rtf", "rtf");
  expect("txt csv html htm svg xml json eml js vbs ps1 bat cmd hta", "text");
  const RUNNABLE = new Set(["exe", "elf", "lnk", "jar"]);

  const LIMIT = 5000000; // never unpack more than 5 MB from one part (protects against zip bombs)

  // ---------------------------------------------------------------------------
  // bytes helpers
  // ---------------------------------------------------------------------------
  function latin1(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i += 32768) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 32768));
    return s;
  }
  const utf8 = (bytes) => new TextDecoder("utf-8").decode(bytes);
  const startsWith = (b, sig, at = 0) => sig.every((x, i) => b[at + i] === x);
  const ascii = (s) => Array.from(s, (c) => c.charCodeAt(0));
  const u16 = (b, i) => b[i] | (b[i + 1] << 8);
  const u32 = (b, i) => (b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24)) >>> 0;

  function indexOfBytes(b, sig, from = 0) {
    outer: for (let i = from; i <= b.length - sig.length; i++) {
      for (let j = 0; j < sig.length; j++) if (b[i + j] !== sig[j]) continue outer;
      return i;
    }
    return -1;
  }

  async function inflate(data, format) { // format: "deflate" (zlib, PDF) or "deflate-raw" (ZIP)
    try {
      const stream = new Blob([data]).stream().pipeThrough(new DecompressionStream(format));
      const reader = stream.getReader();
      const parts = [];
      let total = 0;
      for (;;) {
        let step;
        try { step = await reader.read(); } catch (e) { break; } // damaged data: keep what was unpacked
        if (step.done) break;
        parts.push(step.value);
        total += step.value.length;
        if (total >= LIMIT) { reader.cancel().catch(() => {}); break; }
      }
      const out = new Uint8Array(Math.min(total, LIMIT));
      let at = 0;
      for (const p of parts) {
        const take = Math.min(p.length, out.length - at);
        out.set(p.subarray(0, take), at);
        at += take;
        if (at >= out.length) break;
      }
      return out;
    } catch (e) {
      return new Uint8Array(0);
    }
  }

  async function sha256(bytes) {
    const digest = await crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(digest), (x) => x.toString(16).padStart(2, "0")).join("");
  }

  // ---------------------------------------------------------------------------
  // 1. the name
  // ---------------------------------------------------------------------------
  function extOf(name) {
    const base = name.split(/[\\/]/).pop();
    const dot = base.lastIndexOf(".");
    return dot > 0 ? base.slice(dot + 1).toLowerCase().trim() : "";
  }

  function nameFindings(name, inside) {
    const out = [];
    const base = name.split(/[\\/]/).pop();
    const ext = extOf(base);
    const where = inside ? `${inside}: ${base}` : "";
    const say = (sev, own, nested) => out.push([sev, inside ? `${where} ${nested}` : own]);
    if (/[\u202a-\u202e\u2066-\u2069]/.test(base)) {
      say("high", "The name contains a hidden right-to-left character that reverses how the ending is shown",
        "has a hidden right-to-left character in its name");
    }
    if (/\s{4,}\.[A-Za-z0-9]+$/.test(base)) {
      say("high", "Many spaces push the real ending of the name out of sight", "hides its real ending behind spaces");
    }
    const parts = base.toLowerCase().split(".").map((p) => p.trim());
    const bait = parts.length >= 3 ? parts[parts.length - 2] : "";
    const risky = PROGRAM.has(ext) || DISK.has(ext) || ARCHIVE.has(ext) || WEB.has(ext);
    if (BAIT.has(bait) && risky) {
      say("high", `Double extension: it looks like a .${bait} file, but it is really a .${ext} file`,
        `uses a double extension (looks like .${bait}, really .${ext})`);
    }
    if (PROGRAM.has(ext)) {
      say("high", `.${ext} is a program or script file: it runs code on your computer when opened`,
        "is a program or script file");
    } else if (DISK.has(ext)) {
      say("medium", `.${ext} is a disk image: attackers use it to slip programs past email filters`,
        "is a disk image inside another file");
    } else if (MACRO.has(ext)) {
      say("medium", `.${ext} is a macro-enabled Office file: it can carry code that runs when you click Enable content`,
        "is a macro-enabled Office file");
    } else if (WEB.has(ext)) {
      say("medium", `.${ext} files open a web page from your own computer, a common way to show fake sign-in pages`,
        "is a web page file");
    } else if (ARCHIVE.has(ext) && inside) {
      say("medium", "", "is an archive inside an archive, a trick to hide files from filters");
    }
    return out;
  }

  // ---------------------------------------------------------------------------
  // 2. the real type, from the first bytes
  // ---------------------------------------------------------------------------
  function looksLikeText(b) {
    const n = Math.min(b.length, 4096);
    let control = 0;
    for (let i = 0; i < n; i++) {
      const x = b[i];
      if (x === 0) return false;
      if (x < 9 || (x > 13 && x < 32 && x !== 27)) control++;
    }
    return control <= n * 0.05;
  }

  function sniff(b) {
    if (!b.length) return "empty";
    if (startsWith(b, [0x4d, 0x5a])) return "exe";
    if (startsWith(b, [0x7f, 0x45, 0x4c, 0x46])) return "elf";
    if (indexOfBytes(b.subarray(0, 1024), ascii("%PDF")) >= 0) return "pdf";
    if (startsWith(b, [0x50, 0x4b, 0x03, 0x04]) || startsWith(b, [0x50, 0x4b, 0x05, 0x06])) return "zip";
    if (startsWith(b, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) return "ole";
    if (startsWith(b, ascii("Rar!"))) return "rar";
    if (startsWith(b, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return "7z";
    if (startsWith(b, [0x1f, 0x8b])) return "gzip";
    if (startsWith(b, [0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00])) return "lnk";
    if (b.length > 0x8006 && startsWith(b, ascii("CD001"), 0x8001)) return "iso";
    if (startsWith(b, [0xff, 0xd8, 0xff])) return "jpeg";
    if (startsWith(b, [0x89, 0x50, 0x4e, 0x47])) return "png";
    if (startsWith(b, ascii("GIF8"))) return "gif";
    if (startsWith(b, ascii("RIFF")) && startsWith(b, ascii("WEBP"), 8)) return "webp";
    if (startsWith(b, ascii("{\\rtf"))) return "rtf";
    if (looksLikeText(b)) return "text";
    return "unknown";
  }

  // ---------------------------------------------------------------------------
  // 3. what is inside
  // ---------------------------------------------------------------------------
  function listZip(b) {
    let end = -1;
    for (let i = b.length - 22; i >= Math.max(0, b.length - 65557); i--) {
      if (b[i] === 0x50 && b[i + 1] === 0x4b && b[i + 2] === 0x05 && b[i + 3] === 0x06) { end = i; break; }
    }
    if (end < 0) return null;
    const count = u16(b, end + 10);
    let at = u32(b, end + 16);
    const entries = [];
    for (let k = 0; k < count && k < 2000; k++) {
      if (at + 46 > b.length || u32(b, at) !== 0x02014b50) break;
      const flags = u16(b, at + 8), method = u16(b, at + 10);
      const csize = u32(b, at + 20);
      const nlen = u16(b, at + 28), xlen = u16(b, at + 30), clen = u16(b, at + 32);
      const local = u32(b, at + 42);
      const raw = b.subarray(at + 46, at + 46 + nlen);
      const name = flags & 0x800 ? utf8(raw) : latin1(raw);
      entries.push({ name, encrypted: (flags & 1) === 1, method, csize, local });
      at += 46 + nlen + xlen + clen;
    }
    return entries;
  }

  async function readZipEntry(b, e) {
    if (e.encrypted || e.local + 30 > b.length || u32(b, e.local) !== 0x04034b50) return new Uint8Array(0);
    const start = e.local + 30 + u16(b, e.local + 26) + u16(b, e.local + 28);
    const data = b.subarray(start, start + e.csize);
    if (e.method === 0) return data.subarray(0, LIMIT);
    if (e.method === 8) return inflate(data, "deflate-raw");
    return new Uint8Array(0);
  }

  const REMOTE = { attachedTemplate: "template", oleObject: "object", frame: "web frame", subDocument: "sub-document" };

  async function inspectZip(b, entries, add, links) {
    const names = entries.map((e) => e.name);
    const files = entries.filter((e) => !e.name.endsWith("/"));
    if (names.includes("[Content_Types].xml")) {
      if (names.some((n) => n.toLowerCase().endsWith("vbaproject.bin"))) {
        add("high", "Contains macros (VBA code) that run when you click Enable content");
      }
      for (const e of files.filter((x) => x.name.toLowerCase().endsWith(".rels")).slice(0, 60)) {
        const xml = utf8(await readZipEntry(b, e));
        for (const m of xml.matchAll(/<Relationship\s[^>]*>/g)) {
          const tag = m[0];
          const attr = (k) => ((tag.match(new RegExp(k + '\\s*=\\s*"([^"]*)"')) || [])[1] || "");
          if (attr("TargetMode") !== "External") continue;
          const kind = attr("Type").split("/").pop();
          const target = attr("Target").replace(/&amp;/g, "&");
          if (REMOTE[kind]) add("high", `Loads a ${REMOTE[kind]} from the internet when opened: ${target.slice(0, 80)}`);
          if (/^https?:\/\//i.test(target)) links.push(target);
        }
      }
      const embedded = files.filter((e) => /\/embeddings\//i.test(e.name));
      if (embedded.length) {
        add("medium", "Has another file embedded inside it: " + embedded.slice(0, 3).map((e) => e.name.split("/").pop()).join(", "));
        for (const e of embedded.slice(0, 5)) for (const f of nameFindings(e.name, "Embedded file")) add(f[0], f[1]);
      }
      const doc = files.find((e) => e.name === "word/document.xml");
      if (doc && /DDEAUTO|instrText[^>]*>\s*DDE(?![A-Za-z0-9])/.test(utf8(await readZipEntry(b, doc)))) {
        add("high", "Uses a DDE field that can run a command when the document opens");
      }
      return "office";
    }
    const isJar = names.includes("META-INF/MANIFEST.MF") && names.some((n) => n.endsWith(".class"));
    if (isJar) add("high", "Contains a Java program (.class files) that runs if Java is installed");
    if (files.some((e) => e.encrypted)) add("medium", "Password-protected archive: email filters cannot look inside it");
    let reported = 0;
    for (const e of files) {
      for (const f of nameFindings(e.name, "Inside the archive")) {
        if (reported < 5) add(f[0], f[1]);
        reported++;
      }
    }
    const shown = files.slice(0, 5).map((e) => e.name).join(", ") + (files.length > 5 ? ", ..." : "");
    add("info", `Contains ${files.length} file${files.length === 1 ? "" : "s"}: ${shown}`);
    return isJar ? "jar" : "zip";
  }

  async function inspectPdf(b, add, links) {
    const raw = latin1(b);
    let all = raw;
    const re = /(?<!end)stream\r?\n/g;
    let m, streams = 0, unpacked = 0;
    while ((m = re.exec(raw)) && streams < 300 && unpacked < LIMIT * 4) {
      const head = raw.slice(Math.max(0, m.index - 400), m.index);
      const dict = head.slice(head.lastIndexOf("<<"));
      const from = m.index + m[0].length;
      const stop = raw.indexOf("endstream", from);
      if (stop < 0) break;
      if (/\/FlateDecode/.test(dict)) {
        const out = await inflate(b.subarray(from, stop), "deflate");
        all += "\n" + latin1(out);
        unpacked += out.length;
        streams++;
      }
      re.lastIndex = stop + 9;
    }
    // PDF names may hide letters as #xx codes: /J#61vaScript is /JavaScript
    const text = all.replace(/#([0-9A-Fa-f]{2})/g, (s, h) => String.fromCharCode(parseInt(h, 16)));
    const has = (pattern) => new RegExp(pattern).test(text);
    if (has("/JavaScript(?![A-Za-z0-9])|/JS(?![A-Za-z0-9])")) add("high", "Contains JavaScript that can run inside the PDF reader");
    if (has("/Launch(?![A-Za-z0-9])")) add("high", "Can launch a program or command on your computer");
    if (has("/OpenAction(?![A-Za-z0-9])|/AA(?![A-Za-z0-9])")) add("medium", "Does something automatically as soon as it is opened");
    if (has("/EmbeddedFile(?![A-Za-z0-9])")) {
      add("medium", "Has another file hidden inside it");
      const hidden = [...new Set([...text.matchAll(/\/(?:UF|F)\s*\(([^)]{1,100})\)/g)].map((x) => x[1]))];
      for (const n of hidden.slice(0, 5)) for (const f of nameFindings(n, "Hidden file")) add(f[0], f[1]);
    }
    if (has("/SubmitForm(?![A-Za-z0-9])")) add("medium", "Has a form that sends what you type to a website");
    if (has("/Encrypt(?![A-Za-z0-9])")) add("medium", "The PDF is encrypted, so parts of it cannot be checked");
    for (const u of text.matchAll(/\/URI\s*\(([^)]*)\)/g)) links.push(u[1]);
  }

  const SCRIPT_SIGNS = [
    ["powershell[^\\n]{0,80}\\s-e(?:nc|ncodedcommand)?\\s", "runs PowerShell with hidden (encoded) commands"],
    ["FromBase64String", "decodes hidden data"],
    ["DownloadString|DownloadFile|Invoke-WebRequest|bitsadmin|(?:curl|wget)\\s+https?:", "downloads something from the internet"],
    ["Invoke-Expression|(?<![A-Za-z0-9])IEX(?![A-Za-z0-9])", "runs code that it builds while running"],
    ["WScript\\.Shell|Shell\\.Application|ShellExecute", "starts other programs"],
    ["certutil[^\\n]{0,40}-decode|mshta(?:\\.exe)?\\s|regsvr32|rundll32", "uses Windows tools that malware often abuses"],
  ];

  function inspectText(text, ext, add, links) {
    const web = WEB.has(ext) || /<html|<svg|<form/i.test(text.slice(0, 5000));
    for (const [pattern, what] of SCRIPT_SIGNS) {
      if (new RegExp(pattern, "i").test(text)) add("high", "The content " + what);
    }
    if (!web) return;
    if (/<input[^>]*type\s*=\s*["']?password/i.test(text)) {
      add("high", "Has a password box: a sign-in page sent as a file is almost always fake");
    } else if (/<form(?![A-Za-z0-9])/i.test(text)) {
      add("medium", "Has a form that sends what you type to a website");
    }
    if (/atob\s*\(|base64,/i.test(text) && /new\s+Blob|msSaveOrOpenBlob|\.download\s*=|createObjectURL/i.test(text)) {
      add("high", "Builds a hidden file inside the page and downloads it (HTML smuggling)");
    }
    if (/http-equiv\s*=\s*["']?refresh|location(?:\.href)?\s*=\s*["']https?:|location\.replace\s*\(/i.test(text)) {
      add("medium", "Sends you to another website as soon as it opens");
    }
    if (/<script(?![A-Za-z0-9])/i.test(text)) add("medium", "Runs JavaScript when opened");
    for (const u of text.matchAll(/(?:href|action|src)\s*=\s*["']?(https?:\/\/[^"' >]+)/gi)) links.push(u[1]);
  }

  // ---------------------------------------------------------------------------
  // main entry: inspect(name, bytes) -> report
  // ---------------------------------------------------------------------------
  async function inspect(name, bytes, detector) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const findings = [];
    const add = (sev, msg) => { if (!findings.some((f) => f[0] === sev && f[1] === msg)) findings.push([sev, msg]); };
    const links = [];
    const ext = extOf(name);

    for (const f of nameFindings(name, "")) add(f[0], f[1]);

    let type = sniff(b);
    if (type === "zip") {
      const entries = listZip(b);
      if (entries) type = await inspectZip(b, entries, add, links);
      else add("medium", "The archive is damaged, so its content cannot be checked");
    } else if (type === "pdf") {
      await inspectPdf(b, add, links);
    } else if (type === "ole") {
      if (indexOfBytes(b, ascii("_VBA_PROJECT").flatMap((c) => [c, 0])) >= 0) {
        add("high", "Contains macros (VBA code) that run when you click Enable content");
      }
    } else if (type === "rtf") {
      const text = latin1(b);
      if (/\\objupdate/.test(text)) add("high", "Has an embedded object set to run automatically");
      else if (/\\objdata|\\object(?![A-Za-z])/.test(text)) add("medium", "Has an embedded object, a common way to hide exploits in RTF files");
    } else if (type === "text") {
      inspectText(utf8(b.subarray(0, LIMIT)), ext, add, links);
    }

    // the name and the content must agree
    const label = TYPE_LABEL[type];
    if (RUNNABLE.has(type) && !(EXPECT[ext] || []).includes(type) && !PROGRAM.has(ext)) {
      add("high", ext ? `Pretends to be a .${ext} file, but the content is a ${label}` : `The content is a ${label}`);
    } else if (EXPECT[ext] && !EXPECT[ext].includes(type) && !["unknown", "empty"].includes(type)) {
      add("medium", `The name says .${ext}, but the content is ${/^[aeiou]/i.test(label) ? "an" : "a"} ${label}`);
    }
    if (type === "empty") add("info", "The file is empty");

    // links found inside the file get the same link checks as links in an email
    const unique = [...new Set(links.map((u) => u.trim()).filter((u) => /^https?:\/\//i.test(u)))].slice(0, 20);
    const hosts = [];
    if (unique.length && detector) {
      const found = detector.analyze(unique.join("\n"), []);
      for (const l of found.links) if (!hosts.includes(l.host)) hosts.push(l.host);
      for (const f of found.flags) if (f[0] === "Links") add(f[1], f[2]);
      add("info", `${hosts.length} link${hosts.length === 1 ? "" : "s"} inside: ${hosts.slice(0, 5).join(", ")}`);
    }

    const rank = { high: 0, medium: 1, info: 2 };
    const ordered = findings.map((f, i) => [f, i]).sort((x, y) => rank[x[0][0]] - rank[y[0][0]] || x[1] - y[1]).map((x) => x[0]);
    const verdict = ordered.some((f) => f[0] === "high") ? "dangerous"
      : ordered.some((f) => f[0] === "medium") ? "suspicious" : "clean";
    return { name, size: b.length, type: label, sha256: await sha256(b), verdict, findings: ordered, links: hosts };
  }

  const API = { inspect, sniff, extOf };
  if (typeof module !== "undefined" && module.exports) module.exports = API;
  else root.FileCheck = API;
})(typeof window !== "undefined" ? window : globalThis);
