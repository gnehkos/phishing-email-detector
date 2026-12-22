"""
check_file.py - checks an email attachment without opening or running it.

Double-click this file and choose one or more files, or run:  python check_file.py file1 file2
A saved email (.eml) is opened and every attachment inside it is checked.

The same checks run on the website (docs/filecheck.js); both give the same answers.
What it looks at:
  1. the file name       double extension (invoice.pdf.exe), program endings, hidden characters
  2. the real file type  read from the first bytes, so a renamed program is caught
  3. what is inside      macros, JavaScript, auto-run actions, hidden files, password boxes,
                         remote templates, links (links get the same checks as links in an email)
It is not a virus scanner: it finds the tricks attackers use, not known viruses.
"""
import hashlib
import re
import sys
import zlib
from pathlib import Path

from setup_env import ensure_env, pause_and_exit

if __name__ == "__main__":
    ensure_env(__file__)  # features.py needs the project's Python environment

from features import analyze  # noqa: E402  (the link checks shared with the email detector)

PROGRAM = {"exe", "scr", "com", "pif", "bat", "cmd", "msi", "dll", "cpl", "jar", "js", "jse",
           "vbs", "vbe", "wsf", "wsh", "hta", "ps1", "lnk", "reg", "sct", "chm", "appx", "msix"}
DISK = {"iso", "img", "vhd", "vhdx"}
MACRO = {"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "sldm"}
ARCHIVE = {"zip", "rar", "7z", "gz", "tgz", "tar", "cab"}
WEB = {"html", "htm", "shtml", "xhtml", "svg", "mht", "mhtml"}
BAIT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg",
        "png", "gif", "bmp", "mp3", "mp4", "mov", "wav"}

TYPE_LABEL = {
    "exe": "Windows program", "elf": "Linux program", "pdf": "PDF document", "zip": "ZIP archive",
    "office": "Office document", "jar": "Java program", "ole": "old Office document or installer",
    "rar": "RAR archive", "7z": "7-Zip archive", "gzip": "GZIP archive", "lnk": "Windows shortcut",
    "iso": "disk image", "jpeg": "JPEG image", "png": "PNG image", "gif": "GIF image", "webp": "WEBP image",
    "rtf": "RTF document", "text": "text file", "unknown": "unknown data", "empty": "empty file",
}
EXPECT = {}
for _exts, _types in [
    ("pdf", "pdf"), ("doc", "ole rtf"), ("xls ppt msi", "ole"),
    ("docx xlsx pptx docm dotm xlsm xltm xlam pptm potm ppam sldm", "office"),
    ("zip", "zip office jar"), ("jar", "jar zip"), ("rar", "rar"), ("7z", "7z"), ("gz tgz", "gzip"),
    ("exe dll scr com cpl", "exe"), ("lnk", "lnk"), ("iso", "iso"), ("jpg jpeg", "jpeg"), ("png", "png"),
    ("gif", "gif"), ("webp", "webp"), ("rtf", "rtf"),
    ("txt csv html htm svg xml json eml js vbs ps1 bat cmd hta", "text"),
]:
    for _e in _exts.split():
        EXPECT[_e] = _types.split()
RUNNABLE = {"exe", "elf", "lnk", "jar"}

LIMIT = 5_000_000  # never unpack more than 5 MB from one part (protects against zip bombs)


# ---------------------------------------------------------------------------
# bytes helpers
# ---------------------------------------------------------------------------
def latin1(data):
    return data.decode("latin-1")


def utf8(data):
    return data.decode("utf-8-sig", "replace")


def u16(b, i):
    return int.from_bytes(b[i:i + 2], "little")


def u32(b, i):
    return int.from_bytes(b[i:i + 4], "little")


def inflate(data, raw):
    try:
        d = zlib.decompressobj(-15 if raw else 15)
        return d.decompress(bytes(data), LIMIT)
    except zlib.error:
        return b""


# ---------------------------------------------------------------------------
# 1. the name
# ---------------------------------------------------------------------------
def ext_of(name):
    base = re.split(r"[\\/]", name)[-1]
    dot = base.rfind(".")
    return base[dot + 1:].lower().strip() if dot > 0 else ""


def name_findings(name, inside):
    out = []
    base = re.split(r"[\\/]", name)[-1]
    ext = ext_of(base)

    def say(sev, own, nested):
        out.append((sev, f"{inside}: {base} {nested}" if inside else own))

    if re.search("[\u202a-\u202e\u2066-\u2069]", base):
        say("high", "The name contains a hidden right-to-left character that reverses how the ending is shown",
            "has a hidden right-to-left character in its name")
    if re.search(r"\s{4,}\.[A-Za-z0-9]+$", base):
        say("high", "Many spaces push the real ending of the name out of sight", "hides its real ending behind spaces")
    parts = [p.strip() for p in base.lower().split(".")]
    bait = parts[-2] if len(parts) >= 3 else ""
    risky = ext in PROGRAM or ext in DISK or ext in ARCHIVE or ext in WEB
    if bait in BAIT and risky:
        say("high", f"Double extension: it looks like a .{bait} file, but it is really a .{ext} file",
            f"uses a double extension (looks like .{bait}, really .{ext})")
    if ext in PROGRAM:
        say("high", f".{ext} is a program or script file: it runs code on your computer when opened",
            "is a program or script file")
    elif ext in DISK:
        say("medium", f".{ext} is a disk image: attackers use it to slip programs past email filters",
            "is a disk image inside another file")
    elif ext in MACRO:
        say("medium", f".{ext} is a macro-enabled Office file: it can carry code that runs when you click Enable content",
            "is a macro-enabled Office file")
    elif ext in WEB:
        say("medium", f".{ext} files open a web page from your own computer, a common way to show fake sign-in pages",
            "is a web page file")
    elif ext in ARCHIVE and inside:
        say("medium", "", "is an archive inside an archive, a trick to hide files from filters")
    return out


# ---------------------------------------------------------------------------
# 2. the real type, from the first bytes
# ---------------------------------------------------------------------------
def looks_like_text(b):
    n = min(len(b), 4096)
    control = 0
    for x in b[:n]:
        if x == 0:
            return False
        if x < 9 or (13 < x < 32 and x != 27):
            control += 1
    return control <= n * 0.05


def sniff(b):
    if not b:
        return "empty"
    if b.startswith(b"MZ"):
        return "exe"
    if b.startswith(b"\x7fELF"):
        return "elf"
    if b"%PDF" in b[:1024]:
        return "pdf"
    if b.startswith(b"PK\x03\x04") or b.startswith(b"PK\x05\x06"):
        return "zip"
    if b.startswith(bytes.fromhex("d0cf11e0a1b11ae1")):
        return "ole"
    if b.startswith(b"Rar!"):
        return "rar"
    if b.startswith(bytes.fromhex("377abcaf271c")):
        return "7z"
    if b.startswith(b"\x1f\x8b"):
        return "gzip"
    if b.startswith(bytes.fromhex("4c00000001140200")):
        return "lnk"
    if len(b) > 0x8006 and b[0x8001:0x8006] == b"CD001":
        return "iso"
    if b.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if b.startswith(b"\x89PNG"):
        return "png"
    if b.startswith(b"GIF8"):
        return "gif"
    if b.startswith(b"RIFF") and b[8:12] == b"WEBP":
        return "webp"
    if b.startswith(b"{\\rtf"):
        return "rtf"
    if looks_like_text(b):
        return "text"
    return "unknown"


# ---------------------------------------------------------------------------
# 3. what is inside
# ---------------------------------------------------------------------------
def list_zip(b):
    end = -1
    for i in range(len(b) - 22, max(0, len(b) - 65557) - 1, -1):
        if b[i:i + 4] == b"PK\x05\x06":
            end = i
            break
    if end < 0:
        return None
    count = u16(b, end + 10)
    at = u32(b, end + 16)
    entries = []
    for _ in range(min(count, 2000)):
        if at + 46 > len(b) or u32(b, at) != 0x02014B50:
            break
        flags, method = u16(b, at + 8), u16(b, at + 10)
        csize = u32(b, at + 20)
        nlen, xlen, clen = u16(b, at + 28), u16(b, at + 30), u16(b, at + 32)
        local = u32(b, at + 42)
        raw = b[at + 46:at + 46 + nlen]
        name = utf8(raw) if flags & 0x800 else latin1(raw)
        entries.append({"name": name, "encrypted": flags & 1 == 1, "method": method, "csize": csize, "local": local})
        at += 46 + nlen + xlen + clen
    return entries


def read_zip_entry(b, e):
    if e["encrypted"] or e["local"] + 30 > len(b) or u32(b, e["local"]) != 0x04034B50:
        return b""
    start = e["local"] + 30 + u16(b, e["local"] + 26) + u16(b, e["local"] + 28)
    data = b[start:start + e["csize"]]
    if e["method"] == 0:
        return data[:LIMIT]
    if e["method"] == 8:
        return inflate(data, raw=True)
    return b""


REMOTE = {"attachedTemplate": "template", "oleObject": "object", "frame": "web frame", "subDocument": "sub-document"}


def inspect_zip(b, entries, add, links):
    names = [e["name"] for e in entries]
    files = [e for e in entries if not e["name"].endswith("/")]
    if "[Content_Types].xml" in names:
        if any(n.lower().endswith("vbaproject.bin") for n in names):
            add("high", "Contains macros (VBA code) that run when you click Enable content")
        for e in [x for x in files if x["name"].lower().endswith(".rels")][:60]:
            xml = utf8(read_zip_entry(b, e))
            for tag in re.findall(r"<Relationship\s[^>]*>", xml):
                def attr(k):
                    m = re.search(k + r'\s*=\s*"([^"]*)"', tag)
                    return m.group(1) if m else ""
                if attr("TargetMode") != "External":
                    continue
                kind = attr("Type").split("/")[-1]
                target = attr("Target").replace("&amp;", "&")
                if kind in REMOTE:
                    add("high", f"Loads a {REMOTE[kind]} from the internet when opened: {target[:80]}")
                if re.match(r"(?i)https?://", target):
                    links.append(target)
        embedded = [e for e in files if re.search(r"(?i)/embeddings/", e["name"])]
        if embedded:
            add("medium", "Has another file embedded inside it: " + ", ".join(e["name"].split("/")[-1] for e in embedded[:3]))
            for e in embedded[:5]:
                for f in name_findings(e["name"], "Embedded file"):
                    add(*f)
        doc = next((e for e in files if e["name"] == "word/document.xml"), None)
        if doc and re.search(r"DDEAUTO|instrText[^>]*>\s*DDE(?![A-Za-z0-9])", utf8(read_zip_entry(b, doc))):
            add("high", "Uses a DDE field that can run a command when the document opens")
        return "office"
    is_jar = "META-INF/MANIFEST.MF" in names and any(n.endswith(".class") for n in names)
    if is_jar:
        add("high", "Contains a Java program (.class files) that runs if Java is installed")
    if any(e["encrypted"] for e in files):
        add("medium", "Password-protected archive: email filters cannot look inside it")
    reported = 0
    for e in files:
        for f in name_findings(e["name"], "Inside the archive"):
            if reported < 5:
                add(*f)
            reported += 1
    shown = ", ".join(e["name"] for e in files[:5]) + (", ..." if len(files) > 5 else "")
    add("info", f"Contains {len(files)} file{'' if len(files) == 1 else 's'}: {shown}")
    return "jar" if is_jar else "zip"


def inspect_pdf(b, add, links):
    raw = latin1(b)
    parts = [raw]
    pattern = re.compile(r"(?<!end)stream\r?\n")
    pos = streams = unpacked = 0
    while streams < 300 and unpacked < LIMIT * 4:
        m = pattern.search(raw, pos)
        if not m:
            break
        head = raw[max(0, m.start() - 400):m.start()]
        dict_ = head[head.rfind("<<"):]
        start = m.end()
        stop = raw.find("endstream", start)
        if stop < 0:
            break
        if "/FlateDecode" in dict_:
            out = inflate(b[start:stop], raw=False)
            parts.append(latin1(out))
            unpacked += len(out)
            streams += 1
        pos = stop + 9
    # PDF names may hide letters as #xx codes: /J#61vaScript is /JavaScript
    text = re.sub(r"#([0-9A-Fa-f]{2})", lambda x: chr(int(x.group(1), 16)), "\n".join(parts))

    def has(p):
        return re.search(p, text) is not None

    if has(r"/JavaScript(?![A-Za-z0-9])|/JS(?![A-Za-z0-9])"):
        add("high", "Contains JavaScript that can run inside the PDF reader")
    if has(r"/Launch(?![A-Za-z0-9])"):
        add("high", "Can launch a program or command on your computer")
    if has(r"/OpenAction(?![A-Za-z0-9])|/AA(?![A-Za-z0-9])"):
        add("medium", "Does something automatically as soon as it is opened")
    if has(r"/EmbeddedFile(?![A-Za-z0-9])"):
        add("medium", "Has another file hidden inside it")
        hidden = list(dict.fromkeys(re.findall(r"/(?:UF|F)\s*\(([^)]{1,100})\)", text)))
        for n in hidden[:5]:
            for f in name_findings(n, "Hidden file"):
                add(*f)
    if has(r"/SubmitForm(?![A-Za-z0-9])"):
        add("medium", "Has a form that sends what you type to a website")
    if has(r"/Encrypt(?![A-Za-z0-9])"):
        add("medium", "The PDF is encrypted, so parts of it cannot be checked")
    links.extend(re.findall(r"/URI\s*\(([^)]*)\)", text))


SCRIPT_SIGNS = [
    (r"powershell[^\n]{0,80}\s-e(?:nc|ncodedcommand)?\s", "runs PowerShell with hidden (encoded) commands"),
    (r"FromBase64String", "decodes hidden data"),
    (r"DownloadString|DownloadFile|Invoke-WebRequest|bitsadmin|(?:curl|wget)\s+https?:", "downloads something from the internet"),
    (r"Invoke-Expression|(?<![A-Za-z0-9])IEX(?![A-Za-z0-9])", "runs code that it builds while running"),
    (r"WScript\.Shell|Shell\.Application|ShellExecute", "starts other programs"),
    (r"certutil[^\n]{0,40}-decode|mshta(?:\.exe)?\s|regsvr32|rundll32", "uses Windows tools that malware often abuses"),
]


def inspect_text(text, ext, add, links):
    web = ext in WEB or re.search(r"(?i)<html|<svg|<form", text[:5000]) is not None
    for pattern, what in SCRIPT_SIGNS:
        if re.search(pattern, text, re.I):
            add("high", "The content " + what)
    if not web:
        return
    if re.search(r"""(?i)<input[^>]*type\s*=\s*["']?password""", text):
        add("high", "Has a password box: a sign-in page sent as a file is almost always fake")
    elif re.search(r"(?i)<form(?![A-Za-z0-9])", text):
        add("medium", "Has a form that sends what you type to a website")
    if re.search(r"(?i)atob\s*\(|base64,", text) and re.search(r"(?i)new\s+Blob|msSaveOrOpenBlob|\.download\s*=|createObjectURL", text):
        add("high", "Builds a hidden file inside the page and downloads it (HTML smuggling)")
    if re.search(r"""(?i)http-equiv\s*=\s*["']?refresh|location(?:\.href)?\s*=\s*["']https?:|location\.replace\s*\(""", text):
        add("medium", "Sends you to another website as soon as it opens")
    if re.search(r"(?i)<script(?![A-Za-z0-9])", text):
        add("medium", "Runs JavaScript when opened")
    links.extend(re.findall(r"""(?i)(?:href|action|src)\s*=\s*["']?(https?://[^"' >]+)""", text))


# ---------------------------------------------------------------------------
# main entry: inspect(name, data) -> report
# ---------------------------------------------------------------------------
def inspect(name, data):
    b = bytes(data)
    findings = []

    def add(sev, msg):
        if (sev, msg) not in findings:
            findings.append((sev, msg))

    links = []
    ext = ext_of(name)
    for f in name_findings(name, ""):
        add(*f)

    kind = sniff(b)
    if kind == "zip":
        entries = list_zip(b)
        if entries is not None:
            kind = inspect_zip(b, entries, add, links)
        else:
            add("medium", "The archive is damaged, so its content cannot be checked")
    elif kind == "pdf":
        inspect_pdf(b, add, links)
    elif kind == "ole":
        if "_VBA_PROJECT".encode("utf-16-le") in b:
            add("high", "Contains macros (VBA code) that run when you click Enable content")
    elif kind == "rtf":
        text = latin1(b)
        if re.search(r"\\objupdate", text):
            add("high", "Has an embedded object set to run automatically")
        elif re.search(r"\\objdata|\\object(?![A-Za-z])", text):
            add("medium", "Has an embedded object, a common way to hide exploits in RTF files")
    elif kind == "text":
        inspect_text(utf8(b[:LIMIT]), ext, add, links)

    # the name and the content must agree
    label = TYPE_LABEL[kind]
    if kind in RUNNABLE and kind not in EXPECT.get(ext, []) and ext not in PROGRAM:
        add("high", f"Pretends to be a .{ext} file, but the content is a {label}" if ext else f"The content is a {label}")
    elif ext in EXPECT and kind not in EXPECT[ext] and kind not in ("unknown", "empty"):
        article = "an" if label[0].lower() in "aeiou" else "a"
        add("medium", f"The name says .{ext}, but the content is {article} {label}")
    if kind == "empty":
        add("info", "The file is empty")

    # links found inside the file get the same link checks as links in an email
    unique = list(dict.fromkeys(u.strip() for u in links if re.match(r"(?i)https?://", u.strip())))[:20]
    hosts = []
    if unique:
        found = analyze("\n".join(unique))
        for link in found["links"]:
            if link["host"] not in hosts:
                hosts.append(link["host"])
        for group, sev, msg in found["flags"]:
            if group == "Links":
                add(sev, msg)
        add("info", f"{len(hosts)} link{'' if len(hosts) == 1 else 's'} inside: {', '.join(hosts[:5])}")

    rank = {"high": 0, "medium": 1, "info": 2}
    ordered = sorted(findings, key=lambda f: rank[f[0]])  # stable: keeps the order found
    verdict = ("dangerous" if any(f[0] == "high" for f in ordered)
               else "suspicious" if any(f[0] == "medium" for f in ordered) else "clean")
    return {"name": name, "size": len(b), "type": label, "sha256": hashlib.sha256(b).hexdigest(),
            "verdict": verdict, "findings": [list(f) for f in ordered], "links": hosts}


def attachments_of_eml(data):
    """Every attached file inside a saved email: [(name, bytes)]."""
    from email import policy
    from email.parser import BytesParser
    msg = BytesParser(policy=policy.default).parsebytes(data)
    out = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        name = part.get_filename()
        if name:
            out.append((name, part.get_payload(decode=True) or b""))
    return out


# ---------------------------------------------------------------------------
# command line / double-click
# ---------------------------------------------------------------------------
VERDICT_TEXT = {
    "dangerous": "DANGEROUS - do not open this file",
    "suspicious": "SUSPICIOUS - only open it if you trust the sender and expected this file",
    "clean": "NO THREATS FOUND - no attack tricks were found (this is not a virus scan)",
}
TAG = {"high": "[DANGER] ", "medium": "[WARNING]", "info": "[INFO]   "}


def size_text(n):
    return f"{n} bytes" if n < 1024 else f"{n / 1024:.1f} KB" if n < 1024 * 1024 else f"{n / 1024 / 1024:.1f} MB"


def print_report(r):
    print("=" * 70)
    print(f"  {r['name']}")
    print(f"  Real type: {r['type']}    Size: {size_text(r['size'])}")
    print(f"  RESULT: {VERDICT_TEXT[r['verdict']]}")
    print("-" * 70)
    if not r["findings"]:
        print("  Nothing risky found in the name, the real type or the content.")
    for sev, msg in r["findings"]:
        print(f"  {TAG[sev]} {msg}")
    print(f"  SHA-256: {r['sha256']}")
    print()


def choose_files():
    try:
        import tkinter
        from tkinter import filedialog
        window = tkinter.Tk()
        window.withdraw()
        window.attributes("-topmost", True)
        paths = filedialog.askopenfilenames(title="Choose the attachment(s) to check")
        window.destroy()
        return list(paths)
    except Exception:
        path = input("Drag a file into this window (or type its path) and press Enter: ").strip().strip('"')
        return [path] if path else []


def main():
    double_clicked = len(sys.argv) == 1
    paths = sys.argv[1:] or choose_files()
    if not paths:
        print("No file chosen.")
    for p in paths:
        path = Path(p)
        try:
            data = path.read_bytes()
        except OSError as e:
            print(f"Cannot read {p}: {e}\n")
            continue
        if path.suffix.lower() == ".eml":
            files = attachments_of_eml(data)
            print(f"Email {path.name}: {len(files)} attachment{'' if len(files) == 1 else 's'}."
                  " (Check the email text itself on the website.)\n")
            for name, content in files:
                print_report(inspect(name, content))
        else:
            print_report(inspect(path.name, data))
    if double_clicked:
        pause_and_exit(0)


if __name__ == "__main__":
    main()
