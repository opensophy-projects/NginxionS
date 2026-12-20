#!/usr/bin/env python3
"""Builds the registry of the attack payloads: the payloads of the public repositories, deduplicated, without
the noise of the lists of the scanners, and without the payloads that are known to be harmless.

The output is a JSONL file of the samples (label 1, an attack): every payload is sent in two forms, like the
WAF Comparison Project — GET `?p=<payload>` and POST `p=<payload>` — or in the GET form only (`--forms get`,
half the requests through the real agent of the training); the lists of paths (dirbuster, toplist, the discovery
of paths) are sent as URL paths (`GET /<payload>`), as a scanner asks for them, and the rest stays a value of a
parameter. The file is read by `model/datasets.py` (`--payloads`), which mixes it with the legitimate traffic of
the WAF Comparison Project, the attacks of it and the false positives of mgm-web-attack-payloads.

Sources (clone them, --depth 1, into the directory of `--root`):
  swisskyrepo/PayloadsAllTheThings     the payloads by the class of the attack
  swisskyrepo/InternalAllTheThings     the documents of the red team (the payloads of the code blocks)
  1N3/IntruderPayloads                 the payloads of Burp Suite and the fuzz lists
  openappsec/mgm-web-attack-payloads   the payloads of the nuclei templates and their false positives

The payloads of the collections live both in text lists and in the code blocks of their documents (README.md):
both are read, and the code blocks of the documents of a class are filtered to lines that look like an attack.

The scripts of HID devices (hak5/usbrubberducky-payloads) are not HTTP requests: as values of a query they are
ordinary text and are not part of the set.

What is dropped:
  - the comments and the metadata of the lists (the markers of Burp Suite, the lines of a readme);
  - the payloads shorter than three characters and the ones without a letter or a digit: a model that learns
    one punctuation mark blocks the ordinary traffic;
  - the payloads of the false positives of mgm-web-attack-payloads: they are already in the set as label 0;
  - the examples of the credentials of a cloud: a scanner of secrets takes them for the real ones;
  - the word lists (the paths, the passwords, the names): they are not attacks, they are in the folder
    `dictionaries/` of the registry.

  python3 model/payload-registry.py --root data --mgm data/mgm-web-attack-payloads --out training/payload-registry
"""

import argparse
import hashlib
import json
import re
import sys
import urllib.parse
from pathlib import Path

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:105.0) Gecko/20100101 Firefox/105.0"

# the markers of a comment: the text after them is not a payload
COMMENT_MARKERS = ("#", "//", "--", "/*")
# a command of a tool in a code block of a document ("python3 tplmap.py ..."), not a payload
TOOL_COMMAND = re.compile(
    r"^\s*(\$|>)?\s*(python[0-9.]*|pip[0-9]*|git|npm|npx|docker|tinja|sstimap|tplmap|java\s+-jar|ruby\s+|perl\s+|"
    r"go\s+run|curl\s+https?://|wget\s+https?://)", re.I)
MARKDOWN_SUFFIXES = (".md", ".markdown")
# the noise of the lists of the scanners
NOISE_PREFIXES = ("ACTIVE", "PASSIVE")
# a payload shorter than this is noise (one punctuation mark), and a model that learns it blocks the ordinary
# traffic: the requests of the sites have such values in every field
MIN_PAYLOAD_LEN = 3
# a payload must hold at least one letter or a digit... but the traversal of a path holds neither: "../../../"
# is an attack. A payload of dots and slashes is kept.
HAS_ALNUM = re.compile(r"[A-Za-z0-9]")
PATH_ONLY = re.compile(r"^[./\\]+$")
# the markers of a word list: the entries of it are ordinary words (a name, a password), not attacks. A payload
# with such a marker is a word of a list, unless it holds a sign of an attack as well.
WORDLIST_MARKER = re.compile(r"(?i)\b(password|passwd|username|login|admin|root|test|user|"
                              r"guest|info|mail|ftp|ssh|telnet|oracle|mysql|postgres|apache|nginx)\b")
# the signs of an attack: the punctuation and the words that make a value an attempt and not an ordinary word
ATTACK_SIGN = re.compile(
    r"(?i)(\bunion\b|\bselect\b|\binsert\b|\bupdate\b|\bdelete\b|\bdrop\b|\bwhere\b|\bfrom\b|\bjoin\b|"
    r"\band\b|\bor\b\s*\d|\blike\b|\bhaving\b|\bgroup\s+by\b|\border\s+by\b|\bsleep\b|\bbenchmark\b|"
    r"\bwaitfor\b|\bload_file\b|\binto\s+outfile\b|\bxp_cmdshell\b|"
    r"<\s*script|\son(error|load|click|mouseover|focus)\s*=|\bjavascript\s*:|\bdata\s*:\s*text/html|"
    r"\balert\s*\(|\bprompt\s*\(|\bconfirm\s*\(|\beval\s*\(|\bexec\s*\(|\bsystem\s*\(|"
    r"\bpopen\s*\(|\bpassthru\b|\bexec\s+system\b|\bcmd\.exe\b|\bbash\b|\bsh\s+-c\b|"
    r"\.\./|\.\.\\|/etc/|/proc/|/windows/|\\\\|%2e%2e|%c0%ae|\.\.%2f|"
    r"<\?php|<!ENTITY|<!DOCTYPE|\bsystem\s*\(|"
    r"\bfile\s*=|__proto__|constructor\s*\[|prototype\b|"
    r"\bbase64_decode\b|\bfromCharCode\b|\bchar\s*\(|\bconcat\s*\(|\bhex\s*\(|\bchr\s*\(|"
    r"\bcat\s+/\b|\bmore\b|\btype\b\s+/|<\?=|<\?|"
    # server side templates, injection documents and mail commands
    r"\{\{|\$\{|<%=|#\{|\*\{|@\(|"
    r"\(uid=|\(cn=|userpassword|objectclass|"
    r"\$where|\$ne|\$gt|\$gte|\$lt|\$lte|\$regex|\$exists|\$or\b|\$and\b|\$in\b|\$nin\b|"
    r"\bRCPT\s+TO\b|\bMAIL\s+FROM\b|\bHELO\b|\bEHLO\b|%0d%0a|set-cookie\s*:)"
)
# the examples of the credentials of a cloud: a scanner of secrets takes them for the real ones
CREDENTIAL_LINE = re.compile(
    r"(?i)\b(ASIA[A-Z0-9]{16}|AKIA[A-Z0-9]{16}|A3T[A-Z0-9]{17}|ABIA[A-Z0-9]{16}|ACCA[A-Z0-9]{16})"
    r"|aws_secret_access_key|aws_session_token|secret_access_key\s*=|aws_access_key_id\s*="
)

# the files and the directories that hold word lists, not attacks
SKIP_NAMES = {"readme.txt", "license.txt", "changelog.txt", "contributing.txt"}
SKIP_DIRS = {"images", "screenshots", "assets", "wordlists", "passwords", "shells", "webshells",
             "exploits", "exploitdb", "cves", "cve", "downloads", "samples", "examples",
             "wp-content", "wp-plugins", "joomla", "drupal", "magnet", "torrent", "irc", "ftp",
             "protocols", "api-docs", ".git", ".github"}
# the scripts of a USB Rubber Ducky are typed into a keyboard, not sent over HTTP: as a query value they are
# ordinary text ("REM Title:", "STRING powershell"), and a model that blocks them blocks ordinary text. The
# agent of a web application firewall is not the scanner of USB devices; the repository stays out of the set.
NON_HTTP_REPOS = {"usbrubberducky-payloads"}

# the class of the attack of a file: the hint of its name, the hint of the path of the source
CLASS_HINTS = [
    (r"(?i)\b(sql|sqli|injection.*sql)\b", "SQL Injection"),
    (r"(?i)\b(xss|cross.?site)\b", "XSS Injection"),
    (r"(?i)\b(traversal|directory.?traversal|lfi|rfi)\b", "Directory Traversal"),
    (r"(?i)\b(command|cmdexe|exec|shell)\b", "Command Injection"),
    (r"(?i)\b(rce|remote.?code)\b", "Remote_Code_Execution"),
    (r"(?i)\b(ssrf|request.?forgery)\b", "Server_Side_Request_Forgery"),
    (r"(?i)\b(xxe|xml.?external)\b", "XML_External_Entities"),
    (r"(?i)\b(redirect)\b", "Open_Redirect"),
    (r"(?i)\b(ldap)\b", "LDAP_Injection"),
    (r"(?i)\b(nosql|mongo)\b", "NoSQL_Injection"),
    (r"(?i)\b(mail|smtp|email.?header)\b", "Mail_Injection"),
    (r"(?i)\b(graphql)\b", "GraphQL_Injection"),
    (r"(?i)\b(smuggl|desync)\b", "HTTP_Request_Smuggling"),
    (r"(?i)\b(deserial|serializ)\b", "Insecure_Deserialization"),
    (r"(?i)\b(jwt)\b", "JWT_Attacks"),
    (r"(?i)\b(file.?upload)\b", "File Upload"),
    (r"(?i)\b(crlf)\b", "CRLF Injection"),
    (r"(?i)\b(cache.?deception)\b", "Web_Cache_Deception"),
    (r"(?i)\b(log4shell|log4j)\b", "Log4Shell"),
    (r"(?i)\b(shellshock)\b", "Shellshock"),
    (r"(?i)\b(xpath)\b", "XPATH_Injection"),
    (r"(?i)\b(xslt)\b", "XSLT_Injection"),
    (r"(?i)\b(prototype)\b", "Prototype_Pollution"),
    (r"(?i)\b(websocket)\b", "WebSocket Attacks"),
    (r"(?i)\b(ssti|template.?injection|server.?side.?template)\b", "Template_Injection"),
    (r"(?i)\b(file.?inclusion|remote.?file)\b", "File Inclusion"),
    (r"(?i)\b(api.?key|token.?leak)\b", "API Key Leaks"),
    (r"(?i)\b(cve)\b", "CVE"),
]


def guess_class(text):
    """the class of the attack of a name (a file or a path): the first hint that matches"""
    for pattern, cls in CLASS_HINTS:
        if re.search(pattern, text):
            return cls
    return None


def normalize(line):
    """the payload of a line: without the trailing comment and the quotes around it"""
    line = line.strip()
    if not line:
        return ""
    for marker in COMMENT_MARKERS:
        idx = line.find(marker)
        if idx != -1:
            line = line[:idx]
    return line.strip().strip('"').strip("'").strip()


def is_comment_or_noise(raw):
    """the line is a comment or the noise of a scanner, not a payload"""
    stripped = raw.lstrip()
    if not stripped:
        return True
    for marker in COMMENT_MARKERS:
        if stripped.startswith(marker):
            return True
    upper = stripped.upper()
    for prefix in NOISE_PREFIXES:
        if upper.startswith(prefix):
            return True
    return False


def looks_like_attack(payload):
    """the payload holds a sign of an attack and not only the punctuation of a fuzzing list"""
    if ATTACK_SIGN.search(payload):
        return True
    # a payload of a special characters is an attempt too (the value of a parameter with a quote in it)
    specials = sum(1 for c in payload if c in "'\"<>();|&$`\\")
    if specials >= 2:
        return True
    # a quote that ends the value and a comment after it: the classic attempt to bypass the filter
    # ("admin'--", "' or 1=1 --")
    if re.search(r"['\"`]\s*(--|#|/\*|;)", payload):
        return True
    # a word of a list with a path or a quote in it is an attempt, not a word
    if WORDLIST_MARKER.search(payload) and re.search(r"[/'\"`;]", payload):
        return True
    return False


def is_wordlist_entry(payload):
    """the payload is a word of a list (a name, a password), not an attempt"""
    return bool(WORDLIST_MARKER.search(payload)) and not looks_like_attack(payload)


def usable_payload(payload):
    """the payload can be learned by a model: long enough, and with a letter, a digit or the traversal of a path"""
    if len(payload) < MIN_PAYLOAD_LEN:
        return False
    if not HAS_ALNUM.search(payload) and not PATH_ONLY.match(payload):
        return False
    if CREDENTIAL_LINE.search(payload):
        return False
    return True


def payload_hash(payload):
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def two_forms(payload):
    """the GET and the POST form of a payload, like the WAF Comparison Project sends them"""
    quoted = urllib.parse.quote(payload).replace("%25", "%")
    return [
        ("GET", f"/?p={quoted}", {"User-Agent": UA}, ""),
        ("POST", "/", {"User-Agent": UA, "Content-Type": "application/x-www-form-urlencoded"},
         f"p={quoted}"),
    ]


def is_path_list(relative_path):
    """the list of the paths of a scanner: dirbuster, the toplist of the paths, the discovery of paths. A real
    scanner asks for the entry as the path of the request (`GET /admin`, `/admin/`, `/index.php`), and the server
    answers 404 to what is not there; sent as a value of a parameter they were a fuzzer of one endpoint
    (docs/MODEL.md). The lists of the payloads (SQLi, XSS, traversal) stay values: their signatures are in the
    query or in the body."""
    name = Path(relative_path).name.lower()
    return name.startswith("dirbuster-") or name in {"toplist-sorted.txt", "vulnerability_discovery.txt"}


def path_request(payload):
    """the GET of the path of a list of paths: the entry as the URL path of the request"""
    path = "/" + payload.lstrip("/")
    return [("GET", path, {"User-Agent": UA}, "")]


def one_form(payload):
    """the GET form only: the agent scans the same value in the query and in the body, so the model finds the
    same words in both, while every request of the set goes through the real agent one by one (the hosted
    runner of the training, model/, has time and disk for one form of the registry)"""
    quoted = urllib.parse.quote(payload).replace("%25", "%")
    return [("GET", f"/?p={quoted}", {"User-Agent": UA}, "")]


def mgm_false_positives(mgm_root):
    """the normalized payloads of the false positives of mgm: they are in the set as label 0 already"""
    out = set()
    if not mgm_root or not mgm_root.exists():
        return out
    for fp in sorted(mgm_root.rglob("false-positives.txt")):
        try:
            lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            p = normalize(line)
            if p:
                out.add(p)
    return out


def is_text_file(path):
    """the file holds text, not a binary: the collections of the scanners are zip archives with the extension
    of a text file, and their bytes read as a text are the noise of the registry"""
    try:
        with path.open("rb") as f:
            chunk = f.read(4096)
    except OSError:
        return False
    if not chunk:
        return False
    if chunk[:4] in (b"PK\x03\x04", b"\x7fELF") or chunk[:2] == b"\x1f\x8b":
        return False
    # a text file has no null bytes
    if b"\x00" in chunk:
        return False
    # the share of the non-printable characters must be low
    text = chunk.decode("utf-8", errors="replace")
    if not text:
        return False
    printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
    return printable / len(text) > 0.95


def markdown_code_lines(path):
    """the lines of the fenced code blocks of a document: the payloads of the collections live there too"""
    marker = None
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return
    for line in lines:
        stripped = line.lstrip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            current = stripped[:3]
            if marker is None:
                marker = current
            elif current == marker:
                marker = None
            continue
        if marker is not None:
            yield line


def payload_lines(path):
    """the lines of a payload list or the code blocks of a document"""
    if path.suffix.lower() in MARKDOWN_SUFFIXES:
        for line in markdown_code_lines(path):
            if TOOL_COMMAND.match(line):
                continue
            yield line
        return
    try:
        yield from path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return


def iter_text_files(root):
    """the files of the sources with their payloads: (the repository, the path, the class of the attack)"""
    for repo_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        if repo_dir.name.lower() in SKIP_DIRS or repo_dir.name.lower() in NON_HTTP_REPOS:
            continue
        for suffix in ("*.txt", "*.md", "*.markdown"):
            for path in sorted(repo_dir.rglob(suffix)):
                if path.name.lower() in SKIP_NAMES:
                    continue
                parts = path.relative_to(repo_dir).parts
                if any(p.lower() in SKIP_DIRS for p in parts):
                    continue
                if not is_text_file(path):
                    # a collection of the scanners in a zip archive: its bytes are not payloads
                    continue
                cls = guess_class(path.as_posix()) or guess_class(path.parent.name)
                is_md = path.suffix.lower() in MARKDOWN_SUFFIXES
                if is_md and cls is None:
                    # a document that is not about one class of attacks (a methodology note) is not a list
                    continue
                yield repo_dir.name, path, cls or "Fuzzing"


def build(root, mgm_root=None, forms="both"):
    """the unique samples of the attacks: every payload in its GET and POST form (or in the GET form only,
    see one_form)"""
    seen = set()
    exclude = mgm_false_positives(mgm_root) if mgm_root else set()
    for repo_name, path, cls in iter_text_files(root):
        relative = path.relative_to(root / repo_name).as_posix()
        as_path = is_path_list(relative)
        is_md = path.suffix.lower() in MARKDOWN_SUFFIXES
        for raw in payload_lines(path):
            if is_comment_or_noise(raw):
                continue
            payload = normalize(raw)
            if not payload or not usable_payload(payload):
                continue
            if is_md and not looks_like_attack(payload):
                # a line of a code block of a document that is not a payload (a note, a command of a tool)
                continue
            if is_wordlist_entry(payload):
                # a word of a list (a name, a password) without a sign of an attack: the model must not learn it
                continue
            if payload in exclude:
                # it is already in the set as label 0 (a false positive)
                continue
            digest = payload_hash(payload)
            if digest in seen:
                continue
            seen.add(digest)
            group = f"payload:{repo_name}:{cls}:{digest[:16]}"
            # the file of the list is the session: a fuzzer sends the whole list from one source
            session = f"payloads:{repo_name}/{relative}"
            if as_path:
                sent = path_request(payload)
            else:
                sent = two_forms(payload) if forms == "both" else one_form(payload)
            for method, url, headers, data in sent:
                yield {
                    "label": 1,
                    "source": f"payloads:{repo_name}",
                    "category": cls,
                    "group": group,
                    "session": session,
                    "method": method,
                    "url": url,
                    "headers": headers,
                    "data": data,
                }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", required=True, help="the directory with the clones of the repositories")
    ap.add_argument("--mgm", help="mgm-web-attack-payloads (its false positives are excluded from the attacks)")
    ap.add_argument("--forms", choices=["both", "get"], default="both",
                    help="the forms of a payload that are sent: both (GET and POST) or get only (half the requests "
                         "through the real agent)")
    ap.add_argument("--out", required=True, help="the JSONL file of the samples")
    args = ap.parse_args(argv)

    root = Path(args.root)
    mgm = Path(args.mgm) if args.mgm else None
    n = 0
    with open(args.out, "w", encoding="utf-8") as out:
        for sample in build(root, mgm, args.forms):
            out.write(json.dumps(sample, ensure_ascii=False) + "\n")
            n += 1
    print(f"unique payloads (forms: {args.forms}): {n}", file=sys.stderr)


if __name__ == "__main__":
    main()
