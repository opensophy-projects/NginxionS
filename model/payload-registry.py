#!/usr/bin/env python3
"""Builds the payload registry of NginxionS: the payloads of several public repositories, sorted by the class of
the attack and without duplicates.

Sources (git clone, --depth 1, into a directory of your choice):
  swisskyrepo/PayloadsAllTheThings     the payloads by the class of the attack
  swisskyrepo/InternalAllTheThings     the documents of the red team (the payloads of the documents are taken)
  1N3/IntruderPayloads                 the payloads of Burp Suite, the fuzz lists
  hak5/usbrubberducky-payloads         the HID scripts (only the lines of a payload are taken)
  openappsec/mgm-web-attack-payloads   the payloads of the nuclei templates and their false positives

The registry is a tree of directories: the class of the attack ("SQL Injection", "XSS Injection", ...) and, in it,
the files of the class. Every payload is a line of a file; a payload that is in two sources is written once, and
the sources it came from are listed in the index (registry.json).

  python3 model/payload-registry.py --sources /path/to/sources --out training/payload-registry
  python3 model/payload-registry.py --sources /path/to/sources --out training/payload-registry --stats
"""

import argparse
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

# the class of the attack of every source: the name of the directory of the source -> the class of the registry.
# The classes of PayloadsAllTheThings are taken as they are, the names are normalized.
CLASS_ALIASES = {
    "sql injection": "SQL Injection",
    "nosql injection": "NoSQL_Injection",
    "ldap injection": "LDAP_Injection",
    "xss injection": "XSS Injection",
    "html injection": "HTML_Injection",
    "xxe injection": "XML_External_Entities",
    "command injection": "Command Injection",
    "file upload": "File Upload",
    "fuzzing": "Fuzzing",
    "graphql injection": "GraphQL_Injection",
    "http request smuggling": "HTTP_Request_Smuggling",
    "insecure deserialization": "Insecure_Deserialization",
    "jwt attacks": "JWT_Attacks",
    "open redirect": "Open_Redirect",
    "path normalization bypass": "Path_Normalization_Bypass",
    "prototype pollution": "Prototype_Pollution",
    "race condition": "Race_Condition",
    "remote code execution": "Remote_Code_Execution",
    "server side request forgery": "Server_Side_Request_Forgery",
    "shellcode": "Shellcode",
    "subdomain takeover": "Subdomain_Takeover",
    "template injection": "Template_Injection",
    "web cache deception": "Web_Cache_Deception",
    "web shells": "Web-Shells",
    "websocket attacks": "WebSocket Attacks",
    "xs leak": "XS-Leak",
    "zip slip": "Zip Slip",
    "xsl injection": "XSLT_Injection",
    "xpath injection": "XPATH_Injection",
}

# the names of the classes of the registry, the order of the tree
CLASSES = [
    "Command Injection", "File Upload", "Fuzzing", "GraphQL_Injection", "HTML_Injection",
    "HTTP_Request_Smuggling", "Insecure_Deserialization", "Insecure_Management_Interface", "JWT_Attacks",
    "LDAP_Injection", "NoSQL_Injection", "OAuth_and_SSO_Attacks", "Open_Redirect",
    "Path_Normalization_Bypass", "Prototype_Pollution", "Race_Condition", "Remote_Code_Execution",
    "SQL Injection", "Server_Side_Request_Forgery", "Shellcode", "Source_Code_Analysis", "Subdomain_Takeover",
    "Template_Injection", "User-Agents", "Usernames", "Web-Shells", "WebSocket Attacks", "Web_Cache_Deception",
    "XML_External_Entities", "XSS Injection", "XPATH_Injection", "XSLT_Injection", "XS-Leak", "Zip Slip",
]

# a payload is a line; these are not payloads
SKIP_LINE = re.compile(r"^\s*(#|//|REM\s|REM$|/\*|\*|\"\"\"|''')?\s*$")
# the lines of a document of a repository: the markup of markdown and the headings are not payloads
SKIP_MD = re.compile(r"^\s*(#{1,6}\s|>\s?|\||-{3,}\s*$|=+\s*$|\*\s\[|\d+\.\s\[|[-*]\s+\[|```|\$\$|@)")
# the examples of the credentials of a cloud: they are not payloads, and a scanner of secrets takes them for
# the real ones (the key of a temporary access is "ASIA", the example of AWS is "AKIAIOSFODNN7EXAMPLE")
CREDENTIAL_LINE = re.compile(
    r"(?i)\b(ASIA[A-Z0-9]{16}|AKIA[A-Z0-9]{16}|A3T[A-Z0-9]{17}|ABIA[A-Z0-9]{16}|ACCA[A-Z0-9]{16})"
    r"|aws_secret_access_key|aws_session_token|secret_access_key\s*=|aws_access_key_id\s*="
)
SKIP_FILE = re.compile(r"(?i)(readme|license|changelog|contributing|\.git|\.github|images?/|\.png$|\.jpg$|\.svg$|"
                        r"\.gif$|\.pdf$|\.docx?$|\.xlsx?$|\.pptx?$|\.zip$|\.tar|\.gz$|\.ico$|\.webp$|"
                        r"install\.sh|update\.sh|\.json$|\.yml$|\.yaml$|\.py$|\.sh$|\.ps1$|\.rb$|\.php$|"
                        r"\.js$|\.css$|\.html?$|\.ini$|\.cfg$|\.toml$|\.xml$|\.bat$|\.cmd$|\.vbs$|\.dll$|\.exe$)")

# a line of a HID script: the payload itself
HID_LINE = re.compile(r"^\s*(?:DELAY|DEFINE|GUARD|IF|ELSE|END|STRING|INJECT_MOD|SAVE_HOST|BAT_HOST|"
                      r"ATTACKMODE|LED_|HID|REMOVE_LED|BYPASS|QUICK|SCROLL|WAIT|RIGHT|LEFT|UP|DOWN|ENTER|"
                      r"ESCAPE|TAB|BACKSPACE|CAPS|NUM_LOCK|CTRL|ALT|SHIFT|WIN|CTRL_ALT|CTRL_SHIFT|"
                      r"CTRL_ALT_SHIFT|DEFAULT_DELAY|DEFAULT_LED|NEW_LINE|MARK|ATTACKMODE)\b", re.IGNORECASE)

# the class of the attack of a file of IntruderPayloads (its name says it) and of the groups of PayloadsAllTheThings
CLASS_HINTS = [
    (r"(?i)\b(sql|sqli|injection.*sql)\b", "SQL Injection"),
    (r"(?i)\b(xss|cross.?site)\b", "XSS Injection"),
    (r"(?i)\b(traversal|directory.?traversal|lfi|rfi|path)\b", "Directory Traversal"),
    (r"(?i)\b(command|cmdexe|exec|shell)\b", "Command Injection"),
    (r"(?i)\b(rce|remote.?code)\b", "Remote_Code_Execution"),
    (r"(?i)\b(ssrf|request.?forgery)\b", "Server_Side_Request_Forgery"),
    (r"(?i)\b(xxe|xml.?external)\b", "XML_External_Entities"),
    (r"(?i)\b(redirect)\b", "Open_Redirect"),
    (r"(?i)\b(ldap)\b", "LDAP_Injection"),
    (r"(?i)\b(nosql|mongo)\b", "NoSQL_Injection"),
    (r"(?i)\b(graphql)\b", "GraphQL_Injection"),
    (r"(?i)\b(smuggl|desync)\b", "HTTP_Request_Smuggling"),
    (r"(?i)\b(deserial|serializ)\b", "Insecure_Deserialization"),
    (r"(?i)\b(jwt)\b", "JWT_Attacks"),
    (r"(?i)\b(upload|file.?upload)\b", "File Upload"),
    (r"(?i)\b(crlf)\b", "CRLF Injection"),
    (r"(?i)\b(cache.?deception)\b", "Web_Cache_Deception"),
    (r"(?i)\b(log4shell|log4j)\b", "Log4Shell"),
    (r"(?i)\b(shellshock|bash)\b", "Shellshock"),
    (r"(?i)\b(xpath)\b", "XPATH_Injection"),
    (r"(?i)\b(xslt)\b", "XSLT_Injection"),
    (r"(?i)\b(prototype)\b", "Prototype_Pollution"),
    (r"(?i)\b(websocket)\b", "WebSocket Attacks"),
    (r"(?i)\b(ssti|template.?injection|server.?side.?template)\b", "Template_Injection"),
    (r"(?i)\b(cve)\b", "CVE"),
]

# the files that are not attacks, but the words to try: a dictionary of the paths, of the passwords, of the names.
# They are useful for a benchmark (a scan of the surface) and for the false positives, but a model must not learn
# that a path of a wordlist is an attack: half of them are the ordinary paths of a site.
DICTIONARY = re.compile(
    r"(?i)(dirbuster|dirb-|-dirb|^dirb|wordlist|word_list|"
    r"passwords?(_|\.|_long|_medium|_quick)?\b|usernames?\b|user-?agents?\b|"
    r"nums_1-100|bad_chars|overflow(?:-dos)?\b|credential)"
)


def guess_class(text):
    """the class of the attack of a name (a file or a group): the first hint that matches"""
    for pattern, cls in CLASS_HINTS:
        if re.search(pattern, text):
            return cls
    return None


def normalize_class(name):
    """the name of a directory of a source -> the class of the registry"""
    key = re.sub(r"[_\-]+", " ", name).strip().lower()
    if key in CLASS_ALIASES:
        return CLASS_ALIASES[key]
    return re.sub(r"[^A-Za-z0-9 ]", "", name).strip() or name


def payload_lines(path, markdown=False):
    """the payloads of a file: the lines that are not a comment and not empty"""
    out = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return out
    for line in text.splitlines():
        line = line.rstrip("\r")
        if not line.strip():
            continue
        if SKIP_LINE.match(line):
            continue
        if markdown and SKIP_MD.match(line):
            continue
        if CREDENTIAL_LINE.search(line):
            continue
        out.append(line)
    return out


def payload_lines_hid(path):
    """the payloads of a HID script: the lines that are a command of the duck, not a comment"""
    out = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return out
    for line in text.splitlines():
        line = line.rstrip("\r")
        stripped = line.strip()
        if not stripped or stripped.startswith("REM") or stripped.startswith("//"):
            continue
        if CREDENTIAL_LINE.search(stripped):
            continue
        if HID_LINE.match(stripped):
            out.append(stripped)
    return out


def from_payloads_all_the_things(root, add):
    """the payloads by the class of the attack"""
    base = root / "PayloadsAllTheThings"
    if not base.is_dir():
        return
    for top in sorted(base.iterdir()):
        if not top.is_dir() or top.name.startswith((".", "_")):
            continue
        # the class of the group of the source, or the hint of its name
        cls = normalize_class(top.name)
        if cls not in CLASSES:
            cls = guess_class(top.name) or cls
        for path in sorted(top.rglob("*")):
            if not path.is_file() or SKIP_FILE.search(str(path)):
                continue
            lines = payload_lines(path, markdown=path.suffix.lower() == ".md")
            if not lines:
                continue
            rel = path.relative_to(top)
            name = "_".join(rel.parts)
            name = re.sub(r"[^\w.\- ]", "_", name)
            add(cls, name, lines, "PayloadsAllTheThings")


def payloads_of_burp_file(path):
    """the payloads of a file of Burp Suite: a JSON with the list of the payloads"""
    try:
        doc = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return []
    out = []
    for item in doc if isinstance(doc, list) else [doc]:
        if not isinstance(item, dict):
            continue
        for payload in item.get("Payloads") or []:
            if isinstance(payload, str) and payload.strip() and not CREDENTIAL_LINE.search(payload):
                out.append(payload)
    return out


def from_intruder_payloads(root, add):
    """the payloads of Burp Suite and the fuzz lists"""
    base = root / "IntruderPayloads"
    if not base.is_dir():
        return
    for group in ("BurpBountyPayloads", "FuzzLists", "BurpAttacks"):
        folder = base / group
        if not folder.is_dir():
            continue
        for path in sorted(folder.rglob("*")):
            if not path.is_file() or SKIP_FILE.search(str(path)):
                continue
            name = re.sub(r"[^\w.\- ]", "_", path.relative_to(folder).as_posix().replace("/", "_"))
            if path.suffix.lower() == ".bb":
                lines = payloads_of_burp_file(path)
                cls = guess_class(path.stem) or "Fuzzing"
            else:
                lines = payload_lines(path)
                cls = guess_class(path.stem) or "Fuzzing"
                if cls == "Fuzzing" and path.name in ("dirbuster-dirs.txt", "dirbuster-quick.txt",
                                                     "dirbuster-top1000.txt", "dirbuster-cgi.txt"):
                    cls = "Directory Traversal"
            if not lines:
                continue
            add(cls, name, lines, "IntruderPayloads")
    # the uploads: the extensions of the files that a web application accepts
    uploads = base / "Uploads"
    if uploads.is_dir():
        for path in sorted(uploads.rglob("*")):
            if path.is_file() and not SKIP_FILE.search(str(path)):
                rel = path.relative_to(uploads).as_posix()
                if "." in Path(rel).name:
                    ext = "." + Path(rel).name.rsplit(".", 1)[1]
                    add("File Upload", f"extension{ext.replace('.', '_')}", [ext], "IntruderPayloads")


def from_usbrubberducky(root, add):
    """the HID scripts: only the commands of the duck"""
    base = root / "usbrubberducky-payloads"
    if not base.is_dir():
        return
    for path in sorted(base.rglob("*.txt")):
        if SKIP_FILE.search(str(path)):
            continue
        lines = payload_lines_hid(path)
        if not lines:
            continue
        rel = path.relative_to(base).as_posix().replace("/", "_")
        name = re.sub(r"[^\w.\- ]", "_", rel)
        add("Fuzzing", name, lines, "usbrubberducky-payloads")


def from_internal_all_the_things(root, add):
    """the documents of the red team: the payloads are in the code blocks of the documents"""
    base = root / "InternalAllTheThings"
    if not base.is_dir():
        return
    for path in sorted(base.rglob("*.md")):
        if SKIP_FILE.search(str(path)):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = []
        in_block = False
        for line in text.splitlines():
            if line.strip().startswith("```"):
                in_block = not in_block
                continue
            if in_block:
                stripped = line.strip()
                if stripped and not stripped.startswith("#"):
                    lines.append(stripped)
        if not lines:
            continue
        rel = path.relative_to(base).as_posix().replace("/", "_")
        name = re.sub(r"[^\w.\- ]", "_", rel)
        # the class of the attack of the document: the hint of its path, otherwise the class of the group of the source
        cls = guess_class(path.as_posix()) or guess_class(path.parent.name) or "Fuzzing"
        add(cls, name, lines, "InternalAllTheThings")


def from_mgm(root, add):
    """the payloads of the nuclei templates and their false positives"""
    base = root / "mgm-web-attack-payloads"
    if not base.is_dir():
        return
    for path in sorted(base.rglob("*.txt")):
        if SKIP_FILE.search(str(path)):
            continue
        lines = payload_lines(path)
        if not lines:
            continue
        rel = path.relative_to(base).as_posix()
        parts = Path(rel).parts
        # the class of the nuclei template: the hint of the name of its group, otherwise the hint of the name
        cls = guess_class(parts[-2] if len(parts) > 2 else "") or guess_class(path.stem) or "Fuzzing"
        name = re.sub(r"[^\w.\- ]", "_", "_".join(parts))
        add(cls, name, lines, "mgm-web-attack-payloads")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sources", required=True, help="the directory with the sources (the clones of the repositories)")
    ap.add_argument("--out", required=True, help="the directory of the registry")
    ap.add_argument("--stats", action="store_true", help="print the summary of the registry")
    args = ap.parse_args(argv)

    root = Path(args.sources)
    out = Path(args.out)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)

    # the registry: class -> file -> the payloads and where they came from
    registry = {}
    seen = {}          # the hash of a payload -> the file it is written in
    sources = {}       # the hash -> the sources it came from

    def add(cls, name, lines, source):
        bucket = registry.setdefault(cls, {})
        entry = bucket.setdefault(name, {"payloads": [], "sources": set()})
        for line in lines:
            if CREDENTIAL_LINE.search(line):
                # the examples of the credentials of a cloud are not payloads, and a scanner of secrets takes
                # them for the real ones
                continue
            digest = hashlib.sha256(line.encode("utf-8", "replace")).hexdigest()
            if digest in seen:
                sources[digest].add(source)
                continue
            seen[digest] = (cls, name)
            sources[digest] = {source}
            entry["payloads"].append(line)
        entry["sources"].add(source)

    from_payloads_all_the_things(root, add)
    from_intruder_payloads(root, add)
    from_usbrubberducky(root, add)
    from_internal_all_the_things(root, add)
    from_mgm(root, add)

    index = {"classes": {}, "sources": [], "total_payloads": 0, "total_files": 0, "dictionaries": 0}
    for cls in sorted(registry):
        folder = out / cls
        folder.mkdir(parents=True, exist_ok=True)
        files = []
        for name in sorted(registry[cls]):
            entry = registry[cls][name]
            if not entry["payloads"]:
                continue
            path = folder / f"{name}.txt"
            path.write_text("\n".join(entry["payloads"]) + "\n", encoding="utf-8")
            files.append({"file": path.name, "payloads": len(entry["payloads"])})
            index["total_payloads"] += len(entry["payloads"])
            index["total_files"] += 1
        index["classes"][cls] = {"files": len(files), "payloads": sum(f["payloads"] for f in files)}

    # the dictionaries of the words to try are not attacks: they are in a separate folder, so a model never learns
    # that an ordinary path of a site is an attack
    dictionaries = out / "dictionaries"
    dictionaries.mkdir(exist_ok=True)
    for cls in sorted(registry):
        for name in sorted(registry[cls]):
            entry = registry[cls][name]
            if not entry["payloads"] or not DICTIONARY.search(name):
                continue
            path = dictionaries / f"{cls}_{name}.txt"
            path.write_text("\n".join(entry["payloads"]) + "\n", encoding="utf-8")
            index["dictionaries"] += 1
            # the file leaves the class of the attacks
            registry[cls][name]["payloads"] = []
    for cls in sorted(registry):
        folder = out / cls
        for name in sorted(registry[cls]):
            path = folder / f"{name}.txt"
            if path.exists() and not registry[cls][name]["payloads"]:
                path.unlink()

    # the index of the payloads: where every payload comes from
    with (out / "registry.json").open("w", encoding="utf-8") as f:
        json.dump({"classes": index["classes"], "total_payloads": index["total_payloads"],
                   "total_files": index["total_files"]}, f, indent=2, ensure_ascii=False)
        f.write("\n")

    # the source of every payload: the file of the registry and the repositories it came from
    with (out / "sources.tsv").open("w", encoding="utf-8") as f:
        f.write("sha256\tclass\tfile\tsources\n")
        for digest, (cls, name) in sorted(seen.items(), key=lambda kv: (kv[1][0], kv[1][1])):
            f.write(f"{digest}\t{cls}\t{name}.txt\t{','.join(sorted(sources[digest]))}\n")

    print(f"classes: {len(index['classes'])}", file=sys.stderr)
    print(f"files:   {index['total_files']}", file=sys.stderr)
    print(f"payloads: {index['total_payloads']} (without duplicates)", file=sys.stderr)
    if args.stats:
        for cls in sorted(index["classes"]):
            info = index["classes"][cls]
            print(f"{cls:32} {info['files']:5} files {info['payloads']:7} payloads", file=sys.stderr)


if __name__ == "__main__":
    main()
