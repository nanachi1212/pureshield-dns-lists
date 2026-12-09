"""Build the two AdGuard Android DNS subscriptions from public sources."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import datetime
import functools
import hashlib
from pathlib import Path
import re
import tempfile
import time
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent
RAW = "https://raw.githubusercontent.com/"
HAGEZI = RAW + "hagezi/dns-blocklists/main/wildcard/"
BLP = RAW + "blocklistproject/Lists/master/"
SB = RAW + "StevenBlack/hosts/master/"
DOMAIN = re.compile(rb"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$")
BLOCK, SUFFIX = 1, 2


@dataclass(frozen=True)
class Source:
    name: str
    url: str
    category: str
    mode: int
    minimum: int


SOURCES = (
    Source("hagezi-pro", HAGEZI+"pro-onlydomains.txt", "ads", SUFFIX, 60000),
    Source("hagezi-popup", HAGEZI+"popupads-onlydomains.txt", "ads", SUFFIX, 10000),
    Source("blocklist-ads", BLP+"ads.txt", "ads", BLOCK, 50000),
    Source("blocklist-tracking", BLP+"tracking.txt", "ads", BLOCK, 30000),
    Source("adaway", RAW+"AdAway/adaway.github.io/master/hosts.txt", "ads", BLOCK, 1000),
    Source("anti-ad", RAW+"privacy-protection-tools/anti-AD/master/anti-ad-domains.txt", "ads", BLOCK, 20000),
    Source("anti-ad-exceptions", RAW+"privacy-protection-tools/dead-horse/master/anti-ad-white-list.txt", "exceptions", BLOCK, 20),
    Source("adguard", "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt", "ads", SUFFIX, 20000),
    Source("cats", RAW+"Cats-Team/AdRules/main/dns.txt", "ads", SUFFIX, 10000),
    Source("oisd-big", "https://big.oisd.nl/domainswild2", "ads", SUFFIX, 50000),
    Source("hagezi-nsfw", HAGEZI+"nsfw-onlydomains.txt", "adult", SUFFIX, 20000),
    Source("blocklist-adult", BLP+"porn.txt", "adult", BLOCK, 200000),
    Source("oisd-nsfw", "https://nsfw.oisd.nl/domainswild2", "adult", SUFFIX, 100000),
    Source("clefspeare13", SB+"extensions/porn/clefspeare13/hosts", "adult", SUFFIX, 500),
    Source("stevenblack-gambling", SB+"alternates/gambling/hosts", "ads", SUFFIX, 30000),
    Source("stevenblack-gambling-porn", SB+"alternates/gambling-porn/hosts", "difference", SUFFIX, 40000),
)


def parents(host):
    while b"." in host:
        yield host
        host = host.partition(b".")[2]


def parse(row, mode):
    row = row.strip().lower()
    if not row or row.startswith((b"!", b"#", b"[")):
        return None
    if b"#" in row:
        row = re.split(rb"\s+#", row, maxsplit=1)[0].strip()
    allow = row.startswith(b"@@")
    if allow:
        row = row[2:]
    if row.startswith(b"||"):
        # Never widen a path, resource type, exception modifier or redirect to an entire site.
        row = row.removesuffix(b"$important")
        if not row.endswith(b"^"):
            return None
        row = row[2:-1]
    elif row.startswith((b"0.0.0.0 ", b"127.0.0.1 ", b"0.0.0.0\t", b"127.0.0.1\t", b":: ", b"::\t")):
        fields = row.split()
        if len(fields) != 2:
            return None
        row = fields[1]
    else:
        row = row.removeprefix(b"*.").removesuffix(b".")
    if not DOMAIN.fullmatch(row) or row.endswith((b".local", b".localhost", b".example", b".test", b".invalid")):
        return None
    return row, mode, allow


def download(source, directory):
    target = directory / source.name
    for attempt in range(3):
        try:
            req = Request(source.url, headers={"User-Agent":"PureShield-DNS-Lists/1.0"})
            with urlopen(req, timeout=60) as response, target.open("wb") as output:
                while chunk := response.read(256 * 1024):
                    output.write(chunk)
                    if output.tell() > 96 * 1024 * 1024:
                        raise ValueError("response too large")
            return
        except (OSError, ValueError):
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)


def read_rules(path, mode):
    found, exceptions = {}, set()
    with path.open("rb") as f:
        for line in f:
            result = parse(line, mode)
            if result is None:
                continue
            key, strength, allow = result
            if allow:
                exceptions.add(key)
            else:
                found[key] = strength
    if exceptions:
        ancestors = {p for key in exceptions for p in parents(key)}
        found = {key: val for key, val in found.items()
                 if not ((val == SUFFIX and key in ancestors) or any(p in exceptions for p in parents(key)))}
    return found


def merge(target, additions):
    for key, mode in additions.items():
        if mode > target.get(key, 0):
            target[key] = mode


def format_rules(rules, protected):
    # An exact rule never covers children. Emit only descendants covered by no suffix rule.
    for name in sorted(rules):
        if name in protected or any(rules.get(p) == SUFFIX and p not in protected for p in parents(name.partition(b".")[2])):
            continue
        if rules[name] == SUFFIX:
            yield b"||" + name + b"^\n"
        else:
            yield b"0.0.0.0 " + name + b"\n"


def build(cache, target):
    with ThreadPoolExecutor(max_workers=5) as pool:
        list(pool.map(functools.partial(download, directory=cache), SOURCES))
    ads, adult = {}, {}
    exceptions = read_rules(cache / "anti-ad-exceptions", BLOCK)
    steven_ads = {}
    for src in SOURCES:
        rules = read_rules(cache / src.name, src.mode)
        if len(rules) < src.minimum:
            raise ValueError(f"{src.name}: only {len(rules)} valid names; refusing to publish")
        if src.category == "exceptions":
            continue
        if src.name == "anti-ad":
            for key in exceptions:
                rules.pop(key, None)
        if src.name == "stevenblack-gambling":
            steven_ads = rules
        if src.category == "difference":
            # Keep adult-only additions out of the ads subscription.
            rules = {k: mode for k, mode in rules.items() if k not in steven_ads}
        merge(ads if src.category == "ads" else adult, rules)
        print(src.name, len(rules), flush=True)
    protected = {p for host in (ROOT/"rules/protected.txt").read_bytes().splitlines() for p in parents(host)}
    for category, rules in (("ads", ads), ("adult", adult)):
        merge(rules, read_rules(ROOT/"rules"/(category+".txt"), SUFFIX))
        body = b"".join(format_rules(rules, protected))
        count = body.count(b"\n")
        if count < {"ads":150000, "adult":350000}[category]:
            raise ValueError(f"Unexpectedly small {category} filter ({count})")
        output = target/(category+".txt")
        label = {"ads":"廣告、追蹤與彈窗", "adult":"成人內容與情趣用品"}[category]
        digest = hashlib.sha256(body).hexdigest()
        old = output.read_bytes() if output.exists() else b""
        if old.partition(b"! Rules begin\n")[2] != body:
            header = (f"! Title: PureShield 淨盾 · {label}\n! Expires: 1 day\n"
                      f"! Last modified: {datetime.datetime.now(datetime.timezone.utc):%Y-%m-%d %H:%M UTC}\n"
                      f"! Homepage: https://github.com/nanachi1212/pureshield-dns-lists\n"
                      f"! Count: {count}\n! SHA256 (rules): {digest}\n! Rules begin\n")
            output.write_bytes(header.encode()+body)
        print(category, count, digest, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=ROOT/"filters")
    dest = parser.parse_args().output
    dest.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        build(Path(tmp), dest)

