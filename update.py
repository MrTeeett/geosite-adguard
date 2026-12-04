#!/usr/bin/env python3
"""Update AdGuard Home lists from Xray geosite and public DNS blocklists."""

import hashlib
import re
import sys
import tempfile
import time
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parent
OUTPUT_DIR = ROOT / "filters"
GEOSITE_URL = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"
HAGEZI = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/"
SHADOW_URL = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_69.txt"
FROGEYE_URL = "https://hostfiles.frogeye.fr/firstparty-trackers-hosts.txt"
ZACH_URL = "https://media.githubusercontent.com/media/zachlagden/Pi-hole-Optimized-Blocklists/main/lists/tracking.txt"
OISD_URL = "https://big.oisd.nl"
ONEHOSTS_URL = "https://raw.githubusercontent.com/badmojr/1Hosts/master/Xtra/adblock.txt"
BAD_HOSTS_URL = "https://raw.githubusercontent.com/cenk/bad-hosts/main/bad-hosts-abp"
NATIVE_TRACKERS = (
    "amazon", "apple", "huawei", "winoffice", "samsung", "tiktok",
    "lgwebos", "roku", "vivo", "oppo-realme", "xiaomi",
)
# shortcut: sources are limited to 50 MiB each, increase this if a legitimate list outgrows it.
MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024
DOMAIN_PATTERN = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\Z")
ADBLOCK_DOMAIN = re.compile(r"\|\|([a-z0-9_.-]+)\^\Z")
HOSTS_DOMAIN = re.compile(r"(?:0\.0\.0\.0|127\.0\.0\.1)\s+([a-z0-9_.-]+)\Z")


def download(url):
    request = Request(url, headers={"User-Agent": "geosite-adguard/1.0"})
    for attempt in range(3):
        try:
            with urlopen(request, timeout=60) as response:
                data = response.read(MAX_DOWNLOAD_BYTES + 1)
            if not data or len(data) > MAX_DOWNLOAD_BYTES:
                raise ValueError(f"Invalid download size from {url}")
            return data
        except (OSError, URLError):
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)


def read_varint(data, position):
    value = 0
    for shift in range(0, 70, 7):
        if position >= len(data):
            raise ValueError("Truncated protobuf varint")
        byte = data[position]
        position += 1
        if shift == 63 and byte > 1:
            raise ValueError("Invalid protobuf varint")
        value |= (byte & 0x7f) << shift
        if byte < 0x80:
            return value, position
    raise ValueError("Invalid protobuf varint")


def protobuf_fields(data):
    position = 0
    while position < len(data):
        tag, position = read_varint(data, position)
        field, wire = tag >> 3, tag & 7
        if field == 0:
            raise ValueError("Invalid protobuf field")
        if wire == 0:
            value, position = read_varint(data, position)
        elif wire == 2:
            size, position = read_varint(data, position)
            end = position + size
            if end > len(data):
                raise ValueError("Truncated protobuf field")
            value = data[position:end]
            position = end
        elif wire in (1, 5):
            size = 8 if wire == 1 else 4
            end = position + size
            if end > len(data):
                raise ValueError("Truncated protobuf field")
            value = data[position:end]
            position = end
        else:
            raise ValueError(f"Unsupported protobuf wire type: {wire}")
        yield field, wire, value


def check_domain(domain):
    domain = domain.lower()
    if len(domain) > 253 or not DOMAIN_PATTERN.fullmatch(domain):
        raise ValueError(f"Invalid domain: {domain!r}")
    if any(len(label) > 63 for label in domain.split(".")):
        raise ValueError(f"Invalid domain label: {domain!r}")
    return domain


def geosite_category(data):
    found = False
    domains = set()
    other_rules = set()
    for field, wire, entry in protobuf_fields(data):
        if field != 1 or wire != 2:
            continue
        parts = list(protobuf_fields(entry))
        names = [value for number, kind, value in parts if number == 1 and kind == 2]
        if names != [b"CATEGORY-ADS-ALL"]:
            continue
        if found:
            raise ValueError("Duplicate CATEGORY-ADS-ALL in geosite.dat")
        found = True
        for number, kind, raw_domain in parts:
            if number != 2 or kind != 2:
                continue
            fields = list(protobuf_fields(raw_domain))
            types = [value for n, w, value in fields if n == 1 and w == 0]
            values = [value for n, w, value in fields if n == 2 and w == 2]
            if len(types) > 1 or len(values) != 1:
                raise ValueError("Invalid geosite domain entry")
            domain_type = types[0] if types else 0
            value = values[0].decode("utf-8")
            if domain_type == 2:
                domains.add(check_domain(value))
            elif domain_type == 3:
                other_rules.add(f"|{check_domain(value)}^")
            elif domain_type == 0:
                keyword = check_domain(value).replace(".", r"\.")
                other_rules.add(f"/{keyword}/")
            elif domain_type == 1:
                if not value or "\n" in value or "\r" in value:
                    raise ValueError("Invalid geosite regular expression")
                other_rules.add(f"/{value}/")
            else:
                raise ValueError(f"Unsupported geosite domain type: {domain_type}")
    if not found or not (domains or other_rules):
        raise ValueError("CATEGORY-ADS-ALL missing or empty")
    return domains, other_rules


def adblock_domains(data, source, skip_invalid=False):
    domains = set()
    invalid = 0
    for line in data.decode("utf-8-sig").splitlines():
        line = line.strip().lower()
        if not line or line.startswith(("!", "#", "[")):
            continue
        match = ADBLOCK_DOMAIN.fullmatch(line)
        if not match:
            raise ValueError(f"Unsupported rule in {source}: {line!r}")
        try:
            domains.add(check_domain(match.group(1)))
        except ValueError:
            if not skip_invalid:
                raise
            invalid += 1
    if not domains:
        raise ValueError(f"No blocking rules found in {source}")
    if invalid:
        print(f"Skipped {invalid} invalid domains from {source}", file=sys.stderr)
    return domains


def hosts_domains(data, source):
    domains, exact = set(), set()
    for line in data.decode("utf-8-sig").splitlines():
        line = line.strip().lower()
        if not line or line.startswith(("!", "#", "[")):
            continue
        if match := HOSTS_DOMAIN.fullmatch(line):
            exact.add(check_domain(match.group(1)))
        elif match := ADBLOCK_DOMAIN.fullmatch(line):
            domains.add(check_domain(match.group(1)))
        else:
            raise ValueError(f"Unsupported rule in {source}: {line!r}")
    if not domains and not exact:
        raise ValueError(f"No blocking rules found in {source}")
    return domains, exact


def without_redundant_subdomains(domains):
    result = []
    for domain in domains:
        labels = domain.split(".")
        if not any(".".join(labels[i:]) in domains for i in range(1, len(labels))):
            result.append(domain)
    return result


def write_list(path, title, domains, other_rules=(), geosite_sha256=None,
               exact_domains=(), sources=()):
    rules = {f"||{domain}^" for domain in without_redundant_subdomains(domains)}
    exact = set(exact_domains)
    for rule in other_rules:
        if rule.startswith("|") and rule.endswith("^"):
            exact.add(rule[1:-1])
        else:
            rules.add(rule)
    for domain in exact:
        labels = domain.split(".")
        if not any(".".join(labels[i:]) in domains for i in range(len(labels))):
            rules.add(f"|{domain}^")
    header = (
        "[Adblock Plus]\n"
        f"! Title: {title}\n"
        "! Expires: 24 hours\n"
        f"! Sources: {', '.join(sources)}\n"
        "! Source details and licenses are in README.md, LICENSE and licenses/.\n"
    )
    if geosite_sha256:
        header += f"! GeoSite SHA256: {geosite_sha256}\n"
    license_names = []
    if "Frogeye" in sources:
        license_names.extend(("Frogeye-MIT.txt", "Perflyst-MIT.txt", "Zach-Lagden-MIT.txt"))
    if "bad-hosts" in sources:
        license_names.append("bad-hosts-MIT.txt")
    for license_name in license_names:
        license_text = (ROOT / "licenses" / license_name).read_text(encoding="utf-8")
        header += "".join(f"! {line}\n" for line in license_text.splitlines())
    path.write_text(header + "\n".join(sorted(rules)) + "\n", encoding="utf-8")
    print(f"{path.name}: {len(rules)} rules", flush=True)


def update():
    geosite_data = download(GEOSITE_URL)
    geosite_sha256 = hashlib.sha256(geosite_data).hexdigest()
    ads, other_rules = geosite_category(geosite_data)
    levels = {}
    for name in ("light", "multi", "pro", "ultimate"):
        url = f"{HAGEZI}{name}.txt"
        levels[name] = adblock_domains(download(url), url)

    trackers = adblock_domains(download(SHADOW_URL), SHADOW_URL)
    tracker_exact = set()
    for url in (FROGEYE_URL, ZACH_URL):
        domains, exact = hosts_domains(download(url), url)
        trackers.update(domains)
        tracker_exact.update(exact)
    for name in NATIVE_TRACKERS:
        url = f"{HAGEZI}native.{name}.txt"
        trackers.update(adblock_domains(download(url), url))
    oisd = adblock_domains(download(OISD_URL), OISD_URL)
    onehosts = adblock_domains(download(ONEHOSTS_URL), ONEHOSTS_URL)
    bad_hosts = adblock_domains(download(BAD_HOSTS_URL), BAD_HOSTS_URL, skip_invalid=True)

    ads_sources = ("Loyalsoldier",)
    level_sources = (*ads_sources, "HaGeZi")
    tracker_sources = ("ShadowWhisperer", "HaGeZi Native", "Frogeye", "Zach Lagden")

    OUTPUT_DIR.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=OUTPUT_DIR) as temp:
        staging = Path(temp)
        write_list(staging / "geosite-ads.txt", "GeoSite ads", ads, other_rules,
                   geosite_sha256, sources=ads_sources)
        write_list(staging / "trackers.txt", "Tracker domains", trackers,
                   exact_domains=tracker_exact, sources=tracker_sources)
        combined = ads | levels["light"]
        write_list(staging / "lite.txt", "Ads and trackers - Lite", combined, other_rules,
                   geosite_sha256, sources=level_sources)
        combined.update(levels["multi"])
        write_list(staging / "medium.txt", "Ads and trackers - Medium", combined, other_rules,
                   geosite_sha256, sources=level_sources)
        combined.update(levels["pro"])
        write_list(staging / "high.txt", "Ads and trackers - High", combined, other_rules,
                   geosite_sha256, sources=level_sources)
        combined.update(levels["ultimate"])
        combined.update(trackers)
        combined.update(oisd)
        combined.update(onehosts)
        combined.update(bad_hosts)
        write_list(staging / "full.txt", "Ads and trackers - Full", combined, other_rules,
                   geosite_sha256, exact_domains=tracker_exact,
                   sources=(*level_sources, *tracker_sources, "OISD Big", "1Hosts Xtra", "bad-hosts"))
        for path in staging.iterdir():
            path.replace(OUTPUT_DIR / path.name)


if __name__ == "__main__":
    try:
        update()
    except (OSError, UnicodeError, ValueError) as error:
        print(f"Update failed: {error}", file=sys.stderr)
        sys.exit(1)
