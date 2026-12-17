"""Load public indicators without passing feed prose into model context."""

import ipaddress
import json
import re
import urllib.request
from dataclasses import dataclass
from datetime import UTC, datetime

from .store import ROOT

INTEL = ROOT / "data" / "intel"
SOURCES = {
    "kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "ip": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
}
FILES = {"kev": "kev.json", "ip": "firehol_level1.netset"}
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def parse_kev(text: str) -> dict:
    feed = json.loads(text)
    ids = (feed["cves"] if "cves" in feed
           else [entry["cveID"] for entry in feed["vulnerabilities"]])
    if not ids or any(not CVE.fullmatch(value) for value in ids):
        raise ValueError("Invalid KEV identifiers")
    return {"catalog_version": feed.get("catalog_version") or feed["catalogVersion"],
            "cves": sorted(set(ids))}


def parse_ips(text: str) -> tuple:
    networks = tuple(map(ipaddress.ip_network, (
        line.split("#", 1)[0].strip() for line in text.splitlines()
        if line.split("#", 1)[0].strip()
    )))
    if not networks:
        raise ValueError("Empty IP feed")
    return networks


PARSERS = {"kev": parse_kev, "ip": parse_ips}


@dataclass(frozen=True)
class Intel:
    cves: frozenset[str]
    networks: tuple
    provenance: dict

    def ip_match(self, address: str) -> bool:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False
        # FireHOL includes bogons. Reserved scenario addresses are evaluated separately.
        return ip.is_global and any(ip in network for network in self.networks)


def load_intel(*, refresh: bool = False) -> Intel:
    snapshot = INTEL / "snapshots"
    cache = INTEL / "cache"
    snapshot_date = json.loads((snapshot / "metadata.json").read_text())["fetched_on"]
    parsed, provenance = {}, {}
    for key, filename in FILES.items():
        if refresh:
            try:
                with urllib.request.urlopen(SOURCES[key], timeout=15) as response:
                    body = response.read(10_000_001)
                if len(body) > 10_000_000:
                    raise ValueError("Feed exceeds size limit")
                text = body.decode()
                parsed[key] = PARSERS[key](text)
                fetched = datetime.now(UTC).date().isoformat()
                cache.mkdir(parents=True, exist_ok=True)
                (cache / filename).write_text(text)
                (cache / f"{filename}.date").write_text(fetched)
                provenance[key] = {"mode": "download", "fetched_on": fetched}
                continue
            except (OSError, KeyError, ValueError, TypeError) as error:
                provenance[key] = {"error": type(error).__name__}
        elif (cache / filename).exists() and (cache / f"{filename}.date").exists():
            try:
                parsed[key] = PARSERS[key]((cache / filename).read_text())
                fetched = (cache / f"{filename}.date").read_text()
                datetime.fromisoformat(fetched)
                provenance[key] = {"mode": "cache", "fetched_on": fetched}
                continue
            except (OSError, KeyError, ValueError, TypeError) as error:
                provenance[key] = {"error": type(error).__name__}
        parsed[key] = PARSERS[key]((snapshot / filename).read_text())
        provenance.setdefault(key, {}).update(mode="snapshot", fetched_on=snapshot_date)
    return Intel(frozenset(parsed["kev"]["cves"]), parsed["ip"], provenance)
