"""gnoc_lan.py - find the machines on the local network and tell the user how to secure them.

The defender's neighbour-table read only shows devices this machine has exchanged traffic with. This
module is the active inventory behind `defend(action=devices)` (and the richer `action=discover`):
it discovers hosts, listens to SSDP/UPnP and mDNS advertisements, probes a small service set, and
classifies each device as a TV, streaming box, camera, printer, NAS, router, console or IoT gadget.

Identity is built from evidence only: the local OUI table, hostname, UPnP device type, mDNS service
type and an unauthenticated `GET /` on a private address. Nothing here sends a credential, tries a
password, follows a redirect off the LAN, or talks to a public address. Every active call runs only
after the chat asks the user first (`approval._approval_required`, action `devices`/`discover`).

The harden steps are deliberately router-first: a TV, camera or printer is secured by what it can
reach, not by a chat tool editing the device. Enforcement (block/isolate) stays where it already
lives: `/defender enforce` and the profile-gated auto-defense.
"""
from collections import Counter, OrderedDict
import concurrent.futures
import http.client
import ipaddress
import re
import socket
import ssl
import struct
import time
import xml.etree.ElementTree as ET

import gnoc_defend as D

MAX_HOSTS = 128             # one scan's inventory cap
MAX_PROBE_HOSTS = 64        # hosts probed for services in one pass
MAX_SSDP = 200              # advertisements kept from one listen
MAX_MDNS_PACKETS = 300
MAX_TEXT = 160

# Ports worth knowing on a home/office LAN. Keep this small: every entry is one connect() to every
# host in the inventory, so the whole set is capped again in D.tcp_probe.
PROBE_PORTS = [22, 23, 80, 443, 445, 554, 631, 2049, 2323, 3000, 3001, 5000, 7000, 8001, 8002,
               8008, 8009, 8080, 8443, 8554, 9100]
LIGHT_PORTS = [80, 443, 554, 8008, 8009, 9100, 23]
WEB_PORTS = {80, 443, 8001, 8002, 8080, 8443}

PORT_NOTES = {
    22: "SSH",
    23: "Telnet",
    80: "HTTP admin page",
    443: "HTTPS admin page",
    445: "SMB file sharing",
    554: "RTSP video stream",
    631: "IPP printing",
    2049: "NFS file sharing",
    2323: "Telnet (alternate port)",
    3000: "LG webOS control",
    3001: "LG webOS control",
    5000: "UPnP/NAS service",
    7000: "AirPlay",
    7547: "TR-069 remote management",
    8001: "Samsung TV control",
    8002: "Samsung TV control",
    8008: "Google Cast",
    8009: "Google Cast",
    8080: "HTTP alternate",
    8443: "HTTPS alternate",
    8554: "RTSP alternate",
    9100: "Raw printer port",
    9999: "TV remote-control API",
    49152: "UPnP service",
    49153: "UPnP service",
    62078: "iPhone lockdownd",
}

KIND_LABEL = {
    "tv": "TV",
    "streaming": "streaming device",
    "speaker": "speaker",
    "camera": "camera",
    "printer": "printer",
    "nas": "NAS",
    "router": "router/access point",
    "computer": "computer",
    "phone": "phone",
    "console": "game console",
    "thermostat": "thermostat",
    "hub": "smart-home hub",
    "iot": "IoT device",
    "unknown": "unknown device",
}

# Grouped for the report, worst/interesting classes first.
GROUPS = (
    ("CAMERAS", ("camera",)),
    ("TVS AND STREAMING", ("tv", "streaming")),
    ("PRINTERS", ("printer",)),
    ("STORAGE / NAS", ("nas",)),
    ("ROUTERS AND ACCESS POINTS", ("router",)),
    ("COMPUTERS, PHONES AND CONSOLES", ("computer", "phone", "console")),
    ("SPEAKERS AND SMART HOME", ("speaker", "thermostat", "hub", "iot")),
    ("UNIDENTIFIED", ("unknown",)),
)

# A small built-in OUI map for the common home devices. The system files, when installed, are
# authoritative and checked first; this table keeps the classifier useful on a machine without them.
# These are vendor prefixes, not a security claim: a wrong vendor changes the guess, never a verdict.
OUI = {
    "0012FB": "Samsung Electronics", "001632": "Samsung Electronics",
    "001D25": "Samsung Electronics", "002119": "Samsung Electronics", "0023D6": "Samsung Electronics",
    "002454": "Samsung Electronics", "002637": "Samsung Electronics", "08373D": "Samsung Electronics",
    "28395E": "Samsung Electronics", "38AA3C": "Samsung Electronics", "400E85": "Samsung Electronics",
    "444E1A": "Samsung Electronics", "5C0A5B": "Samsung Electronics", "781FDB": "Samsung Electronics",
    "8C71F8": "Samsung Electronics", "AC5A14": "Samsung Electronics", "B0DF3A": "Samsung Electronics",
    "C0BDD1": "Samsung Electronics", "CC07AB": "Samsung Electronics", "D003DF": "Samsung Electronics",
    "D857EF": "Samsung Electronics", "E47CF9": "Samsung Electronics", "F49F54": "Samsung Electronics",
    "FC0013": "Samsung Electronics", "FCA13E": "Samsung Electronics",
    "001C62": "LG Electronics", "001E75": "LG Electronics", "002483": "LG Electronics",
    "041BBA": "LG Electronics", "10F96F": "LG Electronics", "2C54CF": "LG Electronics",
    "3CCD5D": "LG Electronics", "58A2B5": "LG Electronics", "6C4008": "LG Electronics",
    "A816B2": "LG Electronics", "C4366C": "LG Electronics", "CC2D8C": "LG Electronics",
    "E85B5B": "LG Electronics", "F80F41": "LG Electronics",
    "00041F": "Sony", "0013A9": "Sony", "0019C5": "Sony", "001DBA": "Sony", "00248C": "Sony",
    "080046": "Sony", "30F9ED": "Sony", "544249": "Sony", "78843C": "Sony", "A0E453": "Sony",
    "B8F934": "Sony", "FC0FE6": "Sony",
    "00199D": "Vizio", "205869": "Vizio", "385F66": "Vizio", "54A274": "Vizio", "74DA88": "Vizio",
    "8C5A25": "Vizio", "B83861": "Vizio",
    "000D4B": "Roku", "080581": "Roku", "20F17C": "Roku", "2CAA8E": "Roku", "34DAB7": "Roku",
    "4CE173": "Roku", "88DEA9": "Roku", "AC3A7A": "Roku", "B0A737": "Roku", "CC6DA0": "Roku",
    "D04D2C": "Roku", "DC3A5E": "Roku",
    "000393": "Apple", "000A27": "Apple", "000D93": "Apple", "0017F2": "Apple", "001B63": "Apple",
    "001EC2": "Apple", "002312": "Apple", "002500": "Apple", "040CCE": "Apple", "086698": "Apple",
    "1040F3": "Apple", "28CFE9": "Apple", "3C0754": "Apple", "406C8F": "Apple", "5855CA": "Apple",
    "6C709F": "Apple", "7831C1": "Apple", "8C2937": "Apple", "A483E7": "Apple", "B817C2": "Apple",
    "C82A14": "Apple", "D83062": "Apple", "F01898": "Apple", "FCD848": "Apple",
    "001A11": "Google", "089E08": "Google", "20DFB9": "Google", "3C5AB4": "Google", "48D6D5": "Google",
    "546009": "Google", "6CADF8": "Google", "94EB2C": "Google", "A47733": "Google", "D86C63": "Google",
    "F4F5E8": "Google",
    "00FC8B": "Acme", "08849D": "Acme", "0C47C9": "Acme", "34D270": "Acme", "40B4CD": "Acme",
    "44650D": "Acme", "6837E9": "Acme", "74C246": "Acme", "78E103": "Acme", "84D6D0": "Acme",
    "A002DC": "Acme", "B47C9C": "Acme", "CC9EA2": "Acme", "F0272D": "Acme", "FC65DE": "Acme",
    "000E58": "Sonos", "48A6B8": "Sonos", "5CAAFD": "Sonos", "7828CA": "Sonos", "949F3E": "Sonos",
    "B8E937": "Sonos",
    "4419B6": "Hikvision", "4CBD8F": "Hikvision", "C056E3": "Hikvision", "BCAD28": "Hikvision",
    "1868CB": "Hikvision", "001212": "Dahua", "3CEF8C": "Dahua", "9002A9": "Dahua", "E0508B": "Dahua",
    "EC71DB": "Reolink", "D49E3F": "Reolink", "00408C": "Axis Communications", "ACCC8E": "Axis Communications",
    "0001E6": "HP", "000AE4": "HP", "001F29": "HP", "3CD92B": "HP", "6C3B6B": "HP", "98E743": "HP",
    "B499BA": "HP", "D48564": "HP",
    "000085": "Canon", "001E8F": "Canon", "2C9EFC": "Canon", "888717": "Canon", "F48139": "Canon",
    "000048": "Epson", "080037": "Epson", "64EB8C": "Epson", "A4EE57": "Epson", "D8492F": "Epson",
    "008077": "Brother", "30055C": "Brother", "3C2AF4": "Brother", "509F27": "Brother", "B42200": "Brother",
    "0000AA": "Xerox", "9C934E": "Xerox",
    "001132": "Synology", "9009D0": "Synology", "00089B": "QNAP", "245EBE": "QNAP", "902B34": "QNAP",
    "0090A9": "Western Digital", "0014EE": "Western Digital", "8CA982": "Western Digital",
    "00095B": "Netgear", "001B2F": "Netgear", "204E7F": "Netgear", "2C3033": "Netgear", "4494FC": "Netgear",
    "841B5E": "Netgear", "A040A0": "Netgear", "C03F0E": "Netgear",
    "000AEB": "TP-Link", "001D0F": "TP-Link", "14CC20": "TP-Link", "50C7BF": "TP-Link", "60E327": "TP-Link",
    "98DAC4": "TP-Link", "B0487A": "TP-Link", "C46E1F": "TP-Link", "EC086B": "TP-Link", "F4F26D": "TP-Link",
    "00055D": "D-Link", "000D88": "D-Link", "001B11": "D-Link", "1C7EE5": "D-Link", "28107B": "D-Link",
    "B8A386": "D-Link", "C8BE19": "D-Link", "F07D68": "D-Link",
    "000C41": "Linksys", "001217": "Linksys", "001A70": "Linksys", "48F8B3": "Linksys", "C05627": "Linksys",
    "00156D": "Ubiquiti", "0418D6": "Ubiquiti", "24A43C": "Ubiquiti", "44D9E7": "Ubiquiti",
    "68D79A": "Ubiquiti", "74ACB9": "Ubiquiti", "788A20": "Ubiquiti", "B4FBE4": "Ubiquiti",
    "F09FC2": "Ubiquiti",
    "00000C": "Cisco", "001AA1": "Cisco", "001B54": "Cisco", "00260B": "Cisco", "2C3F38": "Cisco",
    "5897BD": "Cisco", "A0ECF9": "Cisco", "F80BCB": "Cisco",
    "000C6E": "ASUSTek", "001BFC": "ASUSTek", "001FC6": "ASUSTek", "08606E": "ASUSTek", "2C56DC": "ASUSTek",
    "38D547": "ASUSTek", "AC9E17": "ASUSTek", "D850E6": "ASUSTek", "F832E4": "ASUSTek",
    "0009BF": "Nintendo", "0017AB": "Nintendo", "001AE9": "Nintendo", "001E35": "Nintendo",
    "0021BD": "Nintendo", "0023CC": "Nintendo", "0024F3": "Nintendo", "002659": "Nintendo",
    "34AF2C": "Nintendo", "40D40E": "Nintendo", "58BDA3": "Nintendo", "78A2A0": "Nintendo",
    "8C56C5": "Nintendo", "98B6E9": "Nintendo", "B8AE6E": "Nintendo", "E00C7F": "Nintendo",
    "000D3A": "Microsoft", "00125A": "Microsoft", "00155D": "Microsoft", "0017FA": "Microsoft",
    "001DD8": "Microsoft", "002248": "Microsoft", "0025AE": "Microsoft", "0050F2": "Microsoft",
    "281878": "Microsoft", "5882A8": "Microsoft", "6045BD": "Microsoft", "7C1E52": "Microsoft",
    "985FD3": "Microsoft", "C83F26": "Microsoft",
    "240AC4": "Espressif", "246F28": "Espressif", "30AEA4": "Espressif", "3C71BF": "Espressif",
    "483FDA": "Espressif", "5CCF7F": "Espressif", "600194": "Espressif", "68C63A": "Espressif",
    "7C9EBD": "Espressif", "840D8E": "Espressif", "84F3EB": "Espressif", "8CAAB5": "Espressif",
    "A4CF12": "Espressif", "B4E62D": "Espressif", "BCDDC2": "Espressif", "C44F33": "Espressif",
    "CC50E3": "Espressif", "D8A01D": "Espressif", "DC4F22": "Espressif", "ECFABC": "Espressif",
    "F008D1": "Espressif", "F4CFA2": "Espressif",
    "B827EB": "Raspberry Pi Foundation", "DCA632": "Raspberry Pi Foundation",
    "E45F01": "Raspberry Pi Foundation", "28CDC1": "Raspberry Pi Foundation",
    "18B430": "Nest", "641666": "Nest", "F4F5D8": "Nest",
    "7C78B2": "Wyze", "A4DA22": "Wyze", "D03F27": "Wyze",
    "00626E": "Ring", "0C8BFD": "Ring", "343DC4": "Ring", "54E019": "Ring", "888E68": "Ring",
    "B009DA": "Ring", "C42C03": "Ring",
}

# Vendors whose products span classes are hints, not verdicts; ports and advertisements break the tie.
VENDOR_HINTS = (
    (r"samsung", (("tv", 2), ("phone", 1))),
    (r"lg electronics", (("tv", 2), ("phone", 1))),
    (r"sony", (("tv", 2), ("console", 1), ("phone", 1))),
    (r"vizio", (("tv", 4),)),
    (r"tcl|hisense|philips|sharp|panasonic|toshiba", (("tv", 3),)),
    (r"tpv display|tp vision|\baoc\b|gaoshengda|cultraview|skyworth|changhong|konka|vestel", (("tv", 3),)),
    (r"roku", (("streaming", 4),)),
    (r"google", (("streaming", 2), ("phone", 1))),
    (r"acme", (("streaming", 2), ("speaker", 1))),
    (r"apple", (("streaming", 2), ("computer", 1), ("phone", 1))),
    (r"sonos", (("speaker", 4),)),
    (r"hikvision|dahua|reolink|axis communications", (("camera", 5),)),
    (r"hewlett|packard|\bhp\b", (("printer", 3), ("computer", 1))),
    (r"canon|epson|brother|xerox|lexmark|ricoh|kyocera", (("printer", 5),)),
    (r"synology|qnap|western digital|seagate|buffalo", (("nas", 5),)),
    (r"netgear|tp-link|d-link|linksys|ubiquiti|cisco|aruba|mikrotik|asustek|asus|vantiva|technicolor|"
     r"sagemcom|arris|calix|actiontec|program-169|plume", (("router", 3),)),
    (r"program-106", (("console", 5),)),
    (r"microsoft", (("console", 3), ("computer", 2))),
    (r"espressif", (("iot", 3),)),
    (r"raspberry pi", (("computer", 2), ("iot", 1))),
    (r"nest|ecobee|honeywell", (("thermostat", 3),)),
    (r"signify|philips hue", (("hub", 4),)),
    (r"ring|wyze|arlo", (("camera", 3),)),
    (r"irobot|roborock|ecovacs", (("iot", 3),)),
)

HOST_HINTS = (
    (r"(?:^|[^a-z0-9])(?:fire[ _-]?tv|apple[ _-]?tv|roku|chromecast|android[ _-]?tv|google[ _-]?tv|"
     r"shield)(?:[^a-z0-9]|$)", "streaming", 5, "hostname looks like a streaming device"),
    (r"(?:^|[^a-z0-9])(?:smart[ _-]?tv|tv|bravia|webos|vizio)(?:[^a-z0-9]|$)", "tv", 3,
     "hostname looks like a TV"),
    (r"(?:^|[^a-z0-9])(?:printer|laserjet|officejet|deskjet|epson|brother|canon)(?:[^a-z0-9]|$)", "printer", 4,
     "hostname looks like a printer"),
    (r"(?:^|[^a-z0-9])(?:cam|ipcam|doorbell|nvr|dvr)(?:[^a-z0-9]|$)", "camera", 3, "hostname looks like a camera"),
    (r"(?:^|[^a-z0-9])(?:nas|diskstation|synology|qnap)(?:[^a-z0-9]|$)", "nas", 4, "hostname looks like a NAS"),
    (r"(?:^|[^a-z0-9])(?:router|gateway|accesspoint|unifi|openwrt|fritz)(?:[^a-z0-9]|$)", "router", 4,
     "hostname looks like a router"),
    (r"(?:^|[^a-z0-9])(?:iphone|ipad|android|pixel|galaxy|phone)(?:[^a-z0-9]|$)", "phone", 4,
     "hostname looks like a phone"),
    (r"(?:^|[^a-z0-9])(?:laptop|desktop|macbook|imac|thinkpad|pc)(?:[^a-z0-9]|$)", "computer", 3,
     "hostname looks like a computer"),
    (r"(?:^|[^a-z0-9])(?:xbox|playstation|switch)(?:[^a-z0-9]|$)", "console", 4, "hostname looks like a console"),
    (r"(?:^|[^a-z0-9])(?:echo|alexa|homepod|sonos|speaker)(?:[^a-z0-9]|$)", "speaker", 4,
     "hostname looks like a speaker"),
    (r"(?:^|[^a-z0-9])(?:thermostat|nest|ecobee)(?:[^a-z0-9]|$)", "thermostat", 4,
     "hostname looks like a thermostat"),
    (r"(?:^|[^a-z0-9])(?:robot|roomba|vacuum)(?:[^a-z0-9]|$)", "iot", 3, "hostname looks like a robot/vacuum"),
)

SSDP_HINTS = (
    (r"internetgatewaydevice|wandevice|wanconnectiondevice", "router", 6, "UPnP Internet Gateway Device"),
    (r"digitalsecuritycamera|sensormanagement", "camera", 6, "UPnP camera device"),
    (r"printer|printbasic", "printer", 6, "UPnP printer"),
    (r"mediarenderer|mediaserver", "tv", 2, "UPnP media device"),
    (r"roku", "streaming", 5, "Roku UPnP service"),
    (r"googlecast|google cast", "streaming", 5, "Google Cast service"),
    (r"dial-multiscreen", "streaming", 4, "DIAL multiscreen service"),
    (r"androidtv", "tv", 4, "Android TV service"),
    (r"sonos", "speaker", 5, "Sonos service"),
    (r"airplay", "streaming", 3, "AirPlay service"),
    (r"homekit|\bhap\b", "hub", 3, "HomeKit service"),
)

HTTP_HINTS = (
    (r"samsung|tizen", "tv", 4, "web UI says Samsung/Tizen"),
    (r"webos|\blg\b", "tv", 4, "web UI says LG webOS"),
    (r"bravia|\bsony\b", "tv", 3, "web UI says Sony/BRAVIA"),
    (r"vizio", "tv", 4, "web UI says Vizio"),
    (r"roku", "streaming", 4, "web UI says Roku"),
    (r"chromecast|google cast", "streaming", 4, "web UI says Google Cast"),
    (r"printer|laserjet|officejet|deskjet|epson|brother|canon|xerox", "printer", 4,
     "web UI looks like a printer"),
    (r"synology|diskstation|qnap|\bnas\b", "nas", 4, "web UI looks like a NAS"),
    (r"router|openwrt|dd-wrt|pfsense|unifi|mikrotik|fritz", "router", 4,
     "web UI looks like a router"),
    (r"camera|ipcam|hikvision|dahua|reolink|axis", "camera", 4, "web UI looks like a camera"),
    (r"sonos", "speaker", 4, "web UI says Sonos"),
    (r"xbox", "console", 4, "web UI says Xbox"),
    (r"playstation", "console", 4, "web UI says PlayStation"),
)

MDNS_HINTS = (
    (r"_googlecast", "streaming", 5, "mDNS advertises Google Cast"),
    (r"_airplay", "streaming", 3, "mDNS advertises AirPlay"),
    (r"_raop", "speaker", 3, "mDNS advertises AirPlay audio"),
    (r"_ipp|_printer", "printer", 5, "mDNS advertises a printer"),
    (r"_smb|_afpovertcp", "nas", 3, "mDNS advertises file sharing"),
    (r"_hap", "hub", 3, "mDNS advertises HomeKit"),
    (r"_sonos", "speaker", 5, "mDNS advertises Sonos"),
    (r"_androidtvremote", "tv", 5, "mDNS advertises Android TV"),
    (r"_viziocast", "tv", 5, "mDNS advertises Vizio Cast"),
    (r"_amzn-wplay", "streaming", 4, "mDNS advertises Acme streaming"),
    (r"_spotify-connect", "speaker", 2, "mDNS advertises Spotify Connect"),
    (r"_ssh", "computer", 1, "mDNS advertises SSH"),
)

_KIND_ORDER = ("tv", "streaming", "speaker", "camera", "printer", "nas", "router", "console",
               "thermostat", "hub", "phone", "computer", "iot", "unknown")

_OUI_SYS = None


def _clean(value, limit=MAX_TEXT):
    """One terminal-safe line for a vendor, title or hostname."""
    s = D._CTRL_RE.sub("", str(value or ""))
    return re.sub(r"\s+", " ", s).strip()[:limit]


def _norm_mac(mac):
    h = re.sub(r"[^0-9a-f]", "", str(mac or "").lower())
    return h if len(h) == 12 else ""


def _mac_display(mac):
    """AA:BB:... canonical lower-case form for display/lookup."""
    h = _norm_mac(mac)
    return ":".join(h[i:i + 2] for i in range(0, 12, 2)) if h else ""


def _norm_prefix(mac):
    return _norm_mac(mac)[:6].upper()


def _local_table():
    """{6-hex prefix: vendor} from the system OUI files, loaded once. {} when none are installed."""
    global _OUI_SYS
    if _OUI_SYS is not None:
        return _OUI_SYS
    table = {}
    paths = ("/usr/share/nmap/nmap-mac-prefixes", "/usr/share/ieee-data/oui.txt",
             "/var/lib/ieee-data/oui.txt")
    for path in paths:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if path.endswith("nmap-mac-prefixes"):
                        m = re.match(r"^([0-9A-Fa-f]{6})\s+(.+?)\s*$", line)
                        if m:
                            table.setdefault(m.group(1).upper(), m.group(2).strip())
                    else:
                        m = re.match(r"^([0-9A-Fa-f]{6})\s+\(base 16\)\s+(.+?)\s*$", line)
                        if m:
                            table.setdefault(m.group(1).upper(), m.group(2).strip())
        except OSError:
            continue
    _OUI_SYS = table
    return table


def vendor(mac):
    """The vendor for a MAC from the built-in table, then the system OUI files; '' when unknown."""
    pref = _norm_prefix(mac)
    if not pref:
        return ""
    first = int(pref[:2], 16)
    if first & 0x02:
        return "randomized MAC"   # locally administered: a phone/laptop privacy address, not a vendor
    if pref in OUI and OUI[pref]:
        return _clean(OUI[pref], 60)
    return _clean(_local_table().get(pref, ""), 60)


def _bump(scores, reasons, kind, weight, why):
    if not kind or not weight:
        return
    scores[kind] = scores.get(kind, 0) + weight
    reasons.setdefault(kind, []).append(why)


def _apply_hints(scores, reasons, blob, hints):
    low = str(blob or "").lower()
    if not low:
        return
    for item in hints:
        if len(item) == 2:
            pat, kind = item
            weight, why = 0, "vendor " + _clean(blob, 40)
        else:
            pat, kind, weight, why = item
        if re.search(pat, low, re.I):
            if isinstance(kind, tuple):
                for k, w in kind:
                    _bump(scores, reasons, k, w, why)
            else:
                _bump(scores, reasons, kind, weight, why)


def classify(vendor_name="", hostname="", ssdp=None, http=None, mdns=None, ports=()):
    """Guess what a device is from evidence. -> {kind, confidence, label, evidence}.

    Every signal adds weight to a class; the winner is the highest total. The confidence is high only
    when the best class clearly beats the runner-up, because a vendor name alone is a guess (Samsung
    makes TVs, phones and washing machines).
    """
    scores, reasons = {}, {}
    _apply_hints(scores, reasons, vendor_name, VENDOR_HINTS)
    _apply_hints(scores, reasons, hostname, HOST_HINTS)

    ssdp = ssdp if isinstance(ssdp, dict) else {}
    ssdp_blob = " ".join([str(ssdp.get(k) or "") for k in
                          ("st", "server", "usn", "friendly", "model", "manufacturer")])
    if isinstance(ssdp.get("st"), (list, tuple)):
        ssdp_blob = " ".join([str(x) for x in ssdp["st"]]) + " " + ssdp_blob
    _apply_hints(scores, reasons, ssdp_blob, SSDP_HINTS)

    http = http if isinstance(http, dict) else {}
    http_blob = " ".join(str(http.get(k) or "") for k in ("title", "server", "model", "manufacturer"))
    _apply_hints(scores, reasons, http_blob, HTTP_HINTS)

    mdns = mdns if isinstance(mdns, dict) else {}
    services = mdns.get("services") or []
    _apply_hints(scores, reasons, " ".join(str(x) for x in services), MDNS_HINTS)

    port_set = {int(p) for p in ports or [] if str(p).isdigit()}
    for port, kind, weight, why in (
        (8001, "tv", 3, "Samsung TV control port"), (8002, "tv", 3, "Samsung TV control port"),
        (9999, "tv", 3, "TV remote-control port"), (3000, "tv", 3, "LG webOS control port"),
        (3001, "tv", 3, "LG webOS control port"),
        (8008, "streaming", 4, "Google Cast port"), (8009, "streaming", 4, "Google Cast port"),
        (554, "camera", 2, "RTSP video port"), (8554, "camera", 2, "RTSP video port"),
        (631, "printer", 3, "IPP printing port"), (9100, "printer", 3, "raw printer port"),
        (445, "nas", 2, "SMB file-sharing port"), (2049, "nas", 2, "NFS port"),
        (5000, "nas", 1, "UPnP/NAS port"),
        (7547, "router", 2, "TR-069 remote-management port"),
        (62078, "phone", 3, "iPhone lockdownd port"),
        (3389, "computer", 2, "RDP port"), (22, "computer", 1, "SSH port"),
        (23, "iot", 1, "Telnet port"), (2323, "iot", 1, "Telnet port"),
    ):
        if port in port_set:
            _bump(scores, reasons, kind, weight, why)

    if not scores:
        return {"kind": "unknown", "confidence": "low", "label": KIND_LABEL["unknown"],
                "evidence": []}
    best = max(scores, key=lambda k: (scores[k], -_KIND_ORDER.index(k) if k in _KIND_ORDER else 99))
    ordered = sorted(scores.values(), reverse=True)
    second = ordered[1] if len(ordered) > 1 else 0
    confidence = "high" if scores[best] >= 6 and scores[best] - second >= 2 else \
        "medium" if scores[best] >= 3 else "low"
    evidence = list(OrderedDict.fromkeys(reasons.get(best, [])))[:4]

    model = _clean(http.get("model") or ssdp.get("model") or ssdp.get("friendly") or "")
    if model:
        label = model
    elif vendor_name and vendor_name != "randomized MAC" and best != "unknown":
        label = f"{vendor_name} {KIND_LABEL[best]}"
    elif hostname:
        label = hostname
    else:
        label = KIND_LABEL[best]
    return {"kind": best, "confidence": confidence, "label": _clean(label, 80), "evidence": evidence}


def _record(records, ip, mac="", hostname="", dev=""):
    ip = str(ip or "").split("%")[0]
    if not D._is_ip(ip):
        return None
    rec = records.setdefault(ip, {"ip": ip, "mac": "", "hostname": "", "dev": "", "vendor": "",
                                  "kind": "unknown", "confidence": "low", "label": "", "ports": [],
                                  "ssdp": {}, "http": {}, "mdns": {}, "risk": []})
    if mac:
        rec["mac"] = _mac_display(mac) or rec["mac"]
    if hostname and not rec["hostname"]:
        rec["hostname"] = _clean(hostname, 80)
    if dev:
        rec["dev"] = _clean(dev, 32)
    return rec


def _ssdp_merge(rec, advert):
    s = rec.setdefault("ssdp", {})
    raw = advert.get("st")
    st = [raw] if isinstance(raw, str) else [str(x) for x in raw or [] if x]
    s["st"] = sorted(set((s.get("st") or []) + st))[:8]
    for key in ("server", "usn", "location", "friendly", "model", "manufacturer"):
        if advert.get(key) and not s.get(key):
            s[key] = _clean(advert[key], 120)


def _mdns_merge(rec, device):
    m = rec.setdefault("mdns", {})
    services = list(m.get("services") or [])
    for svc in device.get("services") or []:
        if svc and svc not in services:
            services.append(str(svc))
    m["services"] = services[:8]
    if device.get("name") and not m.get("name"):
        m["name"] = _clean(device["name"], 80)


def build_inventory(neighbors=(), hosts=(), ssdp=(), mdns=(), deep=True, probe=None,
                    max_hosts=MAX_HOSTS, max_probe=MAX_PROBE_HOSTS):
    """Pure merge of every discovery source into device records.

    `probe` is an optional callable(ip, deep) -> [open ports] so tests never open a socket. It runs
    concurrently on at most `max_probe` addresses; a probe failure is not evidence about a device.
    """
    records = {}
    for n in neighbors or []:
        if isinstance(n, dict):
            _record(records, n.get("ip"), n.get("mac"), "", n.get("dev", ""))
    for h in hosts or []:
        if isinstance(h, dict):
            _record(records, h.get("ip"), h.get("mac", ""), h.get("name", ""))
    for a in ssdp or []:
        if not isinstance(a, dict):
            continue
        rec = _record(records, a.get("ip"), a.get("mac", ""))
        if rec is not None:
            _ssdp_merge(rec, a)
            if a.get("location") and not rec.get("http"):
                rec["http"] = {}
    for d in mdns or []:
        if not isinstance(d, dict):
            continue
        rec = _record(records, d.get("ip"), d.get("mac", ""))
        if rec is not None:
            _mdns_merge(rec, d)
            if d.get("name") and not rec["hostname"]:
                rec["hostname"] = _clean(d["name"], 80)

    if max_hosts and len(records) > max_hosts:
        keep = sorted(records, key=lambda ip: (ipaddress.ip_address(ip).version,
                                               int(ipaddress.ip_address(ip))))[:max_hosts]
        records = {ip: records[ip] for ip in keep}

    ports_by_ip = {}
    if callable(probe) and records:
        probe_ips = list(records)[:max(0, int(max_probe or 0))]

        def _one(ip):
            try:
                return probe(ip, deep)
            except Exception:  # noqa: BLE001 - a failed probe is not evidence about the device
                return []

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, max(1, len(probe_ips)))) as ex:
            found = list(ex.map(_one, probe_ips))
        for ip, ports in zip(probe_ips, found):
            try:
                ports_by_ip[ip] = sorted({int(p) for p in ports if str(p).isdigit()})
            except (TypeError, ValueError):
                ports_by_ip[ip] = []

    for rec in records.values():
        if not rec["vendor"] and rec["mac"]:
            rec["vendor"] = vendor(rec["mac"])
        rec["ports"] = ports_by_ip.get(rec["ip"], [])
        got = classify(rec["vendor"], rec["hostname"], rec["ssdp"], rec["http"], rec["mdns"],
                       rec["ports"])
        rec.update(got)
        rec["risk"] = device_risks(rec)
    rows = sorted(records.values(), key=lambda r: (ipaddress.ip_address(r["ip"]).version,
                                                   int(ipaddress.ip_address(r["ip"]))))
    return rows


# ---------------------------------------------------------------- SSDP / UPnP

SSDP_GROUP = "239.255.255.250"
SSDP_PORT = 1900
_M_SEARCH = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
             'MAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n')


def parse_ssdp(text, src_ip=""):
    """One or more SSDP 200 responses -> [{ip, location, server, st, usn, headers}]. Pure."""
    out = []
    for block in re.split(r"\r?\n\r?\n", str(text or "")):
        lines = [x.strip() for x in block.splitlines() if x.strip()]
        if not lines or not re.match(r"^HTTP/1\.[01]\s+200\b", lines[0], re.I):
            continue
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                key, val = line.split(":", 1)
                headers.setdefault(key.strip().lower(), val.strip())
        loc = headers.get("location", "")
        ip = src_ip
        if loc:
            try:
                host = re.sub(r"^[a-z][a-z0-9+.-]*://", "", loc, flags=re.I).split("/", 1)[0]
                host = host.rsplit("@", 1)[-1]
                if host.startswith("["):
                    host = host[1:].split("]", 1)[0]
                elif host.count(":") == 1:
                    host = host.split(":", 1)[0]
                if D._is_ip(host):
                    ip = host
            except (ValueError, IndexError):
                pass
        out.append({"ip": ip, "location": _clean(loc, 300), "server": _clean(headers.get("server"), 160),
                    "st": _clean(headers.get("st"), 160), "usn": _clean(headers.get("usn"), 160),
                    "headers": headers})
    return out


def _ipv4_addresses():
    out = []
    try:
        for addrs in (D.interfaces() or {}).values():
            for addr in addrs:
                try:
                    ip = ipaddress.ip_address(str(addr).split("%")[0])
                except ValueError:
                    continue
                if ip.version == 4 and not ip.is_loopback and not ip.is_link_local:
                    out.append(str(ip))
    except Exception:  # noqa: BLE001 - discovery degrades to the default route
        return []
    return sorted(set(out))


def ssdp_discover(timeout=2.0, addresses=None):
    """Listen for UPnP advertisements on the local link. -> [adverts]. Local machine only."""
    if D.target():
        return []
    timeout = max(0.5, min(8.0, float(timeout or 2.0)))
    socks = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("", 0))
        addrs = addresses if addresses is not None else _ipv4_addresses()
        if not addrs:
            addrs = [""]
        for addr in addrs:
            try:
                if addr:
                    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(addr))
                s.sendto(_M_SEARCH.encode("ascii"), (SSDP_GROUP, SSDP_PORT))
                s.sendto(_M_SEARCH.encode("ascii"), (SSDP_GROUP, SSDP_PORT))
            except OSError:
                continue
        s.settimeout(0.25)
        deadline = time.time() + timeout
        out, seen = [], set()
        while len(out) < MAX_SSDP and time.time() < deadline:
            try:
                data, peer = s.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            for adv in parse_ssdp(data.decode("utf-8", "replace"), peer[0]):
                key = (adv.get("ip"), adv.get("st"), adv.get("usn"))
                if key not in seen:
                    seen.add(key)
                    out.append(adv)
        socks.append(s)
        return out
    except OSError:
        return []
    finally:
        for s in socks:
            try:
                s.close()
            except OSError:
                pass


def _find_xml(root, names):
    """First text value for any local tag name anywhere in an XML tree."""
    wanted = {n.lower() for n in names}
    for elem in root.iter():
        tag = str(elem.tag).split("}")[-1].lower()
        if tag in wanted and elem.text and elem.text.strip():
            return _clean(elem.text, 160)
    return ""


def parse_description(xml_text):
    """UPnP device description XML -> friendlyName/manufacturer/modelName/deviceType. Pure."""
    text = str(xml_text or "")
    if not text or "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        return {}
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return {}
    return {"friendly": _find_xml(root, ("friendlyName",)),
            "manufacturer": _find_xml(root, ("manufacturer",)),
            "model": _find_xml(root, ("modelName", "modelNumber")),
            "device_type": _find_xml(root, ("deviceType",))}


def fetch_description(location, timeout=1.5, fallback_ip=""):
    """GET a private-LAN UPnP description URL. Public hosts and HTTPS are refused. -> dict."""
    if D.target():
        return {}
    loc = str(location or "").strip()
    p = re.match(r"^http://([^/]+)(/.*)?$", loc, re.I)
    if not p:
        return {}
    netloc, path = p.group(1), p.group(2) or "/"
    host = netloc.split(":", 1)[0]
    if not D._is_ip(host):
        # The advert's source address is the device even when its LOCATION names a host
        host = str(fallback_ip or "").strip()
        if not D._is_ip(host):
            return {}
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return {}
    if ip.is_global or ip.is_loopback or ip.is_multicast or ip.is_unspecified:
        return {}
    port = 80
    if ":" in netloc:
        try:
            port = int(netloc.split(":", 1)[1])
        except ValueError:
            return {}
    try:
        conn = http.client.HTTPConnection(host, port, timeout=max(0.4, float(timeout)))
        conn.request("GET", path, headers={"Host": netloc, "User-Agent": "gnoc-defender LAN inventory",
                                          "Accept": "*/*", "Connection": "close"})
        resp = conn.getresponse()
        body = resp.read(65536)
        conn.close()
    except (OSError, http.client.HTTPException):
        return {}
    got = parse_description(body.decode("utf-8", "replace"))
    got["status"] = resp.status
    return got


# ---------------------------------------------------------------- mDNS

MDNS_GROUP = "224.0.0.251"
MDNS_PORT = 5353
MDNS_SERVICES = (
    "_services._dns-sd._udp.local",
    "_googlecast._tcp.local",
    "_airplay._tcp.local",
    "_raop._tcp.local",
    "_ipp._tcp.local",
    "_printer._tcp.local",
    "_smb._tcp.local",
    "_afpovertcp._tcp.local",
    "_hap._tcp.local",
    "_sonos._tcp.local",
    "_androidtvremote2._tcp.local",
    "_viziocast._tcp.local",
    "_amzn-wplay._tcp.local",
    "_spotify-connect._tcp.local",
    "_ssh._tcp.local",
)


def _dns_name(name):
    out = b""
    for label in str(name or "").rstrip(".").split("."):
        if not label:
            continue
        raw = label.encode("idna")
        if len(raw) > 63:
            raise ValueError("DNS label too long")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_mdns_query(names=MDNS_SERVICES, txid=0):
    """A one-shot mDNS query packet for the given PTR names. Pure."""
    body = b"".join(_dns_name(n) + struct.pack("!HH", 12, 1) for n in names)
    return struct.pack("!HHHHHH", txid & 0xFFFF, 0, len(names), 0, 0, 0) + body


def _read_dns_name(data, off):
    """Read a (possibly compressed) DNS name -> (name, offset after it). Raises ValueError."""
    labels, end, seen, steps = [], None, set(), 0
    while steps < 128:
        steps += 1
        if off >= len(data):
            raise ValueError("name runs past packet")
        n = data[off]
        if n == 0:
            if end is None:
                end = off + 1
            return ".".join(labels), end
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(data):
                raise ValueError("truncated pointer")
            ptr = ((n & 0x3F) << 8) | data[off + 1]
            if end is None:
                end = off + 2
            if ptr in seen or ptr >= len(data):
                raise ValueError("bad compression pointer")
            seen.add(ptr)
            off = ptr
            continue
        if n & 0xC0:
            raise ValueError("bad label length")
        off += 1
        if off + n > len(data):
            raise ValueError("label runs past packet")
        labels.append(data[off:off + n].decode("utf-8", "replace"))
        off += n
    raise ValueError("name compression loop")


def parse_mdns_packet(data):
    """One mDNS/DNS packet -> [{name, type, ...}] records. Pure; malformed packets return []."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 12:
        return []
    try:
        _txid, _flags, qd, an, ns, ar = struct.unpack("!6H", bytes(data[:12]))
        off = 12
        for _ in range(qd):
            _name, off = _read_dns_name(data, off)
            off += 4
        out = []
        for _ in range(min(512, an + ns + ar)):
            name, off = _read_dns_name(data, off)
            if off + 10 > len(data):
                break
            rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
            off += 10
            rd = off
            off += rdlen
            if off > len(data):
                break
            rec = {"name": name.rstrip("."), "type": rtype}
            try:
                if rtype == 12:       # PTR
                    rec["target"] = _read_dns_name(data, rd)[0].rstrip(".")
                elif rtype == 33:     # SRV
                    pri, weight, port = struct.unpack("!HHH", data[rd:rd + 6])
                    rec.update({"priority": pri, "weight": weight, "port": port,
                                "target": _read_dns_name(data, rd + 6)[0].rstrip(".")})
                elif rtype == 16:     # TXT
                    items, pos = [], rd
                    while pos < rd + rdlen:
                        ln = data[pos]
                        pos += 1
                        items.append(data[pos:pos + ln].decode("utf-8", "replace"))
                        pos += ln
                    rec["txt"] = items[:16]
                elif rtype == 1 and rdlen == 4:   # A
                    rec["address"] = ".".join(str(b) for b in data[rd:rd + 4])
                elif rtype == 28 and rdlen == 16:  # AAAA
                    rec["address"] = str(ipaddress.IPv6Address(data[rd:rd + 16]))
                else:
                    continue
            except (ValueError, struct.error, IndexError):
                continue
            out.append(rec)
        return out
    except (ValueError, struct.error, IndexError):
        return []


def mdns_devices(packets):
    """Interpret parsed mDNS packets -> [{ip, name, services, port}], one per address. Pure."""
    ptrs, srv, addresses, txt = [], {}, {}, {}
    for pkt in packets or []:
        for rr in pkt or []:
            name = str(rr.get("name") or "").lower()
            typ = rr.get("type")
            if typ == 12 and rr.get("target"):
                ptrs.append((name, str(rr["target"])))
            elif typ == 33 and rr.get("target"):
                srv[name] = {"target": str(rr["target"]), "port": rr.get("port") or 0}
            elif typ == 1 and rr.get("address"):
                addresses.setdefault(name, []).append(rr["address"])
            elif typ == 16:
                txt[name] = rr.get("txt") or []
    out = {}
    for service, instance in ptrs:
        if service == "_services._dns-sd._udp.local":
            continue
        info = srv.get(instance.lower(), {})
        target = str(info.get("target") or instance).lower()
        ips = addresses.get(target, []) + addresses.get(instance.lower(), [])
        if not ips:
            continue
        name = re.split(r"\._", instance, maxsplit=1)[0]
        if not name or name.startswith("_"):
            name = re.split(r"\.", target, maxsplit=1)[0]
        for ip in ips:
            rec = out.setdefault(ip, {"ip": ip, "name": _clean(name, 80), "services": [],
                                      "port": info.get("port") or 0, "txt": txt.get(instance.lower(), [])})
            if service not in rec["services"]:
                rec["services"].append(service)
    return list(out.values())


def mdns_discover(timeout=2.0):
    """One mDNS query on the local link -> [devices]. Local machine only; [] when 5353 is unusable."""
    if D.target():
        return []
    timeout = max(0.5, min(8.0, float(timeout or 2.0)))
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("", MDNS_PORT))
        for addr in _ipv4_addresses() or [""]:
            try:
                membership = socket.inet_aton(MDNS_GROUP) + socket.inet_aton(addr or "0.0.0.0")
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
            except OSError:
                continue
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        sock.settimeout(0.3)
        sock.sendto(build_mdns_query(), (MDNS_GROUP, MDNS_PORT))
        deadline, packets = time.time() + timeout, []
        while len(packets) < MAX_MDNS_PACKETS and time.time() < deadline:
            try:
                data, _peer = sock.recvfrom(9000)
            except socket.timeout:
                continue
            except OSError:
                break
            parsed = parse_mdns_packet(data)
            if parsed:
                packets.append(parsed)
        return mdns_devices(packets)
    except OSError:
        return []
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


# ---------------------------------------------------------------- HTTP identity

def _http_get(ip, port, path="/", timeout=1.2, tls=None):
    """(status, headers dict, body text) from a private address; no credentials, no redirects."""
    conn = None
    try:
        if tls is None:
            tls = port == 443
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(ip, port, timeout=max(0.4, float(timeout)), context=ctx)
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=max(0.4, float(timeout)))
        conn.request("GET", path or "/", headers={
            "Host": f"{ip}:{port}", "User-Agent": "gnoc-defender LAN inventory",
            "Accept": "*/*", "Connection": "close"})
        resp = conn.getresponse()
        body = resp.read(16384)
        headers = {str(k).lower(): str(v) for k, v in resp.getheaders()}
        return resp.status, headers, body.decode("utf-8", "replace")
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
        return None, {}, ""
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


def http_identity(ip, port, timeout=1.2):
    """Unauthenticated `GET /` on a private device -> {port, status, server, title, auth, ...}."""
    if D.target():
        return {}
    try:
        addr = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return {}
    if addr.is_global or addr.is_loopback or addr.is_multicast or addr.is_unspecified:
        return {}
    status, headers, body = _http_get(str(addr), int(port), timeout=timeout)
    if status is None:
        return {}
    title = ""
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    if m:
        title = _clean(re.sub(r"<[^>]+>", " ", m.group(1)), 120)
    model = ""
    for pat in (r"<modelName[^>]*>(.*?)</modelName>", r'"modelName"\s*:\s*"([^"]+)"',
                r"\bmodel(?:Name)?\s*[=:]\s*[\"']?([\w .-]{2,40})"):
        mm = re.search(pat, body, re.I | re.S)
        if mm:
            model = _clean(mm.group(1), 60)
            break
    return {"port": int(port), "status": int(status), "server": _clean(headers.get("server"), 80),
            "title": title, "model": model, "auth": bool(headers.get("www-authenticate")) or status == 401,
            "headers": {k: headers[k] for k in ("server", "location", "www-authenticate") if k in headers}}


def _probe_host(ip, deep=True, timeout=0.45):
    """Open TCP ports on one device, then identify the first web admin page. Never public."""
    try:
        addr = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return [], {}
    if addr.is_global or addr.is_loopback or addr.is_multicast or addr.is_unspecified:
        return [], {}
    ports = PROBE_PORTS if deep else LIGHT_PORTS
    open_ports = D.tcp_probe(str(addr), ports, timeout=timeout)
    http = {}
    if D.target() is None:
        for port in [p for p in open_ports if p in WEB_PORTS][:2]:
            got = http_identity(str(addr), port, timeout=max(0.5, timeout * 2))
            if got:
                http = got
                break
    return open_ports, http


# ---------------------------------------------------------------- risk and hardening

def device_risks(rec):
    """Read-only risk notes for one device -> [{sev, slug, why, fix}]. No auto-action is proposed."""
    risks, seen = [], set()
    ports = {int(p) for p in rec.get("ports") or [] if str(p).isdigit()}
    kind = rec.get("kind") or "unknown"

    def add(sev, slug, why, fix):
        if slug in seen:
            return
        seen.add(slug)
        risks.append({"sev": sev, "slug": slug, "why": why, "fix": fix})

    if 23 in ports or 2323 in ports:
        add("crit" if kind in ("camera", "router", "nas") else "high", "telnet",
            "Telnet is open: a cleartext login that is a default-password and botnet target",
            "disable Telnet in the device settings and update its firmware; if there is no update, "
            "isolate the device on a guest/IoT VLAN and block its WAN access")
    if 22 in ports and kind in ("camera", "tv", "streaming", "printer"):
        add("warn", "ssh-unexpected",
            "SSH is reachable on a device that normally has no shell for its owner",
            "disable SSH in the device settings; if it cannot be disabled, isolate the device and update "
            "its firmware")
    if 7547 in ports:
        add("crit", "tr069",
            "TR-069 (ISP remote management) is reachable from the LAN",
            "turn off remote management/TR-069 in the router unless the ISP requires it")
    if 445 in ports:
        if kind in ("camera", "tv", "streaming", "printer"):
            add("high", "smb-unexpected",
                "SMB file sharing is open on a device that should not expose files",
                "disable file sharing on the device; on a NAS, disable SMBv1 and guest access")
        else:
            add("warn", "smb", "SMB file sharing is reachable",
                "disable SMBv1 and guest shares; require accounts")
    if 2049 in ports:
        add("warn", "nfs", "NFS is reachable",
            "disable NFS unless you use it, or restrict it to one admin host")
    if 554 in ports or 8554 in ports:
        add("warn", "rtsp",
            "An RTSP video stream is reachable; if it has no password, anyone on the LAN can watch",
            "require authentication on RTSP, disable ONVIF/UPnP if unused, and keep cameras on an "
            "isolated VLAN with no route to your computers")
    if 631 in ports or 9100 in ports:
        add("warn", "printer-open",
            "The printer accepts jobs from the LAN without a login",
            "set an admin password, turn off raw port 9100 and cloud/remote printing if unused, and "
            "put the printer on the guest/IoT network")
    if 8001 in ports or 8002 in ports or 9999 in ports:
        add("warn", "tv-control",
            "The TV's remote-control API is reachable from the LAN without a login",
            "disable external/remote control and 'mobile TV on' in the TV settings; put the TV on the "
            "guest/IoT network")
    if 3000 in ports or 3001 in ports:
        add("warn", "webos-control",
            "LG webOS control is reachable from the LAN",
            "disable mobile/remote control in the TV settings and isolate the TV on the guest network")
    http = rec.get("http") or {}
    if http.get("status") in (200, 204) and not http.get("auth") and http.get("port") in (80, 8080):
        add("warn", "admin-no-auth",
            "The web admin page answered without an HTTP login challenge",
            "set a strong admin password on the device; if it has no password feature, isolate it")
    if http.get("port") == 80 and http.get("status") and kind in ("camera", "router", "nas"):
        add("info", "admin-http",
            "The admin page is served over plain HTTP",
            "use HTTPS for the admin page and avoid logging in over HTTP")
    ssdp = rec.get("ssdp") or {}
    st = " ".join(str(x) for x in ssdp.get("st") or []).lower()
    if "internetgatewaydevice" in st:
        add("warn", "upnp-igd",
            "UPnP Internet Gateway Device is enabled: any LAN app can ask the router to open a WAN port",
            "disable UPnP in the router settings; forward only the ports you actually need")
    if 8008 in ports or 8009 in ports:
        add("info", "cast",
            "Google Cast is reachable (expected for casting; guest mode can let nearby people cast)",
            "turn off guest mode and keep the device on the guest/IoT network")
    if rec.get("vendor") == "randomized MAC":
        add("info", "random-mac",
            "The device uses a randomized MAC, so its vendor cannot be identified",
            "name it on the router's client list; randomized MACs are normal for phones and laptops")
    if kind == "unknown" and not rec.get("vendor"):
        add("info", "unidentified",
            "The device could not be identified from its MAC, name or open ports",
            "match the MAC against the router's client list, or unplug one device at a time until it "
            "drops off; if it is not yours, block its MAC on the access point")
    order = {"crit": 0, "high": 1, "warn": 2, "info": 3}
    risks.sort(key=lambda r: (order.get(r["sev"], 9), r["slug"]))
    return risks[:8]


def findings(records, host=""):
    """Device risks as defender findings (same shape as gnoc_defender._f). No action is attached."""
    out = []
    for rec in records or []:
        if not isinstance(rec, dict):
            continue
        ip = str(rec.get("ip") or "")
        for risk in rec.get("risk") or []:
            if risk.get("sev") not in ("crit", "high", "warn"):
                continue
            label = rec.get("label") or KIND_LABEL.get(rec.get("kind") or "unknown", "device")
            fact = f"{label} {ip}" + (f" ({rec['mac']})" if rec.get("mac") else "") + f": {risk['why']}"
            out.append({"id": f"lan:{ip}:{risk.get('slug')}", "sev": risk.get("sev"), "area": "lan",
                        "fact": fact, "fix": risk.get("fix") or "", "act": None})
    return out


def harden_steps(kind):
    """Concrete, router-first steps for one device class."""
    shared = [
        "put it on the guest or IoT SSID/VLAN, not the network your computer and NAS trust",
        "keep its firmware updated and reboot it after the update",
        "turn off features you do not use: cloud/P2P access, remote control, UPnP, USB sharing",
    ]
    steps = {
        "tv": [
            "move the TV to the guest/IoT network; if it does not need the internet, block its WAN access "
            "at the router and feed it from a local media server",
            "turn off external/remote control, 'mobile TV on', screen mirroring from unknown devices and "
            "the voice/camera features you do not use",
            "disable UPnP on the router so the TV cannot open its own WAN ports",
            "update the TV firmware; do not install apps from outside the TV's store",
        ],
        "streaming": [
            "put the streaming box/stick on the guest/IoT network",
            "turn off guest mode and cloud remote control; use the remote that came with it",
            "remove old household accounts and turn on 2FA where the vendor offers it",
            "update the firmware through the device's settings",
        ],
        "camera": [
            "block the camera's internet access at the router; view it through the NVR or a VPN, not a "
            "vendor cloud you do not need",
            "put cameras on an isolated VLAN with no route to your computers, NAS or printer",
            "change the default admin password and create a separate viewer account for each app",
            "require authentication on RTSP/ONVIF and disable P2P, UPnP and cloud access you do not use",
            "update the firmware and check the vendor's security advisories for your exact model",
        ],
        "printer": [
            "set the printer's admin password and change any default PIN",
            "turn off raw port 9100, IPP-from-WAN, cloud printing and 'scan to email' if unused",
            "put the printer on the guest/IoT network and block inbound connections from the internet",
            "update the firmware from the printer's own admin page",
        ],
        "nas": [
            "disable SMBv1, guest access and anonymous shares; require an account for every share",
            "turn off UPnP port forwarding and vendor 'quick connect' cloud relays if you do not use them",
            "restrict the admin UI to your admin subnet and enable 2FA if the NAS offers it",
            "keep the NAS patched; check the vendor's advisories for ransomware fixes",
        ],
        "router": [
            "change the admin password and disable WAN/remote administration and TR-069",
            "turn off UPnP, WPS and Telnet; use WPA2/WPA3 and a long Wi-Fi password",
            "update the router firmware; replace it if the vendor no longer ships security fixes",
            "keep the default-deny inbound firewall on and forward only the ports you need",
        ],
        "computer": [
            "install OS and browser updates; enable the host firewall",
            "turn off file sharing and remote desktop if you do not use them",
            "use a standard account for daily work, not an administrator account",
        ],
        "phone": [
            "install OS updates and turn off USB debugging",
            "do not join untrusted Wi-Fi; use the cellular connection for banking",
        ],
        "console": [
            "put the console on the guest/IoT network and disable remote play if unused",
            "turn on 2FA for the gaming account and remove payment cards you do not need",
        ],
        "speaker": [
            "put the speaker on the guest/IoT network and disable cloud voice if you do not use it",
            "review which accounts and music services are linked to it",
        ],
        "hub": [
            "put the hub on the IoT VLAN; keep its firmware and app updated",
            "review every automation and account that can control it; remove old users",
        ],
        "thermostat": [
            "put it on the IoT VLAN; use a strong unique account password with 2FA if offered",
            "review remote-access and scheduling features; remove old household members",
        ],
        "iot": [
            "put it on the IoT VLAN and block its WAN access if it only needs the LAN",
            "change the default password, update the firmware, and disable UPnP/P2P",
            "if it has no update path and no password, replace it or keep it fully isolated",
        ],
        "unknown": [
            "identify it from the router's client list (MAC and join time), then rename it",
            "unplug likely gadgets one at a time until it disappears",
            "if it is not yours, block its MAC on the access point and change the Wi-Fi password",
        ],
    }.get(kind, [])
    if kind in ("tv", "streaming", "camera", "printer", "nas", "console", "speaker", "hub",
                "thermostat", "iot"):
        steps = steps + shared
    return steps


def harden_plan(records=()):
    """The whole-network securing plan, ordered by what removes the most risk first."""
    counts = Counter((r.get("kind") or "unknown") for r in records or [] if isinstance(r, dict))
    lines = ["HOW TO SECURE THIS NETWORK (router-first, worst first):",
             "  1. Isolate: create a guest/IoT SSID or VLAN for TVs, cameras, printers, speakers and "
             "smart-home devices. It must not reach your computers, NAS or admin pages.",
             "  2. Harden the router: change its admin password, disable WAN administration, TR-069, "
             "UPnP and WPS, use WPA2/WPA3, and install its firmware updates.",
             "  3. Harden each device: unique admin password, firmware updates, and turn off cloud/P2P/"
             "remote access you do not use."]
    n = 4
    if counts.get("camera"):
        lines.append(f"  {n}. Cameras ({counts['camera']}): block internet access and keep them on the "
                     "isolated VLAN; no cloud account is safer than a vendor relay.")
        n += 1
    if counts.get("tv") or counts.get("streaming"):
        lines.append(f"  {n}. TVs/streamers ({counts.get('tv', 0) + counts.get('streaming', 0)}): disable "
                     "remote control and mobile-TV features; block WAN access if they do not stream.")
        n += 1
    if counts.get("printer"):
        lines.append(f"  {n}. Printers ({counts['printer']}): set an admin password, turn off raw 9100 and "
                     "cloud printing, and keep them off the trusted network.")
        n += 1
    if counts.get("nas"):
        lines.append(f"  {n}. NAS ({counts['nas']}): no SMBv1, no guest shares, no UPnP/quick-connect; "
                     "restrict admin access to your admin subnet.")
        n += 1
    if counts.get("router"):
        lines.append(f"  {n}. Routers/APs ({counts['router']}): disable UPnP, WPS, Telnet and remote admin; "
                     "update the firmware.")
        n += 1
    if counts.get("unknown"):
        lines.append(f"  {n}. Unidentified devices ({counts['unknown']}): name them from the router's client list "
                     "or unplug one at a time; block anything that is not yours.")
        n += 1
    lines.append(f"  {n}. Re-run defend(action=devices) after the changes, then /defender sweep to watch for "
                 "MAC and port changes. To cut off a compromised device now, `/defender enforce block-ip <ip>` "
                 "(always asks; /defender undo reverts).")
    return "\n".join(lines)


# ---------------------------------------------------------------- discovery orchestration

def _nmap_hosts(subnets, notes):
    """Host discovery via gnoc_defend.discover_hosts; returns (hosts, cidrs)."""
    try:
        hosts, cidrs = D.discover_hosts(subnets)
        return hosts, cidrs
    except ValueError as e:
        text = str(e or "")
        if "nmap" in text.lower() and ("not installed" in text.lower() or "not found" in text.lower()):
            notes.append("nmap is not installed: used the neighbour table, SSDP and mDNS for discovery")
        elif "no private subnet" in text.lower():
            notes.append("no private subnet found; give a CIDR such as 192.168.1.0/24")
        else:
            notes.append("host discovery refused: " + _clean(text, 180))
        try:
            return [], D.subnet_targets(subnets)
        except Exception:  # noqa: BLE001
            return [], []


def arp_sweep(cidrs, wait=1.0):
    """Ask every address on an on-link CIDR to resolve, then read the neighbour table.

    A one-byte UDP packet to port 9 is enough to make the kernel ARP for the address; the device
    answers ARP even when it drops the packet. Local machine only (a remote subnet is not on-link).
    """
    if D.target():
        return []
    targets = []
    try:
        own = {str(a).split("%")[0] for a in D.own_addrs()}
    except Exception:  # noqa: BLE001
        own = set()
    for cidr in cidrs or []:
        try:
            net = ipaddress.ip_network(str(cidr), strict=False)
        except ValueError:
            continue
        if net.version != 4 or net.num_addresses > 4096:
            continue
        for ip in net.hosts():
            if str(ip) not in own:
                targets.append(str(ip))
        if len(targets) >= 4096:
            break
    if not targets:
        return []
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for ip in targets:
            try:
                sock.sendto(b"\x00", (ip, 9))
            except OSError:
                continue
    except OSError:
        return []
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    time.sleep(max(0.2, min(2.0, float(wait))))
    return D.neighbors()


def inventory(subnets="", seconds=3, deep=True, with_ssdp=True, with_mdns=True):
    """Active LAN inventory -> (records, notes). Asks first through the defend approval gate."""
    notes = []
    hosts, cidrs = _nmap_hosts(str(subnets or ""), notes)
    discovered = bool(hosts)
    try:
        for route in D.default_routes():
            gw = str(route.get("gateway") or "")
            if D._is_ip(gw) and ipaddress.ip_address(gw).version == 4:
                hosts.append({"ip": gw})
    except Exception:  # noqa: BLE001 - a missing route is not a failed inventory
        pass
    neigh = D.neighbors()
    try:
        own = {str(a).split("%")[0] for a in D.own_addrs()}
    except Exception:  # noqa: BLE001 - the inventory still works without the own-address filter
        own = set()
    if own:
        neigh = [n for n in neigh if str(n.get("ip") or "").split("%")[0] not in own]
    if not discovered:
        seeded = arp_sweep(cidrs, wait=max(0.5, min(2.0, float(seconds or 3) / 3)))
        if seeded:
            neigh = seeded or neigh
            notes.append(f"host discovery used the neighbour table after an ARP probe of "
                         f"{', '.join(cidrs) or 'the local subnet'}")
    listen = max(1.0, min(6.0, float(seconds or 3)))
    ssdp, mdns = [], []
    if with_ssdp or with_mdns:
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            fut_ssdp = ex.submit(ssdp_discover, listen) if with_ssdp else None
            fut_mdns = ex.submit(mdns_discover, listen) if with_mdns else None
            if fut_ssdp is not None:
                try:
                    ssdp = fut_ssdp.result()
                except Exception:  # noqa: BLE001 - a failed listen is not a device verdict
                    ssdp = []
            if fut_mdns is not None:
                try:
                    mdns = fut_mdns.result()
                except Exception:  # noqa: BLE001
                    mdns = []
    if D.target():
        notes.append("SSDP/mDNS and HTTP identity run only on the machine the chat is on; the remote target "
                     "was inventoried from its own neighbour table, nmap and TCP probes")
    if own:
        ssdp = [a for a in ssdp if str(a.get("ip") or "").split("%")[0] not in own]
        mdns = [d for d in mdns if str(d.get("ip") or "").split("%")[0] not in own]

    # Fetch UPnP descriptions for adverts that gave a location (local only, private addresses only).
    if ssdp and D.target() is None:
        adverts = [a for a in ssdp[:16] if a.get("location")]
        if adverts:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(adverts))) as ex:
                found = list(ex.map(lambda a: fetch_description(a["location"], timeout=1.0,
                                                                 fallback_ip=a.get("ip", "")), adverts))
            for adv, desc in zip(adverts, found):
                if desc:
                    adv["friendly"] = desc.get("friendly") or ""
                    adv["manufacturer"] = desc.get("manufacturer") or ""
                    adv["model"] = desc.get("model") or ""

    def probe(ip, is_deep):
        open_ports, http = _probe_host(ip, is_deep, timeout=max(0.3, min(1.0, float(seconds or 3) / 6)))
        return open_ports, http

    # build_inventory's probe hook returns ports only; probe here so the HTTP identity can ride along.
    http_by_ip = {}

    def ports_only(ip, is_deep):
        open_ports, http = probe(ip, is_deep)
        if http:
            http_by_ip[ip] = http
        return open_ports

    rows = build_inventory(neigh, hosts, ssdp, mdns, deep=deep, probe=ports_only)
    for rec in rows:
        if http_by_ip.get(rec["ip"]):
            rec["http"] = http_by_ip[rec["ip"]]
            rec.update(classify(rec["vendor"], rec["hostname"], rec["ssdp"], rec["http"], rec["mdns"],
                                rec["ports"]))
            rec["risk"] = device_risks(rec)
    if len(rows) > MAX_PROBE_HOSTS:
        notes.append(f"service probe capped at {MAX_PROBE_HOSTS} devices; the rest are identified from "
                     "their addresses and advertisements")
    if len(rows) >= MAX_HOSTS:
        notes.append(f"inventory capped at {MAX_HOSTS} devices")
    if not rows:
        notes.append("no devices answered; try a CIDR such as 192.168.1.0/24, or the network may block "
                     "ICMP and multicast discovery")
    return rows, notes


def report(subnets="", seconds=3, deep=True):
    """The text the user sees for defend(action=devices). -> (text, records, notes)."""
    rows, notes = inventory(subnets, seconds, deep=deep)
    text = render(rows, notes)
    return text, rows, notes


def _short_label(rec):
    """The device label without repeating the vendor column."""
    label = rec.get("label") or KIND_LABEL.get(rec.get("kind") or "unknown", "device")
    vendor_n = rec.get("vendor") or ""
    if vendor_n and label.lower().startswith(vendor_n.lower()):
        rest = label[len(vendor_n):].strip(" -:·")
        if rest:
            return rest
    return label


def render(records, notes=(), title="LAN DEVICE INVENTORY"):
    """Grouped, readable inventory with the worst risk on each device."""
    rows = [r for r in records or [] if isinstance(r, dict)]
    counts = Counter((r.get("kind") or "unknown") for r in rows)
    identified = sum(n for k, n in counts.items() if k != "unknown")
    lines = [f"{title} on {D.hostname() if D.target() is None else D.target()}: {len(rows)} device(s), "
             f"{identified} identified"]
    for note in notes or []:
        lines.append("  note: " + _clean(note, 220))
    if not rows:
        lines.append("  no devices found. Try a CIDR, or check that this machine is on the LAN.")
        lines.append("")
        lines.append(harden_plan(rows))
        return "\n".join(lines)
    for heading, kinds in GROUPS:
        group = [r for r in rows if (r.get("kind") or "unknown") in kinds]
        if not group:
            continue
        lines.append("")
        lines.append(heading)
        for rec in group:
            mac = rec.get("mac") or "no MAC"
            vendor_name = (rec.get("vendor") or "vendor unknown")[:24]
            label = _short_label(rec)
            services = " ".join(f"{p}({PORT_NOTES[p]})" if p in PORT_NOTES else str(p)
                                for p in rec.get("ports") or []) or "no probed service open"
            lines.append(f"  {rec.get('ip', '?'):<15} {mac:<17} {vendor_name:<26} {label}")
            lines.append(f"    type {KIND_LABEL.get(rec.get('kind') or 'unknown', 'device')} "
                         f"({rec.get('confidence') or 'low'} confidence) · {services}")
            risks = rec.get("risk") or []
            if risks:
                worst = risks[0]
                lines.append(f"    risk: [{worst['sev']}] {worst['why']}"
                             + (f" (+{len(risks) - 1} more)" if len(risks) > 1 else ""))
                lines.append(f"    fix:  {worst['fix']}")
            else:
                lines.append("    risk: no obvious exposure found in the probed ports")
    lines.append("")
    lines.append(harden_plan(rows))
    lines.append("")
    lines.append("  one device: defend(action=devices, op=show, target=<ip>) · its checklist: "
                 "defend(action=devices, op=harden, target=<ip>)")
    return "\n".join(lines)


def render_passive(neighbors):
    """A short device table from the kernel's neighbour table (no new packets)."""
    rows = build_inventory([n for n in neighbors or []
                            if isinstance(n, dict) and not str(n.get("ip") or "").lower().startswith("fe80:")],
                           probe=None)
    if not rows:
        return ("LAN DEVICES (passive): the neighbour table is empty; no device has exchanged traffic "
                "with this machine yet. defend(action=devices) scans the LAN for the rest (it asks first).")
    lines = ["LAN DEVICES this machine has seen (passive, neighbour table):"]
    for rec in rows[:40]:
        label = _short_label(rec)
        lines.append(f"  {rec.get('ip', '?'):<15} {rec.get('mac') or 'no MAC':<17} "
                     f"{(rec.get('vendor') or 'vendor unknown')[:24]:<26} {label}")
    if len(rows) > 40:
        lines.append(f"  ... {len(rows) - 40} more")
    lines.append("  only devices this machine has talked to are listed; defend(action=devices) scans the "
                 "subnet for TVs, cameras and the rest (it asks first)")
    return "\n".join(lines)


def find(records, needle):
    """Find one device by IP, MAC, hostname, label, vendor or kind."""
    want = str(needle or "").strip().lower()
    if not want:
        return None
    mac = _norm_mac(want)
    for rec in records or []:
        if not isinstance(rec, dict):
            continue
        if want == str(rec.get("ip") or "").lower() or (mac and mac == _norm_mac(rec.get("mac"))):
            return rec
        for key in ("hostname", "label", "vendor", "kind"):
            if want in str(rec.get(key) or "").lower():
                return rec
    return None


def render_one(rec, harden=False):
    """The detail view for one device, with its own securing checklist."""
    if not isinstance(rec, dict):
        return "no device matched"
    label = rec.get("label") or KIND_LABEL.get(rec.get("kind") or "unknown", "device")
    lines = [f"{label}  {rec.get('ip') or '?'}  {rec.get('mac') or 'no MAC'}",
             f"  type:    {KIND_LABEL.get(rec.get('kind') or 'unknown', 'device')} "
             f"({rec.get('confidence') or 'low'} confidence)",
             f"  vendor:  {rec.get('vendor') or 'unknown'}"
             + (f"  ·  host {rec['hostname']}" if rec.get("hostname") else "")]
    if rec.get("ports"):
        lines.append("  ports:   " + ", ".join(f"{p} ({PORT_NOTES[p]})" if p in PORT_NOTES else str(p)
                                               for p in rec["ports"]))
    else:
        lines.append("  ports:   no probed service open")
    if rec.get("ssdp"):
        s = rec["ssdp"]
        bits = [x for x in (s.get("model"), s.get("friendly"), s.get("server")) if x]
        if s.get("st"):
            bits.append("ST " + ", ".join(s["st"][:4]))
        lines.append("  UPnP:    " + "; ".join(bits))
    if rec.get("mdns", {}).get("services"):
        lines.append("  mDNS:    " + ", ".join(rec["mdns"]["services"][:6]))
    if rec.get("http"):
        h = rec["http"]
        lines.append(f"  HTTP:    :{h.get('port')} status {h.get('status')} · "
                     f"server {h.get('server') or '?'} · title {h.get('title') or '?'} · "
                     + ("login required" if h.get("auth") else "no HTTP login challenge"))
    if rec.get("evidence"):
        lines.append("  evidence: " + "; ".join(rec["evidence"]))
    if rec.get("risk"):
        lines.append("  risks:")
        for risk in rec["risk"]:
            lines.append(f"    [{risk['sev']}] {risk['why']}")
    if harden:
        lines.append("")
        lines.append("HOW TO SECURE IT:")
        lines += [f"  - {step}" for step in harden_steps(rec.get("kind") or "unknown")]
    else:
        lines.append("")
        lines.append(f"  checklist: defend(action=devices, op=harden, target={rec.get('ip') or '<ip>'})")
    return "\n".join(lines)
