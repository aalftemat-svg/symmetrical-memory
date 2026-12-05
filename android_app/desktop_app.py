#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ALFTEMAT | Huawei B636-336 Router Management · v2.7.0
==============================================================================
Upgraded Desktop & Local Web Control Suite with:
- Full Huawei HiLink XML protocol engine (SHA-256 + Base64 type=4 auth, SesTokInfo
  cookie binding, multi-token CSRF queue rotation, auto session recovery).
- Thread-safe background monitoring, RF telemetry, Smart Band Scanner & AI Auto-Pilot.
- Connected Devices, MAC Access Control, Wi-Fi / Multi-SSID, DHCP, APN, SMS & USSD.
- Smooth Arabic Web UI with graceful fallback if templates/index.html is absent.
"""

import base64
import collections
import datetime
import hashlib
import http.cookiejar
import ipaddress
import json
import logging
import os
import random
import re
import secrets
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
from xml.sax.saxutils import escape as xml_escape

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    from flask import Flask, jsonify, request
    HAS_FLASK = True
except ImportError:
    HAS_FLASK = False

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("ALFTEMAT")
APP_VERSION = "2.9.0"

HUAWEI_ERRORS = {
    "100002": "الواجهة البرمجية غير مدعومة في هذا الإصدار من الراوتر.",
    "100003": "صلاحيات غير كافية لتنفيذ الأمر (تأكد من تسجيل الدخول بحساب Admin).",
    "100004": "الراوتر مشغول حالياً بمعالجة طلب آخر، أعد المحاولة بعد ثوانٍ.",
    "100005": "تنسيق بيانات XML غير صالح.",
    "100006": "معامل غير صالح في الطلب المرسل للراوتر.",
    "108001": "اسم المستخدم غير صحيح (الافتراضي هو admin).",
    "108002": "كلمة المرور غير صحيحة.",
    "108003": "المستخدم مسجّل الدخول بالفعل من جلسة أخرى.",
    "108006": "اسم المستخدم أو كلمة المرور غير صحيحة (فشل التحقق التشفيري).",
    "108007": "تم حظر تسجيل الدخول مؤقتاً بسبب تكرار المحاولات الخاطئة. انتظر دقيقة ثم حاول مجدداً.",
    "125001": "رمز الحماية (CSRF Token) مفقود.",
    "125002": "رمز الحماية (CSRF Token) غير صالح أو منتهي الصلاحية.",
    "125003": "انتهت صلاحية الجلسة، جاري إعادة المصادقة تلقائياً.",
}

LTE_BANDS = {
    "AUTO": ("7FFFFFFFFFFFFFFF", "تلقائي — السماح بكل النطاقات التي يتيحها البرنامج الثابت"),
    "B1": ("1", "LTE Band 1 · 2100 MHz"),
    "B3": ("4", "LTE Band 3 · 1800 MHz"),
    "B5": ("10", "LTE Band 5 · 850 MHz"),
    "B7": ("40", "LTE Band 7 · 2600 MHz"),
    "B8": ("80", "LTE Band 8 · 900 MHz"),
    "B20": ("80000", "LTE Band 20 · 800 MHz"),
    "B28": ("8000000", "LTE Band 28 · 700 MHz"),
    "B32": ("80000000", "LTE Band 32 · 1500 MHz · تنزيل فقط"),
    "B38": ("2000000000", "LTE Band 38 · TDD 2600 MHz"),
    "B40": ("8000000000", "LTE Band 40 · TDD 2300 MHz"),
    "B41": ("10000000000", "LTE Band 41 · TDD 2500 MHz"),
    "B42": ("20000000000", "LTE Band 42 · TDD 3500 MHz"),
    "B43": ("40000000000", "LTE Band 43 · TDD 3700 MHz"),
    "B1_B3": ("5", "السماح بالنطاقين B1 + B3"),
    "B3_B7": ("44", "السماح بالنطاقين B3 + B7"),
    "B1_B3_B7": ("45", "السماح بالنطاقات B1 + B3 + B7"),
    "B3_B20": ("80004", "السماح بالنطاقين B3 + B20"),
    "B1_B3_B20": ("80005", "السماح بالنطاقات B1 + B3 + B20"),
    "B1_B3_B7_B20": ("80045", "السماح بالنطاقات B1 + B3 + B7 + B20"),
}

ROUTER_MODEL_PROFILE = {
    "model": "HUAWEI B636-336",
    "radio": "LTE Cat 13 DL / Cat 18 UL (3GPP Release 13)",
    "max_theoretical": "حتى 400 Mbps تنزيل و200 Mbps رفع وفق مواصفات الطراز؛ الأداء الفعلي يعتمد على الشبكة والمشغل",
    "lte_bands": ["B1", "B3", "B5", "B7", "B8", "B20", "B28", "B32", "B38", "B40", "B41", "B42", "B43"],
    "umts_bands": ["B1", "B5", "B8"],
    "wifi": "Wi-Fi 6 (IEEE 802.11 b/g/n/a/ac/ax) · 2.4GHz حتى 574Mbps و5GHz حتى 2400Mbps",
    "wifi_clients_theoretical": 128,
    "lte_ca_combinations": ["CA_1C", "CA_3C", "CA_7C", "CA_38C", "CA_40C", "CA_41C"],
    "firewall_features": ["URL filtering", "LAN IP filtering", "Port forwarding", "Port triggering", "DMZ", "UPnP", "ALG"],
    "mac_filter_limit": 32,
    "features": [
        {"id": "apn", "name": "إدارة APN", "model": "مدعومة"},
        {"id": "multi_apn", "name": "تعدد ملفات APN", "model": "اختياري حسب نسخة المشغل"},
        {"id": "bridge", "name": "Bridge Mode", "model": "اختياري حسب نسخة المشغل"},
        {"id": "vpn", "name": "عميل VPN", "model": "L2TP وPPTP وفق وصف الطراز"},
        {"id": "firewall", "name": "جدار الحماية", "model": "مدعوم: URL/IP filtering وDMZ وUPnP وALG وPort forwarding/triggering"},
        {"id": "mac_filter", "name": "فلترة عناوين MAC", "model": "قائمة سماح/حظر حتى 32 عنواناً"},
        {"id": "guest_wifi", "name": "شبكة Wi-Fi للضيوف", "model": "تختلف حسب إصدار Firmware؛ يلزم اكتشاف API"},
        {"id": "wps", "name": "WPS", "model": "مدعوم في وصف الطراز؛ يلزم اكتشاف API"},
        {"id": "led", "name": "مؤشرات الحالة", "model": "مؤشرات حالة؛ لا توجد إضاءة RGB موثقة لهذا الطراز"},
        {"id": "parental_control", "name": "التحكم الأبوي", "model": "قد يكون اختيارياً حسب إصدار CPE/Firmware"},
        {"id": "wifi_security", "name": "حماية Wi-Fi", "model": "WPA2-PSK وWPA3-SAE وخيارات مختلطة"},
        {"id": "dhcp", "name": "خادم DHCP وDNS", "model": "مدعوم"},
        {"id": "ipv6", "name": "IPv4/IPv6", "model": "IPv6/IPv4v6 اختياري حسب البرنامج الثابت"},
        {"id": "sms", "name": "رسائل SMS", "model": "إرسال واستقبال مدعوم"},
        {"id": "hota", "name": "تحديث HOTA", "model": "خدمة تحديث هوائي من Huawei؛ لا تعني السماح برفع Firmware عشوائي"},
    ],
}

CAPABILITY_PROBES = {
    "device_info": ("معلومات الجهاز", ["/api/device/information"]),
    "signal": ("قياسات LTE", ["/api/device/signal"]),
    "network_mode": ("إعداد وضع الشبكة", ["/api/net/net-mode"]),
    "wifi": ("إعدادات Wi-Fi الأساسية", ["/api/wlan/basic-settings"]),
    "wifi_radios": ("ملفات بث Wi-Fi متعددة", ["/api/wlan/multi-basic-settings"]),
    "led": ("مؤشر LED قابل للتحكم", ["/api/led/circle-switch"]),
    "dhcp": ("إعدادات DHCP", ["/api/dhcp/settings"]),
    "mac_filter": ("فلترة MAC", ["/api/wlan/mac-filter"]),
    "apn": ("ملفات APN", ["/api/dialup/profiles", "/api/dialup/connection"]),
    "firewall": ("جدار الحماية", ["/api/security/firewall-switch", "/api/security/firewall"]),
    "upnp": ("UPnP", ["/api/security/upnp"]),
    "port_forward": ("توجيه المنافذ", ["/api/security/virtual-servers"]),
    "bridge": ("Bridge Mode", ["/api/security/bridge-mode"]),
    "guest_wifi": ("شبكة الضيوف", ["/api/wlan/guestwifi", "/api/wlan/guestwifi-settings"]),
    "wps": ("WPS", ["/api/wlan/wps", "/api/wlan/wps-switch"]),
    "parental_control": ("التحكم الأبوي", ["/api/security/parental-control", "/api/parental-control/settings"]),
    "vpn": ("عميل VPN", ["/api/security/vpn", "/api/vpn/client"]),
    "ipv6": ("IPv6", ["/api/dialup/ipv6", "/api/ipv6/setting"]),
    "time": ("الوقت وNTP", ["/api/device/ntp", "/api/device/time"]),
    "hosts": ("قائمة الأجهزة", ["/api/wlan/host-list", "/api/lan/host-list", "/api/dhcp/host-list", "/api/monitoring/host-list"]),
}

OUI_VENDORS = {
    "A4:5E:60": "Apple / Mac",
    "F0:18:98": "Apple Inc.",
    "3C:22:FB": "Apple Inc.",
    "8C:F5:A3": "Samsung Electronics",
    "AC:5F:3E": "Samsung Electronics",
    "D0:22:BE": "Samsung Electronics",
    "00:E0:FC": "Huawei Technologies",
    "48:46:FB": "Huawei Technologies",
    "3C:28:6D": "LG / Smart TV",
    "00:1A:79": "Sony / PlayStation",
    "F8:46:1C": "Sony Interactive",
    "28:16:AD": "Intel Corporate",
    "64:BC:58": "Intel Corporate",
    "50:EC:50": "Xiaomi Communications",
    "78:11:DC": "Xiaomi Communications",
    "B4:2E:99": "Giga-Byte / PC",
    "D8:5E:D3": "Micro-Star (MSI)",
}


def get_base_dir() -> str:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return sys._MEIPASS  # type: ignore[attr-defined]
    return os.path.dirname(os.path.abspath(__file__))


def get_data_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def normalize_mac(mac: str) -> str:
    hex_only = re.sub(r"[^0-9A-Fa-f]", "", mac or "").upper()
    if len(hex_only) != 12:
        return (mac or "").strip().upper()
    return ":".join(hex_only[i : i + 2] for i in range(0, 12, 2))


def is_valid_mac(mac: str) -> bool:
    norm = normalize_mac(mac)
    return bool(re.fullmatch(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}", norm))


def is_valid_ipv4(addr: str) -> bool:
    try:
        ipaddress.IPv4Address((addr or "").strip())
        return True
    except ValueError:
        return False


_aliases_lock = threading.Lock()


def load_device_aliases() -> dict:
    path = os.path.join(get_data_dir(), "device_aliases.json")
    with _aliases_lock:
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, dict):
                        return {
                            normalize_mac(str(k)): str(v).strip()
                            for k, v in data.items()
                            if v and str(v).strip()
                        }
            except Exception as exc:
                logger.debug("Could not load aliases: %s", exc)
    return {}


def save_device_aliases(aliases: dict):
    path = os.path.join(get_data_dir(), "device_aliases.json")
    with _aliases_lock:
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(dict(aliases), f, ensure_ascii=False, indent=2)
        except Exception as exc:
            logger.debug("Could not persist aliases: %s", exc)


def detect_mac_vendor(mac: str) -> str:
    norm = normalize_mac(mac)
    prefix = norm[:8]
    if prefix in OUI_VENDORS:
        return OUI_VENDORS[prefix]
    if len(norm) >= 2:
        try:
            first_octet = int(norm[:2], 16)
            if first_octet & 2:
                return "عنوان MAC عشوائي (Private Wi-Fi)"
        except ValueError:
            pass
    return "جهاز شبكة قياسي"


def parse_num(val, default=None):
    if val is None or isinstance(val, bool):
        return default
    if isinstance(val, (int, float)):
        return int(val) if float(val).is_integer() else float(val)
    match = re.search(r"-?\d+(?:\.\d+)?", str(val))
    if not match:
        return default
    num = float(match.group(0))
    return int(num) if num.is_integer() else num


def compute_custom_band_hex(hex_list: list) -> str:
    mask = 0
    for item in hex_list or []:
        cleaned = str(item).strip().removeprefix("0x").removeprefix("0X")
        if cleaned:
            mask |= int(cleaned, 16)
    return format(mask if mask > 0 else 0x7FFFFFFFFFFFFFFF, "X")


def decode_cell_identity(cell_id_raw) -> tuple[str, str]:
    cid = parse_num(cell_id_raw, None)
    if cid is None and isinstance(cell_id_raw, str):
        cleaned = cell_id_raw.strip().removeprefix("0x").removeprefix("0X")
        if re.fullmatch(r"[0-9A-Fa-f]{3,8}", cleaned):
            cid = int(cleaned, 16)
    if cid is None or cid <= 0:
        return "-", "-"
    enb_id = int(cid) >> 8
    sector_id = int(cid) & 0xFF
    return str(enb_id), str(sector_id)


def earfcn_to_dl_mhz(earfcn_raw) -> str:
    n = parse_num(earfcn_raw, None)
    if n is None or n < 0:
        return "-"
    n = int(n)
    ranges = [
        (0, 599, 2110.0, 0),
        (1200, 1949, 1805.0, 1200),
        (2400, 2649, 869.0, 2400),
        (2750, 3449, 2620.0, 2750),
        (3450, 3799, 925.0, 3450),
        (6150, 6449, 791.0, 6150),
        (9210, 9659, 758.0, 9210),
        (9920, 10359, 1452.0, 9920),
        (37750, 38249, 2570.0, 37750),
        (38650, 39649, 2300.0, 38650),
        (39650, 41589, 2496.0, 39650),
        (41590, 43589, 3400.0, 41590),
        (43590, 45589, 3600.0, 43590),
    ]
    for lo, hi, f_low, n_offs in ranges:
        if lo <= n <= hi:
            freq = f_low + 0.1 * (n - n_offs)
            return f"{freq:.1f} MHz"
    return "-"


def find_free_port(preferred: int = 5000) -> int:
    for port in range(preferred, preferred + 25):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) != 0:
                return port
    return preferred


class HttpTransport:
    def __init__(self):
        self.reset()

    def reset(self):
        if HAS_REQUESTS:
            self.sess = requests.Session()
            self.sess.headers.update(
                {
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                    "Accept": "*/*",
                    "X-Requested-With": "XMLHttpRequest",
                }
            )
        else:
            self.cookie_jar = http.cookiejar.CookieJar()
            self.opener = urllib.request.build_opener(
                urllib.request.HTTPCookieProcessor(self.cookie_jar)
            )
            self.opener.addheaders = [
                ("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"),
                ("Accept", "*/*"),
                ("X-Requested-With", "XMLHttpRequest"),
            ]

    def set_cookie(self, name: str, value: str, domain: str):
        if HAS_REQUESTS:
            self.sess.cookies.set(name, value)
        else:
            cookie = http.cookiejar.Cookie(
                version=0, name=name, value=value, port=None, port_specified=False,
                domain=domain, domain_specified=False, domain_initial_dot=False,
                path="/", path_specified=True, secure=False, expires=None,
                discard=True, comment=None, comment_url=None, rest={}, rfc2109=False,
            )
            self.cookie_jar.set_cookie(cookie)

    def request(self, method: str, url: str, data: bytes = None, headers: dict = None, timeout: int = 10):
        headers = headers or {}
        if HAS_REQUESTS:
            resp = self.sess.request(method, url, data=data, headers=headers, timeout=timeout)
            resp.raise_for_status()
            return resp.text, dict(resp.headers)
        else:
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with self.opener.open(req, timeout=timeout) as resp:
                    body = resp.read().decode("utf-8", errors="replace")
                    hdrs = {k: v for k, v in resp.headers.items()}
                    return body, hdrs
            except urllib.error.HTTPError as exc:
                raise RuntimeError(f"خطأ اتصال HTTP ({exc.code}) مع الراوتر.") from exc
            except urllib.error.URLError as exc:
                raise RuntimeError(f"تعذّر الوصول إلى الراوتر: {exc.reason}") from exc


class HiLinkClient:
    def __init__(self):
        self.lock = threading.RLock()
        self.base_url = "http://192.168.8.1"
        self.username = "admin"
        self.password = ""
        self.authenticated = False
        self.demo_mode = False
        self.airplane_restore = None
        self._capability_cache = None
        self._router_telemetry_cache = None
        self._router_resource_cache = None
        self._init_demo_state()
        self.tokens = collections.deque(maxlen=32)
        self.http = HttpTransport()
        self._traffic_sample_lock = threading.Lock()
        self._traffic_samples = {"download": None, "upload": None}

    def _init_demo_state(self):
        self.demo_band = "B1+B3+B7"
        self.demo_lte_band_hex = LTE_BANDS["B1_B3_B7"][0]
        self.demo_net_mode = "00"
        self.demo_dataswitch = "1"
        self.demo_wifi = {
            "ssid": "Huawei_B636_Pro",
            "password": "Admin@2026_WiFi",
            "enabled": "1",
            "hide": "0",
            "channel": "0",
            "bandwidth": "0",
            "tx_power": "100",
        }
        self.demo_wifi_profiles = [
            {"Index": "0", "WifiSsid": "ALFTEMAT_HOME_24", "WifiEnable": "1", "WifiChannel": "6",
             "WifiBandwidth": "20", "WifiAuthmode": "WPA2-PSK", "WifiWpaencryptionmodes": "AES",
             "WifiWpaPreSharedKey": "DemoPass24!", "WifiBroadcast": "1", "WifiTxPwrPcnt": "100",
             "WifiFrequency": "2.4GHz"},
            {"Index": "1", "WifiSsid": "ALFTEMAT_HOME_5", "WifiEnable": "1", "WifiChannel": "36",
             "WifiBandwidth": "80", "WifiAuthmode": "WPA2-PSK", "WifiWpaencryptionmodes": "AES",
             "WifiWpaPreSharedKey": "DemoPass5G!", "WifiBroadcast": "1", "WifiTxPwrPcnt": "100",
             "WifiFrequency": "5GHz"},
        ]
        self.demo_led_enabled = "1"
        self.demo_dhcp = {
            "lan_ip": "192.168.8.1",
            "netmask": "255.255.255.0",
            "start_ip": "192.168.8.100",
            "end_ip": "192.168.8.200",
            "lease_time": "86400",
            "enabled": "1",
            "dns1": "1.1.1.1",
            "dns2": "1.0.0.1",
        }
        self.demo_blocked_macs = ["66:77:88:99:AA:BB"]
        self.demo_sms = [
            {"Index": "4002", "Phone": "Zain-JO", "Content": "تم تجديد باقة الإنترنت بنجاح. الرصيد المتبقي 132.4 GB.", "Date": "2026-12-05 11:30:00"},
            {"Index": "4001", "Phone": "Service", "Content": "أهلاً بك في شبكة 5G فائقة السرعة.", "Date": "2026-12-01 09:15:00"},
        ]

    def reset_session(self):
        with self.lock:
            self.http.reset()
            self.tokens.clear()
            self.authenticated = False
            self.demo_mode = False
            self.airplane_restore = None
            self._capability_cache = None
            self._router_telemetry_cache = None
            self._router_resource_cache = None
            with self._traffic_sample_lock:
                self._traffic_samples = {"download": None, "upload": None}
            self._init_demo_state()

    def _capture_tokens(self, headers: dict):
        for k, v in headers.items():
            kl = k.lower()
            if kl == "__requestverificationtoken" and v:
                for tok in v.split("#"):
                    tok = tok.strip()
                    if tok and tok not in self.tokens:
                        self.tokens.append(tok)
            elif kl in ("__requestverificationtokenone", "__requestverificationtokentwo") and v:
                val = v.strip()
                if val and val not in self.tokens:
                    self.tokens.append(val)

    def _parse_xml(self, text: str) -> dict:
        text = text.strip()
        if not text:
            return {}
        try:
            root = ET.fromstring(text)
        except ET.ParseError as exc:
            raise RuntimeError(f"استجابة غير متوقعة من الراوتر: {text[:120]}") from exc

        root_name = root.tag.rsplit("}", 1)[-1].split(":")[-1].lower()
        if root_name == "error":
            err_fields = {}
            for child in list(root):
                err_fields[child.tag.rsplit("}", 1)[-1].split(":")[-1].lower()] = (child.text or "").strip()
            code = (err_fields.get("code") or "UNKNOWN").strip()
            msg = (err_fields.get("message") or "").strip()
            ar_msg = HUAWEI_ERRORS.get(code, f"خطأ من الراوتر (رمز {code}): {msg}")
            err = RuntimeError(ar_msg)
            err.huawei_code = code  # type: ignore[attr-defined]
            raise err

        def clean_tag(tag):
            return tag.rsplit("}", 1)[-1].split(":")[-1]

        def node_to_value(node):
            if not list(node):
                return (node.text or "").strip()
            value = {}
            for child in list(node):
                key = clean_tag(child.tag)
                child_value = node_to_value(child)
                if key in value:
                    if not isinstance(value[key], list):
                        value[key] = [value[key]]
                    value[key].append(child_value)
                else:
                    value[key] = child_value
            return value

        result = {}
        for child in list(root):
            key = clean_tag(child.tag)
            child_value = node_to_value(child)
            if key in result:
                if not isinstance(result[key], list):
                    result[key] = [result[key]]
                result[key].append(child_value)
            else:
                result[key] = child_value
        return result

    def fetch_ses_tok_info(self) -> str:
        with self.lock:
            body, hdrs = self.http.request("GET", f"{self.base_url}/api/webserver/SesTokInfo", timeout=6)
            self._capture_tokens(hdrs)
            data = self._parse_xml(body)
            tok = data.get("TokInfo", "").strip()
            ses = data.get("SesInfo", "").strip()
            if ses and "SessionID=" in ses:
                sid = ses.split("SessionID=", 1)[1].split(";")[0].strip()
                host = urlparse(self.base_url).hostname or "192.168.8.1"
                self.http.set_cookie("SessionID", sid, host)
            if tok:
                self.tokens.append(tok)
                return tok
            if self.tokens:
                return self.tokens[-1]

            home_body, _ = self.http.request("GET", f"{self.base_url}/html/home.html", timeout=6)
            match = re.search(r'name="csrf_token"\s+content="([^"]+)"', home_body)
            if match:
                scraped = match.group(1).strip()
                self.tokens.append(scraped)
                return scraped
            raise RuntimeError("تعذّر الحصول على رمز الجلسة (SesTokInfo) من الراوتر.")

    def _get_token(self) -> str:
        with self.lock:
            if not self.tokens:
                return self.fetch_ses_tok_info()
            return self.tokens.popleft()

    def _demo_get(self, endpoint: str) -> dict:
        if endpoint == "/api/device/signal":
            return {
                "rsrp": f"{random.randint(-86, -80)}dBm",
                "rsrq": f"{random.randint(-8, -5)}dB",
                "sinr": f"{random.randint(15, 22)}dB",
                "rssi": "-59dBm",
                "band": self.demo_band,
                "nrrsrp": "-82dBm",
                "nrsinr": "19dB",
                "pci": "214",
                "cell_id": "4892103",
                "earfcn": "1350",
                "cqi": "14",
                "dlbandwidth": "20MHz",
                "ulbandwidth": "20MHz",
            }
        if endpoint == "/api/monitoring/status":
            return {"WanIPAddress": "10.144.82.19", "CurrentNetworkTypeEx": "4G LTE",
                    "CurrentNetworkType": "101", "SignalIcon": "5", "SignalStrength": "92",
                    "ConnectionStatus": "901", "RoamingStatus": "0", "SimStatus": "1",
                    "ServiceStatus": "2", "PrimaryDns": "1.1.1.1", "SecondaryDns": "1.0.0.1"}
        if endpoint == "/api/monitoring/converged-status":
            return {"SimStatus": "1", "ServiceStatus": "2", "RoamingStatus": "0"}
        if endpoint == "/api/pin/status":
            return {"SimState": "257", "PinOptState": "258", "SimPinTimes": "3", "SimPukTimes": "10"}
        if endpoint == "/api/net/current-plmn":
            return {"FullName": "Zain JO", "ShortName": "Zain", "Numeric": "41601"}
        if endpoint == "/api/net/net-mode":
            return {"NetworkMode": self.demo_net_mode, "NetworkBand": "3FFFFFFF", "LTEBand": self.demo_lte_band_hex}
        if endpoint == "/api/dialup/mobile-dataswitch":
            return {"dataswitch": self.demo_dataswitch}
        if endpoint == "/api/dialup/profiles":
            return {"Profile": {"Index": "1", "IsValid": "1", "Name": "Internet", "ApnName": "internet", "Username": "", "IpType": "0"}}
        if endpoint == "/api/monitoring/traffic-statistics":
            return {
                "CurrentDownloadRate": str(random.randint(420000, 1150000)),
                "CurrentUploadRate": str(random.randint(95000, 280000)),
                "CurrentDownload": str(24890123000 + random.randint(100000, 900000)),
                "CurrentUpload": str(4120500000 + random.randint(10000, 80000)),
                "TotalDownload": "24890123000",
                "TotalUpload": "4120500000",
                "CurrentConnectTime": "01:42:18",
            }
        if endpoint == "/api/monitoring/month_statistics":
            return {"CurrentMonthDownload": "68719476736", "CurrentMonthUpload": "12884901888"}
        if endpoint == "/api/device/information":
            return {
                "DeviceName": "Huawei B636-336",
                "HardwareVersion": "WL1B636M",
                "Imei": "864920051234567",
                "Imsi": "416010982341122",
                "Iccid": "8996201202608844112",
                "Msisdn": "+962790123456",
                "SoftwareVersion": "11.0.2.1(H329SP1C983)",
                "MacAddress": "00:E0:FC:7A:21:90",
                "Uptime": "4d 12h 38m",
                "SerialNumber": "DEMO-B636-336-0001",
                "WebUIVersion": "Demo WebUI 1.0",
            }
        if endpoint == "/api/wlan/multi-basic-settings":
            return {"Ssids": {"Ssid": [dict(x) for x in self.demo_wifi_profiles]}}
        if endpoint == "/api/led/circle-switch":
            return {"ledSwitch": self.demo_led_enabled}
        if endpoint in ("/api/monitoring/cpu-usage", "/api/monitoring/memory-usage", "/api/monitoring/system",
                        "/api/device/system-info", "/api/device/monitoring", "/api/monitoring/storage"):
            return {"CPUUsagePercent": "18", "RamTotalMB": "512", "RamFreeMB": "226",
                    "FlashTotalMB": "128", "FlashFreeMB": "72", "TemperatureC": "43"}
        if endpoint == "/api/wlan/basic-settings":
            return {
                "WifiSsid": self.demo_wifi["ssid"],
                "WifiWpaPreSharedKey": self.demo_wifi["password"],
                "WifiEnable": self.demo_wifi["enabled"],
                "WifiHide": self.demo_wifi["hide"],
                "WifiChannel": self.demo_wifi["channel"],
                "WifiBandwidth": self.demo_wifi["bandwidth"],
                "WifiTxPwrPcnt": self.demo_wifi["tx_power"],
            }
        if endpoint == "/api/dhcp/settings":
            return {
                "DhcpIPAddress": self.demo_dhcp["lan_ip"],
                "DhcpLanNetmask": self.demo_dhcp["netmask"],
                "DhcpStartIPAddress": self.demo_dhcp["start_ip"],
                "DhcpEndIPAddress": self.demo_dhcp["end_ip"],
                "DhcpLeaseTime": self.demo_dhcp["lease_time"],
                "DhcpStatus": self.demo_dhcp.get("enabled", "1"),
                "PrimaryDns": self.demo_dhcp["dns1"],
                "SecondaryDns": self.demo_dhcp["dns2"],
            }
        if endpoint == "/api/wlan/mac-filter":
            res = {"WifiMacFilterStatus": "2" if self.demo_blocked_macs else "0"}
            for i, m in enumerate(self.demo_blocked_macs[:32]):
                res[f"WifiMacFilterMac{i}"] = m
            return res
        if endpoint in ("/api/wlan/host-list", "/api/lan/host-list", "/api/dhcp/host-list", "/api/monitoring/host-list"):
            return {
                "Hosts": {
                    "Host": [
                        {"HostName": "Windows-10-PC", "IpAddress": "192.168.8.101", "MacAddress": "28:16:AD:C1:22:10", "InterfaceType": "LAN", "AssociateTime": "14820"},
                        {"HostName": "Galaxy-S24-Ultra", "IpAddress": "192.168.8.104", "MacAddress": "8C:F5:A3:9B:44:71", "InterfaceType": "Wi-Fi 5 GHz", "AssociateTime": "5420"},
                        {"HostName": "MacBook-Pro", "IpAddress": "192.168.8.107", "MacAddress": "A4:5E:60:88:19:33", "InterfaceType": "Wi-Fi 5 GHz", "AssociateTime": "9120"},
                        {"HostName": "Smart-TV-4K", "IpAddress": "192.168.8.109", "MacAddress": "3C:28:6D:11:90:AB", "InterfaceType": "Wi-Fi 2.4 GHz", "AssociateTime": "28900"},
                    ]
                }
            }
        if endpoint == "/api/ussd/status":
            return {"result": "0"}
        if endpoint == "/api/ussd/get":
            return {"content": "رصيدك الحالي 14.50 دينار، والمتبقي من حزمة الإنترنت 132.4 GB صالحة لغاية 28/12/2026."}
        return {}

    def get(self, endpoint: str, timeout: float = 8) -> dict:
        if self.demo_mode:
            return self._demo_get(endpoint)
        with self.lock:
            body, hdrs = self.http.request("GET", f"{self.base_url}{endpoint}", timeout=timeout)
            self._capture_tokens(hdrs)
            return self._parse_xml(body)

    def safe_get(self, endpoint: str, timeout: float = 8) -> dict:
        try:
            return self.get(endpoint, timeout=timeout)
        except Exception:
            return {}

    def _demo_post(self, endpoint: str, xml_body: str) -> dict:
        def tag_val(tag):
            m = re.search(rf"<{tag}>([^<]*)</{tag}>", xml_body)
            return m.group(1) if m else None

        if endpoint == "/api/dialup/mobile-dataswitch":
            self.demo_dataswitch = tag_val("dataswitch") or self.demo_dataswitch
        elif endpoint == "/api/led/circle-switch":
            value = tag_val("ledSwitch")
            if value in ("0", "1"):
                self.demo_led_enabled = value
        elif endpoint == "/api/wlan/multi-basic-settings":
            try:
                root = ET.fromstring(xml_body)
                ssid_node = root.find("./Ssids/Ssid")
                if ssid_node is not None:
                    vals = {child.tag: (child.text or "") for child in list(ssid_node)}
                    index = vals.get("Index", "")
                    for profile in self.demo_wifi_profiles:
                        if profile.get("Index") == index:
                            profile.update(vals)
                            break
            except ET.ParseError:
                pass
        elif endpoint == "/api/net/net-mode":
            b = tag_val("LTEBand")
            nm = tag_val("NetworkMode")
            if b:
                self.demo_lte_band_hex = b
                self.demo_band = f"Hex:{b}"
            if nm:
                self.demo_net_mode = nm
        elif endpoint == "/api/wlan/basic-settings":
            for k, tag in [
                ("ssid", "WifiSsid"),
                ("password", "WifiWpaPreSharedKey"),
                ("enabled", "WifiEnable"),
                ("hide", "WifiHide"),
                ("channel", "WifiChannel"),
                ("bandwidth", "WifiBandwidth"),
                ("tx_power", "WifiTxPwrPcnt"),
            ]:
                v = tag_val(tag)
                if v is not None:
                    self.demo_wifi[k] = v
        elif endpoint == "/api/dhcp/settings":
            for k, tag in [("lan_ip", "DhcpIPAddress"), ("netmask", "DhcpLanNetmask"), ("start_ip", "DhcpStartIPAddress"), ("end_ip", "DhcpEndIPAddress"), ("lease_time", "DhcpLeaseTime"), ("enabled", "DhcpStatus"), ("dns1", "PrimaryDns"), ("dns2", "SecondaryDns")]:
                v = tag_val(tag)
                if v is not None:
                    self.demo_dhcp[k] = v
        elif endpoint == "/api/wlan/mac-filter":
            macs = re.findall(r"<WifiMacFilterMac\d+>([^<]+)</WifiMacFilterMac\d+>", xml_body)
            self.demo_blocked_macs = [normalize_mac(m) for m in macs if normalize_mac(m)]
        elif endpoint == "/api/sms/sms-list":
            return {"Messages": {"Message": list(self.demo_sms)}}
        elif endpoint == "/api/sms/send-sms":
            ph = tag_val("Phone") or "Unknown"
            ct = tag_val("Content") or ""
            self.demo_sms.insert(0, {"Index": str(random.randint(4100, 4999)), "Phone": ph, "Content": ct, "Date": time.strftime("%Y-%m-%d %H:%M:%S")})
        elif endpoint == "/api/sms/delete-sms":
            idx = tag_val("Index")
            self.demo_sms = [m for m in self.demo_sms if m.get("Index") != idx]
        return {"response": "OK"}

    def post(self, endpoint: str, xml_body: str, retry_auth: bool = True) -> dict:
        if self.demo_mode:
            return self._demo_post(endpoint, xml_body)

        with self.lock:
            token = self._get_token()
            headers = {
                "__RequestVerificationToken": token,
                "Content-Type": "application/xml; charset=UTF-8",
            }
            body, hdrs = self.http.request(
                "POST", f"{self.base_url}{endpoint}", data=xml_body.encode("utf-8"), headers=headers, timeout=12
            )
            self._capture_tokens(hdrs)
            try:
                return self._parse_xml(body)
            except RuntimeError as exc:
                code = getattr(exc, "huawei_code", "")
                if retry_auth and code in ("125001", "125002", "125003"):
                    logger.info("تجديد التوكن وإعادة المحاولة تلقائياً (%s)...", code)
                    self.tokens.clear()
                    self.fetch_ses_tok_info()
                    if code == "125003" and self.password:
                        self.login(self.base_url, self.username, self.password)
                    return self.post(endpoint, xml_body, retry_auth=False)
                raise

    @staticmethod
    def _hash_password_type4(username: str, password: str, token: str) -> str:
        pw_sha_hex = hashlib.sha256(password.encode("utf-8")).hexdigest()
        pw_b64 = base64.b64encode(pw_sha_hex.encode("utf-8")).decode("utf-8")
        raw_combined = f"{username}{pw_b64}{token}"
        final_sha_hex = hashlib.sha256(raw_combined.encode("utf-8")).hexdigest()
        return base64.b64encode(final_sha_hex.encode("utf-8")).decode("utf-8")

    def check_login_state(self) -> dict:
        return self.safe_get("/api/user/state-login")

    def login(self, ip_or_url: str, username: str, password: str, demo: bool = False) -> dict:
        with self.lock:
            self.reset_session()
            if demo:
                self.demo_mode = True
                self.authenticated = True
                return {"status": "ok", "message": "تم تفعيل وضع المعاينة التجريبي (Demo Mode) بنجاح."}

            clean_url = ip_or_url.strip().rstrip("/")
            if not clean_url or any(ch.isspace() for ch in clean_url):
                raise RuntimeError("يرجى إدخال عنوان صحيح للراوتر.")
            if not clean_url.startswith(("http://", "https://")):
                clean_url = f"http://{clean_url}"

            self.base_url = clean_url
            self.username = username.strip() or "admin"
            self.password = password

            state_info = self.check_login_state()
            if state_info.get("State") == "-2":
                raise RuntimeError(
                    "تم حظر تسجيل الدخول مؤقتاً بسبب محاولات خاطئة متكررة. انتظر دقيقة ثم أعد المحاولة."
                )
            if state_info.get("State") == "0":
                self.authenticated = True
                try:
                    self.fetch_ses_tok_info()
                except Exception:
                    pass
                return {"status": "ok", "message": "الجلسة نشطة بالفعل وتم الاتصال بنجاح."}

            try:
                token = self.fetch_ses_tok_info()
            except Exception as exc:
                raise RuntimeError(
                    f"لا يمكن الوصول إلى عنوان الراوتر ({self.base_url}). تأكد من اتصالك بشبكة الراوتر."
                ) from exc

            hashed_pw = self._hash_password_type4(self.username, self.password, token)
            xml_payload = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<request>"
                f"<Username>{xml_escape(self.username)}</Username>"
                f"<Password>{xml_escape(hashed_pw)}</Password>"
                "<password_type>4</password_type>"
                "</request>"
            )

            body, hdrs = self.http.request(
                "POST",
                f"{self.base_url}/api/user/login",
                data=xml_payload.encode("utf-8"),
                headers={
                    "__RequestVerificationToken": token,
                    "Content-Type": "application/xml; charset=UTF-8",
                },
                timeout=10,
            )
            self._capture_tokens(hdrs)

            try:
                self._parse_xml(body)
            except RuntimeError as exc:
                code = getattr(exc, "huawei_code", "")
                if code == "108006":
                    post_state = self.check_login_state()
                    fail_times = int(post_state.get("CurrentFailTimes", 0) or 0)
                    max_fails = int(post_state.get("MaxFailTimes", 3) or 3)
                    if fail_times < max_fails - 1:
                        tok2 = self.fetch_ses_tok_info()
                        b64_pw = base64.b64encode(self.password.encode("utf-8")).decode("utf-8")
                        xml_legacy = (
                            '<?xml version="1.0" encoding="UTF-8"?>'
                            "<request>"
                            f"<Username>{xml_escape(self.username)}</Username>"
                            f"<Password>{xml_escape(b64_pw)}</Password>"
                            "<password_type>0</password_type>"
                            "</request>"
                        )
                        body2, hdrs2 = self.http.request(
                            "POST",
                            f"{self.base_url}/api/user/login",
                            data=xml_legacy.encode("utf-8"),
                            headers={
                                "__RequestVerificationToken": tok2,
                                "Content-Type": "application/xml; charset=UTF-8",
                            },
                            timeout=10,
                        )
                        self._capture_tokens(hdrs2)
                        self._parse_xml(body2)
                    else:
                        rem = max(0, max_fails - fail_times)
                        raise RuntimeError(
                            f"كلمة المرور غير صحيحة (المتبقي {rem} محاولة قبل القفل المؤقت)."
                        ) from exc
                else:
                    raise

            self.authenticated = True
            try:
                self.fetch_ses_tok_info()
            except Exception:
                pass
            return {"status": "ok", "message": "تم تسجيل الدخول بنجاح وتفعيل الجلسة الآمنة."}

    def logout(self):
        with self.lock:
            if self.authenticated and not self.demo_mode:
                try:
                    self.post(
                        "/api/user/logout",
                        '<?xml version="1.0" encoding="UTF-8"?><request><Logout>1</Logout></request>',
                        retry_auth=False,
                    )
                except Exception:
                    pass
            self.reset_session()


class AIRouterOptimizer:
    def __init__(self, client: HiLinkClient):
        self.client = client
        self._state_lock = threading.Lock()
        self.autopilot_enabled = False
        self.scheduled_reboot_hour = -1
        self.last_reboot_day = ""
        self.sms_triggers = {"reboot_kw": "REBOOT_NOW", "ai_kw": "AI_OPT"}
        self.seen_sms_ids = set()
        self.sms_seeded = False
        self.history = collections.deque(maxlen=60)
        self.ai_logs = collections.deque(maxlen=45)
        self.last_switch_ts = 0.0
        self.low_signal_cycles = 0
        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._background_loop, daemon=True)
        self._thread.start()

    def reset_session_state(self, clear_logs: bool = False):
        with self._state_lock:
            self.history.clear()
            self.seen_sms_ids.clear()
            self.sms_seeded = False
            self.low_signal_cycles = 0
            if clear_logs:
                self.ai_logs.clear()

    def append_history(self, entry: dict):
        with self._state_lock:
            self.history.append(entry)

    def get_history(self) -> list[dict]:
        with self._state_lock:
            return list(self.history)

    def get_logs(self) -> list[dict]:
        with self._state_lock:
            return list(self.ai_logs)

    def log_event(self, title: str, detail: str, level: str = "info"):
        with self._state_lock:
            self.ai_logs.appendleft(
                {
                    "time": time.strftime("%H:%M:%S"),
                    "title": title,
                    "detail": detail,
                    "level": level,
                }
            )

    @staticmethod
    def evaluate_signal(sig: dict) -> dict:
        rsrp_raw = parse_num(sig.get("rsrp"), None)
        rsrq_raw = parse_num(sig.get("rsrq"), None)
        sinr_raw = parse_num(sig.get("sinr"), None)
        rssi_raw = parse_num(sig.get("rssi"), None)
        observed_count = sum(v is not None for v in (rsrp_raw, rsrq_raw, sinr_raw))
        quality_confident = observed_count >= 2
        rsrp = rsrp_raw if rsrp_raw is not None else -110
        rsrq = rsrq_raw if rsrq_raw is not None else -15
        sinr = sinr_raw if sinr_raw is not None else 0
        rssi = rssi_raw if rssi_raw is not None else -90
        band = sig.get("band", "غير معروف")
        nr_rsrp = parse_num(sig.get("nrrsrp"), None)
        nr_sinr = parse_num(sig.get("nrsinr"), None)

        rsrp_score = max(0, min(100, (rsrp + 125) * (100 / 50)))
        rsrq_score = max(0, min(100, (rsrq + 20) * (100 / 15)))
        sinr_score = max(0, min(100, (sinr + 5) * (100 / 30)))

        sqi = round(rsrp_score * 0.40 + sinr_score * 0.35 + rsrq_score * 0.25, 1)
        if nr_rsrp is not None and nr_sinr is not None:
            nr_bonus = max(0, min(12, (nr_sinr + 5) * 0.4))
            sqi = round(min(100.0, sqi + nr_bonus), 1)

        if sqi >= 80:
            grade, color = "ممتاز (Ultra)", "#10b981"
        elif sqi >= 60:
            grade, color = "جيد جداً (Stable)", "#3b82f6"
        elif sqi >= 40:
            grade, color = "متوسط (Moderate)", "#f59e0b"
        else:
            grade, color = "ضعيف (Weak)", "#ef4444"

        recommendations = []
        recommended_band = "AUTO"

        if rsrp >= -90 and (sinr < 5 or rsrq < -12):
            recommendations.append(
                "الإشارة قوية لكن هناك ازدحام أو تشويش مرتفع على البرج (SINR/RSRQ منخفض). يُنصح بتثبيت تردد سعة عالية مثل B3+B7."
            )
            recommended_band = "B3_B7"
        elif rsrp < -105:
            recommendations.append(
                "ضعف في تغطية الإشارة (RSRP منخفض). يُنصح بالتحويل إلى تردد منخفض لاختراق الجدران مثل B20 أو B28."
            )
            recommended_band = "B20"
        elif sinr >= 15 and rsrp >= -88:
            recommendations.append(
                "جودة القناة مثالية! تفعيل الدمج الثلاثي B1+B3+B7 يمنحك أقصى سرعة تحميل واستقرار."
            )
            recommended_band = "B1_B3_B7"
        else:
            recommendations.append(
                "الأداء متوازن حالياً. الوضع التلقائي (AUTO) يحافظ على استقرار الربط بين الأبراج."
            )
            recommended_band = "AUTO"

        if sinr < 3:
            recommendations.append(
                "تلميح هندسي: جرّب تدوير الراوتر بزاوية 45 درجة أو وضعه قرب نافذة لتحسين نسبة الإشارة إلى الضوضاء (SINR)."
            )

        dl_bw = sig.get("dlbandwidth", "-")
        ul_bw = sig.get("ulbandwidth", "-")
        cell_id_raw = sig.get("cell_id", "-")
        enb_id, sector_id = decode_cell_identity(cell_id_raw)
        earfcn_raw = sig.get("earfcn", "-")
        dl_freq_mhz = earfcn_to_dl_mhz(earfcn_raw)

        return {
            "sqi": sqi,
            "quality_confident": quality_confident,
            "observed_signal_metrics": observed_count,
            "grade": grade,
            "color": color,
            "metrics": {
                "rsrp": rsrp,
                "rsrq": rsrq,
                "sinr": sinr,
                "rssi": rssi,
                "band": band,
                "nr_rsrp": nr_rsrp,
                "nr_sinr": nr_sinr,
                "pci": sig.get("pci", "-"),
                "cell_id": cell_id_raw,
                "enb_id": enb_id,
                "sector_id": sector_id,
                "earfcn": earfcn_raw,
                "dl_freq_mhz": dl_freq_mhz,
                "cqi": sig.get("cqi", "-"),
                "bandwidth": f"{dl_bw} / {ul_bw}",
            },
            "recommended_band": recommended_band,
            "recommended_band_label": LTE_BANDS[recommended_band][1],
            "recommendations": recommendations,
        }

    def apply_smart_optimization(self) -> dict:
        sig = self.client.get("/api/device/signal")
        analysis = self.evaluate_signal(sig)
        if not analysis.get("quality_confident"):
            raise RuntimeError("بيانات الإشارة غير كافية لاتخاذ قرار آمن؛ لم يتم تغيير إعدادات الشبكة.")
        target_key = analysis["recommended_band"]
        band_hex, band_label = LTE_BANDS[target_key]
        current = self.client.get("/api/net/net-mode")
        network_mode = str(current.get("NetworkMode", "00"))
        network_band = str(current.get("NetworkBand", "3FFFFFFF"))
        current_lte_band = str(current.get("LTEBand", "")).strip().upper()
        if current_lte_band and current_lte_band == band_hex.upper():
            self.log_event("تحسين LTE", "الإعداد الحالي يطابق التوصية؛ لم يتم إجراء تغيير غير ضروري.", "info")
            return {"status": "ok", "applied_band": target_key, "applied_label": band_label,
                    "analysis": analysis, "message": "الإعداد الحالي يطابق التوصية بالفعل؛ لم يلزم تغيير."}
        net_mode_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            "<request>"
            f"<NetworkMode>{xml_escape(network_mode)}</NetworkMode>"
            f"<NetworkBand>{xml_escape(network_band)}</NetworkBand>"
            f"<LTEBand>{band_hex}</LTEBand></request>"
        )
        self.client.post("/api/net/net-mode", net_mode_xml)
        with self._state_lock:
            self.last_switch_ts = time.time()
        self.log_event("تحسين LTE", f"تم تحديث قائمة النطاقات المسموح بها إلى {band_label} (SQI: {analysis['sqi']}%).", "success")
        return {"status": "ok", "applied_band": target_key, "applied_label": band_label, "analysis": analysis,
                "message": "تم تطبيق إعداد النطاقات المقترح. النتيجة تعتمد على دعم المشغل والبرج والبرنامج الثابت."}

    def smart_band_scan(self) -> dict:
        current = self.client.get("/api/net/net-mode")
        original_band = str(current.get("LTEBand", "")).strip()
        if not original_band:
            raise RuntimeError("لا يعرض البرنامج الثابت قائمة LTEBand الحالية؛ أُوقف الفحص لتجنب فقد إعداداتك دون إمكانية استعادتها.")
        original_mode = str(current.get("NetworkMode", "00"))
        original_network_band = str(current.get("NetworkBand", "3FFFFFFF"))
        candidates = ["AUTO", "B3", "B1", "B7", "B20"]
        best_key, best_score = None, float("-inf")
        results = []
        delay = 0.12 if self.client.demo_mode else 1.2
        try:
            for key in candidates:
                band_hex, label = LTE_BANDS[key]
                xml_body = ('<?xml version="1.0" encoding="UTF-8"?>'
                    f"<request><NetworkMode>{xml_escape(original_mode)}</NetworkMode>"
                    f"<NetworkBand>{xml_escape(original_network_band)}</NetworkBand>"
                    f"<LTEBand>{band_hex}</LTEBand></request>")
                self.client.post("/api/net/net-mode", xml_body)
                time.sleep(delay)
                samples = []
                for sample_index in range(2):
                    ev = self.evaluate_signal(self.client.get("/api/device/signal"))
                    if not ev.get("quality_confident"):
                        raise RuntimeError("فشل الحصول على قياسات إشارة صالحة أثناء الفحص.")
                    traffic = self.client.safe_get("/api/monitoring/traffic-statistics")
                    rate = (parse_num(traffic.get("CurrentDownloadRate"), 0) or 0) / 1048576.0
                    samples.append((float(ev["sqi"]), rate))
                    if sample_index == 0:
                        time.sleep(0.08 if self.client.demo_mode else 0.5)
                signal_score = sum(x[0] for x in samples) / len(samples)
                rate_score = sum(x[1] for x in samples) / len(samples)
                score = signal_score + min(rate_score, 40.0) * 0.15
                results.append({"band": key, "label": label, "signal_score": round(signal_score, 1), "download_mbps": round(rate_score, 2), "score": round(score, 2)})
                if score > best_score:
                    best_score, best_key = score, key
            best_hex, best_label = LTE_BANDS[best_key]
            final_xml = ('<?xml version="1.0" encoding="UTF-8"?>'
                f"<request><NetworkMode>{xml_escape(original_mode)}</NetworkMode>"
                f"<NetworkBand>{xml_escape(original_network_band)}</NetworkBand>"
                f"<LTEBand>{best_hex}</LTEBand></request>")
            self.client.post("/api/net/net-mode", final_xml)
            with self._state_lock:
                self.last_switch_ts = time.time()
            msg = f"انتهى الفحص: أفضل قائمة نطاقات وفق القياسات الحالية هي {best_label}."
            self.log_event("فحص نطاقات LTE", msg, "success")
            return {"status": "ok", "best_band": best_key, "best_score": round(best_score, 2), "results": results, "message": msg}
        except Exception:
            rollback = ('<?xml version="1.0" encoding="UTF-8"?>'
                f"<request><NetworkMode>{xml_escape(original_mode)}</NetworkMode>"
                f"<NetworkBand>{xml_escape(original_network_band)}</NetworkBand>"
                f"<LTEBand>{xml_escape(original_band)}</LTEBand></request>")
            try:
                self.client.post("/api/net/net-mode", rollback)
                self.log_event("استرجاع الإعدادات", "تعذّر إكمال الفحص؛ أُعيدت قائمة النطاقات السابقة.", "warning")
            except Exception as restore_exc:
                logger.error("Band scan rollback failed: %s", restore_exc)
            raise

    def _background_loop(self):
        while not self._stop_event.wait(25):
            if not self.client.authenticated:
                continue
            try:
                now = datetime.datetime.now()
                today_key = now.strftime("%Y-%m-%d")
                with self._state_lock:
                    sched_hr = self.scheduled_reboot_hour
                    last_day = self.last_reboot_day
                    auto_on = self.autopilot_enabled
                    last_sw = self.last_switch_ts

                if sched_hr >= 0 and now.hour == sched_hr and last_day != today_key:
                    with self._state_lock:
                        self.last_reboot_day = today_key
                    self.log_event("جدولة النظام", "تنفيذ إعادة التشغيل المجدولة اليومية...", "warning")
                    self.client.post(
                        "/api/device/control",
                        '<?xml version="1.0" encoding="UTF-8"?><request><Control>1</Control></request>',
                    )
                    continue

                if auto_on:
                    sig = self.client.get("/api/device/signal")
                    analysis = self.evaluate_signal(sig)
                    should_opt = False
                    with self._state_lock:
                        if analysis.get("quality_confident") and analysis["sqi"] < 38:
                            self.low_signal_cycles += 1
                        else:
                            self.low_signal_cycles = 0
                        if self.low_signal_cycles >= 3 and (time.time() - last_sw > 600):
                            self.low_signal_cycles = 0
                            should_opt = True
                    if should_opt:
                        self.log_event(
                            "انخفاض حاد في الإشارة",
                            f"مؤشر الجودة هبط إلى {analysis['sqi']}% — جاري تطبيق التحسين الذكي...",
                            "warning",
                        )
                        self.apply_smart_optimization()
            except Exception as exc:
                logger.debug("Background monitor cycle skipped: %s", exc)


router_client = HiLinkClient()
ai_optimizer = AIRouterOptimizer(router_client)
device_aliases_cache = load_device_aliases()


def _get_blocked_macs_list() -> list[str]:
    mf = router_client.safe_get("/api/wlan/mac-filter")
    blocked = []
    for i in range(32):
        val = normalize_mac(mf.get(f"WifiMacFilterMac{i}", ""))
        if val and is_valid_mac(val) and val not in blocked:
            blocked.append(val)
    return blocked


def _save_blocked_macs_list(macs: list[str]):
    clean_macs = [normalize_mac(m) for m in macs if is_valid_mac(m)]
    slots = "".join(
        f"<WifiMacFilterMac{i}>{xml_escape(clean_macs[i] if i < len(clean_macs) else '')}</WifiMacFilterMac{i}>"
        for i in range(32)
    )
    status_val = "2" if clean_macs else "0"
    xml_body = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f"<request><WifiMacFilterStatus>{status_val}</WifiMacFilterStatus>{slots}</request>"
    )
    router_client.post("/api/wlan/mac-filter", xml_body)


def measure_internet_latency() -> float:
    for host, port in (("1.1.1.1", 443), ("8.8.8.8", 443)):
        try:
            t0 = time.perf_counter()
            with socket.create_connection((host, port), timeout=1.8):
                return round((time.perf_counter() - t0) * 1000, 1)
        except Exception:
            continue
    return -1.0


def _collect_host_records(value) -> list[dict]:
    found = []
    mac_keys = {"macaddress", "macaddr", "mac", "mac_address", "hwaddress", "stationmac"}
    ip_keys = {"ipaddress", "ipaddr", "ip", "ip_address", "hostipaddress"}
    name_keys = {"hostname", "devicename", "name", "host_name", "clientname", "ssidname"}

    def walk(node):
        if isinstance(node, list):
            for item in node:
                walk(item)
        elif isinstance(node, dict):
            lower = {str(k).replace("_", "").lower(): v for k, v in node.items()}
            has_mac = any(k.replace("_", "") in lower for k in mac_keys)
            has_ip = any(k.replace("_", "") in lower for k in ip_keys)
            has_name = any(k.replace("_", "") in lower for k in name_keys)
            if has_mac or (has_ip and has_name):
                found.append(node)
            for child in node.values():
                if isinstance(child, (dict, list)):
                    walk(child)

    walk(value)
    return found


def get_router_capabilities(force: bool = False) -> dict:
    now = time.time()
    cached = getattr(router_client, "_capability_cache", None)
    if not force and cached and now - cached[0] < 90:
        return cached[1]
    live = {}
    errors = {}
    for key, (label, endpoints) in CAPABILITY_PROBES.items():
        found_endpoint = None
        sample = {}
        for endpoint in endpoints:
            try:
                response = router_client.get(endpoint, timeout=1.25)
                if response:
                    found_endpoint, sample = endpoint, response
                    break
            except Exception as exc:
                errors[endpoint] = str(exc)[:180]
        live[key] = {"label": label, "detected": bool(found_endpoint), "endpoint": found_endpoint,
                     "fields": sorted(sample.keys())[:14] if sample else [],
                     "state": "تمت القراءة" if found_endpoint else "لم يُكتشف عبر المسارات المفحوصة"}
    try:
        host_status = read_router_hosts()
        live["hosts"] = {"label": "قائمة الأجهزة", "detected": bool(host_status["endpoint"]),
                          "endpoint": host_status["endpoint"], "count": len(host_status["devices"]),
                          "state": "تمت القراءة" if host_status["endpoint"] else "لم يُكتشف مسار القائمة"}
    except Exception as exc:
        live["hosts"] = {"label": "قائمة الأجهزة", "detected": False, "state": str(exc)[:180]}
    result = {"status": "ok", "model": ROUTER_MODEL_PROFILE, "live": live,
              "notes": ["قائمة مواصفات الطراز لا تعني أن خياراً ما متاح في نسخة المشغل المثبتة.",
                        "تُعد الواجهة البرمجية مكتشفة فقط عندما تعيد بيانات قابلة للقراءة.",
                        "لا ينفذ التطبيق أوامر تعديل تجريبية لاختبار دعم Firmware."]}
    router_client._capability_cache = (now, result)
    return result


def read_router_hosts() -> dict:
    endpoints = ["/api/wlan/host-list", "/api/monitoring/host-list", "/api/lan/host-list",
                 "/api/dhcp/host-list", "/api/device/host-list", "/api/wlan/sta-info"]
    diagnostics = []
    for endpoint in endpoints:
        try:
            response = router_client.get(endpoint, timeout=1.8)
            records = _collect_host_records(response)
            if records:
                normalized, seen = [], set()
                for item in records:
                    lowered = {str(k).replace("_", "").lower(): v for k, v in item.items()}
                    mac = normalize_mac(str(next((lowered[k] for k in ("macaddress", "macaddr", "mac", "hwaddress") if lowered.get(k)), "")))
                    ip_addr = str(next((lowered[k] for k in ("ipaddress", "ipaddr", "ip") if lowered.get(k)), ""))
                    name = str(next((lowered[k] for k in ("hostname", "devicename", "name", "clientname") if lowered.get(k)), "جهاز غير معروف"))
                    if mac and mac in seen:
                        continue
                    if mac:
                        seen.add(mac)
                    item2 = dict(item)
                    item2.update({"MacAddress": mac, "IpAddress": ip_addr, "HostName": name,
                                  "InterfaceType": str(next((lowered[k] for k in ("interfacetype", "connectiontype", "type", "interface") if lowered.get(k)), "—")),
                                  "Vendor": detect_mac_vendor(mac) if mac else "غير معروف"})
                    normalized.append(item2)
                return {"devices": normalized, "endpoint": endpoint, "diagnostics": diagnostics}
            diagnostics.append({"endpoint": endpoint, "state": "استجابة فارغة"})
        except Exception as exc:
            diagnostics.append({"endpoint": endpoint, "state": str(exc)[:160]})
    return {"devices": [], "endpoint": None, "diagnostics": diagnostics}


def _as_record_list(value) -> list[dict]:
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [x for x in value if isinstance(x, dict)]
    return []


def _wifi_profiles_from_payload(data: dict) -> list[dict]:
    ssids = data.get("Ssids", data.get("ssids", {})) if isinstance(data, dict) else {}
    if isinstance(ssids, list):
        ssids = next((x for x in ssids if isinstance(x, dict)), {})
    raw = ssids.get("Ssid", ssids.get("SSID", ssids.get("ssid", []))) if isinstance(ssids, dict) else []
    return _as_record_list(raw)


def _xml_append(parent: ET.Element, key: str, value):
    if isinstance(value, list):
        for item in value:
            _xml_append(parent, key, item)
        return
    child = ET.SubElement(parent, str(key))
    if isinstance(value, dict):
        for sub_key, sub_value in value.items():
            _xml_append(child, sub_key, sub_value)
    elif value is not None:
        child.text = str(value)


def _build_multi_wifi_request(profile: dict) -> str:
    root = ET.Element("request")
    ssids = ET.SubElement(root, "Ssids")
    item = ET.SubElement(ssids, "Ssid")
    for key, value in profile.items():
        _xml_append(item, key, value)
    ET.SubElement(root, "WifiRestart").text = "1"
    return '<?xml version="1.0" encoding="UTF-8"?>' + ET.tostring(root, encoding="unicode")


def _flatten_router_values(value, output=None):
    output = output or {}
    if isinstance(value, dict):
        for key, item in value.items():
            output[str(key).lower().replace("_", "").replace("-", "")] = item
            if isinstance(item, (dict, list)):
                _flatten_router_values(item, output)
    elif isinstance(value, list):
        for item in value:
            _flatten_router_values(item, output)
    return output


def _router_field_paths(value, prefix="") -> list[str]:
    found = []
    if isinstance(value, dict):
        for key, item in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            found.append(path)
            if isinstance(item, (dict, list)):
                found.extend(_router_field_paths(item, path))
    elif isinstance(value, list):
        for index, item in enumerate(value[:5]):
            if isinstance(item, (dict, list)):
                found.extend(_router_field_paths(item, f"{prefix}[{index}]"))
    return found


def _first_router_value(flat: dict, names: tuple[str, ...]):
    for name in names:
        value = flat.get(name.lower().replace("_", "").replace("-", ""))
        if value not in (None, "", "-", "--"):
            return value
    return None


def _router_value(data: dict, *names, default=None):
    if not isinstance(data, dict):
        return default
    value = _first_router_value(_flatten_router_values(data), tuple(names))
    return default if value is None else value


def _traffic_metrics(raw: dict, status_data: dict | None = None) -> dict:
    now = time.monotonic()
    flat = _flatten_router_values(raw if isinstance(raw, dict) else {})
    if status_data:
        flat.update(_flatten_router_values(status_data))

    def value(*names):
        return _first_router_value(flat, tuple(names))

    dl_counter = parse_num(value("CurrentDownload", "CurrentDownloadBytes", "CurrentDlBytes", "DownloadBytes"), None)
    ul_counter = parse_num(value("CurrentUpload", "CurrentUploadBytes", "CurrentUlBytes", "UploadBytes"), None)
    dl_native = parse_num(value("CurrentDownloadRate", "DownloadRate", "DownlinkRate", "CurrentDlRate"), None)
    ul_native = parse_num(value("CurrentUploadRate", "UploadRate", "UplinkRate", "CurrentUlRate"), None)
    dl_total = parse_num(value("TotalDownload", "DownloadTotal", "TotalDownloadBytes"), None)
    ul_total = parse_num(value("TotalUpload", "UploadTotal", "TotalUploadBytes"), None)

    sampler_lock = getattr(router_client, "_traffic_sample_lock", threading.Lock())
    with sampler_lock:
        samples = getattr(router_client, "_traffic_samples", {"download": None, "upload": None})
        rates, sources = {}, {}
        for direction, counter, native in (("download", dl_counter, dl_native), ("upload", ul_counter, ul_native)):
            previous = samples.get(direction)
            derived = None
            if counter is not None and previous:
                elapsed = now - previous["time"]
                delta = counter - previous["counter"]
                if 0.4 <= elapsed <= 60 and delta >= 0:
                    derived = delta / elapsed
            if counter is not None:
                samples[direction] = {"counter": counter, "time": now}

            if native is not None and native > 0:
                rates[direction], sources[direction] = native, "native"
            elif derived is not None:
                rates[direction], sources[direction] = derived, "counter_delta"
            elif native is not None:
                rates[direction], sources[direction] = max(0, native), "native"
            else:
                rates[direction], sources[direction] = None, "waiting" if counter is not None else "unavailable"
        router_client._traffic_samples = samples

    def to_mbps(rate):
        return None if rate is None else round(float(rate) * 8.0 / 1_000_000.0, 3)

    available = any(x is not None for x in (dl_counter, ul_counter, dl_total, ul_total, dl_native, ul_native))
    live_fields_available = any(x is not None for x in (dl_counter, ul_counter, dl_native, ul_native))
    if "counter_delta" in sources.values():
        source_label = "محسوبة من فرق عدّادات الجلسة"
    elif "native" in sources.values():
        source_label = "قراءة مباشرة من الراوتر"
    elif live_fields_available:
        source_label = "بانتظار العينة التالية لحساب السرعة"
    elif available:
        source_label = "Firmware يعرض إجمالي الاستهلاك فقط ولا ينشر قياسات سرعة لحظية أو عدّادات جلسة."
    else:
        source_label = "لا توجد بيانات حركة من Firmware"

    return {
        "available": available,
        "download_rate": rates["download"],
        "upload_rate": rates["upload"],
        "download_mbps": to_mbps(rates["download"]),
        "upload_mbps": to_mbps(rates["upload"]),
        "download_rate_source": sources["download"],
        "upload_rate_source": sources["upload"],
        "rate_source": source_label,
        "download_total": dl_total,
        "upload_total": ul_total,
        "current_download": dl_counter,
        "current_upload": ul_counter,
        "unit": "bytes_per_second",
    }


def _router_status_summary(status_data: dict, sim_data: dict, data_switch: dict) -> dict:
    status_flat = _flatten_router_values(status_data if isinstance(status_data, dict) else {})
    sim_flat = _flatten_router_values(sim_data if isinstance(sim_data, dict) else {})
    switch_flat = _flatten_router_values(data_switch if isinstance(data_switch, dict) else {})
    status_code = _first_router_value(status_flat, ("ConnectionStatus", "ConnectionState", "ConnStatus"))
    status_key = str(status_code or "").strip().lower()
    labels = {
        "112": ("no_reconnect", "الاتصال التلقائي معطّل"),
        "113": ("no_reconnect", "الاتصال التلقائي معطّل أثناء التجوال"),
        "114": ("no_reconnect", "إعادة الاتصال عند انتهاء المهلة معطّلة"),
        "115": ("no_reconnect", "إعادة الاتصال عند انتهاء المهلة معطّلة أثناء التجوال"),
        "900": ("connecting", "جارٍ الاتصال بالشبكة"),
        "901": ("connected", "متصل بالإنترنت"),
        "902": ("disconnected", "غير متصل بالإنترنت"),
        "903": ("disconnecting", "جارٍ قطع الاتصال"),
    }
    state, label = labels.get(status_key, ("unknown", "حالة الاتصال غير معروفة"))
    if status_key in ("connected", "disconnected", "connecting"):
        state = status_key
    sim_status = _first_router_value(sim_flat, ("SimStatus", "SIMStatus")) or _first_router_value(status_flat, ("SimStatus", "SIMStatus"))
    service_status = _first_router_value(sim_flat, ("ServiceStatus", "PinStatus")) or _first_router_value(status_flat, ("ServiceStatus", "PinStatus"))
    roaming = _first_router_value(sim_flat, ("RoamingStatus",)) or _first_router_value(status_flat, ("RoamingStatus",))
    dataswitch = _first_router_value(switch_flat, ("dataswitch", "MobileDataSwitch", "DataSwitch"))
    sim_label = "غير متاح"
    if sim_status is not None:
        sim_label = "الشريحة جاهزة" if str(sim_status).strip() == "1" else f"حالة الشريحة: {sim_status}"
    service_label = "غير متاح"
    if service_status is not None:
        service_label = "خدمة الشريحة جاهزة" if str(service_status).strip() == "2" else f"حالة الخدمة: {service_status}"
    roaming_label = "غير متاح" if roaming is None else ("مفعّل" if str(roaming).strip() == "1" else "غير مفعّل")
    data_label = "غير متاح" if dataswitch is None else ("مفعّل" if str(dataswitch).strip() == "1" else "متوقف")
    signal_strength = _first_router_value(status_flat, ("SignalStrength", "SignalLevel"))
    signal_icon = _first_router_value(status_flat, ("SignalIcon",))
    wan_ip = _first_router_value(status_flat, ("WanIPAddress", "WanIpAddress"))
    reachable = bool(status_data or sim_data or data_switch)
    return {
        "connection_code": str(status_code) if status_code is not None else None,
        "connection_state": state,
        "connection_label": label,
        "sim_status": str(sim_status) if sim_status is not None else None,
        "sim_label": sim_label,
        "service_status": str(service_status) if service_status is not None else None,
        "service_label": service_label,
        "roaming_status": str(roaming) if roaming is not None else None,
        "roaming_label": roaming_label,
        "dataswitch": str(dataswitch) if dataswitch is not None else None,
        "data_label": data_label,
        "signal_strength": signal_strength,
        "signal_icon": signal_icon,
        "wan_ip": wan_ip,
        "router_reachable": reachable,
    }


def read_router_telemetry(force: bool = False) -> dict:
    now = time.time()
    cached = getattr(router_client, "_router_telemetry_cache", None)
    if not force and cached and now - cached[0] < 3:
        return cached[1]

    info = router_client.safe_get("/api/device/information")
    status = router_client.safe_get("/api/monitoring/status")
    signal = router_client.safe_get("/api/device/signal")
    traffic_raw = router_client.safe_get("/api/monitoring/traffic-statistics")
    plmn = router_client.safe_get("/api/net/current-plmn")
    sim_data = router_client.safe_get("/api/monitoring/converged-status")
    data_switch = router_client.safe_get("/api/dialup/mobile-dataswitch")
    traffic = _traffic_metrics(traffic_raw, status)
    router_state = _router_status_summary(status, sim_data, data_switch)
    router_state["router_reachable"] = bool(info or status or sim_data or data_switch or traffic_raw)

    diagnostic_endpoints = (
        "/api/monitoring/system", "/api/monitoring/cpu-usage",
        "/api/monitoring/memory-usage", "/api/monitoring/storage",
        "/api/device/system-info", "/api/device/monitoring",
    )
    resource_cache = getattr(router_client, "_router_resource_cache", None)
    if not force and resource_cache and now - resource_cache[0] < 120:
        merged, diagnostics = resource_cache[1]
    else:
        diagnostics = []
        merged = {}
        for endpoint in diagnostic_endpoints:
            try:
                data = router_client.get(endpoint, timeout=1.2)
                if data:
                    field_names = _router_field_paths(data)
                    diagnostics.append({"endpoint": endpoint, "state": "استجابة",
                                        "fields": field_names[:18]})
                    merged.update(_flatten_router_values(data))
            except Exception as exc:
                diagnostics.append({"endpoint": endpoint, "state": str(exc)[:110]})
        router_client._router_resource_cache = (now, (merged, diagnostics))

    info_flat = _flatten_router_values(info)
    status_flat = _flatten_router_values(status)
    metrics_flat = dict(info_flat)
    metrics_flat.update(status_flat)
    metrics_flat.update(merged)

    def metric(names):
        return _first_router_value(metrics_flat, tuple(names))

    total_ram = metric(("RamTotal", "RamTotalMB", "RamSize", "TotalRam", "MemoryTotal", "MemoryTotalSize", "MemorySize", "MemTotal", "MemTotalKB", "TotalMemory", "TotalMemorySize", "PhysicalMemoryTotal"))
    free_ram = metric(("RamFree", "RamFreeMB", "RamAvailable", "MemoryFree", "MemFree", "MemAvailable", "FreeRam", "FreeMemory", "FreeMemorySize", "AvailableMemory"))
    used_ram = metric(("RamUsed", "RamUsedBytes", "MemoryUsed", "MemUsed", "UsedMemory", "MemoryUsage", "RamUsage"))
    ram_percent = metric(("RamUsagePercent", "MemoryUsagePercent", "MemoryUsageRate", "MemUsagePercent", "MemUsageRate", "RamUsageRate", "RamPercent", "MemoryPercent", "UsedPercent"))
    total_flash = metric(("FlashTotal", "FlashTotalMB", "FlashSize", "FlashCapacity", "RomSize", "NandSize", "StorageTotal", "StorageCapacity", "DiskTotal", "TotalStorage", "TotalFlash"))
    free_flash = metric(("FlashFree", "FlashFreeMB", "FlashFreeSize", "NandFree", "StorageFree", "StorageAvailable", "DiskFree", "FreeStorage", "FreeFlash"))
    used_flash = metric(("FlashUsed", "FlashUsedSize", "RomUsed", "StorageUsed", "DiskUsed", "UsedStorage"))
    cpu = metric(("CPUUsagePercent", "CpuUsage", "CpuLoad", "CpuLoadPercent", "SystemCpuUsage", "CPUUsage", "CpuRate", "CpuPercent", "CurrentCpuUsage", "CpuUsageRate"))
    temp = metric(("TemperatureC", "DeviceTemperature", "ChipTemperature", "SocTemperature", "Temperature", "BoardTemperature", "BoardTemp", "BoardTempC"))

    ram_total_n, ram_free_n = parse_num(total_ram), parse_num(free_ram)
    if used_ram is None and ram_total_n is not None and ram_free_n is not None and ram_total_n >= ram_free_n:
        used_ram = str(round(ram_total_n - ram_free_n, 2))
    if ram_percent is None and ram_total_n and ram_free_n is not None and ram_total_n > 0:
        ram_percent = round(100 * (ram_total_n - ram_free_n) / ram_total_n, 1)
    flash_total_n, flash_free_n = parse_num(total_flash), parse_num(free_flash)
    if used_flash is None and flash_total_n is not None and flash_free_n is not None and flash_total_n >= flash_free_n:
        used_flash = str(round(flash_total_n - flash_free_n, 2))
    memory = {"available": any(x is not None for x in (total_ram, free_ram, used_ram, ram_percent)),
              "total": total_ram, "free": free_ram, "used": used_ram, "usage_percent": parse_num(ram_percent),
              "note": "قياسات الذاكرة كما أعادها Firmware؛ الوحدات تُعرض كما وردت"}
    storage = {"available": any(x is not None for x in (total_flash, free_flash, used_flash)),
               "total": total_flash, "free": free_flash, "used": used_flash}

    rsrp = signal.get("rsrp", signal.get("RSRP", "—"))
    rsrq = signal.get("rsrq", signal.get("RSRQ", "—"))
    sinr = signal.get("sinr", signal.get("SINR", "—"))
    rssi = signal.get("rssi", signal.get("RSSI", "—"))
    band = signal.get("band", signal.get("Band", "—"))
    earfcn = signal.get("earfcn", signal.get("EARFCN", "—"))
    cell_id = signal.get("cell_id", signal.get("CellId", "—"))
    enb, sector = decode_cell_identity(cell_id)
    mac = _router_value(info, "MacAddress", "MacAddress1", default="—")
    imei = _router_value(info, "Imei", "IMEI", default="")
    masked_imei = ("••••••••" + str(imei)[-4:]) if len(str(imei)) >= 8 else (str(imei) if imei else "غير متاح")

    result = {
        "status": "ok",
        "router": {
            "model": _router_value(info, "DeviceName", "ProductName", "devicename", default=ROUTER_MODEL_PROFILE["model"]),
            "hardware": _router_value(info, "HardwareVersion", "HardwareVer", default="غير متاح"),
            "software": _router_value(info, "SoftwareVersion", "SoftwareVer", "SwVersion", default="غير متاح"),
            "webui": _router_value(info, "WebUIVersion", "WebUIVer", default="غير متاح"),
            "serial": _router_value(info, "SerialNumber", "Serial", "sn", default="غير متاح"),
            "imei_masked": masked_imei,
            "mac": mac,
            "uptime": _router_value(info, "Uptime", default=_router_value(status, "Uptime", "CurrentConnectTime", default="غير متاح")),
            "wan_ip": router_state.get("wan_ip") or _router_value(info, "WanIPAddress", default="—"),
            "network_type": _router_value(status, "CurrentNetworkTypeEx", "CurrentNetworkType", default="غير متاح"),
            "operator": _router_value(plmn, "FullName", "ShortName", default="غير متاح"),
            **router_state,
        },
        "signal": {
            "rsrp": rsrp, "rsrq": rsrq, "sinr": sinr, "rssi": rssi,
            "band": band, "earfcn": earfcn, "frequency": earfcn_to_dl_mhz(earfcn),
            "pci": signal.get("pci", signal.get("PCI", "—")),
            "cell_id": cell_id, "enodeb": enb, "sector": sector,
            "dl_bandwidth": signal.get("dlbandwidth", signal.get("DlBandwidth", "—")),
            "ul_bandwidth": signal.get("ulbandwidth", signal.get("UlBandwidth", "—")),
            "cqi": signal.get("cqi", signal.get("CQI", "—")),
        },
        "traffic": traffic,
        "resources": {"cpu": cpu, "temperature": temp, "memory": memory, "storage": storage,
                       "note": "هذه بيانات الراوتر فقط؛ لا يتم استخدام موارد الكمبيوتر بديلاً عنها."},
        "diagnostics": diagnostics,
        "traffic_diagnostics": {
            "endpoint": "/api/monitoring/traffic-statistics",
            "fields": _router_field_paths(traffic_raw)[:24],
            "response_state": "استجابة من الراوتر" if traffic_raw else "لم تصل استجابة مفهومة من واجهة المرور",
            "rate_fields_present": any(x in _flatten_router_values(traffic_raw) for x in ("currentdownloadrate", "currentuploadrate")),
            "counter_fields_present": any(x in _flatten_router_values(traffic_raw) for x in ("currentdownload", "currentupload")),
            "available": traffic.get("available", False),
            "rate_source": traffic.get("rate_source"),
        },
        "status_diagnostics": {
            "endpoint": "/api/monitoring/status",
            "fields": _router_field_paths(status)[:24],
            "response_state": "استجابة من الراوتر" if status else "لم تصل استجابة مفهومة من واجهة الحالة",
            "connection_code": router_state.get("connection_code"),
        },
        "resource_endpoints": [x["endpoint"] for x in diagnostics if x["state"] == "استجابة"],
    }
    if not memory["available"]:
        memory["note"] = "إصدار Firmware الحالي لم يُرجع قياسات RAM قابلة للتعرّف عبر واجهات القراءة التي تم فحصها."
    if not storage["available"]:
        storage["note"] = "Firmware لم يعرض قياسات مساحة Flash/التخزين عبر واجهات القراءة المتاحة."
    router_client._router_telemetry_cache = (now, result)
    return result


def read_router_led() -> dict:
    try:
        data = router_client.get("/api/led/circle-switch", timeout=2.0)
        key = next((k for k in data if str(k).lower() == "ledswitch"), None)
        if key is None:
            return {"supported": False, "enabled": None,
                    "message": "Firmware لم يُرجع ledSwitch؛ لا يمكن تأكيد دعم إطفاء المؤشر على هذا الطراز/الإصدار."}
        value = str(data.get(key, "")).strip()
        return {"supported": value in ("0", "1"), "enabled": value == "1",
                "message": "مؤشر LED العام قابل للتشغيل/الإطفاء عبر Firmware." if value in ("0", "1") else "قيمة حالة LED غير معروفة."}
    except Exception as exc:
        return {"supported": False, "enabled": None, "message": str(exc)[:180]}


def read_wifi_radios() -> dict:
    data = router_client.get("/api/wlan/multi-basic-settings", timeout=2.5)
    profiles = _wifi_profiles_from_payload(data)
    output = []
    for profile in profiles:
        index = str(profile.get("Index", len(output)))
        frequency = next((profile[k] for k in profile if str(k).lower() in ("wififrequency", "wifiband", "wifibandname", "operatingfrequency") and profile[k]), None)
        output.append({
            "index": index,
            "label": f"ملف Wi-Fi {index}" + (f" · {frequency}" if frequency else ""),
            "frequency": frequency or "غير محدد بواسطة Firmware",
            "ssid": profile.get("WifiSsid", ""),
            "enabled": str(profile.get("WifiEnable", "1")),
            "channel": str(profile.get("WifiChannel", "0")),
            "bandwidth": str(profile.get("WifiBandwidth", profile.get("WifiChannelWidth", "0"))),
            "hide": str(profile.get("WifiHide", "0")),
            "broadcast": str(profile.get("WifiBroadcast", "1")),
            "security": profile.get("WifiAuthmode", "غير متاح"),
            "password_set": bool(profile.get("WifiWpaPreSharedKey", "")),
            "tx_power": str(profile.get("WifiTxPwrPcnt", "")),
            "fields": sorted(str(k) for k in profile.keys()),
        })
    return {"status": "ok", "supported": bool(output), "profiles": output,
            "message": "تم اكتشاف ملفات بث Wi-Fi المتعددة." if output else "لم يعرض Firmware ملفات متعددة؛ استخدم الإعدادات الأساسية."}




def read_sim_subscription() -> dict:
    info = router_client.safe_get("/api/device/information")
    status = router_client.safe_get("/api/monitoring/status")
    sim_data = router_client.safe_get("/api/monitoring/converged-status")
    pin_data = router_client.safe_get("/api/pin/status")
    plmn = router_client.safe_get("/api/net/current-plmn")
    profiles = router_client.safe_get("/api/dialup/profiles")
    month_stats = router_client.safe_get("/api/monitoring/month_statistics")
    traffic_raw = router_client.safe_get("/api/monitoring/traffic-statistics")
    data_switch = router_client.safe_get("/api/dialup/mobile-dataswitch")

    profile = profiles.get("Profile", profiles.get("Profiles", {}).get("Profile", {})) if isinstance(profiles, dict) else {}
    if isinstance(profile, list):
        profile = next((p for p in profile if str(p.get("IsValid", "1")) == "1"), profile[0] if profile else {})
    if not isinstance(profile, dict):
        profile = {}

    sim_status = str(_router_value(sim_data, "SimStatus", "SIMStatus", default=_router_value(status, "SimStatus", default=""))).strip()
    service_status = str(_router_value(sim_data, "ServiceStatus", default=_router_value(status, "ServiceStatus", default=""))).strip()
    roaming = str(_router_value(sim_data, "RoamingStatus", default=_router_value(status, "RoamingStatus", default=""))).strip()
    dataswitch = str(_router_value(data_switch, "dataswitch", "MobileDataSwitch", default="")).strip()
    pin_state = str(_router_value(pin_data, "SimState", default="")).strip()

    sim_state_map = {
        "255": "لا توجد شريحة SIM",
        "256": "الشريحة مقفلة برمز PIN",
        "257": "الشريحة جاهزة ونشطة",
        "258": "الشريحة مقفلة برمز PUK",
        "260": "الشريحة معطلة",
    }
    sim_label = sim_state_map.get(pin_state) or ("الشريحة جاهزة ونشطة" if sim_status == "1" else ("لا توجد شريحة" if sim_status == "0" else "غير متاح"))

    msisdn = _router_value(info, "Msisdn", "MSISDN", "PhoneNumber", "LineNumber", default="")
    imsi = _router_value(info, "Imsi", "IMSI", default="")
    iccid = _router_value(info, "Iccid", "ICCID", default="")
    operator_name = _router_value(plmn, "FullName", "ShortName", default="غير متاح")
    plmn_code = _router_value(plmn, "Numeric", default="—")

    month_dl = parse_num(_router_value(month_stats, "CurrentMonthDownload"), None)
    month_ul = parse_num(_router_value(month_stats, "CurrentMonthUpload"), None)
    total_dl = parse_num(_router_value(traffic_raw, "TotalDownload"), None)
    total_ul = parse_num(_router_value(traffic_raw, "TotalUpload"), None)

    return {
        "status": "ok",
        "sim": {
            "state_label": sim_label,
            "service_label": "الخدمة متوفرة" if service_status == "2" else (f"حالة الخدمة: {service_status}" if service_status else "غير متاح"),
            "operator": operator_name,
            "plmn_code": plmn_code,
            "msisdn": msisdn if msisdn else "غير مفصح من الشريحة/ المشغل",
            "imsi": imsi if imsi else "غير متاح",
            "iccid": iccid if iccid else "غير متاح",
            "apn_name": profile.get("Name", "Internet") or "Internet",
            "apn": profile.get("ApnName", "—") or "—",
            "ip_type": {"0": "IPv4", "1": "IPv6", "2": "IPv4 / IPv6"}.get(str(profile.get("IpType", "0")), "IPv4"),
            "roaming": "مفعّل" if roaming == "1" else "متوقف",
            "mobile_data": "مفعّلة" if dataswitch == "1" else ("متوقفة" if dataswitch == "0" else "غير متاح"),
            "pin_tries": _router_value(pin_data, "SimPinTimes", default="—"),
            "puk_tries": _router_value(pin_data, "SimPukTimes", default="—"),
        },
        "usage": {
            "month_download": month_dl,
            "month_upload": month_ul,
            "month_total": (month_dl or 0) + (month_ul or 0) if (month_dl is not None or month_ul is not None) else None,
            "total_download": total_dl,
            "total_upload": total_ul,
        },
    }


def build_live_snapshot() -> dict:
    traffic_raw = router_client.safe_get("/api/monitoring/traffic-statistics")
    status = router_client.safe_get("/api/monitoring/status")
    sig = router_client.safe_get("/api/device/signal")
    info = router_client.safe_get("/api/device/information")
    plmn_info = router_client.safe_get("/api/net/current-plmn")
    sim_data = router_client.safe_get("/api/monitoring/converged-status")
    data_switch = router_client.safe_get("/api/dialup/mobile-dataswitch")
    month_stats = router_client.safe_get("/api/monitoring/month_statistics")

    traffic = _traffic_metrics(traffic_raw, status)
    router_state = _router_status_summary(status, sim_data, data_switch)
    analysis = ai_optimizer.evaluate_signal(sig)

    month_down = parse_num(_router_value(month_stats, "CurrentMonthDownload"), None)
    month_up = parse_num(_router_value(month_stats, "CurrentMonthUpload"), None)
    total_down = parse_num(_router_value(traffic_raw, "TotalDownload"), None)
    total_up = parse_num(_router_value(traffic_raw, "TotalUpload"), None)
    month_total = (month_down or 0) + (month_up or 0) if month_down is not None or month_up is not None else None

    plmn_label = _router_value(plmn_info, "FullName", "ShortName", default="غير متاح")
    plmn_numeric = _router_value(plmn_info, "Numeric")
    if plmn_numeric:
        plmn_label = f"{plmn_label} ({plmn_numeric})"

    return {
        "authenticated": router_client.authenticated,
        "demo": router_client.demo_mode,
        "device": {
            "name": _router_value(info, "DeviceName", default=ROUTER_MODEL_PROFILE["model"]),
            "wan_ip": router_state.get("wan_ip") or _router_value(info, "WanIPAddress", default="-"),
            "network_type": _router_value(status, "CurrentNetworkTypeEx", "CurrentNetworkType", default="غير متاح"),
            "plmn": plmn_label,
            "connection_label": router_state.get("connection_label", "—"),
            "sim_label": router_state.get("sim_label", "—"),
        },
        "traffic": {
            **traffic,
            "total_download": total_down,
            "total_upload": total_up,
            "month_total": month_total,
        },
        "ai": analysis,
        "autopilot": ai_optimizer.autopilot_enabled,
        "ai_logs": ai_optimizer.get_logs(),
    }


def handle_api_request(method: str, path: str, payload: dict) -> tuple[int, dict]:
    if path == "/api/auth/status" and method == "GET":
        return 200, {
            "status": "ok",
            "authenticated": router_client.authenticated,
            "demo": router_client.demo_mode,
            "base_url": router_client.base_url,
            "username": router_client.username,
        }

    if path == "/api/login" and method == "POST":
        ip = payload.get("ip", "192.168.8.1")
        username = payload.get("username", "admin")
        password = payload.get("password", "")
        demo = bool(payload.get("demo", False))
        if not demo and not password:
            return 400, {"status": "error", "message": "يرجى إدخال كلمة مرور الراوتر أو اختيار المعاينة التجريبية."}
        try:
            res = router_client.login(ip, username, password, demo=demo)
            ai_optimizer.reset_session_state(clear_logs=True)
            router_client._capability_cache = None
            ai_optimizer.log_event(
                "اتصال ناجح",
                "وضع المعاينة التجريبي" if demo else f"تم الاتصال بالراوتر {ip}",
                "success",
            )
            return 200, res
        except Exception as exc:
            return 401, {"status": "error", "message": str(exc)}

    if path == "/api/logout" and method == "POST":
        router_client.logout()
        router_client._capability_cache = None
        ai_optimizer.reset_session_state(clear_logs=True)
        return 200, {"status": "ok", "message": "تم تسجيل الخروج بأمان."}

    if not router_client.authenticated:
        return 401, {"status": "error", "message": "يرجى تسجيل الدخول أولاً."}

    try:
        if path == "/api/sim/subscription" and method == "GET":
            return 200, read_sim_subscription()

        if path == "/api/router/live-traffic" and method == "GET":
            traffic_raw = router_client.safe_get("/api/monitoring/traffic-statistics")
            traffic = _traffic_metrics(traffic_raw)
            return 200, {
                "status": "ok",
                "available": bool(traffic.get("available")),
                "traffic": traffic,
                "sample_time": time.time(),
                "endpoint": "/api/monitoring/traffic-statistics",
            }

        if path == "/api/router/telemetry" and method == "GET":
            return 200, read_router_telemetry(force=str(payload.get("refresh", "0")) == "1")

        if path == "/api/router/led" and method == "GET":
            return 200, read_router_led()

        if path == "/api/router/led" and method == "POST":
            state = read_router_led()
            if not state.get("supported"):
                return 501, {"status": "unsupported", "supported": False,
                             "message": "لا يمكن تنفيذ إطفاء المؤشر: واجهة Firmware لم تؤكد دعم ledSwitch على هذا الراوتر."}
            enabled = bool(payload.get("enabled", False))
            xml_body = ('<?xml version="1.0" encoding="UTF-8"?>'
                        f'<request><ledSwitch>{"1" if enabled else "0"}</ledSwitch></request>')
            router_client.post("/api/led/circle-switch", xml_body)
            verified = read_router_led()
            if verified.get("enabled") != enabled:
                return 409, {"status": "error", "message": "أُرسل أمر المؤشر لكن لم تتطابق حالة القراءة اللاحقة؛ لم يتم تأكيد التغيير."}
            ai_optimizer.log_event("مؤشر LED", "تشغيل المؤشر" if enabled else "إطفاء المؤشر", "info")
            return 200, {"status": "ok", "supported": True, "enabled": enabled,
                         "message": "تم تشغيل المؤشر." if enabled else "تم إطفاء المؤشر."}

        if path == "/api/wlan/radios" and method == "GET":
            try:
                return 200, read_wifi_radios()
            except Exception as exc:
                return 200, {"status": "ok", "supported": False, "profiles": [],
                             "message": f"ملفات Wi-Fi المتعددة غير متاحة في Firmware الحالي: {str(exc)[:140]}"}

        if path == "/api/wlan/radios" and method == "POST":
            index = str(payload.get("index", "")).strip()
            if not index.isdigit():
                return 400, {"status": "error", "message": "معرّف ملف Wi-Fi غير صالح."}
            data = router_client.get("/api/wlan/multi-basic-settings", timeout=3.0)
            profiles = _wifi_profiles_from_payload(data)
            profile = next((dict(x) for x in profiles if str(x.get("Index", "")) == index), None)
            if profile is None and int(index) < len(profiles) and "Index" not in profiles[int(index)]:
                profile = dict(profiles[int(index)])
                profile["Index"] = index
            if profile is None:
                return 404, {"status": "unsupported", "message": "ملف Wi-Fi المحدد غير موجود في استجابة الراوتر."}
            requested = {"ssid": payload.get("ssid"), "enabled": payload.get("enabled"),
                         "channel": payload.get("channel"), "bandwidth": payload.get("bandwidth"),
                         "security": payload.get("security"), "password": payload.get("password"),
                         "tx_power": payload.get("tx_power"), "hide": payload.get("hide")}
            ssid = str(requested["ssid"] if requested["ssid"] is not None else profile.get("WifiSsid", "")).strip()
            if not ssid or len(ssid) > 32:
                return 400, {"status": "error", "message": "اسم Wi-Fi يجب أن يكون بين 1 و32 حرفاً."}
            profile["WifiSsid"] = ssid
            if requested["enabled"] is not None:
                val = str(requested["enabled"])
                if val not in ("0", "1"):
                    return 400, {"status": "error", "message": "قيمة تشغيل Wi-Fi غير صالحة."}
                profile["WifiEnable"] = val
            if requested["channel"] is not None:
                val = str(requested["channel"]).strip()
                if not val.isdigit() or not (0 <= int(val) <= 196):
                    return 400, {"status": "error", "message": "قناة Wi-Fi غير صالحة؛ استخدم 0 للاختيار التلقائي أو قناة صحيحة."}
                profile["WifiChannel"] = val
            if requested["bandwidth"] is not None:
                val = str(requested["bandwidth"])
                if val not in ("0", "20", "40", "80", "160"):
                    return 400, {"status": "error", "message": "عرض النطاق يجب أن يكون تلقائياً أو 20/40/80/160 MHz."}
                bw_key = "WifiBandwidth" if "WifiBandwidth" in profile else "WifiChannelWidth" if "WifiChannelWidth" in profile else None
                if not bw_key:
                    return 501, {"status": "unsupported", "message": "Firmware لا يعرض حقلاً قابلاً للتعديل لعرض النطاق في هذا الملف."}
                profile[bw_key] = val
            if requested["security"] is not None:
                val = str(requested["security"])
                allowed = ("WPA2-PSK", "WPA3-SAE", "WPA/WPA2-PSK", "WPA2-PSK/WPA3-SAE")
                if val not in allowed:
                    return 400, {"status": "error", "message": "نمط الحماية غير مسموح."}
                if "WifiAuthmode" not in profile:
                    return 501, {"status": "unsupported", "message": "Firmware لا يعرض حقل نمط الحماية لهذا الملف."}
                profile["WifiAuthmode"] = val
            if requested["password"]:
                pw = str(requested["password"])
                if not 8 <= len(pw) <= 63:
                    return 400, {"status": "error", "message": "كلمة مرور Wi-Fi يجب أن تكون بين 8 و63 حرفاً."}
                if "WifiWpaPreSharedKey" not in profile:
                    return 501, {"status": "unsupported", "message": "Firmware لا يعرض حقل كلمة مرور لهذا الملف."}
                profile["WifiWpaPreSharedKey"] = pw
            if requested["tx_power"] is not None:
                val = str(requested["tx_power"])
                if val not in ("25", "50", "75", "100"):
                    return 400, {"status": "error", "message": "قوة الإرسال يجب أن تكون 25 أو 50 أو 75 أو 100 بالمئة."}
                if "WifiTxPwrPcnt" not in profile:
                    return 501, {"status": "unsupported", "message": "Firmware لا يعرض تحكماً بقوة إرسال Wi-Fi لهذا الملف."}
                profile["WifiTxPwrPcnt"] = val
            if requested["hide"] is not None:
                val = str(requested["hide"])
                if val not in ("0", "1"):
                    return 400, {"status": "error", "message": "خيار إخفاء SSID غير صالح."}
                if "WifiBroadcast" in profile:
                    profile["WifiBroadcast"] = "0" if val == "1" else "1"
                elif "WifiHide" in profile:
                    profile["WifiHide"] = val
            router_client.post("/api/wlan/multi-basic-settings", _build_multi_wifi_request(profile))
            verify_data = router_client.get("/api/wlan/multi-basic-settings", timeout=3.0)
            verify_profiles = _wifi_profiles_from_payload(verify_data)
            verified = next((x for x in verify_profiles if str(x.get("Index", "")) == index), None)
            if verified is None and int(index) < len(verify_profiles) and "Index" not in verify_profiles[int(index)]:
                verified = verify_profiles[int(index)]
            checks = {"WifiSsid": ssid}
            if requested["enabled"] is not None:
                checks["WifiEnable"] = str(requested["enabled"])
            if requested["channel"] is not None:
                checks["WifiChannel"] = str(requested["channel"])
            bw_key = "WifiBandwidth" if "WifiBandwidth" in profile else "WifiChannelWidth" if "WifiChannelWidth" in profile else None
            if requested["bandwidth"] is not None and bw_key:
                checks[bw_key] = str(requested["bandwidth"])
            if requested["security"] is not None:
                checks["WifiAuthmode"] = str(requested["security"])
            mismatches = []
            if verified is None:
                mismatches.append("لم يُرجع Firmware ملف البث بعد الحفظ")
            else:
                for key, expected in checks.items():
                    actual = verified.get(key)
                    if actual is not None and str(actual) != str(expected):
                        mismatches.append(f"{key}: المتوقع {expected} / المقروء {actual}")
                    elif actual is None:
                        mismatches.append(f"لم يُرجع Firmware الحقل {key}")
            if mismatches:
                return 409, {"status": "unverified", "message": "أُرسل طلب الحفظ لكن تعذّر تأكيد جميع القيم بعد إعادة القراءة: " + "؛ ".join(mismatches[:4])}
            ai_optimizer.log_event("بث Wi-Fi", f"تم تحديث والتحقق من ملف Wi-Fi رقم {index}.", "info")
            return 200, {"status": "ok", "verified": True, "message": "تم حفظ الإعدادات والتحقق من القيم المقروءة من Firmware. قد ينقطع Wi-Fi مؤقتاً أثناء تطبيق التغييرات."}

        if path == "/api/router/capabilities" and method == "GET":
            result = get_router_capabilities(force=str(payload.get("refresh", "0")) == "1")
            result["web_ui_url"] = router_client.base_url
            return 200, result

        if path == "/api/router/profile" and method == "GET":
            return 200, {"status": "ok", "app_version": APP_VERSION,
                         "model": ROUTER_MODEL_PROFILE["model"],
                         "web_ui_url": router_client.base_url, "radio": ROUTER_MODEL_PROFILE["radio"]}

        if path == "/api/dashboard" and method == "GET":
            sig = router_client.safe_get("/api/device/signal")
            status = router_client.safe_get("/api/monitoring/status")
            traffic_raw = router_client.safe_get("/api/monitoring/traffic-statistics")
            month_stats = router_client.safe_get("/api/monitoring/month_statistics")
            info = router_client.safe_get("/api/device/information")
            plmn_info = router_client.safe_get("/api/net/current-plmn")
            sim_data = router_client.safe_get("/api/monitoring/converged-status")
            data_switch = router_client.safe_get("/api/dialup/mobile-dataswitch")
            traffic = _traffic_metrics(traffic_raw, status)
            router_state = _router_status_summary(status, sim_data, data_switch)
            analysis = ai_optimizer.evaluate_signal(sig)

            month_down = parse_num(_router_value(month_stats, "CurrentMonthDownload"), None)
            month_up = parse_num(_router_value(month_stats, "CurrentMonthUpload"), None)
            total_down = parse_num(_router_value(traffic_raw, "TotalDownload"), None)
            total_up = parse_num(_router_value(traffic_raw, "TotalUpload"), None)
            month_total = (month_down or 0) + (month_up or 0) if month_down is not None or month_up is not None else None
            dl_mbps = traffic.get("download_mbps")
            ul_mbps = traffic.get("upload_mbps")
            ai_optimizer.append_history(
                {
                    "ts": time.strftime("%H:%M:%S"),
                    "sqi": analysis["sqi"],
                    "dl_mbps": round(dl_mbps or 0, 2),
                    "ul_mbps": round(ul_mbps or 0, 2),
                }
            )
            plmn_label = _router_value(plmn_info, "FullName", "ShortName", default="غير متاح")
            plmn_numeric = _router_value(plmn_info, "Numeric")
            if plmn_numeric:
                plmn_label = f"{plmn_label} ({plmn_numeric})"

            router_reachable = bool(info or status or sim_data or traffic_raw)
            connection_text = router_state["connection_label"] if status else (
                "الراوتر يستجيب لكن حالة الشبكة غير متاحة" if router_reachable else "تعذّر قراءة حالة الراوتر"
            )
            return 200, {
                "status": "ok",
                "device": {
                    "name": _router_value(info, "DeviceName", default=ROUTER_MODEL_PROFILE["model"]),
                    "hardware": _router_value(info, "HardwareVersion", default="غير متاح"),
                    "imei": _router_value(info, "Imei", "IMEI", default="-"),
                    "software": _router_value(info, "SoftwareVersion", default="-"),
                    "mac": _router_value(info, "MacAddress", "MacAddress1", default="-"),
                    "uptime": _router_value(info, "Uptime", default=_router_value(status, "Uptime", default="-")),
                    "wan_ip": router_state.get("wan_ip") or _router_value(info, "WanIPAddress", default="-"),
                    "network_type": _router_value(status, "CurrentNetworkTypeEx", "CurrentNetworkType", default="غير متاح"),
                    "signal_bars": router_state.get("signal_icon") or "0",
                    "plmn": plmn_label,
                    "router_reachable": router_reachable,
                    "connection_state": router_state.get("connection_state", "unknown"),
                    "connection_label": connection_text,
                    "connection_code": router_state.get("connection_code"),
                    "sim_label": router_state.get("sim_label"),
                    "service_label": router_state.get("service_label"),
                    "data_label": router_state.get("data_label"),
                    "roaming_label": router_state.get("roaming_label"),
                    "signal_strength": router_state.get("signal_strength"),
                },
                "traffic": {
                    **traffic,
                    "total_download": total_down,
                    "total_upload": total_up,
                    "month_total": month_total,
                },
                "ai": analysis,
                "autopilot": ai_optimizer.autopilot_enabled,
                "history": ai_optimizer.get_history(),
                "ai_logs": ai_optimizer.get_logs(),
            }

        if path == "/api/ai/optimize" and method == "POST":
            return 200, ai_optimizer.apply_smart_optimization()

        if path == "/api/ai/scan" and method == "POST":
            return 200, ai_optimizer.smart_band_scan()

        if path == "/api/ai/autopilot" and method == "POST":
            enabled = bool(payload.get("enabled", False))
            with ai_optimizer._state_lock:
                ai_optimizer.autopilot_enabled = enabled
            state_str = "تفعيل" if enabled else "إيقاف"
            ai_optimizer.log_event("وضع الطيار الآلي AI", f"تم {state_str} المراقبة والتحسين التلقائي.", "info")
            return 200, {"status": "ok", "autopilot": enabled}

        if path == "/api/net/ping" and method == "POST":
            t0 = time.perf_counter()
            if router_client.demo_mode:
                time.sleep(0.004)
                gw_ms = 1.8
                inet_ms = 24.6
            else:
                router_client.safe_get("/api/webserver/SesTokInfo")
                gw_ms = round((time.perf_counter() - t0) * 1000, 1)
                inet_ms = measure_internet_latency()
            inet_txt = f"{inet_ms} ms" if inet_ms >= 0 else "غير متاح"
            ai_optimizer.log_event("فحص الاستجابة", f"الراوتر: {gw_ms} ms | الإنترنت: {inet_txt}", "info")
            return 200, {"status": "ok", "gateway_ms": gw_ms, "internet_ms": inet_txt}

        if path == "/api/net/net-mode" and method == "GET":
            nm = router_client.safe_get("/api/net/net-mode")
            return 200, {"status": "ok", "network_mode": nm.get("NetworkMode", "00"), "lte_band": nm.get("LTEBand", "")}

        if path == "/api/net/band" and method == "POST":
            net_mode = str(payload.get("network_mode", "00")).strip()
            if net_mode not in ("00", "03"):
                return 400, {"status": "error", "message": "وضع الشبكة غير معروف لهذا الإصدار؛ اختر تلقائي أو LTE فقط."}
            custom_list = payload.get("custom_hex_list")
            if custom_list:
                band_hex = compute_custom_band_hex(custom_list)
                label = f"دمج مخصص (Hex: {band_hex})"
            else:
                band_key = payload.get("band", "AUTO")
                if band_key not in LTE_BANDS:
                    return 400, {"status": "error", "message": "تردد غير معروف."}
                band_hex, label = LTE_BANDS[band_key]

            xml_body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<request>"
                f"<NetworkMode>{xml_escape(net_mode)}</NetworkMode>"
                "<NetworkBand>3FFFFFFF</NetworkBand>"
                f"<LTEBand>{band_hex}</LTEBand>"
                "</request>"
            )
            router_client.post("/api/net/net-mode", xml_body)
            ai_optimizer.log_event("تغيير التردد", f"تم تثبيت التردد على {label}", "info")
            return 200, {"status": "ok", "message": f"تم تطبيق التردد بنجاح: {label}"}

        if path == "/api/net/cell-lock" and method == "POST":
            lock = bool(payload.get("lock", False))
            rat = str(payload.get("rat", "0")).strip()
            earfcn = str(payload.get("earfcn", "")).strip()
            pci = str(payload.get("pci", "")).strip()
            if lock and (not earfcn or not pci):
                return 400, {"status": "error", "message": "يرجى إدخال قيمتي EARFCN و PCI لتثبيت البرج."}
            if lock:
                xml_body = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    f"<request><mode>1</mode><rat>{xml_escape(rat)}</rat><earfcn>{xml_escape(earfcn)}</earfcn><pci>{xml_escape(pci)}</pci></request>"
                )
                msg = f"تم قفل الاتصال على البرج PCI={pci} (EARFCN={earfcn})."
            else:
                xml_body = '<?xml version="1.0" encoding="UTF-8"?><request><mode>0</mode></request>'
                msg = "تم فك قفل البرج والعودة للاختيار التلقائي."
            router_client.post("/api/net/cell-lock", xml_body)
            ai_optimizer.log_event("قفل الخلية / البرج", msg, "info")
            return 200, {"status": "ok", "message": msg}

        if path == "/api/net/plmn-scan" and method == "POST":
            if router_client.demo_mode:
                nets = [
                    {"FullName": "Zain JO", "Numeric": "41601", "RatLabel": "4G LTE", "StateLabel": "متصل حالياً"},
                    {"FullName": "Orange JO", "Numeric": "41677", "RatLabel": "4G LTE", "StateLabel": "متاح"},
                    {"FullName": "Umniah", "Numeric": "41603", "RatLabel": "4G LTE", "StateLabel": "متاح"},
                ]
                return 200, {"status": "ok", "networks": nets}
            res = router_client.get("/api/net/plmn-list")
            raw_nets = res.get("Networks", {}).get("Network", [])
            if isinstance(raw_nets, dict):
                raw_nets = [raw_nets]
            rat_map = {"0": "2G", "2": "3G", "7": "4G LTE", "11": "نوع غير متوقع لهذا الطراز"}
            state_map = {"1": "متاح", "2": "متصل حالياً", "3": "محظور"}
            for n in raw_nets:
                n["RatLabel"] = rat_map.get(n.get("Rat", ""), n.get("Rat", "-"))
                n["StateLabel"] = state_map.get(n.get("State", ""), n.get("State", "-"))
            return 200, {"status": "ok", "networks": raw_nets}

        if path == "/api/net/dataswitch" and method == "POST":
            val = "1" if payload.get("enabled", True) else "0"
            xml_body = f'<?xml version="1.0" encoding="UTF-8"?><request><dataswitch>{val}</dataswitch></request>'
            router_client.post("/api/dialup/mobile-dataswitch", xml_body)
            state_txt = "تفعيل" if val == "1" else "إيقاف"
            ai_optimizer.log_event("بيانات الشريحة", f"تم {state_txt} اتصال البيانات الخلوية.", "info")
            return 200, {"status": "ok", "message": f"تم {state_txt} بيانات الشريحة بنجاح."}

        if path == "/api/net/roaming" and method == "POST":
            val = "1" if payload.get("enabled", False) else "0"
            xml_body = f'<?xml version="1.0" encoding="UTF-8"?><request><RoamAutoConnectEnable>{val}</RoamAutoConnectEnable></request>'
            router_client.post("/api/dialup/connection", xml_body)
            state_txt = "تفعيل" if val == "1" else "إيقاف"
            ai_optimizer.log_event("تجوال البيانات", f"تم {state_txt} تجوال البيانات.", "info")
            return 200, {"status": "ok", "message": f"تم {state_txt} تجوال البيانات بنجاح."}

        if path == "/api/device/antenna" and method == "POST":
            mode = str(payload.get("mode", "0")).strip()
            if mode not in ("0", "1", "2"):
                return 400, {"status": "error", "message": "وضع الهوائي غير صالح."}
            xml_body = (
                f'<?xml version="1.0" encoding="UTF-8"?>'
                f"<request><antennasettype>{xml_escape(mode)}</antennasettype></request>"
            )
            router_client.post("/api/device/antenna_set_type", xml_body)
            return 200, {"status": "ok", "message": "تم تحديث إعدادات الهوائي بنجاح."}

        if path == "/api/devices" and method == "GET":
            discovery = read_router_hosts()
            normalized = discovery["devices"]
            with _aliases_lock:
                aliases_snapshot = dict(device_aliases_cache)
            return 200, {"status": "ok", "devices": normalized, "count": len(normalized),
                         "aliases": aliases_snapshot,
                         "endpoint": discovery["endpoint"],
                         "message": "تم جلب قائمة الأجهزة." if normalized else "لم يتم العثور على أجهزة ضمن مسارات Firmware التي أمكن فحصها.",
                         "diagnostics": discovery["diagnostics"][-5:]}

        if path == "/api/devices/alias" and method == "POST":
            mac = normalize_mac(str(payload.get("mac", "")))
            alias = str(payload.get("alias", "")).strip()
            if not is_valid_mac(mac):
                return 400, {"status": "error", "message": "عنوان MAC غير صالح."}
            with _aliases_lock:
                if alias:
                    device_aliases_cache[mac] = alias
                else:
                    device_aliases_cache.pop(mac, None)
                save_device_aliases(device_aliases_cache)
                aliases_snapshot = dict(device_aliases_cache)
            return 200, {"status": "ok", "aliases": aliases_snapshot}

        if path == "/api/wlan/blocked-list" and method == "GET":
            return 200, {"status": "ok", "blocked": _get_blocked_macs_list()}

        if path == "/api/wlan/block" and method == "POST":
            mac = normalize_mac(payload.get("mac", ""))
            if not is_valid_mac(mac):
                return 400, {"status": "error", "message": "يرجى إدخال عنوان MAC صالح."}
            blocked = _get_blocked_macs_list()
            if mac not in blocked:
                if len(blocked) >= 32:
                    return 400, {"status": "error", "message": "الحد الأقصى لقائمة MAC لهذا الطراز هو 32 عنواناً."}
                blocked.append(mac)
                _save_blocked_macs_list(blocked)
            ai_optimizer.log_event("فلتر MAC", f"تمت إضافة الجهاز {mac} إلى قائمة الحظر.", "warning")
            return 200, {"status": "ok", "message": f"تم حظر الجهاز ({mac}) بنجاح.", "blocked": blocked}

        if path == "/api/wlan/unblock" and method == "POST":
            mac = normalize_mac(payload.get("mac", ""))
            if not is_valid_mac(mac):
                return 400, {"status": "error", "message": "عنوان MAC غير صالح."}
            blocked = [m for m in _get_blocked_macs_list() if m != mac]
            _save_blocked_macs_list(blocked)
            ai_optimizer.log_event("فلتر MAC", f"تم فك الحظر عن الجهاز {mac}.", "info")
            return 200, {"status": "ok", "message": f"تم فك الحظر عن الجهاز ({mac}).", "blocked": blocked}

        if path == "/api/wlan/settings":
            if method == "GET":
                w = router_client.safe_get("/api/wlan/basic-settings")
                return 200, {
                    "status": "ok",
                    "ssid": w.get("WifiSsid", ""),
                    "password": "",
                    "password_set": bool(w.get("WifiWpaPreSharedKey", "")),
                    "enabled": w.get("WifiEnable", "1"),
                    "hide": w.get("WifiHide", "0"),
                    "channel": w.get("WifiChannel", "0"),
                    "bandwidth": w.get("WifiBandwidth", "0"),
                    "tx_power": w.get("WifiTxPwrPcnt", "100"),
                }
            ssid = str(payload.get("ssid", "")).strip()
            pw = str(payload.get("password", "")).strip()
            enabled = str(payload.get("enabled", "1")).strip()
            hide = str(payload.get("hide", "0")).strip()
            channel = str(payload.get("channel", "0")).strip()
            bw = str(payload.get("bandwidth", "0")).strip()
            tx_power = str(payload.get("tx_power", "100")).strip()
            if not ssid or len(ssid) > 32:
                return 400, {"status": "error", "message": "اسم شبكة Wi-Fi مطلوب ويجب ألا يتجاوز 32 حرفاً."}
            if enabled not in ("0", "1") or hide not in ("0", "1"):
                return 400, {"status": "error", "message": "قيمة تشغيل/إخفاء Wi-Fi غير صالحة."}
            if not channel.isdigit() or int(channel) not in (0, *range(1, 166)):
                return 400, {"status": "error", "message": "قناة Wi-Fi غير صالحة."}
            if bw not in ("0", "20", "40", "80"):
                return 400, {"status": "error", "message": "عرض نطاق Wi-Fi غير صالح."}
            if tx_power not in ("25", "50", "75", "100"):
                return 400, {"status": "error", "message": "قوة إرسال Wi-Fi يجب أن تكون 25 أو 50 أو 75 أو 100."}
            if pw and (len(pw) < 8 or len(pw) > 63):
                return 400, {"status": "error", "message": "كلمة مرور Wi-Fi يجب أن تكون بين 8 و63 حرفاً؛ اتركها فارغة للإبقاء على الحالية."}
            xml_body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<request>"
                f"<WifiSsid>{xml_escape(ssid)}</WifiSsid>"
                f"<WifiEnable>{xml_escape(enabled)}</WifiEnable>"
                f"<WifiHide>{xml_escape(hide)}</WifiHide>"
                f"<WifiChannel>{xml_escape(channel)}</WifiChannel>"
                f"<WifiBandwidth>{xml_escape(bw)}</WifiBandwidth>"
                f"<WifiTxPwrPcnt>{xml_escape(tx_power)}</WifiTxPwrPcnt>"
                "<WifiAuthmode>WPA2-PSK</WifiAuthmode>"
                "<WifiWpaencryptionmodes>AES</WifiWpaencryptionmodes>"
                + (f"<WifiWpaPreSharedKey>{xml_escape(pw)}</WifiWpaPreSharedKey>" if pw else "")
                + "</request>"
            )
            router_client.post("/api/wlan/basic-settings", xml_body)
            ai_optimizer.log_event("إعدادات الواي فاي", f"تم تحديث شبكة الواي فاي ({ssid})", "info")
            return 200, {"status": "ok", "message": "تم حفظ إعدادات الواي فاي بنجاح."}

        if path == "/api/dhcp/settings":
            if method == "GET":
                d = router_client.safe_get("/api/dhcp/settings")
                return 200, {
                    "status": "ok",
                    "lan_ip": d.get("DhcpIPAddress", "192.168.8.1"),
                    "netmask": d.get("DhcpLanNetmask", "255.255.255.0"),
                    "start_ip": d.get("DhcpStartIPAddress", "192.168.8.100"),
                    "end_ip": d.get("DhcpEndIPAddress", "192.168.8.200"),
                    "lease_time": d.get("DhcpLeaseTime", "86400"),
                    "enabled": d.get("DhcpStatus", "1"),
                    "dns1": d.get("PrimaryDns", ""),
                    "dns2": d.get("SecondaryDns", ""),
                }
            lan_ip = str(payload.get("lan_ip", "192.168.8.1")).strip()
            netmask = str(payload.get("netmask", "255.255.255.0")).strip()
            start_ip = str(payload.get("start_ip", "192.168.8.100")).strip()
            end_ip = str(payload.get("end_ip", "192.168.8.200")).strip()
            lease_time = str(payload.get("lease_time", "86400")).strip()
            dhcp_enabled = str(payload.get("enabled", "1")).strip()
            if dhcp_enabled not in ("0", "1"):
                return 400, {"status": "error", "message": "حالة DHCP غير صالحة."}
            dns1 = str(payload.get("dns1", "")).strip()
            dns2 = str(payload.get("dns2", "")).strip()
            for label, ip_val in (("LAN IP", lan_ip), ("Subnet Mask", netmask), ("Start IP", start_ip), ("End IP", end_ip)):
                if not is_valid_ipv4(ip_val):
                    return 400, {"status": "error", "message": f"عنوان IP غير صالح في حقل {label}."}
            if dns1 and not is_valid_ipv4(dns1):
                return 400, {"status": "error", "message": "عنوان DNS الأساسي غير صالح."}
            if dns2 and not is_valid_ipv4(dns2):
                return 400, {"status": "error", "message": "عنوان DNS الثانوي غير صالح."}
            try:
                lan_obj = ipaddress.IPv4Address(lan_ip)
                network_obj = ipaddress.IPv4Network(f"{lan_ip}/{netmask}", strict=False)
                start_obj, end_obj = ipaddress.IPv4Address(start_ip), ipaddress.IPv4Address(end_ip)
                lease_num = int(lease_time)
                if not (start_obj in network_obj and end_obj in network_obj and start_obj < end_obj):
                    raise ValueError("نطاق DHCP يجب أن يقع داخل الشبكة وأن تكون البداية قبل النهاية.")
                if (start_obj in (network_obj.network_address, network_obj.broadcast_address)
                        or end_obj in (network_obj.network_address, network_obj.broadcast_address)):
                    raise ValueError("لا يجوز استخدام عنوان الشبكة أو البث في مجال DHCP.")
                if start_obj <= lan_obj <= end_obj or not (60 <= lease_num <= 604800):
                    raise ValueError("عنوان LAN لا يجوز أن يكون ضمن مجال DHCP، ومدة التأجير يجب أن تكون بين 60 و604800 ثانية.")
                if network_obj.prefixlen >= 31:
                    raise ValueError("قناع الشبكة لا يترك مجالاً صالحاً لتوزيع عناوين DHCP.")
            except (ValueError, ipaddress.AddressValueError) as exc:
                return 400, {"status": "error", "message": f"إعدادات DHCP غير متناسقة: {exc}"}
            dns_status = "0" if dns1 else "1"
            xml_body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<request>"
                f"<DhcpIPAddress>{xml_escape(lan_ip)}</DhcpIPAddress>"
                f"<DhcpLanNetmask>{xml_escape(netmask)}</DhcpLanNetmask>"
                f"<DhcpStatus>{dhcp_enabled}</DhcpStatus>"
                f"<DhcpStartIPAddress>{xml_escape(start_ip)}</DhcpStartIPAddress>"
                f"<DhcpEndIPAddress>{xml_escape(end_ip)}</DhcpEndIPAddress>"
                f"<DhcpLeaseTime>{xml_escape(lease_time)}</DhcpLeaseTime>"
                f"<DnsStatus>{dns_status}</DnsStatus>"
                f"<PrimaryDns>{xml_escape(dns1)}</PrimaryDns>"
                f"<SecondaryDns>{xml_escape(dns2)}</SecondaryDns>"
                "</request>"
            )
            router_client.post("/api/dhcp/settings", xml_body)
            ip_changed = False
            if lan_ip and not router_client.demo_mode:
                new_url = f"http://{lan_ip}"
                if new_url != router_client.base_url:
                    router_client.base_url = new_url
                    router_client.tokens.clear()
                    ip_changed = True
            ai_optimizer.log_event("إعدادات الشبكة و DNS", f"IP: {lan_ip} | DNS: {dns1 or 'تلقائي'}", "info")
            msg = (
                "تم حفظ إعدادات الشبكة المحلية و DNS بنجاح. قد تحتاج لإعادة تسجيل الدخول على العنوان الجديد."
                if ip_changed
                else "تم حفظ إعدادات الشبكة المحلية و DNS بنجاح."
            )
            return 200, {"status": "ok", "message": msg, "ip_changed": ip_changed}

        if path == "/api/dialup/apn" and method == "GET":
            profiles = router_client.get("/api/dialup/profiles")
            profile = profiles.get("Profile", profiles.get("Profiles", {}).get("Profile", {})) if isinstance(profiles, dict) else {}
            if isinstance(profile, list):
                profile = next((p for p in profile if str(p.get("IsValid", "1")) == "1"), profile[0] if profile else {})
            if not isinstance(profile, dict):
                profile = {}
            return 200, {"status": "ok", "name": profile.get("Name", ""), "apn": profile.get("ApnName", ""),
                         "username": profile.get("Username", ""), "ip_type": profile.get("IpType", "0"),
                         "available": bool(profile)}

        if path == "/api/dialup/apn" and method == "POST":
            name = str(payload.get("name", "Internet")).strip()[:64]
            apn = str(payload.get("apn", "")).strip()[:128]
            user = str(payload.get("username", "")).strip()[:128]
            pw = str(payload.get("password", "")).strip()[:128]
            ip_type = str(payload.get("ip_type", "0")).strip()
            if not apn:
                return 400, {"status": "error", "message": "يرجى إدخال عنوان APN."}
            if ip_type not in ("0", "1", "2"):
                return 400, {"status": "error", "message": "نوع IP غير صالح."}
            xml_body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<request><SetDefault>1</SetDefault><Modify>1</Modify>"
                "<Profile><Index>1</Index><IsValid>1</IsValid>"
                f"<Name>{xml_escape(name)}</Name><ApnIsStatic>1</ApnIsStatic><ApnName>{xml_escape(apn)}</ApnName>"
                f"<Username>{xml_escape(user)}</Username>"
                + (f"<Password>{xml_escape(pw)}</Password>" if pw else "")
                + f"<IpType>{xml_escape(ip_type)}</IpType>"
                "</Profile></request>"
            )
            router_client.post("/api/dialup/profiles", xml_body)
            ai_optimizer.log_event("إعدادات APN", f"تم تعيين APN إلى {apn}", "info")
            return 200, {"status": "ok", "message": f"تم حفظ وتفعيل نقطة الوصول ({apn}) بنجاح."}

        if path == "/api/ussd/send" and method == "POST":
            code = str(payload.get("code", "")).strip()
            if not code:
                return 400, {"status": "error", "message": "يرجى إدخال كود USSD."}
            xml_body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                f"<request><content>{xml_escape(code)}</content><codeType>CodeType</codeType></request>"
            )
            router_client.post("/api/ussd/send", xml_body)
            if not router_client.demo_mode:
                for _ in range(6):
                    time.sleep(0.8)
                    st = router_client.safe_get("/api/ussd/status")
                    if st.get("result") == "0":
                        break
            res = router_client.safe_get("/api/ussd/get")
            reply = res.get("content", "تم إرسال الكود بنجاح، لم يصل رد نصي إضافي.")
            return 200, {"status": "ok", "reply": reply}

        if path == "/api/security/update" and method == "POST":
            kind = payload.get("kind", "")
            if kind == "bridge":
                b = str(payload.get("bridge", "0")).strip()
                if b not in ("0", "1"):
                    return 400, {"status": "error", "message": "قيمة Bridge Mode غير صالحة."}
                router_client.post(
                    "/api/security/bridge-mode",
                    f'<?xml version="1.0" encoding="UTF-8"?><request><bridgemode>{xml_escape(b)}</bridgemode></request>',
                )
                return 200, {"status": "ok", "message": "تم تحديث وضع الجسر (Bridge Mode) بنجاح."}
            if kind == "dmz":
                en = str(payload.get("dmz_enabled", "0")).strip()
                dip = str(payload.get("dmz_ip", "")).strip()
                if en not in ("0", "1"):
                    return 400, {"status": "error", "message": "حالة DMZ غير صالحة."}
                if en == "1" and not is_valid_ipv4(dip):
                    return 400, {"status": "error", "message": "يرجى إدخال عنوان IP صالح لخادم DMZ."}
                router_client.post(
                    "/api/security/dmz",
                    f'<?xml version="1.0" encoding="UTF-8"?><request><DmzStatus>{xml_escape(en)}</DmzStatus><DmzIPAddress>{xml_escape(dip)}</DmzIPAddress></request>',
                )
                return 200, {"status": "ok", "message": "تم تحديث إعدادات خادم DMZ بنجاح."}
            if kind == "upnp_fw":
                upnp = str(payload.get("upnp", "1")).strip()
                fw = str(payload.get("firewall", "1")).strip()
                if upnp not in ("0", "1") or fw not in ("0", "1"):
                    return 400, {"status": "error", "message": "قيم UPnP أو جدار الحماية غير صالحة."}
                router_client.post(
                    "/api/security/upnp",
                    f'<?xml version="1.0" encoding="UTF-8"?><request><UpnpStatus>{xml_escape(upnp)}</UpnpStatus></request>',
                )
                router_client.post(
                    "/api/security/firewall-switch",
                    f'<?xml version="1.0" encoding="UTF-8"?><request><FirewallMainSwitch>{xml_escape(fw)}</FirewallMainSwitch></request>',
                )
                return 200, {"status": "ok", "message": "تم حفظ إعدادات UPnP وجدار الحماية بنجاح."}
            return 400, {"status": "error", "message": "نوع إعداد الأمان غير معروف."}

        if path == "/api/security/port-forward" and method == "POST":
            name = str(payload.get("name", "Rule1")).strip()
            ip = str(payload.get("ip", "")).strip()
            proto = str(payload.get("proto", "0")).strip()
            ext_p = str(payload.get("ext_port", "")).strip()
            int_p = str(payload.get("int_port", "")).strip()
            if not is_valid_ipv4(ip) or not ext_p.isdigit() or not int_p.isdigit():
                return 400, {"status": "error", "message": "أدخل عنوان IP صالحاً وأرقام المنافذ فقط."}
            if not (1 <= int(ext_p) <= 65535 and 1 <= int(int_p) <= 65535) or proto not in ("0", "1", "2"):
                return 400, {"status": "error", "message": "يجب أن تكون المنافذ بين 1 و65535 وأن يكون البروتوكول TCP أو UDP أو كليهما."}
            xml_body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<request><Servers><Server>"
                "<VirtualServerStatus>1</VirtualServerStatus>"
                f"<VirtualServerIPName>{xml_escape(name)}</VirtualServerIPName>"
                f"<VirtualServerWanPort>{xml_escape(ext_p)}</VirtualServerWanPort>"
                f"<VirtualServerWanEndPort>{xml_escape(ext_p)}</VirtualServerWanEndPort>"
                f"<VirtualServerLanPort>{xml_escape(int_p)}</VirtualServerLanPort>"
                f"<VirtualServerLanEndPort>{xml_escape(int_p)}</VirtualServerLanEndPort>"
                f"<VirtualServerIPAddress>{xml_escape(ip)}</VirtualServerIPAddress>"
                f"<VirtualServerProtocol>{xml_escape(proto)}</VirtualServerProtocol>"
                "</Server></Servers></request>"
            )
            router_client.post("/api/security/virtual-servers", xml_body)
            ai_optimizer.log_event("توجيه المنافذ", f"فتح المنفذ {ext_p} للجهاز {ip}", "info")
            return 200, {"status": "ok", "message": f"تمت إضافة قاعدة توجيه المنفذ ({ext_p} -> {ip}:{int_p}) بنجاح."}

        if path == "/api/sms/list" and method == "GET":
            xml_body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<request><PageIndex>1</PageIndex><ReadCount>20</ReadCount>"
                "<BoxType>1</BoxType><SortType>0</SortType><Ascending>0</Ascending><UnreadPreferred>0</UnreadPreferred></request>"
            )
            res = router_client.post("/api/sms/sms-list", xml_body)
            msgs = res.get("Messages", {}).get("Message", [])
            if isinstance(msgs, dict):
                msgs = [msgs]
            with ai_optimizer._state_lock:
                if not ai_optimizer.sms_seeded:
                    for m in msgs:
                        if m.get("Index"):
                            ai_optimizer.seen_sms_ids.add(m["Index"])
                    ai_optimizer.sms_seeded = True
                else:
                    for m in msgs:
                        idx = m.get("Index", "")
                        txt = m.get("Content", "")
                        if idx and idx not in ai_optimizer.seen_sms_ids:
                            ai_optimizer.seen_sms_ids.add(idx)
                            if ((ai_optimizer.sms_triggers["ai_kw"] and ai_optimizer.sms_triggers["ai_kw"] in txt)
                                    or (ai_optimizer.sms_triggers["reboot_kw"] and ai_optimizer.sms_triggers["reboot_kw"] in txt)):
                                ai_optimizer.ai_logs.appendleft(
                                    {
                                        "time": time.strftime("%H:%M:%S"),
                                        "title": "رسالة واردة",
                                        "detail": "تم تجاهل كلمة أمر داخل SMS؛ لا تُنفذ أوامر الراوتر إلا بطلب مباشر من لوحة التحكم.",
                                        "level": "warning",
                                    }
                                )
            return 200, {"status": "ok", "messages": msgs}

        if path == "/api/sms/send" and method == "POST":
            phone = str(payload.get("phone", "")).strip()
            content = str(payload.get("content", "")).strip()
            if not phone or not content:
                return 400, {"status": "error", "message": "يرجى إدخال رقم الهاتف ونص الرسالة."}
            now_str = time.strftime("%Y-%m-%d %H:%M:%S")
            xml_body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<request><Index>-1</Index>"
                f"<Phones><Phone>{xml_escape(phone)}</Phone></Phones>"
                "<Sca></Sca>"
                f"<Content>{xml_escape(content)}</Content>"
                f"<Length>{len(content)}</Length>"
                "<Reserved>1</Reserved>"
                f"<Date>{now_str}</Date></request>"
            )
            router_client.post("/api/sms/send-sms", xml_body)
            return 200, {"status": "ok", "message": "تم إرسال الرسالة بنجاح."}

        if path == "/api/sms/delete" and method == "POST":
            idx = str(payload.get("index", "")).strip()
            if not idx:
                return 400, {"status": "error", "message": "معرّف الرسالة مطلوب."}
            router_client.post(
                "/api/sms/delete-sms",
                f'<?xml version="1.0" encoding="UTF-8"?><request><Index>{xml_escape(idx)}</Index></request>',
            )
            return 200, {"status": "ok", "message": "تم حذف الرسالة بنجاح."}

        if path == "/api/system/schedule" and method == "POST":
            raw_hr = payload.get("hour", -1)
            if isinstance(raw_hr, bool):
                return 400, {"status": "error", "message": "قيمة الساعة غير صالحة."}
            try:
                hr = int(raw_hr)
            except (ValueError, TypeError):
                return 400, {"status": "error", "message": "قيمة الساعة يجب أن تكون رقماً صحيحاً."}
            if hr < -1 or hr > 23:
                return 400, {"status": "error", "message": "الساعة يجب أن تكون بين 0 و 23 أو -1 لإيقاف الجدولة."}
            with ai_optimizer._state_lock:
                ai_optimizer.scheduled_reboot_hour = hr
            msg = f"تمت جدولة إعادة التشغيل اليومية الساعة {hr:02d}:00" if hr >= 0 else "تم إيقاف الجدولة."
            ai_optimizer.log_event("جدولة النظام", msg, "info")
            return 200, {"status": "ok", "message": msg}

        if path == "/api/system/triggers" and method == "POST":
            with ai_optimizer._state_lock:
                ai_optimizer.sms_triggers["reboot_kw"] = str(payload.get("reboot_kw", "REBOOT_NOW")).strip()
                ai_optimizer.sms_triggers["ai_kw"] = str(payload.get("ai_kw", "AI_OPT")).strip()
            return 200, {"status": "ok", "message": "تم تحديث كلمات أوامر SMS الذكية بنجاح."}

        if path == "/api/device/airplane" and method == "POST":
            enabled = bool(payload.get("enabled", True))
            if enabled:
                if router_client.airplane_restore is None:
                    current = router_client.get("/api/dialup/mobile-dataswitch")
                    previous = current.get("dataswitch", current.get("DataSwitch"))
                    if str(previous) not in ("0", "1"):
                        raise RuntimeError("لم يستطع الراوتر إرجاع حالة بيانات الشريحة؛ أُلغي وضع الطيران لتجنب تغيير الحالة الأصلية بشكل خاطئ.")
                    router_client.airplane_restore = {"dataswitch": str(previous)}
                xml_body = '<?xml version="1.0" encoding="UTF-8"?><request><dataswitch>0</dataswitch></request>'
                router_client.post("/api/dialup/mobile-dataswitch", xml_body)
                ai_optimizer.log_event("وضع الطيران", "تم إيقاف بيانات الشبكة الخلوية؛ ستبقى شبكة Wi-Fi وإدارة الراوتر متاحتين.", "warning")
                return 200, {"status": "ok", "enabled": True, "message": "تم تفعيل وضع العزل الخلوي: أُوقفت بيانات الشريحة، بينما تبقى Wi‑Fi مفعّلة."}
            restore = router_client.airplane_restore or {"dataswitch": "1"}
            val = "1" if str(restore.get("dataswitch", "1")) not in ("0", "false", "False") else "0"
            router_client.post("/api/dialup/mobile-dataswitch", f'<?xml version="1.0" encoding="UTF-8"?><request><dataswitch>{val}</dataswitch></request>')
            router_client.airplane_restore = None
            ai_optimizer.log_event("وضع الطيران", "تم استعادة حالة بيانات الشريحة السابقة.", "success")
            return 200, {"status": "ok", "enabled": False, "message": "تم إيقاف وضع العزل واستعادة حالة بيانات الشريحة السابقة."}

        if path == "/api/device/shutdown" and method == "POST":
            return 501, {"status": "unsupported", "message": "الإيقاف الكامل للراوتر غير متاح عبر واجهة HiLink المعروفة لهذا الطراز. لن نرسل أمراً غير موثق قد يعلّق الجهاز؛ استخدم زر الطاقة الفعلي."}

        if path == "/api/device/reboot" and method == "POST":
            was_demo = router_client.demo_mode
            router_client.post(
                "/api/device/control",
                '<?xml version="1.0" encoding="UTF-8"?><request><Control>1</Control></request>',
            )
            if not was_demo:
                router_client.reset_session()
            ai_optimizer.reset_session_state(clear_logs=False)
            return 200, {"status": "ok", "message": "محاكاة إعادة التشغيل اكتملت." if was_demo else "تم إرسال أمر إعادة تشغيل الراوتر؛ أعد تسجيل الدخول بعد عودته للعمل."}

        return 404, {"status": "error", "message": "مسار غير موجود."}
    except Exception as exc:
        logger.error("API Error [%s]: %s", path, exc)
        return 400, {"status": "error", "message": str(exc)}


_FALLBACK_HTML = """<!DOCTYPE html>
<html lang="ar" dir="rtl" data-theme="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>ALFTEMAT PRO · مركز قيادة Huawei B636-336</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans+Arabic:wght@400;500;600;700&family=JetBrains+Mono:wght@500;700&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg-base: #060913;
      --bg-elevated: #0c1222;
      --bg-card: rgba(15, 23, 42, 0.74);
      --bg-input: rgba(15, 23, 42, 0.92);
      --bg-hover: rgba(56, 189, 248, 0.08);
      --border: rgba(148, 163, 184, 0.14);
      --border-strong: rgba(56, 189, 248, 0.35);
      --text-primary: #f8fafc;
      --text-secondary: #94a3b8;
      --text-muted: #64748b;
      --accent: #0ea5e9;
      --accent-glow: rgba(14, 165, 233, 0.25);
      --accent-2: #6366f1;
      --ok: #10b981;
      --ok-bg: rgba(16, 185, 129, 0.12);
      --warn: #f59e0b;
      --warn-bg: rgba(245, 158, 11, 0.12);
      --err: #ef4444;
      --err-bg: rgba(239, 68, 68, 0.12);
      --radius-lg: 18px;
      --radius-md: 12px;
      --radius-sm: 8px;
      --shadow-card: 0 12px 32px -8px rgba(0, 0, 0, 0.55), inset 0 1px 0 0 rgba(255, 255, 255, 0.05);
      --font-sans: "IBM Plex Sans Arabic", "Segoe UI", Tahoma, sans-serif;
      --font-mono: "JetBrains Mono", Consolas, monospace;
    }

    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: var(--font-sans);
      background-color: var(--bg-base);
      background-image:
        radial-gradient(circle at 85% 8%, rgba(14, 165, 233, 0.13), transparent 38%),
        radial-gradient(circle at 12% 88%, rgba(99, 102, 241, 0.11), transparent 42%);
      color: var(--text-primary);
      min-height: 100vh;
      line-height: 1.55;
      overflow-x: hidden;
    }

    .mono { font-family: var(--font-mono); direction: ltr; display: inline-block; }

    /* Dedicated Full-Screen Login Portal */
    .login-screen {
      position: fixed;
      inset: 0;
      z-index: 100;
      display: grid;
      place-items: center;
      padding: 20px;
      background:
        radial-gradient(circle at 20% 20%, rgba(14, 165, 233, 0.18), transparent 45%),
        radial-gradient(circle at 80% 80%, rgba(99, 102, 241, 0.16), transparent 45%),
        #050811;
      backdrop-filter: blur(22px);
    }
    .login-card {
      width: 100%;
      max-width: 440px;
      background: rgba(15, 23, 42, 0.86);
      border: 1px solid rgba(56, 189, 248, 0.28);
      border-radius: 24px;
      padding: 34px 30px;
      box-shadow: 0 28px 64px rgba(0, 0, 0, 0.72), inset 0 1px 0 rgba(255, 255, 255, 0.08);
      animation: fadeUp 0.35s cubic-bezier(0.16, 1, 0.3, 1);
    }
    @keyframes fadeUp { from { opacity: 0; transform: translateY(16px); } to { opacity: 1; transform: translateY(0); } }
    .login-hero {
      text-align: center;
      margin-bottom: 26px;
    }
    .login-icon {
      width: 60px; height: 60px;
      margin: 0 auto 14px;
      border-radius: 18px;
      background: linear-gradient(135deg, #0ea5e9 0%, #6366f1 100%);
      display: grid; place-items: center;
      box-shadow: 0 12px 28px rgba(14, 165, 233, 0.38);
    }
    .login-hero h2 { font-size: 1.38rem; font-weight: 700; margin-bottom: 4px; }
    .login-hero p { font-size: 0.84rem; color: var(--text-secondary); }
    .login-form { display: flex; flex-direction: column; gap: 14px; }
    .login-actions { display: flex; flex-direction: column; gap: 10px; margin-top: 6px; }
    .login-footer-note {
      margin-top: 18px;
      text-align: center;
      font-size: 0.76rem;
      color: var(--text-muted);
      display: flex; align-items: center; justify-content: center; gap: 6px;
    }

    /* Main Shell */
    .shell { display: grid; grid-template-columns: 276px 1fr; min-height: 100vh; }

    .sidebar {
      background: linear-gradient(180deg, rgba(11, 17, 32, 0.96) 0%, rgba(6, 9, 19, 0.98) 100%);
      border-left: 1px solid var(--border);
      padding: 22px 16px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      position: sticky;
      top: 0;
      height: 100vh;
      backdrop-filter: blur(18px);
      z-index: 30;
    }

    .brand-box {
      display: flex;
      align-items: center;
      gap: 12px;
      padding: 6px 10px 20px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 18px;
    }
    .brand-logo {
      width: 42px; height: 42px;
      border-radius: 12px;
      background: linear-gradient(135deg, #0ea5e9 0%, #6366f1 100%);
      display: grid; place-items: center;
      box-shadow: 0 8px 20px rgba(14, 165, 233, 0.35);
      flex-shrink: 0;
    }
    .brand-title { font-weight: 700; font-size: 1.08rem; letter-spacing: 0.3px; }
    .brand-sub { font-size: 0.74rem; color: var(--text-secondary); display: flex; align-items: center; gap: 6px; }
    .ver-pill {
      background: rgba(14, 165, 233, 0.16);
      color: #38bdf8;
      padding: 1px 7px;
      border-radius: 999px;
      font-size: 0.68rem;
      font-weight: 700;
    }

    .nav-group-label {
      font-size: 0.72rem;
      font-weight: 600;
      color: var(--text-muted);
      padding: 10px 12px 6px;
      letter-spacing: 0.4px;
    }
    .nav-list { display: flex; flex-direction: column; gap: 4px; }
    .nav-item {
      width: 100%;
      display: flex;
      align-items: center;
      gap: 11px;
      padding: 11px 14px;
      border-radius: var(--radius-md);
      border: 1px solid transparent;
      background: transparent;
      color: var(--text-secondary);
      font-family: var(--font-sans);
      font-size: 0.92rem;
      font-weight: 500;
      cursor: pointer;
      text-align: right;
      transition: all 0.2s cubic-bezier(0.16, 1, 0.3, 1);
    }
    .nav-item svg { width: 18px; height: 18px; stroke: currentColor; fill: none; stroke-width: 1.9; flex-shrink: 0; opacity: 0.85; }
    .nav-item:hover { background: var(--bg-hover); color: var(--text-primary); }
    .nav-item.active {
      background: linear-gradient(90deg, rgba(14, 165, 233, 0.16) 0%, rgba(99, 102, 241, 0.08) 100%);
      border-color: rgba(56, 189, 248, 0.28);
      color: #fff;
      font-weight: 600;
      box-shadow: 0 4px 16px rgba(0, 0, 0, 0.2);
    }
    .nav-item.active svg { stroke: #38bdf8; opacity: 1; }

    .sidebar-footer {
      border-top: 1px solid var(--border);
      padding-top: 14px;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .conn-pill {
      display: flex; align-items: center; justify-content: space-between;
      background: rgba(15, 23, 42, 0.8);
      border: 1px solid var(--border);
      padding: 10px 12px;
      border-radius: var(--radius-md);
      font-size: 0.8rem;
    }
    .dot { width: 9px; height: 9px; border-radius: 50%; background: var(--text-muted); display: inline-block; margin-left: 7px; }
    .dot.online { background: var(--ok); box-shadow: 0 0 10px var(--ok); animation: pulse 2s infinite; }
    @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: 0.45; } }

    .workspace { display: flex; flex-direction: column; min-width: 0; }

    /* Clean Topbar without Login Inputs */
    .topbar {
      position: sticky; top: 0; z-index: 20;
      background: rgba(6, 9, 19, 0.84);
      backdrop-filter: blur(16px);
      border-bottom: 1px solid var(--border);
      padding: 15px 26px;
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 14px;
    }
    .page-heading h1 { font-size: 1.22rem; font-weight: 700; }
    .page-heading p { font-size: 0.8rem; color: var(--text-secondary); }

    .topbar-status { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .live-chip {
      display: inline-flex; align-items: center; gap: 7px;
      background: rgba(16, 185, 129, 0.12);
      border: 1px solid rgba(16, 185, 129, 0.3);
      color: #34d399;
      padding: 6px 12px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 600;
    }

    .inp {
      background: var(--bg-input);
      border: 1px solid var(--border);
      color: var(--text-primary);
      border-radius: var(--radius-sm);
      padding: 10px 13px;
      font-family: var(--font-sans);
      font-size: 0.88rem;
      outline: none;
      width: 100%;
      transition: border-color 0.2s, box-shadow 0.2s;
    }
    .inp:focus { border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-glow); }

    .btn {
      display: inline-flex; align-items: center; justify-content: center; gap: 7px;
      padding: 9px 16px;
      border-radius: var(--radius-sm);
      border: 1px solid transparent;
      font-family: var(--font-sans);
      font-size: 0.86rem;
      font-weight: 600;
      cursor: pointer;
      transition: all 0.18s ease;
      white-space: nowrap;
    }
    .btn:active { transform: translateY(1px); }
    .btn-primary {
      background: linear-gradient(135deg, #0ea5e9 0%, #2563eb 100%);
      color: #fff;
      box-shadow: 0 4px 14px rgba(14, 165, 233, 0.3);
    }
    .btn-primary:hover { filter: brightness(1.08); box-shadow: 0 6px 20px rgba(14, 165, 233, 0.42); }
    .btn-ghost { background: rgba(30, 41, 59, 0.65); border-color: var(--border); color: var(--text-primary); }
    .btn-ghost:hover { background: rgba(51, 65, 85, 0.8); border-color: rgba(148, 163, 184, 0.3); }
    .btn-success { background: var(--ok-bg); border-color: rgba(16, 185, 129, 0.35); color: #34d399; }
    .btn-success:hover { background: rgba(16, 185, 129, 0.22); }
    .btn-warn { background: var(--warn-bg); border-color: rgba(245, 158, 11, 0.35); color: #fbbf24; }
    .btn-warn:hover { background: rgba(245, 158, 11, 0.22); }
    .btn-danger { background: var(--err-bg); border-color: rgba(239, 68, 68, 0.35); color: #f87171; }
    .btn-danger:hover { background: rgba(239, 68, 68, 0.22); }

    .content { padding: 24px 26px 40px; max-width: 1440px; width: 100%; margin: 0 auto; }

    .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 20px; }
    .grid-2 { display: grid; grid-template-columns: 1.55fr 1fr; gap: 18px; margin-bottom: 20px; }
    .grid-equal { display: grid; grid-template-columns: repeat(2, 1fr); gap: 18px; margin-bottom: 20px; }

    .card {
      background: var(--bg-card);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      padding: 20px;
      box-shadow: var(--shadow-card);
      backdrop-filter: blur(14px);
    }
    .card-header {
      display: flex; align-items: center; justify-content: space-between; gap: 10px;
      margin-bottom: 16px;
    }
    .card-title { font-size: 0.98rem; font-weight: 700; display: flex; align-items: center; gap: 8px; }
    .card-sub { font-size: 0.78rem; color: var(--text-secondary); }

    .kpi-card {
      position: relative;
      overflow: hidden;
      background: linear-gradient(160deg, rgba(15, 23, 42, 0.88) 0%, rgba(15, 23, 42, 0.55) 100%);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      padding: 18px 20px;
      box-shadow: var(--shadow-card);
    }
    .kpi-card::after {
      content: ""; position: absolute; top: 0; right: 0; width: 100%; height: 2px;
      background: linear-gradient(90deg, transparent, var(--kpi-accent, #38bdf8), transparent);
      opacity: 0.75;
    }
    .kpi-top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }
    .kpi-label { font-size: 0.82rem; color: var(--text-secondary); font-weight: 500; }
    .kpi-icon {
      width: 34px; height: 34px; border-radius: 10px;
      background: rgba(56, 189, 248, 0.12); color: #38bdf8;
      display: grid; place-items: center; font-weight: 700;
    }
    .kpi-value { font-size: 1.65rem; font-weight: 700; letter-spacing: -0.3px; transition: color 0.2s ease; }
    .kpi-foot { font-size: 0.76rem; color: var(--text-muted); margin-top: 6px; display: flex; align-items: center; gap: 6px; }

    /* Value Flash on Instant Change */
    .flash-update { animation: valuePop 0.35s ease; }
    @keyframes valuePop {
      0% { transform: scale(1); }
      40% { transform: scale(1.03); color: #38bdf8; }
      100% { transform: scale(1); }
    }

    /* SIM Card Visual Banner */
    .sim-hero-card {
      background: linear-gradient(135deg, rgba(14, 165, 233, 0.16) 0%, rgba(99, 102, 241, 0.18) 100%);
      border: 1px solid rgba(56, 189, 248, 0.32);
      border-radius: var(--radius-lg);
      padding: 22px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 18px;
      margin-bottom: 18px;
    }
    .sim-chip-icon {
      width: 54px; height: 42px;
      border-radius: 10px;
      background: linear-gradient(135deg, #fbbf24 0%, #d97706 100%);
      border: 1px solid rgba(255, 255, 255, 0.3);
      display: grid; place-items: center;
      color: #1e293b; font-weight: 800; font-size: 0.75rem;
      box-shadow: 0 8px 20px rgba(245, 158, 11, 0.25);
    }

    .rf-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 16px; }
    .rf-box {
      background: rgba(6, 9, 19, 0.55);
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      padding: 12px 14px;
    }
    .rf-name { font-size: 0.74rem; color: var(--text-secondary); display: flex; justify-content: space-between; }
    .rf-val { font-family: var(--font-mono); font-size: 1.15rem; font-weight: 700; margin: 4px 0 8px; direction: ltr; text-align: right; }
    .meter-track { height: 6px; background: rgba(148, 163, 184, 0.14); border-radius: 999px; overflow: hidden; }
    .meter-fill { height: 100%; width: 0%; border-radius: 999px; background: linear-gradient(90deg, #0ea5e9, #10b981); transition: width 0.35s ease; }

    .meta-list { display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; }
    .meta-item {
      background: rgba(6, 9, 19, 0.45);
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      padding: 10px 13px;
      display: flex; justify-content: space-between; align-items: center; gap: 8px;
      font-size: 0.84rem;
    }
    .meta-k { color: var(--text-secondary); }
    .meta-v { font-weight: 600; color: var(--text-primary); }

    .ai-banner {
      background: linear-gradient(135deg, rgba(14, 165, 233, 0.12) 0%, rgba(99, 102, 241, 0.12) 100%);
      border: 1px solid rgba(56, 189, 248, 0.28);
      border-radius: var(--radius-md);
      padding: 14px 16px;
      margin-bottom: 14px;
    }
    .ai-badge {
      display: inline-flex; align-items: center; gap: 6px;
      font-size: 0.74rem; font-weight: 700; color: #38bdf8;
      background: rgba(14, 165, 233, 0.16); padding: 3px 10px; border-radius: 999px;
      margin-bottom: 8px;
    }
    .log-feed { max-height: 215px; overflow-y: auto; display: flex; flex-direction: column; gap: 8px; }
    .log-entry {
      background: rgba(6, 9, 19, 0.5); border: 1px solid var(--border);
      border-radius: var(--radius-sm); padding: 9px 12px; font-size: 0.8rem;
    }
    .log-head { display: flex; justify-content: space-between; font-weight: 600; margin-bottom: 2px; }

    .form-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 12px; }
    .field { display: flex; flex-direction: column; gap: 6px; }
    .field label { font-size: 0.8rem; color: var(--text-secondary); font-weight: 500; }

    .table-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: var(--radius-md); }
    table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
    th {
      background: rgba(15, 23, 42, 0.9); color: var(--text-secondary);
      font-weight: 600; padding: 11px 14px; text-align: right; border-bottom: 1px solid var(--border);
    }
    td { padding: 11px 14px; border-bottom: 1px solid rgba(148, 163, 184, 0.08); }
    tr:hover td { background: rgba(56, 189, 248, 0.04); }

    .badge { padding: 3px 9px; border-radius: 999px; font-size: 0.74rem; font-weight: 600; }
    .badge-ok { background: var(--ok-bg); color: #34d399; }
    .badge-warn { background: var(--warn-bg); color: #fbbf24; }
    .badge-info { background: rgba(56, 189, 248, 0.14); color: #38bdf8; }

    .switch-row {
      display: flex; align-items: center; justify-content: space-between;
      padding: 12px 14px; background: rgba(6, 9, 19, 0.45);
      border: 1px solid var(--border); border-radius: var(--radius-md);
    }
    .switch { position: relative; width: 44px; height: 24px; }
    .switch input { opacity: 0; width: 0; height: 0; }
    .slider {
      position: absolute; cursor: pointer; inset: 0; background: #334155;
      border-radius: 999px; transition: 0.25s;
    }
    .slider::before {
      content: ""; position: absolute; height: 18px; width: 18px; right: 3px; bottom: 3px;
      background: #fff; border-radius: 50%; transition: 0.25s;
    }
    .switch input:checked + .slider { background: var(--accent); }
    .switch input:checked + .slider::before { transform: translateX(-20px); }

    .toast-stack { position: fixed; bottom: 22px; left: 22px; display: flex; flex-direction: column; gap: 8px; z-index: 999; }
    .toast {
      background: rgba(15, 23, 42, 0.96);
      border: 1px solid var(--border-strong);
      color: var(--text-primary);
      padding: 12px 18px;
      border-radius: var(--radius-md);
      box-shadow: 0 16px 36px rgba(0, 0, 0, 0.55);
      font-size: 0.86rem;
      backdrop-filter: blur(12px);
      animation: slideIn 0.22s ease;
    }
    @keyframes slideIn { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: translateY(0); } }

    .hidden { display: none !important; }
    canvas { width: 100%; height: 220px; display: block; border-radius: var(--radius-md); }

    @media (max-width: 1180px) {
      .kpi-grid { grid-template-columns: repeat(2, 1fr); }
      .grid-2, .grid-equal { grid-template-columns: 1fr; }
    }
    @media (max-width: 860px) {
      .shell { grid-template-columns: 1fr; }
      .sidebar { height: auto; position: static; border-left: 0; border-bottom: 1px solid var(--border); }
      .rf-grid, .form-grid, .meta-list { grid-template-columns: 1fr; }
    }
  </style>
</head>
<body>

<!-- DEDICATED LOGIN SCREEN -->
<div id="loginScreen" class="login-screen">
  <div class="login-card">
    <div class="login-hero">
      <div class="login-icon">
        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.2">
          <path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/>
          <path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><circle cx="12" cy="20" r="1.5" fill="#fff"/>
        </svg>
      </div>
      <h2>ALFTEMAT PRO</h2>
      <p>بوابة الإدارة الهندسية لراوتر Huawei B636-336</p>
    </div>

    <form id="loginForm" class="login-form">
      <div class="field">
        <label>عنوان بوابة الراوتر (Gateway IP)</label>
        <input id="ipInp" class="inp mono" value="192.168.8.1" placeholder="192.168.8.1" required />
      </div>
      <div class="field">
        <label>اسم المستخدم (Admin Username)</label>
        <input id="userInp" class="inp" value="admin" placeholder="admin" required />
      </div>
      <div class="field">
        <label>كلمة مرور الدخول للراوتر</label>
        <input id="passInp" class="inp" type="password" placeholder="أدخل كلمة مرور الراوتر" autocomplete="current-password" />
      </div>

      <div class="login-actions">
        <button type="submit" id="loginBtn" class="btn btn-primary" style="padding:12px;font-size:0.95rem">
          تسجيل الدخول والاتصال الآمن
        </button>
        <button type="button" id="demoBtn" class="btn btn-ghost" style="padding:11px">
          الدخول بوضع المعاينة التجريبي (Demo Mode)
        </button>
      </div>
    </form>

    <div class="login-footer-note">
      <span>🔒 مصادقة SHA-256 محلية بالكامل · لا يتم إرسال أي بيانات خارج شبكتك</span>
    </div>
  </div>
</div>

<!-- MAIN APPLICATION SHELL -->
<div id="appShell" class="shell hidden">
  <aside class="sidebar">
    <div>
      <div class="brand-box">
        <div class="brand-logo">
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.2">
            <path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/>
            <path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><circle cx="12" cy="20" r="1.5" fill="#fff"/>
          </svg>
        </div>
        <div>
          <div class="brand-title">ALFTEMAT PRO</div>
          <div class="brand-sub">Huawei B636-336 <span class="ver-pill">v2.9</span></div>
        </div>
      </div>

      <div class="nav-group-label">المراقبة والاشتراك</div>
      <nav class="nav-list">
        <button class="nav-item active" data-tab="dash" data-title="مركز القيادة والمراقبة الفورية" data-sub="تحديث فوري للقراءات فور تغيّرها، جودة الإشارة RF، ومحرك التحسين الذكي">
          <svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/></svg>
          لوحة القيادة الحية
        </button>
        <button class="nav-item" data-tab="sub" data-title="اشتراكي ومعلومات الشريحة (SIM)" data-sub="قراءة بيانات الشريحة، المشغل، الرقم التسلسلي ICCID/IMSI، واستهلاك الباقة">
          <svg viewBox="0 0 24 24"><rect x="5" y="2" width="14" height="20" rx="2"/><path d="M9 6h6v4H9z"/><path d="M9 14h2M13 14h2M9 18h2M13 18h2"/></svg>
          اشتراكي والشريحة
        </button>
        <button class="nav-item" data-tab="net" data-title="هندسة الترددات والبرج الخلوي" data-sub="تثبيت نطاقات LTE CA، فحص الأبراج، والتحكم بالبيانات والهوائي">
          <svg viewBox="0 0 24 24"><path d="M12 20v-6M6 20V10M18 20V4"/></svg>
          الترددات والخلية (RF)
        </button>
      </nav>

      <div class="nav-group-label">الشبكة والأمان</div>
      <nav class="nav-list">
        <button class="nav-item" data-tab="wifi" data-title="إدارة Wi-Fi 6 والشبكة المحلية" data-sub="تكوين البث اللاسلكي، خادم DHCP، وعناوين DNS">
          <svg viewBox="0 0 24 24"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><circle cx="12" cy="20" r="1"/></svg>
          Wi-Fi و DHCP
        </button>
        <button class="nav-item" data-tab="devs" data-title="الأجهزة المتصلة والتحكم بالوصول" data-sub="تسمية الأجهزة، فحص الشركات المصنعة، وحظر عناوين MAC">
          <svg viewBox="0 0 24 24"><rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/></svg>
          الأجهزة وفلتر MAC
        </button>
        <button class="nav-item" data-tab="sec" data-title="الأمان وتوجيه المنافذ" data-sub="جدار الحماية، UPnP، خادم DMZ، وقواعد Port Forwarding">
          <svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
          الأمان والمنافذ
        </button>
      </nav>

      <div class="nav-group-label">الخدمات والنظام</div>
      <nav class="nav-list">
        <button class="nav-item" data-tab="sms" data-title="الرسائل القصيرة وأكواد USSD" data-sub="قراءة وإرسال SMS، وفحص الرصيد والباقة مباشرة من الشريحة">
          <svg viewBox="0 0 24 24"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>
          SMS و USSD
        </button>
        <button class="nav-item" data-tab="sys" data-title="تشخيص العتاد وإدارة النظام" data-sub="مواصفات الراوتر، قدرات Firmware المكتشفة، وجدولة الصيانة">
          <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>
          النظام والتشخيص
        </button>
      </nav>
    </div>

    <div class="sidebar-footer">
      <div class="conn-pill">
        <span><span id="connDot" class="dot online"></span><span id="connShort">متصل بالراوتر</span></span>
        <span id="plmnBadge" class="mono" style="font-size:0.75rem;color:#38bdf8">—</span>
      </div>
      <button id="logoutBtn" class="btn btn-danger" style="width:100%">تسجيل الخروج</button>
    </div>
  </aside>

  <div class="workspace">
    <header class="topbar">
      <div class="page-heading">
        <h1 id="pageTitle">مركز القيادة والمراقبة الفورية</h1>
        <p id="pageSub">تحديث فوري للقراءات فور تغيّرها، جودة الإشارة RF، ومحرك التحسين الذكي</p>
      </div>

      <div class="topbar-status">
        <div class="live-chip">
          <span class="dot online" style="margin:0"></span>
          <span id="streamStatusTxt">بث لحظي فوري (Event-Driven)</span>
        </div>
        <span id="gatewayTag" class="badge badge-info mono">192.168.8.1</span>
      </div>
    </header>

    <main class="content">
      <!-- TAB 1: DASHBOARD -->
      <section id="tab-dash">
        <div class="kpi-grid">
          <div class="kpi-card" style="--kpi-accent:#0ea5e9">
            <div class="kpi-top">
              <span class="kpi-label">سرعة التنزيل اللحظية</span>
              <div class="kpi-icon">↓</div>
            </div>
            <div class="kpi-value mono" id="dlVal">0.00 <span style="font-size:0.9rem;color:var(--text-secondary)">Mbps</span></div>
            <div class="kpi-foot" id="dlTotalTxt">الإجمالي: —</div>
          </div>

          <div class="kpi-card" style="--kpi-accent:#10b981">
            <div class="kpi-top">
              <span class="kpi-label">سرعة الرفع اللحظية</span>
              <div class="kpi-icon" style="color:#10b981;background:rgba(16,185,129,0.12)">↑</div>
            </div>
            <div class="kpi-value mono" id="ulVal">0.00 <span style="font-size:0.9rem;color:var(--text-secondary)">Mbps</span></div>
            <div class="kpi-foot" id="ulTotalTxt">الإجمالي: —</div>
          </div>

          <div class="kpi-card" style="--kpi-accent:#6366f1">
            <div class="kpi-top">
              <span class="kpi-label">مؤشر جودة الإشارة (SQI)</span>
              <div class="kpi-icon" style="color:#818cf8;background:rgba(99,102,241,0.14)">◈</div>
            </div>
            <div class="kpi-value" id="sqiVal">—%</div>
            <div class="kpi-foot" id="sqiGrade">بانتظار القراءة</div>
          </div>

          <div class="kpi-card" style="--kpi-accent:#f59e0b">
            <div class="kpi-top">
              <span class="kpi-label">الشبكة والعنوان الخارجي</span>
              <div class="kpi-icon" style="color:#fbbf24;background:rgba(245,158,11,0.12)">⚡</div>
            </div>
            <div class="kpi-value" id="netTypeVal" style="font-size:1.25rem">—</div>
            <div class="kpi-foot mono" id="wanIpVal">WAN: —</div>
          </div>
        </div>

        <div class="grid-2">
          <div class="card">
            <div class="card-header">
              <div>
                <div class="card-title">مراقبة التدفق الحي (Instant Change Stream)</div>
                <div class="card-sub" id="rateSrc">يُحدّث الرسم فور تغيّر القراءة من الراوتر</div>
              </div>
              <div style="display:flex;gap:12px;font-size:0.78rem">
                <span style="color:#38bdf8">● تنزيل</span>
                <span style="color:#10b981">● رفع</span>
              </div>
            </div>
            <canvas id="speedChart" width="880" height="220"></canvas>

            <div style="margin-top:18px">
              <div class="card-sub" style="margin-bottom:10px;font-weight:600">مقاييس الإشارة اللاسلكية الدقيقة (LTE RF Telemetry)</div>
              <div class="rf-grid">
                <div class="rf-box">
                  <div class="rf-name"><span>RSRP</span><span>قوة الإشارة</span></div>
                  <div class="rf-val" id="mRsrp">—</div>
                  <div class="meter-track"><div class="meter-fill" id="barRsrp"></div></div>
                </div>
                <div class="rf-box">
                  <div class="rf-name"><span>SINR</span><span>نقاء القناة</span></div>
                  <div class="rf-val" id="mSinr">—</div>
                  <div class="meter-track"><div class="meter-fill" id="barSinr"></div></div>
                </div>
                <div class="rf-box">
                  <div class="rf-name"><span>RSRQ</span><span>جودة الإشارة</span></div>
                  <div class="rf-val" id="mRsrq">—</div>
                  <div class="meter-track"><div class="meter-fill" id="barRsrq"></div></div>
                </div>
                <div class="rf-box">
                  <div class="rf-name"><span>RSSI</span><span>القدرة الكلية</span></div>
                  <div class="rf-val" id="mRssi">—</div>
                  <div class="meter-track"><div class="meter-fill" id="barRssi"></div></div>
                </div>
              </div>

              <div class="meta-list">
                <div class="meta-item"><span class="meta-k">النطاق الفعّال (Band)</span><span class="meta-v mono" id="rfBand">—</span></div>
                <div class="meta-item"><span class="meta-k">معرّف البرج (eNB / Sector)</span><span class="meta-v mono" id="rfEnb">—</span></div>
                <div class="meta-item"><span class="meta-k">PCI / EARFCN</span><span class="meta-v mono" id="rfPci">—</span></div>
                <div class="meta-item"><span class="meta-k">التردد وعرض النطاق</span><span class="meta-v mono" id="rfFreq">—</span></div>
              </div>
            </div>
          </div>

          <div class="card" style="display:flex;flex-direction:column;justify-content:space-between">
            <div>
              <div class="card-header">
                <div>
                  <div class="card-title">محرك التحسين الذكي (AI Auto-Pilot)</div>
                  <div class="card-sub">تحليل التشويش واختيار أفضل تردد تلقائياً</div>
                </div>
              </div>

              <div class="ai-banner">
                <div class="ai-badge">✦ توصية الذكاء الاصطناعي</div>
                <div id="aiRec" style="font-size:0.86rem;line-height:1.6">جاري تحليل إشارة البرج والترددات...</div>
              </div>

              <div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px">
                <button id="optBtn" class="btn btn-primary" style="flex:1">تحسين ذكي فوري</button>
                <button id="scanBtn" class="btn btn-ghost">فحص النطاقات</button>
                <button id="pingBtn" class="btn btn-ghost">فحص Ping</button>
              </div>

              <div class="switch-row" style="margin-bottom:14px">
                <div>
                  <div style="font-size:0.86rem;font-weight:600">الطيار الآلي الذكي (Auto-Pilot)</div>
                  <div style="font-size:0.75rem;color:var(--text-secondary)">التدخل التلقائي عند هبوط SQI دون 38%</div>
                </div>
                <label class="switch">
                  <input type="checkbox" id="autopilotChk" />
                  <span class="slider"></span>
                </label>
              </div>
            </div>

            <div>
              <div class="card-sub" style="margin-bottom:8px;font-weight:600">سجل العمليات الذكية</div>
              <div class="log-feed" id="aiLogsBox">
                <div class="log-entry" style="color:var(--text-muted)">لا توجد أحداث مسجلة بعد.</div>
              </div>
            </div>
          </div>
        </div>
      </section>

      <!-- TAB: MY SUBSCRIPTION & SIM -->
      <section id="tab-sub" class="hidden">
        <div class="sim-hero-card">
          <div style="display:flex;align-items:center;gap:16px">
            <div class="sim-chip-icon">SIM</div>
            <div>
              <div style="font-size:0.78rem;color:#38bdf8;font-weight:700;margin-bottom:2px">بطاقة المشترك والشبكة</div>
              <h2 id="subOperatorTitle" style="font-size:1.35rem;font-weight:700">—</h2>
              <div id="subStateBadge" style="font-size:0.84rem;color:var(--text-secondary);margin-top:2px">جاري قراءة الشريحة...</div>
            </div>
          </div>
          <div style="display:flex;gap:10px;flex-wrap:wrap">
            <button id="refreshSubBtn" class="btn btn-primary">تحديث قراءة الشريحة</button>
            <button id="quickBalanceBtn" class="btn btn-ghost">فحص الرصيد عبر USSD (*116#)</button>
          </div>
        </div>

        <div class="kpi-grid" style="grid-template-columns:repeat(3,1fr)">
          <div class="kpi-card" style="--kpi-accent:#0ea5e9">
            <div class="kpi-top"><span class="kpi-label">استهلاك الشهر الحالي (إجمالي)</span><div class="kpi-icon">📊</div></div>
            <div class="kpi-value mono" id="subMonthTotal">—</div>
            <div class="kpi-foot" id="subMonthSplit">تنزيل: — | رفع: —</div>
          </div>
          <div class="kpi-card" style="--kpi-accent:#10b981">
            <div class="kpi-top"><span class="kpi-label">رقم الشريحة (MSISDN)</span><div class="kpi-icon" style="color:#10b981;background:rgba(16,185,129,0.12)">📱</div></div>
            <div class="kpi-value mono" id="subMsisdn" style="font-size:1.25rem">—</div>
            <div class="kpi-foot" id="subApnFoot">APN: —</div>
          </div>
          <div class="kpi-card" style="--kpi-accent:#6366f1">
            <div class="kpi-top"><span class="kpi-label">الاستهلاك التراكمي الكلي</span><div class="kpi-icon" style="color:#818cf8;background:rgba(99,102,241,0.14)">💾</div></div>
            <div class="kpi-value mono" id="subAllTotal">—</div>
            <div class="kpi-foot" id="subAllSplit">تنزيل: — | رفع: —</div>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <div class="card-title">البيانات التقنية المقروءة من الشريحة (SIM Hardware & Profile)</div>
              <div class="card-sub">قراءة مباشرة من سجلات المودم والشريحة المثبتة داخل الراوتر</div>
            </div>
          </div>
          <div id="simDetailsGrid" class="meta-list" style="grid-template-columns:repeat(auto-fit,minmax(260px,1fr))"></div>
        </div>
      </section>

      <!-- TAB: NETWORK & RF -->
      <section id="tab-net" class="hidden">
        <div class="grid-equal">
          <div class="card">
            <div class="card-header">
              <div>
                <div class="card-title">تثبيت نطاقات LTE ووضع الشبكة</div>
                <div class="card-sub">اختر تردداً محدداً أو فعّل الدمج الترددي (Carrier Aggregation)</div>
              </div>
            </div>
            <div class="form-grid" style="margin-bottom:14px">
              <div class="field">
                <label>وضع الشبكة (Network Mode)</label>
                <select id="netModeSel" class="inp">
                  <option value="00">تلقائي (Auto 4G/3G)</option>
                  <option value="03">4G LTE فقط (موصى به للاستقرار)</option>
                </select>
              </div>
              <div class="field">
                <label>النطاق الترددي (LTE Band)</label>
                <select id="bandSel" class="inp">{{BAND_OPTIONS}}</select>
              </div>
            </div>
            <div style="display:flex;gap:10px;flex-wrap:wrap">
              <button id="applyBandBtn" class="btn btn-primary">تطبيق إعدادات التردد</button>
              <button id="plmnScanBtn" class="btn btn-ghost">بحث عن الشبكات المتاحة</button>
            </div>
            <div id="plmnListBox" style="margin-top:14px"></div>
          </div>

          <div class="card">
            <div class="card-header">
              <div>
                <div class="card-title">قفل البرج (Cell / PCI Lock) والتحكم بالاتصال</div>
                <div class="card-sub">تثبيت الاتصال على خلية محددة ومنع التنقل بين الأبراج</div>
              </div>
            </div>
            <div class="form-grid" style="margin-bottom:14px">
              <div class="field">
                <label>التردد الرقمي (EARFCN)</label>
                <input id="lockEarfcn" class="inp mono" placeholder="مثال: 1350" />
              </div>
              <div class="field">
                <label>معرّف الخلية الفيزيائي (PCI)</label>
                <input id="lockPci" class="inp mono" placeholder="مثال: 214" />
              </div>
            </div>
            <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px">
              <button id="cellLockBtn" class="btn btn-warn">قفل البرج</button>
              <button id="cellUnlockBtn" class="btn btn-ghost">فك القفل (تلقائي)</button>
            </div>

            <div style="border-top:1px solid var(--border);padding-top:14px;display:flex;flex-wrap:wrap;gap:8px">
              <button id="dataOnBtn" class="btn btn-success">تشغيل بيانات الشريحة</button>
              <button id="dataOffBtn" class="btn btn-danger">إيقاف بيانات الشريحة</button>
              <select id="antennaSel" class="inp" style="width:auto">
                <option value="0">هوائي تلقائي</option>
                <option value="1">هوائي داخلي</option>
                <option value="2">هوائي خارجي</option>
              </select>
              <button id="antennaBtn" class="btn btn-ghost">حفظ الهوائي</button>
            </div>
          </div>
        </div>
      </section>

      <!-- TAB: WIFI & DHCP -->
      <section id="tab-wifi" class="hidden">
        <div class="grid-equal">
          <div class="card">
            <div class="card-header">
              <div>
                <div class="card-title">إعدادات البث اللاسلكي (Wi-Fi)</div>
                <div class="card-sub">تعديل اسم الشبكة، كلمة المرور، القناة، وقوة الإرسال</div>
              </div>
              <button id="reloadWifiBtn" class="btn btn-ghost">تحديث</button>
            </div>
            <div class="form-grid" style="margin-bottom:14px">
              <div class="field">
                <label>اسم الشبكة (SSID)</label>
                <input id="ssidInp" class="inp" placeholder="Huawei_B636_Pro" />
              </div>
              <div class="field">
                <label>كلمة المرور الجديدة (اتركها فارغة للإبقاء)</label>
                <input id="wifiPassInp" class="inp" type="password" placeholder="8 أحرف على الأقل" />
              </div>
              <div class="field">
                <label>حالة البث</label>
                <select id="wifiEnSel" class="inp"><option value="1">مفعّل</option><option value="0">متوقف</option></select>
              </div>
              <div class="field">
                <label>إخفاء الشبكة (Hidden SSID)</label>
                <select id="wifiHideSel" class="inp"><option value="0">ظاهرة للجميع</option><option value="1">مخفية</option></select>
              </div>
              <div class="field">
                <label>القناة (Channel)</label>
                <select id="wifiChSel" class="inp">
                  <option value="0">تلقائي (Auto)</option>
                  <option value="1">1</option><option value="6">6</option><option value="11">11</option>
                  <option value="36">36 (5GHz)</option><option value="44">44 (5GHz)</option><option value="149">149 (5GHz)</option>
                </select>
              </div>
              <div class="field">
                <label>قوة الإرسال (TX Power)</label>
                <select id="wifiPwrSel" class="inp">
                  <option value="100">100% (أقصى تغطية)</option>
                  <option value="75">75% (متوازن)</option>
                  <option value="50">50% (متوسط)</option>
                  <option value="25">25% (توفير طاقة)</option>
                </select>
              </div>
            </div>
            <button id="saveWifiBtn" class="btn btn-primary">حفظ إعدادات Wi-Fi</button>
          </div>

          <div class="card">
            <div class="card-header">
              <div>
                <div class="card-title">الشبكة المحلية (LAN / DHCP / DNS)</div>
                <div class="card-sub">تخصيص مجال العناوين وخوادم DNS السريعة</div>
              </div>
              <button id="reloadDhcpBtn" class="btn btn-ghost">تحديث</button>
            </div>
            <div class="form-grid" style="margin-bottom:14px">
              <div class="field"><label>عنوان الراوتر (LAN IP)</label><input id="lanIpInp" class="inp mono" value="192.168.8.1" /></div>
              <div class="field"><label>قناع الشبكة (Netmask)</label><input id="netmaskInp" class="inp mono" value="255.255.255.0" /></div>
              <div class="field"><label>بداية مجال DHCP</label><input id="startIpInp" class="inp mono" value="192.168.8.100" /></div>
              <div class="field"><label>نهاية مجال DHCP</label><input id="endIpInp" class="inp mono" value="192.168.8.200" /></div>
              <div class="field"><label>DNS الأساسي</label><input id="dns1Inp" class="inp mono" placeholder="1.1.1.1" /></div>
              <div class="field"><label>DNS الثانوي</label><input id="dns2Inp" class="inp mono" placeholder="1.0.0.1" /></div>
            </div>
            <button id="saveDhcpBtn" class="btn btn-primary">حفظ إعدادات الشبكة و DNS</button>
          </div>
        </div>
      </section>

      <!-- TAB: DEVICES & MAC -->
      <section id="tab-devs" class="hidden">
        <div class="card" style="margin-bottom:18px">
          <div class="card-header">
            <div>
              <div class="card-title">الأجهزة المتصلة بالشبكة حالياً</div>
              <div class="card-sub">انقر على "تسمية" لحفظ اسم مخصص للجهاز أو "حظر" لمنعه من الاتصال</div>
            </div>
            <button id="refreshDevsBtn" class="btn btn-primary">تحديث القائمة</button>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>اسم الجهاز</th>
                  <th>الشركة المصنعة</th>
                  <th>عنوان IP</th>
                  <th>عنوان MAC</th>
                  <th>نوع الاتصال</th>
                  <th>إجراءات</th>
                </tr>
              </thead>
              <tbody id="devsBody">
                <tr><td colspan="6" style="text-align:center;color:var(--text-muted)">اضغط "تحديث القائمة" لعرض الأجهزة.</td></tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <div class="card-title">قائمة الحظر (MAC Blacklist)</div>
              <div class="card-sub">الأجهزة الممنوعة من الاتصال بالراوتر (حتى 32 عنواناً)</div>
            </div>
          </div>
          <div style="display:flex;gap:10px;margin-bottom:14px;flex-wrap:wrap">
            <input id="blockMacInp" class="inp mono" placeholder="AA:BB:CC:DD:EE:FF" style="width:220px" />
            <button id="addBlockBtn" class="btn btn-danger">إضافة إلى الحظر</button>
          </div>
          <div id="blockedListBox" style="display:flex;flex-wrap:wrap;gap:8px"></div>
        </div>
      </section>

      <!-- TAB: SECURITY & PORTS -->
      <section id="tab-sec" class="hidden">
        <div class="grid-equal">
          <div class="card">
            <div class="card-header">
              <div>
                <div class="card-title">جدار الحماية و DMZ و Bridge Mode</div>
                <div class="card-sub">إعدادات الحماية المتقدمة وتمرير الاتصال</div>
              </div>
            </div>
            <div style="display:flex;flex-direction:column;gap:12px">
              <div class="form-grid">
                <div class="field">
                  <label>جدار الحماية الرئيسي (Firewall)</label>
                  <select id="fwSel" class="inp"><option value="1">مفعّل</option><option value="0">معطّل</option></select>
                </div>
                <div class="field">
                  <label>خدمة UPnP</label>
                  <select id="upnpSel" class="inp"><option value="1">مفعّلة</option><option value="0">معطّلة</option></select>
                </div>
              </div>
              <button id="saveFwBtn" class="btn btn-primary">حفظ Firewall و UPnP</button>

              <div class="form-grid" style="border-top:1px solid var(--border);padding-top:12px">
                <div class="field">
                  <label>خادم DMZ</label>
                  <select id="dmzEnSel" class="inp"><option value="0">معطّل</option><option value="1">مفعّل</option></select>
                </div>
                <div class="field">
                  <label>عنوان IP لخادم DMZ</label>
                  <input id="dmzIpInp" class="inp mono" placeholder="192.168.8.150" />
                </div>
              </div>
              <button id="saveDmzBtn" class="btn btn-ghost">تحديث DMZ</button>
            </div>
          </div>

          <div class="card">
            <div class="card-header">
              <div>
                <div class="card-title">توجيه المنافذ (Port Forwarding)</div>
                <div class="card-sub">فتح منافذ للألعاب أو الخوادم المحلية</div>
              </div>
            </div>
            <div class="form-grid" style="margin-bottom:14px">
              <div class="field"><label>اسم القاعدة</label><input id="pfName" class="inp" value="GameServer" /></div>
              <div class="field"><label>عنوان IP الداخلي</label><input id="pfIp" class="inp mono" placeholder="192.168.8.101" /></div>
              <div class="field"><label>المنفذ الخارجي</label><input id="pfExt" class="inp mono" placeholder="3074" /></div>
              <div class="field"><label>المنفذ الداخلي</label><input id="pfInt" class="inp mono" placeholder="3074" /></div>
              <div class="field">
                <label>البروتوكول</label>
                <select id="pfProto" class="inp"><option value="0">TCP / UDP</option><option value="1">TCP</option><option value="2">UDP</option></select>
              </div>
            </div>
            <button id="addPfBtn" class="btn btn-primary">إضافة قاعدة توجيه المنفذ</button>
          </div>
        </div>
      </section>

      <!-- TAB: SMS & USSD -->
      <section id="tab-sms" class="hidden">
        <div class="grid-equal">
          <div class="card">
            <div class="card-header">
              <div>
                <div class="card-title">الرسائل القصيرة (SMS)</div>
                <div class="card-sub">إرسال واستقبال الرسائل النصية عبر شريحة الراوتر</div>
              </div>
              <button id="refreshSmsBtn" class="btn btn-ghost">تحديث الوارد</button>
            </div>
            <div style="display:flex;flex-direction:column;gap:8px;margin-bottom:16px">
              <input id="smsPhoneInp" class="inp mono" placeholder="رقم المستلم" />
              <textarea id="smsBodyInp" class="inp" rows="2" placeholder="نص الرسالة..."></textarea>
              <button id="sendSmsBtn" class="btn btn-primary">إرسال SMS</button>
            </div>
            <div id="smsListBox" style="display:flex;flex-direction:column;gap:8px;max-height:280px;overflow-y:auto"></div>
          </div>

          <div class="card">
            <div class="card-header">
              <div>
                <div class="card-title">أكواد الخدمة السريعة (USSD)</div>
                <div class="card-sub">الاستعلام عن الرصيد وتفعيل الباقات مباشرة</div>
              </div>
            </div>
            <div style="display:flex;gap:8px;margin-bottom:14px">
              <input id="ussdCodeInp" class="inp mono" placeholder="*116#" style="flex:1" />
              <button id="sendUssdBtn" class="btn btn-primary">تنفيذ الكود</button>
            </div>
            <div id="ussdReplyBox" class="ai-banner" style="min-height:110px;white-space:pre-wrap">ستظهر استجابة الشبكة هنا بعد إرسال الكود...</div>
          </div>
        </div>
      </section>

      <!-- TAB: SYSTEM & DIAGNOSTICS -->
      <section id="tab-sys" class="hidden">
        <div class="card" style="margin-bottom:18px">
          <div class="card-header">
            <div>
              <div class="card-title">هوية الجهاز ومعلومات النظام (Hardware & Firmware)</div>
              <div class="card-sub">قراءة مباشرة من سجلات الراوتر</div>
            </div>
            <button id="refreshSysBtn" class="btn btn-primary">تحديث البيانات</button>
          </div>
          <div id="infoGrid" class="meta-list" style="grid-template-columns:repeat(auto-fit,minmax(240px,1fr))"></div>
        </div>

        <div class="grid-equal">
          <div class="card">
            <div class="card-header">
              <div>
                <div class="card-title">التحكم بالطاقة والجدولة</div>
                <div class="card-sub">وضع العزل الخلوي، مؤشر LED، وإعادة التشغيل</div>
              </div>
            </div>
            <div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:16px">
              <button id="airOnBtn" class="btn btn-warn">تفعيل العزل الخلوي (إيقاف البيانات)</button>
              <button id="airOffBtn" class="btn btn-ghost">استعادة بيانات الشريحة</button>
              <button id="ledOnBtn" class="btn btn-ghost">تشغيل LED</button>
              <button id="ledOffBtn" class="btn btn-ghost">إطفاء LED</button>
              <button id="rebootBtn" class="btn btn-danger">إعادة تشغيل الراوتر</button>
            </div>

            <div style="border-top:1px solid var(--border);padding-top:14px;display:flex;gap:10px;align-items:center;flex-wrap:wrap">
              <label style="font-size:0.84rem;color:var(--text-secondary)">إعادة تشغيل تلقائية يومية:</label>
              <select id="schedHrSel" class="inp">
                <option value="-1">معطّلة</option>
                <option value="3">03:00 فجراً</option>
                <option value="4">04:00 فجراً</option>
                <option value="5">05:00 فجراً</option>
              </select>
              <button id="saveSchedBtn" class="btn btn-primary">حفظ الجدولة</button>
            </div>
          </div>

          <div class="card">
            <div class="card-header">
              <div>
                <div class="card-title">فحص قدرات واجهة HiLink API</div>
                <div class="card-sub">المسارات المدعومة فعلياً في إصدار Firmware المثبت</div>
              </div>
              <button id="probeCapBtn" class="btn btn-ghost">فحص الواجهات</button>
            </div>
            <div id="capGrid" style="display:flex;flex-wrap:wrap;gap:8px"></div>
          </div>
        </div>
      </section>
    </main>
  </div>
</div>

<div class="toast-stack" id="toastStack"></div>

<script>
const $ = (id) => document.getElementById(id);
let liveStream = null;
let prevValues = {};

function toast(msg, type='info') {
  if (!msg) return;
  const el = document.createElement('div');
  el.className = 'toast';
  el.style.borderColor = type === 'err' ? 'rgba(239,68,68,0.5)' : type === 'ok' ? 'rgba(16,185,129,0.5)' : 'rgba(56,189,248,0.4)';
  el.textContent = msg;
  $('toastStack').appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; el.style.transition = '0.25s'; setTimeout(() => el.remove(), 260); }, 3400);
}

async function api(path, method='GET', body=null) {
  const opts = { method, headers: {} };
  if (body) { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body); }
  const res = await fetch(path, opts);
  return res.json();
}

function fmtBytes(b) {
  const n = Number(b);
  if (!Number.isFinite(n) || n < 0) return '—';
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
  if (n < 1073741824) return (n / 1048576).toFixed(2) + ' MB';
  return (n / 1073741824).toFixed(2) + ' GB';
}

/* Update DOM only when the value actually changed + subtle pop highlight */
function setIfChanged(id, val, htmlMode=false) {
  const strVal = String(val ?? '');
  if (prevValues[id] === strVal) return false;
  prevValues[id] = strVal;
  const el = $(id);
  if (!el) return false;
  if (htmlMode) el.innerHTML = strVal;
  else el.textContent = strVal;
  el.classList.remove('flash-update');
  void el.offsetWidth;
  el.classList.add('flash-update');
  return true;
}

/* Smooth Area Chart */
let speedSeries = [];
function drawChart() {
  const c = $('speedChart');
  const ctx = c.getContext('2d');
  const w = c.width, h = c.height;
  ctx.clearRect(0, 0, w, h);

  ctx.strokeStyle = 'rgba(148, 163, 184, 0.10)';
  ctx.lineWidth = 1;
  for (let i = 1; i <= 4; i++) {
    const y = (h / 5) * i;
    ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
  }

  if (speedSeries.length < 2) return;
  const maxV = Math.max(12, ...speedSeries.map(p => Math.max(p.dl || 0, p.ul || 0))) * 1.15;

  const renderSeries = (key, strokeColor, fillTop) => {
    const pts = speedSeries.map((pt, i) => ({
      x: (i / (speedSeries.length - 1)) * (w - 16) + 8,
      y: h - 14 - ((pt[key] || 0) / maxV) * (h - 28)
    }));

    const grad = ctx.createLinearGradient(0, 0, 0, h);
    grad.addColorStop(0, fillTop);
    grad.addColorStop(1, 'rgba(6, 9, 19, 0.0)');

    ctx.beginPath();
    ctx.moveTo(pts[0].x, h - 14);
    pts.forEach(p => ctx.lineTo(p.x, p.y));
    ctx.lineTo(pts[pts.length - 1].x, h - 14);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();

    ctx.beginPath();
    ctx.strokeStyle = strokeColor;
    ctx.lineWidth = 2.4;
    pts.forEach((p, i) => i === 0 ? ctx.moveTo(p.x, p.y) : ctx.lineTo(p.x, p.y));
    ctx.stroke();
  };

  renderSeries('dl', '#38bdf8', 'rgba(56, 189, 248, 0.24)');
  renderSeries('ul', '#10b981', 'rgba(16, 185, 129, 0.20)');
}

/* Navigation */
function switchTab(tabName) {
  document.querySelectorAll('.nav-item').forEach(btn => {
    const isMatch = btn.dataset.tab === tabName;
    btn.classList.toggle('active', isMatch);
    if (isMatch) {
      $('pageTitle').textContent = btn.dataset.title;
      $('pageSub').textContent = btn.dataset.sub;
    }
  });
  document.querySelectorAll('main section').forEach(s => s.classList.add('hidden'));
  $('tab-' + tabName).classList.remove('hidden');

  if (tabName === 'sub') loadSubscription();
  if (tabName === 'wifi') { loadWifi(); loadDhcp(); }
  if (tabName === 'devs') { loadDevs(); loadBlocked(); }
  if (tabName === 'sms') { loadSms(); }
  if (tabName === 'sys') { loadSysInfo(); loadCaps(); }
}

document.querySelectorAll('.nav-item').forEach(btn => {
  btn.onclick = () => switchTab(btn.dataset.tab);
});

/* Event-Driven Real-Time Stream (SSE) - fires immediately on change without 1-sec UI polling */
function startLiveStream() {
  stopLiveStream();
  liveStream = new EventSource('/api/stream');
  liveStream.onopen = () => {
    $('streamStatusTxt').textContent = 'متصل · تحديث فوري عند التغيير';
  };
  liveStream.onmessage = (ev) => {
    if (!ev.data) return;
    let snap;
    try { snap = JSON.parse(ev.data); } catch { return; }
    if (!snap.authenticated) {
      showLoginGate();
      return;
    }
    applySnapshot(snap);
  };
  liveStream.onerror = () => {
    $('streamStatusTxt').textContent = 'إعادة مزامنة البث الفوري...';
  };
}

function stopLiveStream() {
  if (liveStream) {
    liveStream.close();
    liveStream = null;
  }
}

function applySnapshot(r) {
  const d = r.device || {};
  const ai = r.ai || {};
  const m = ai.metrics || {};
  const tr = r.traffic || {};

  const dl = Number(tr.download_mbps ?? 0).toFixed(2);
  const ul = Number(tr.upload_mbps ?? 0).toFixed(2);

  setIfChanged('dlVal', `${dl} <span style="font-size:0.9rem;color:var(--text-secondary)">Mbps</span>`, true);
  setIfChanged('ulVal', `${ul} <span style="font-size:0.9rem;color:var(--text-secondary)">Mbps</span>`, true);
  setIfChanged('dlTotalTxt', `الإجمالي: ${fmtBytes(tr.total_download)}`);
  setIfChanged('ulTotalTxt', `الإجمالي: ${fmtBytes(tr.total_upload)}`);
  setIfChanged('rateSrc', tr.rate_source || 'تحديث فوري عند تغيّر القراءة');

  speedSeries.push({ dl: Number(dl), ul: Number(ul) });
  if (speedSeries.length > 60) speedSeries.shift();
  drawChart();

  setIfChanged('plmnBadge', d.plmn || '—');
  setIfChanged('netTypeVal', d.network_type || '—');
  setIfChanged('wanIpVal', `WAN: ${d.wan_ip || '—'}`);

  setIfChanged('sqiVal', `${ai.sqi ?? '—'}%`);
  if (ai.color) $('sqiVal').style.color = ai.color;
  setIfChanged('sqiGrade', ai.grade || '');
  setIfChanged('aiRec', (ai.recommendations || []).join(' '));
  $('autopilotChk').checked = Boolean(r.autopilot);

  setIfChanged('mRsrp', `${m.rsrp ?? '—'} dBm`);
  setIfChanged('mSinr', `${m.sinr ?? '—'} dB`);
  setIfChanged('mRsrq', `${m.rsrq ?? '—'} dB`);
  setIfChanged('mRssi', `${m.rssi ?? '—'} dBm`);

  const pct = (v, min, max) => Math.max(4, Math.min(100, ((Number(v) - min) / (max - min)) * 100)) + '%';
  $('barRsrp').style.width = pct(m.rsrp, -125, -75);
  $('barSinr').style.width = pct(m.sinr, -5, 25);
  $('barRsrq').style.width = pct(m.rsrq, -20, -3);
  $('barRssi').style.width = pct(m.rssi, -100, -50);

  setIfChanged('rfBand', m.band || '—');
  setIfChanged('rfEnb', `${m.enb_id || '—'} / ${m.sector_id || '—'}`);
  setIfChanged('rfPci', `${m.pci || '—'} / ${m.earfcn || '—'}`);
  setIfChanged('rfFreq', `${m.dl_freq_mhz || '—'} (${m.bandwidth || '—'})`);

  if (Array.isArray(r.ai_logs) && r.ai_logs.length) {
    const logsHtml = r.ai_logs.map(l =>
      `<div class="log-entry"><div class="log-head"><span>${l.title}</span><span class="mono" style="color:var(--text-muted);font-size:0.72rem">${l.time}</span></div><div style="color:var(--text-secondary)">${l.detail}</div></div>`
    ).join('');
    setIfChanged('aiLogsBox', logsHtml, true);
  }
}

/* Login / Logout State Transitions */
function enterWorkspace(ipLabel, isDemo) {
  $('loginScreen').classList.add('hidden');
  $('appShell').classList.remove('hidden');
  $('connShort').textContent = isDemo ? 'معاينة تجريبية' : 'متصل بالراوتر';
  $('gatewayTag').textContent = isDemo ? 'DEMO MODE' : ipLabel;
  prevValues = {};
  speedSeries = [];
  startLiveStream();
  loadSubscription();
}

function showLoginGate() {
  stopLiveStream();
  $('appShell').classList.add('hidden');
  $('loginScreen').classList.remove('hidden');
}

async function doLogin(demo=false) {
  const ip = $('ipInp').value.trim() || '192.168.8.1';
  const r = await api('/api/login', 'POST', {
    ip, username: $('userInp').value, password: $('passInp').value, demo
  });
  toast(r.message, r.status === 'ok' ? 'ok' : 'err');
  if (r.status === 'ok') {
    enterWorkspace(ip, demo);
  }
}

$('loginForm').onsubmit = (e) => { e.preventDefault(); doLogin(false); };
$('demoBtn').onclick = () => doLogin(true);
$('logoutBtn').onclick = async () => {
  await api('/api/logout', 'POST');
  showLoginGate();
  toast('تم تسجيل الخروج بأمان');
};

/* Check if already authenticated on page reload */
(async () => {
  try {
    const st = await api('/api/auth/status');
    if (st.authenticated) {
      enterWorkspace((st.base_url || '').replace(/^https?:\/\//, ''), Boolean(st.demo));
    }
  } catch {}
})();

/* Subscription & SIM Tab */
async function loadSubscription() {
  const r = await api('/api/sim/subscription');
  if (r.status !== 'ok') return;
  const s = r.sim || {};
  const u = r.usage || {};

  $('subOperatorTitle').textContent = `${s.operator || 'غير متاح'} (${s.plmn_code || '—'})`;
  $('subStateBadge').textContent = `${s.state_label || '—'} · ${s.service_label || '—'}`;
  $('subMsisdn').textContent = s.msisdn || '—';
  $('subApnFoot').textContent = `APN: ${s.apn || '—'} (${s.ip_type || 'IPv4'})`;

  $('subMonthTotal').textContent = fmtBytes(u.month_total);
  $('subMonthSplit').textContent = `تنزيل: ${fmtBytes(u.month_download)} | رفع: ${fmtBytes(u.month_upload)}`;
  $('subAllTotal').textContent = fmtBytes((u.total_download || 0) + (u.total_upload || 0));
  $('subAllSplit').textContent = `تنزيل: ${fmtBytes(u.total_download)} | رفع: ${fmtBytes(u.total_upload)}`;

  const items = [
    ['حالة الشريحة (SIM Status)', s.state_label],
    ['حالة الخدمة (Service)', s.service_label],
    ['المشغل (Operator)', s.operator],
    ['رمز الشبكة (PLMN)', s.plmn_code],
    ['رقم الشريحة (MSISDN)', s.msisdn],
    ['الرقم التسلسلي للشريحة (ICCID)', s.iccid],
    ['هوية المشترك (IMSI)', s.imsi],
    ['نقطة الوصول (APN)', `${s.apn_name} (${s.apn})`],
    ['بيانات الجوال (Mobile Data)', s.mobile_data],
    ['التجوال (Roaming)', s.roaming],
    ['محاولات PIN المتبقية', s.pin_tries],
    ['محاولات PUK المتبقية', s.puk_tries],
  ];
  $('simDetailsGrid').innerHTML = items.map(([k, v]) =>
    `<div class="meta-item"><span class="meta-k">${k}</span><span class="meta-v mono">${v || '—'}</span></div>`
  ).join('');
}
$('refreshSubBtn').onclick = () => { loadSubscription(); toast('تم تحديث معلومات الشريحة والاشتراك', 'ok'); };
$('quickBalanceBtn').onclick = async () => {
  switchTab('sms');
  $('ussdCodeInp').value = '*116#';
  $('ussdReplyBox').textContent = 'جاري الاستعلام عن الرصيد والباقة...';
  const r = await api('/api/ussd/send', 'POST', { code: '*116#' });
  $('ussdReplyBox').textContent = r.reply || r.message || '';
};

/* Dashboard & AI Actions */
$('optBtn').onclick = async () => { const r = await api('/api/ai/optimize', 'POST'); toast(r.message, r.status === 'ok' ? 'ok' : 'err'); };
$('scanBtn').onclick = async () => { toast('جاري فحص الترددات ومقارنة الجودة...'); const r = await api('/api/ai/scan', 'POST'); toast(r.message, r.status === 'ok' ? 'ok' : 'err'); };
$('pingBtn').onclick = async () => { const r = await api('/api/net/ping', 'POST'); if (r.status === 'ok') toast(`استجابة الراوتر: ${r.gateway_ms} ms | الإنترنت: ${r.internet_ms}`, 'ok'); };
$('autopilotChk').onchange = async (e) => { const r = await api('/api/ai/autopilot', 'POST', { enabled: e.target.checked }); toast(r.autopilot ? 'تم تفعيل الطيار الآلي الذكي' : 'تم إيقاف الطيار الآلي'); };

/* Network & RF */
$('applyBandBtn').onclick = async () => {
  const r = await api('/api/net/band', 'POST', { network_mode: $('netModeSel').value, band: $('bandSel').value });
  toast(r.message, r.status === 'ok' ? 'ok' : 'err');
};
$('plmnScanBtn').onclick = async () => {
  toast('جاري البحث عن الشبكات...');
  const r = await api('/api/net/plmn-scan', 'POST');
  if (r.status === 'ok') {
    $('plmnListBox').innerHTML = (r.networks || []).map(n => `<div class="meta-item" style="margin-bottom:6px"><span>${n.FullName} (${n.Numeric})</span><span class="badge badge-info">${n.RatLabel} · ${n.StateLabel}</span></div>`).join('');
  } else toast(r.message, 'err');
};
$('cellLockBtn').onclick = async () => {
  const r = await api('/api/net/cell-lock', 'POST', { lock: true, earfcn: $('lockEarfcn').value, pci: $('lockPci').value });
  toast(r.message, r.status === 'ok' ? 'ok' : 'err');
};
$('cellUnlockBtn').onclick = async () => {
  const r = await api('/api/net/cell-lock', 'POST', { lock: false });
  toast(r.message, r.status === 'ok' ? 'ok' : 'err');
};
$('dataOnBtn').onclick = async () => { const r = await api('/api/net/dataswitch', 'POST', { enabled: true }); toast(r.message, 'ok'); };
$('dataOffBtn').onclick = async () => { const r = await api('/api/net/dataswitch', 'POST', { enabled: false }); toast(r.message, 'warn'); };
$('antennaBtn').onclick = async () => { const r = await api('/api/device/antenna', 'POST', { mode: $('antennaSel').value }); toast(r.message, r.status === 'ok' ? 'ok' : 'err'); };

/* Wi-Fi & DHCP */
async function loadWifi() {
  const r = await api('/api/wlan/settings');
  if (r.status === 'ok') {
    $('ssidInp').value = r.ssid || '';
    $('wifiEnSel').value = r.enabled || '1';
    $('wifiHideSel').value = r.hide || '0';
    $('wifiChSel').value = r.channel || '0';
    $('wifiPwrSel').value = r.tx_power || '100';
  }
}
$('reloadWifiBtn').onclick = loadWifi;
$('saveWifiBtn').onclick = async () => {
  const r = await api('/api/wlan/settings', 'POST', {
    ssid: $('ssidInp').value, password: $('wifiPassInp').value, enabled: $('wifiEnSel').value,
    hide: $('wifiHideSel').value, channel: $('wifiChSel').value, tx_power: $('wifiPwrSel').value
  });
  toast(r.message, r.status === 'ok' ? 'ok' : 'err');
};

async function loadDhcp() {
  const r = await api('/api/dhcp/settings');
  if (r.status === 'ok') {
    $('lanIpInp').value = r.lan_ip || '';
    $('netmaskInp').value = r.netmask || '';
    $('startIpInp').value = r.start_ip || '';
    $('endIpInp').value = r.end_ip || '';
    $('dns1Inp').value = r.dns1 || '';
    $('dns2Inp').value = r.dns2 || '';
  }
}
$('reloadDhcpBtn').onclick = loadDhcp;
$('saveDhcpBtn').onclick = async () => {
  const r = await api('/api/dhcp/settings', 'POST', {
    lan_ip: $('lanIpInp').value, netmask: $('netmaskInp').value, start_ip: $('startIpInp').value,
    end_ip: $('endIpInp').value, dns1: $('dns1Inp').value, dns2: $('dns2Inp').value
  });
  toast(r.message, r.status === 'ok' ? 'ok' : 'err');
};

/* Devices & MAC */
async function loadDevs() {
  const r = await api('/api/devices');
  if (r.status !== 'ok') return;
  const aliases = r.aliases || {};
  $('devsBody').innerHTML = (r.devices || []).map(d => {
    const label = aliases[d.MacAddress] ? `${aliases[d.MacAddress]} (${d.HostName})` : d.HostName;
    return `<tr>
      <td><strong>${label}</strong></td>
      <td style="color:var(--text-secondary)">${d.Vendor || '—'}</td>
      <td class="mono">${d.IpAddress || '—'}</td>
      <td class="mono">${d.MacAddress || '—'}</td>
      <td><span class="badge badge-info">${d.InterfaceType || '—'}</span></td>
      <td style="display:flex;gap:6px">
        <button class="btn btn-ghost" style="padding:4px 9px;font-size:0.76rem" onclick="renameDev('${d.MacAddress}')">تسمية</button>
        <button class="btn btn-danger" style="padding:4px 9px;font-size:0.76rem" onclick="blockMac('${d.MacAddress}')">حظر</button>
      </td>
    </tr>`;
  }).join('') || '<tr><td colspan="6" style="text-align:center">لا توجد أجهزة متصلة حالياً.</td></tr>';
}
window.renameDev = async (mac) => {
  const name = prompt('أدخل اسماً مخصصاً لهذا الجهاز:');
  if (name === null) return;
  const r = await api('/api/devices/alias', 'POST', { mac, alias: name });
  if (r.status === 'ok') { toast('تم حفظ اسم الجهاز', 'ok'); loadDevs(); }
};
window.blockMac = async (mac) => {
  const r = await api('/api/wlan/block', 'POST', { mac });
  toast(r.message, r.status === 'ok' ? 'ok' : 'err');
  loadBlocked();
};
async function loadBlocked() {
  const r = await api('/api/wlan/blocked-list');
  if (r.status === 'ok') {
    $('blockedListBox').innerHTML = (r.blocked || []).map(m =>
      `<span class="meta-item" style="width:auto"><span class="mono">${m}</span><button class="btn btn-ghost" style="padding:2px 8px;font-size:0.74rem" onclick="unblockMac('${m}')">رفع الحظر</button></span>`
    ).join('') || '<span style="color:var(--text-muted);font-size:0.84rem">قائمة الحظر فارغة.</span>';
  }
}
window.unblockMac = async (mac) => {
  const r = await api('/api/wlan/unblock', 'POST', { mac });
  toast(r.message, 'ok'); loadBlocked();
};
$('refreshDevsBtn').onclick = () => { loadDevs(); loadBlocked(); };
$('addBlockBtn').onclick = () => { if ($('blockMacInp').value) { blockMac($('blockMacInp').value); $('blockMacInp').value = ''; } };

/* Security */
$('saveFwBtn').onclick = async () => { const r = await api('/api/security/update', 'POST', { kind: 'upnp_fw', firewall: $('fwSel').value, upnp: $('upnpSel').value }); toast(r.message, r.status === 'ok' ? 'ok' : 'err'); };
$('saveDmzBtn').onclick = async () => { const r = await api('/api/security/update', 'POST', { kind: 'dmz', dmz_enabled: $('dmzEnSel').value, dmz_ip: $('dmzIpInp').value }); toast(r.message, r.status === 'ok' ? 'ok' : 'err'); };
$('addPfBtn').onclick = async () => {
  const r = await api('/api/security/port-forward', 'POST', { name: $('pfName').value, ip: $('pfIp').value, ext_port: $('pfExt').value, int_port: $('pfInt').value, proto: $('pfProto').value });
  toast(r.message, r.status === 'ok' ? 'ok' : 'err');
};

/* SMS & USSD */
async function loadSms() {
  const r = await api('/api/sms/list');
  if (r.status === 'ok') {
    $('smsListBox').innerHTML = (r.messages || []).map(m =>
      `<div class="log-entry">
        <div class="log-head"><span class="mono">${m.Phone}</span><span style="color:var(--text-muted);font-size:0.74rem">${m.Date}</span></div>
        <div style="margin:6px 0">${m.Content}</div>
        <button class="btn btn-danger" style="padding:3px 8px;font-size:0.72rem" onclick="delSms('${m.Index}')">حذف</button>
      </div>`
    ).join('') || '<div style="color:var(--text-muted)">صندوق الوارد فارغ.</div>';
  }
}
window.delSms = async (index) => { const r = await api('/api/sms/delete', 'POST', { index }); toast(r.message); loadSms(); };
$('refreshSmsBtn').onclick = loadSms;
$('sendSmsBtn').onclick = async () => { const r = await api('/api/sms/send', 'POST', { phone: $('smsPhoneInp').value, content: $('smsBodyInp').value }); toast(r.message, r.status === 'ok' ? 'ok' : 'err'); };
$('sendUssdBtn').onclick = async () => {
  $('ussdReplyBox').textContent = 'جاري إرسال الكود وانتظار رد الشبكة...';
  const r = await api('/api/ussd/send', 'POST', { code: $('ussdCodeInp').value });
  $('ussdReplyBox').textContent = r.reply || r.message || '';
};

/* System */
async function loadSysInfo() {
  const r = await api('/api/router/telemetry?refresh=1');
  if (r.status === 'ok' && r.router) {
    const labels = { model: 'الطراز', hardware: 'نسخة العتاد', software: 'إصدار البرنامج الثابت', webui: 'واجهة الويب', serial: 'الرقم التسلسلي', imei_masked: 'IMEI', mac: 'عنوان MAC', uptime: 'مدة التشغيل', wan_ip: 'WAN IP', operator: 'المشغل', connection_label: 'حالة الاتصال', sim_label: 'حالة الشريحة' };
    $('infoGrid').innerHTML = Object.entries(labels).map(([k, title]) => `<div class="meta-item"><span class="meta-k">${title}</span><span class="meta-v mono">${r.router[k] || '—'}</span></div>`).join('');
  }
}
async function loadCaps() {
  const r = await api('/api/router/capabilities');
  if (r.status === 'ok' && r.live) {
    $('capGrid').innerHTML = Object.values(r.live).map(c =>
      `<span class="badge ${c.detected ? 'badge-ok' : 'badge-warn'}">${c.label}: ${c.detected ? 'مدعوم' : 'غير متاح'}</span>`
    ).join('');
  }
}
$('refreshSysBtn').onclick = loadSysInfo;
$('probeCapBtn').onclick = loadCaps;
$('airOnBtn').onclick = async () => { const r = await api('/api/device/airplane', 'POST', { enabled: true }); toast(r.message, 'warn'); };
$('airOffBtn').onclick = async () => { const r = await api('/api/device/airplane', 'POST', { enabled: false }); toast(r.message, 'ok'); };
$('ledOnBtn').onclick = async () => { const r = await api('/api/router/led', 'POST', { enabled: true }); toast(r.message); };
$('ledOffBtn').onclick = async () => { const r = await api('/api/router/led', 'POST', { enabled: false }); toast(r.message); };
$('rebootBtn').onclick = async () => { const r = await api('/api/device/reboot', 'POST'); toast(r.message, 'warn'); };
$('saveSchedBtn').onclick = async () => { const r = await api('/api/system/schedule', 'POST', { hour: Number($('schedHrSel').value) }); toast(r.message, 'ok'); };
</script>
</body>
</html>
"""


def render_dashboard_html() -> str:
    template_path = os.path.join(get_base_dir(), "templates", "index.html")
    if os.path.exists(template_path):
        with open(template_path, "r", encoding="utf-8") as f:
            html = f.read()
    else:
        html = _FALLBACK_HTML
    options_html = "\n".join(
        f'<option value="{k}">{v[1]}</option>' for k, v in LTE_BANDS.items()
    )
    return html.replace("{{BAND_OPTIONS}}", options_html)


def run_server(port: int = 5000):
    if HAS_FLASK:
        app = Flask(__name__, template_folder=os.path.join(get_base_dir(), "templates"))
        app.secret_key = os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(32))

        from flask import Response, stream_with_context

        @app.route("/api/stream")
        def sse_stream():
            def event_gen():
                last_sig = ""
                while True:
                    if not router_client.authenticated:
                        snap = {"authenticated": False}
                    else:
                        try:
                            snap = build_live_snapshot()
                        except Exception as exc:
                            snap = {"authenticated": router_client.authenticated, "error": str(exc)}
                    sig_json = json.dumps(snap, ensure_ascii=False, sort_keys=True)
                    if sig_json != last_sig:
                        last_sig = sig_json
                        yield f"data: {sig_json}\n\n"
                    else:
                        yield ": keepalive\n\n"
                    time.sleep(0.45)

            return Response(
                stream_with_context(event_gen()),
                mimetype="text/event-stream",
                headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
            )

        @app.route("/")
        def index():
            return render_dashboard_html()

        @app.route("/api/<path:subpath>", methods=["GET", "POST"])
        def api_proxy(subpath):
            payload = request.get_json(silent=True) or {}
            if request.args:
                payload = {**request.args.to_dict(), **payload}
            code, body = handle_api_request(request.method, f"/api/{subpath}", payload)
            return jsonify(body), code

        app.run(host="127.0.0.1", port=port, debug=False, threaded=True)
    else:
        class BuiltinHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def _send(self, code: int, content: bytes, content_type: str):
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)

            def do_GET(self):
                parsed = urlparse(self.path)
                path = parsed.path
                query_payload = {k: v[-1] for k, v in parse_qs(parsed.query).items() if v}
                if path == "/":
                    html = render_dashboard_html().encode("utf-8")
                    self._send(200, html, "text/html; charset=utf-8")
                elif path == "/api/stream":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "keep-alive")
                    self.end_headers()
                    last_sig = ""
                    try:
                        while True:
                            if not router_client.authenticated:
                                snap = {"authenticated": False}
                            else:
                                try:
                                    snap = build_live_snapshot()
                                except Exception as exc:
                                    snap = {"authenticated": router_client.authenticated, "error": str(exc)}
                            sig_json = json.dumps(snap, ensure_ascii=False, sort_keys=True)
                            if sig_json != last_sig:
                                last_sig = sig_json
                                msg = f"data: {sig_json}\n\n".encode("utf-8")
                            else:
                                msg = b": keepalive\n\n"
                            self.wfile.write(msg)
                            self.wfile.flush()
                            time.sleep(0.45)
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        pass
                elif path.startswith("/api/"):
                    code, data = handle_api_request("GET", path, query_payload)
                    self._send(code, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")
                else:
                    self._send(404, b"Not Found", "text/plain")

            def do_POST(self):
                path = urlparse(self.path).path
                length = int(self.headers.get("Content-Length", 0) or 0)
                raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
                try:
                    payload = json.loads(raw)
                except json.JSONDecodeError:
                    payload = {}
                code, data = handle_api_request("POST", path, payload)
                self._send(code, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

        server = ThreadingHTTPServer(("127.0.0.1", port), BuiltinHandler)
        server.serve_forever()


if __name__ == "__main__":
    preferred_port = int(os.environ.get("PORT", 5000))
    port = find_free_port(preferred_port)
    url = f"http://127.0.0.1:{port}"
    engine_name = "Flask + Requests" if (HAS_FLASK and HAS_REQUESTS) else "Python Built-in Standalone Engine"
    logger.info("تشغيل ALFTEMAT | بوابة إدارة Huawei B636-336 (%s) على: %s", engine_name, url)
    threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    run_server(port)
