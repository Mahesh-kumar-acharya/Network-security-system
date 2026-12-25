# Feature extractor: converts a live URL/website into the 30 numeric features
# used by the phishing detection model (UCI Phishing Websites dataset format:
# values -1 (legit) / 0 (suspicious) / 1 (phishing)).
import sys
import re
import socket
import ssl
from urllib.parse import urlparse
from datetime import datetime

import requests

from NetworkSecurity.exception.exception import NetworkSecurityException
from NetworkSecurity.logging.logger import logging

try:
    import whois
except Exception:
    whois = None

try:
    from bs4 import BeautifulSoup
except Exception:
    BeautifulSoup = None


FEATURE_NAMES = [
    "having_IP_Address", "URL_Length", "Shortining_Service", "having_At_Symbol",
    "double_slash_redirecting", "Prefix_Suffix", "having_Sub_Domain", "SSLfinal_State",
    "Domain_registeration_length", "Favicon", "port", "HTTPS_token",
    "Request_URL", "URL_of_Anchor", "Links_in_tags", "SFH", "Submitting_to_email",
    "Abnormal_URL", "Redirect", "on_mouseover", "RightClick", "popUpWidnow",
    "Iframe", "age_of_domain", "DNSRecord", "web_traffic", "Page_Rank",
    "Google_Index", "Links_pointing_to_page", "statistical_report",
]

SHORTENERS = (
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "is.gd", "cli.gs", "bit.do",
    "cutt.ly", "rb.gy", "tiny.cc", "ow.ly", "buff.ly", "rebrand.ly", "shorturl.at",
    "v.gd", "tiny.ie", "lnkd.in", "db.tt", "s.id", "t.ly", "shorte.st",
)

SEARCH_ENGINES = ("google.", "bing.", "yandex.", "baidu.", "duckduckgo.")


def _norm(u: str) -> str:
    u = u.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", u):
        u = "http://" + u
    return u


def extract_features(url: str) -> dict:
    """Fetch the URL and compute the 30 dataset features. Raises on unreachable sites."""
    url = _norm(url)
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        raise NetworkSecurityException("Could not parse a hostname from the URL", sys)
    path = parsed.path or "/"

    f = {name: -1 for name in FEATURE_NAMES}  # default = legit/neutral

    # ---- URL-only features -------------------------------------------------
    f["having_IP_Address"] = 1 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host) else -1

    f["URL_Length"] = 1 if len(url) >= 75 else (0 if len(url) >= 54 else -1)

    f["Shortining_Service"] = 1 if any(host == s or host.endswith("." + s) for s in SHORTENERS) else -1

    f["having_At_Symbol"] = 1 if "@" in url else -1

    # "//" redirecting appearing after position 7 in the URL
    pos = url.rfind("//", 8)
    f["double_slash_redirecting"] = 1 if pos != -1 else -1

    f["Prefix_Suffix"] = 1 if "-" in parsed.netloc else -1

    dots = host.count(".")
    # www.google.com -> 1 extra label; www.account.google.com -> 2
    f["having_Sub_Domain"] = 1 if dots >= 3 else (0 if dots == 2 else -1)

    # ---- Network / DNS ------------------------------------------------------
    ssl_state = 0
    dns_ok = False
    ip = None
    try:
        ip = socket.gethostbyname(host)
        dns_ok = True
    except Exception:
        logging.info(f"DNS lookup failed for {host}")
        f["DNSRecord"] = 1
        f["web_traffic"] = 1
        f["Page_Rank"] = 1
        f["Google_Index"] = 1

    is_https = parsed.scheme == "https"
    if is_https and dns_ok:
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=6) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ss:
                    cert = ss.getpeerpeercert() if hasattr(ss, "getpeerpeercert") else ss.getpeercert()
                    if cert and cert.get("subjectAltName"):
                        f["SSLfinal_State"] = -1
                        ssl_state = -1
                    else:
                        f["SSLfinal_State"] = 0
                        ssl_state = 0
        except Exception:
            # HTTPS advertised but handshake failed
            f["SSLfinal_State"] = 1
            ssl_state = 1
    elif is_https and not dns_ok:
        f["SSLfinal_State"] = 1
        ssl_state = 1
    else:
        # plain http site
        f["SSLfinal_State"] = 1
        ssl_state = 1
        f["port"] = 1

    # port scanning only meaningful for IP-host / odd setups (kept light)
    if f["port"] != 1:
        f["port"] = -1

    f["HTTPS_token"] = 1 if ("http" in host and "http" not in parsed.scheme) or \
        re.search(r"(sec|ssl|safe|secure|https?)", host.replace("-", "")) and not host.startswith("www") else -1
    # simpler correct rule: https token inside domain name but not the scheme
    if "https" in host or re.match(r"^(secure|ssl)[\w.-]*\.(com|net|org|info|top|xyz|online|site)$", host):
        f["HTTPS_token"] = 1
    else:
        f["HTTPS_token"] = -1

    # ---- WHOIS --------------------------------------------------------------
    def _parse_date(val):
        """WHOIS dates can be datetime or strings in many formats."""
        if isinstance(val, datetime):
            return val.replace(tzinfo=None) if val.tzinfo else val
        if isinstance(val, str):
            s = val.strip().split(".")[0]
            for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%d-%b-%Y", "%d/%m/%Y"):
                try:
                    return datetime.strptime(s, fmt)
                except Exception:
                    continue
        return None

    reg_len = None
    w = None
    if whois and dns_ok:
        try:
            w = whois.whois(host)
            for key in ("creation_date", "created", "created_date"):
                cd = (w or {}).get(key)
                if isinstance(cd, list):
                    cd = cd[0]
                cd = _parse_date(cd)
                if cd is not None:
                    reg_len = (datetime.now() - cd).days
                    break
        except Exception as e:
            logging.info(f"whois failed for {host}: {e}")
    if reg_len is None:
        f["Domain_registeration_length"] = 1
        f["age_of_domain"] = 1
        if not is_https:
            f["Abnormal_URL"] = 1
    else:
        f["Domain_registeration_length"] = 1 if reg_len < 365 else -1
        f["age_of_domain"] = 1 if reg_len < 180 else -1
        f["Abnormal_URL"] = -1

    # ---- Fetch page HTML -----------------------------------------------------
    html, resp = "", None
    try:
        resp = requests.get(url, timeout=10, headers={"User-Agent": "Mozilla/5.0"}, allow_redirects=True)
        resp.raise_for_status()
        html = resp.text
    except Exception as e:
        logging.info(f"page fetch failed for {url}: {e}")
        f["Redirect"] = 0 if resp is not None and resp.history else 1
        f["Google_Index"] = 1

    # If no HTML could be fetched, fill content features neutrally and return
    if BeautifulSoup is None or not html:
        f.setdefault("Request_URL", -1)
        f.setdefault("URL_of_Anchor", -1)
        f.setdefault("Links_in_tags", -1)
        f.setdefault("SFH", -1)
        f.setdefault("Submitting_to_email", -1)
        if reg_len is not None:
            f["Abnormal_URL"] = -1
        return f

    soup = BeautifulSoup(html, "html.parser")
    if not soup.title or not (soup.title.string or "").strip():
        f["Abnormal_URL"] = 1

    try:
        final_host = (urlparse(resp.url).hostname or "").lower()
        if resp.history and final_host != host and len(resp.history) > 1:
            f["Redirect"] = 1
        elif resp.history:
            f["Redirect"] = 0
    except Exception:
        pass

    # External vs internal URLs
    def is_internal(link_host):
        if not link_host:
            return True
        return host in link_host or link_host in host or link_host.endswith("." + host.split(".")[-2] if "." in host else False)

    all_links = []
    for a in soup.find_all("a", href=True):
        h = (urlparse(a["href"]).hostname or "").lower() if "http" in a["href"][:8] else None
        if a["href"].startswith(("javascript:", "mailto:", "#")):
            all_links.append((None, a["href"]))
            continue
        all_links.append((h, a["href"]))

    total = max(len(all_links), 1)
    ext = sum(1 for h, href in all_links if h and not is_internal(h))
    mailto = sum(1 for h, href in all_links if href.startswith("mailto:"))
    js_anchors = sum(1 for h, href in all_links if href.startswith("javascript:"))
    blank = sum(1 for h, href in all_links if href in ("#_blank", "#"))
    request_ext = 0
    total_req = 0
    for tag in soup.find_all(["img", "script", "iframe", "embed", "audio", "video", "source", "link"]):
        src = tag.get("src") or tag.get("href") or ""
        if src.startswith("//"):
            src = "http:" + src
        if src.startswith("http"):
            total_req += 1
            rh = (urlparse(src).hostname or "").lower()
            if rh and not is_internal(rh):
                request_ext += 1

    f["Request_URL"] = 1 if total_req and request_ext / max(total_req, 1) > 0.5 else (0 if total_req and request_ext / max(total_req, 1) > 0.22 else -1)

    ratio = (ext + mailto + js_anchors + blank) / total
    f["URL_of_Anchor"] = 1 if ratio >= 0.31 else (0 if ratio >= 0.17 else -1)

    meta_script = [l.get("href", "") + l.get("src", "") for l in soup.find_all(["link", "script"]) if l.get("href") or l.get("src")]
    ms_ext = sum(1 for s in meta_script if "http" in s and urlparse(s).hostname and not is_internal(urlparse(s).hostname))
    f["Links_in_tags"] = 1 if meta_script and ms_ext / len(meta_script) > 0.5 else (0 if meta_script and ms_ext / len(meta_script) > 0.17 else -1)

    for form in soup.find_all("form"):
        action = (form.get("action") or "").strip()
        if not action or action == "about:blank":
            f["SFH"] = 1
            break
        if action.startswith("javascript:"):
            f["SFH"] = 0
            continue
        fh = urlparse(action).hostname if "http" in action[:8] else None
        if fh and not is_internal(fh):
            f["SFH"] = 1
        else:
            f["SFH"] = min(f["SFH"], 0)
        mail_form = bool(form.find("input", {"type": "email"})) or "mail" in action.lower()
        if mail_form:
            f["Submitting_to_email"] = 1
    # mouseover / right click / popup / iframe
    raw = html.lower()
    f["on_mouseover"] = 1 if "onmouseover" in raw and ("window.status" in raw or "location" in raw) else -1
    f["RightClick"] = 1 if re.search(r"(contextmenu|oncontextmenu)", raw) and ("preventdefault" in raw or "false" in raw) else -1
    f["popUpWidnow"] = 1 if ("window.open" in raw and 'align="justify"' not in raw) else -1
    # hidden iframe: only flag when an actual <iframe> element exists AND it is hidden/tiny
    hidden_iframe = False
    for ifr in soup.find_all("iframe"):
        style = (ifr.get("style") or "").replace(" ", "").lower()
        width = str(ifr.get("width") or "")
        height = str(ifr.get("height") or "")
        attrs = " ".join(str(v) for v in ifr.attrs.values()).lower()
        if ("display:none" in style or "visibility:hidden" in style
                or "hidden" in attrs or (width.isdigit() and int(width) <= 2)
                or (height.isdigit() and int(height) <= 2)):
            hidden_iframe = True
            break
    f["Iframe"] = 1 if hidden_iframe else -1

    # Links pointing to page
    f["Links_pointing_to_page"] = 1 if len(all_links) == 0 else (0 if len(all_links) <= 2 else -1)
    f["statistical_report"] = 1 if any(x in host for x in ("feedback", "review", "complaint", "report", "survey")) else -1

    # web traffic / page rank / google index heuristics (no external APIs required)
    if f["Google_Index"] != 1:
        # domain with long registration + popular-looking TLD => assume indexed
        f["Google_Index"] = -1 if reg_len is not None and reg_len > 730 else 0
    if f["web_traffic"] != 1:
        f["web_traffic"] = -1 if reg_len is not None and reg_len > 730 else 0
    if f["Page_Rank"] != 1:
        f["Page_Rank"] = -1 if reg_len is not None and reg_len > 730 else 0

    return f





def get_site_info(url: str) -> dict:
    """Collect human-readable details about the site: page, server, DNS, WHOIS, SSL."""
    url = _norm(url)
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    info = {
        "url": url,
        "domain": host,
        "scheme": (parsed.scheme or "").upper() or "UNKNOWN",
        "ip_address": None,
        "server": None,
        "page_title": None,
        "status_code": None,
        "redirected_to": None,
        "redirect_chain": [],
        "ssl_issuer": None,
        "ssl_valid_until": None,
        "domain_registrar": None,
        "domain_created": None,
        "domain_age_days": None,
        "country": None,
    }

    # DNS
    try:
        info["ip_address"] = socket.gethostbyname(host)
    except Exception:
        pass

    # WHOIS
    if whois:
        try:
            w = whois.whois(host)
            if w:
                info["domain_registrar"] = (w.get("registrar") or None)
                cd = w.get("creation_date")
                if isinstance(cd, list):
                    cd = cd[0]
                if isinstance(cd, str):
                    for fmt in ("%Y-%m-%d %H:%M:%S%z", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d", "%d-%b-%Y"):
                        try:
                            cd = datetime.strptime(cd.split(".")[0].replace("+00:00", "").strip() if "+00:00" in cd else cd, fmt)
                            break
                        except Exception:
                            continue
                if isinstance(cd, datetime):
                    if cd.tzinfo is not None:
                        cd = cd.replace(tzinfo=None)
                    info["domain_created"] = cd.strftime("%Y-%m-%d")
                    info["domain_age_days"] = (datetime.now() - cd).days
                cc = w.get("country")
                if isinstance(cc, list):
                    cc = cc[0]
                if isinstance(cc, dict):
                    cc = list(cc.values())[0] if cc else None
                info["country"] = cc
        except Exception as e:
            logging.info(f"whois info failed for {host}: {e}")

    # HTTP fetch
    try:
        resp = requests.get(url, timeout=10, headers={"User-Agent": "Mozilla/5.0"}, allow_redirects=True)
        info["status_code"] = resp.status_code
        srv = resp.headers.get("Server")
        if srv:
            info["server"] = srv
        title = re.search(r"<title[^>]*>(.*?)</title>", resp.text[:20000], re.S | re.I)
        if title:
            info["page_title"] = title.group(1).strip()[:120]
        if resp.history:
            info["redirect_chain"] = [f"{r.status_code} -> {r.url}" for r in resp.history] + [f"{resp.status_code} -> {resp.url}"]
            if (urlparse(resp.url).hostname or "").lower() != host:
                info["redirected_to"] = resp.url
    except Exception as e:
        logging.info(f"site info fetch failed for {url}: {e}")

    # SSL certificate
    if parsed.scheme == "https" and info["ip_address"]:
        try:
            from cryptography import x509
            ctx = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=6) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ss:
                    der = ss.getpeercert(binary_form=True)
            pem = ssl.DER_cert_to_PEM_cert(der)
            c = x509.load_pem_x509_certificate(pem.encode())
            info["ssl_issuer"] = c.issuer.rfc4514_string()[:120]
            info["ssl_valid_until"] = c.not_valid_after_utc.strftime("%Y-%m-%d")
        except Exception as e:
            logging.info(f"ssl info failed for {host}: {e}")

    return info
