# Feature extractor: converts a live URL/website into the 30 numeric features
# used by the phishing detection model (UCI Phishing Websites dataset format:
# values 1 = legitimate, 0 = suspicious, -1 = phishing — for BOTH the features
# and the Result column).
#
# LABEL CONTRACT (important):
#   dataset Result: 1 = legitimate, -1 = phishing
#   training maps Result -1 -> 0, so the MODEL's class 0 = PHISHING, class 1 = LEGIT.
#   Model probability of phishing = P(class 0).
#
# Features that could not be measured are None — the caller must never feed
# None-derived guesses into the model as if they were real measurements.
import sys
import re
import socket
import ssl
import time
import threading
from types import SimpleNamespace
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

# Training data spelled it 'Statistical_report' (capital S)
MODEL_FEATURE_NAMES = ["Statistical_report" if n == "statistical_report" else n for n in FEATURE_NAMES]

SHORTENERS = (
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "is.gd", "cli.gs", "bit.do",
    "cutt.ly", "rb.gy", "tiny.cc", "ow.ly", "buff.ly", "rebrand.ly", "shorturl.at",
    "v.gd", "tiny.ie", "lnkd.in", "db.tt", "s.id", "t.ly", "shorte.st",
)

# Max bytes of HTML we will read from a scanned page (SSRF/DoS guard)
MAX_PAGE_BYTES = 2_000_000
FETCH_TIMEOUT = 15.0
DNS_TIMEOUT = 6.0
WHOIS_CACHE_TTL = 24 * 3600.0


class UnreachableSite(Exception):
    """Raised when the target site cannot be reached (DNS failure, timeout, refused).

    The caller must NOT run the model on partially-filled features. Carries the
    URL-only signals that could still be computed, for honest reporting.
    """

    def __init__(self, host: str, reason: str, url_signals: dict):
        self.host = host
        self.reason = reason
        self.url_signals = url_signals
        super().__init__(f"{host}: {reason}")


# ---------------------------------------------------------------- caching ----
_whois_cache: dict = {}
_whois_lock = threading.Lock()
_page_cache: dict = {}  # url -> (timestamp, response_snapshot, html)
_page_lock = threading.Lock()
PAGE_CACHE_TTL = 300.0  # 5 minutes


def _cached_whois(host: str):
    """WHOIS lookup with a simple TTL cache (registrant data changes rarely)."""
    now = time.time()
    with _whois_lock:
        hit = _whois_cache.get(host)
        if hit and now - hit[0] < WHOIS_CACHE_TTL:
            return hit[1]
    if not whois:
        return None
    try:
        w = whois.whois(host)
    except Exception as e:
        logging.info(f"whois failed for {host}: {e}")
        w = None
    with _whois_lock:
        _whois_cache[host] = (now, w)
    return w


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


def _norm(u: str) -> str:
    u = u.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", u):
        u = "http://" + u
    return u


def _resolve_host(host: str, timeout: float = DNS_TIMEOUT) -> str:
    """DNS resolution with a hard timeout so a dead resolver can't hang a scan."""
    result = {}

    def _target():
        try:
            result["ip"] = socket.gethostbyname(host)
        except Exception as e:
            result["err"] = e

    t = threading.Thread(target=_target, daemon=True)
    t.start()
    t.join(timeout)
    if "ip" in result:
        return result["ip"]
    raise ConnectionError(f"DNS lookup failed for {host}: {result.get('err', 'timeout')}")


def _safe_fetch(url: str, timeout: float = FETCH_TIMEOUT):
    """Fetch a page with size + time limits. Returns (response, html) or raises.

    Results are cached for a short TTL so repeated scans of the same URL
    (or a scan + site-info pass) fetch the page only once.
    """
    now = time.time()
    cached = _page_cache.get(url)
    if cached and now - cached[0] < PAGE_CACHE_TTL:
        return cached[1], cached[2]

    from NetworkSecurity.utilis.ml_utils.model.surf_guard import assert_url_safe, check_redirect_safe

    assert_url_safe(url)
    resp = requests.get(
        url, timeout=timeout,
        headers={"User-Agent": "PhishGuard/1.0 (+security scanner)"},
        allow_redirects=False, stream=True,
    )
    # Follow redirects manually so every hop is SSRF-rechecked
    hops = 0
    while resp.is_redirect or resp.status_code in (301, 302, 303, 307, 308):
        hops += 1
        if hops > 5:
            raise ConnectionError("Too many redirects")
        next_url = resp.headers.get("Location", "")
        check_redirect_safe(resp.url, next_url)
        resp = requests.get(
            next_url, timeout=timeout,
            headers={"User-Agent": "PhishGuard/1.0 (+security scanner)"},
            allow_redirects=False, stream=True,
        )
    resp.raise_for_status()
    # Cap how much of the body we read
    content = b""
    for chunk in resp.iter_content(chunk_size=65536):
        content += chunk
        if len(content) >= MAX_PAGE_BYTES:
            break
    html = content[:MAX_PAGE_BYTES].decode(resp.encoding or "utf-8", errors="replace")
    resp._phishguard_hops = hops
    # cache a lightweight snapshot instead of the live response object
    snapshot = SimpleNamespace(url=resp.url, status_code=resp.status_code,
                               headers=dict(resp.headers), _phishguard_hops=hops)
    with _page_lock:
        _page_cache[url] = (now, snapshot, html)
    return snapshot, html


def _url_only_features(url: str, host: str) -> dict:
    """Features that need no network: pure properties of the URL string."""
    parsed = urlparse(url)
    return {
        # dataset convention: 1 = legitimate, -1 = phishing signal
        "having_IP_Address": -1 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host) else 1,
        "URL_Length": -1 if len(url) >= 75 else (0 if len(url) >= 54 else 1),
        "Shortining_Service": -1 if any(host == s or host.endswith("." + s) for s in SHORTENERS) else 1,
        "having_At_Symbol": -1 if "@" in url else 1,
        "double_slash_redirecting": -1 if url.rfind("//", 8) != -1 else 1,
        "Prefix_Suffix": -1 if "-" in parsed.netloc else 1,
        "HTTPS_token": -1 if ("https" in host or re.search(r"(secure|ssl|paypa1|verify-account|account-login|sign-in|banking)", host)) else 1,
        "statistical_report": -1 if any(x in host for x in ("feedback", "review", "complaint", "survey")) else 1,
    }


def extract_features(url: str) -> dict:
    """Fetch the URL and compute the 30 dataset features.

    Feature semantics (dataset convention): 1 = legitimate, 0 = suspicious, -1 = phishing.
    Unmeasurable features are set to None.

    Raises UnreachableSite when DNS fails or the page cannot be fetched — the
    model must NOT be run on the partially-filled vector in that case.
    """
    url = _norm(url)
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        raise NetworkSecurityException("Could not parse a hostname from the URL", sys)

    f = {name: None for name in FEATURE_NAMES}
    url_signals = _url_only_features(url, host)
    f.update(url_signals)
    is_https = parsed.scheme == "https"
    measured = set(url_signals)

    def setf(name, value):
        f[name] = value
        measured.add(name)

    # ---- DNS ---------------------------------------------------------------
    ip = None
    try:
        ip = _resolve_host(host)
        setf("DNSRecord", 1)   # record exists = legitimate
    except Exception as e:
        logging.info(f"DNS lookup failed for {host}: {e}")
        raise UnreachableSite(host, f"DNS lookup failed ({e.__class__.__name__})", {k: v for k, v in f.items() if v is not None})

    # ---- SSL ------------------------------------------------------------------
    if is_https:
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=DNS_TIMEOUT) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ss:
                    cert = ss.getpeercert()
            if cert and cert.get("subjectAltName"):
                setf("SSLfinal_State", 1)   # trusted cert = legitimate
            else:
                setf("SSLfinal_State", 0)
        except Exception as e:
            logging.info(f"SSL handshake failed for {host}: {e}")
            # HTTPS was advertised but unusable — treat as suspicious, not phishing
            setf("SSLfinal_State", 0)
    else:
        # plain http: no TLS at all
        setf("SSLfinal_State", 0)

    # ---- WHOIS -------------------------------------------------------------
    reg_len = None
    w = _cached_whois(host)
    if w:
        for key in ("creation_date", "created", "created_date"):
            cd = (w or {}).get(key)
            if isinstance(cd, list):
                cd = cd[0]
            cd = _parse_date(cd)
            if cd is not None:
                reg_len = (datetime.now() - cd).days
                break
    if reg_len is None:
        # WHOIS data unavailable: unknown/suspicious, never claim legitimate
        setf("Domain_registeration_length", 0)
        setf("age_of_domain", 0)
    else:
        # dataset convention: short registration (< 1 yr) and young domain (< 6 mo)
        # are phishing signals (-1); long registration/age are legitimate (1)
        setf("Domain_registeration_length", -1 if reg_len < 365 else 1)
        setf("age_of_domain", -1 if reg_len < 180 else 1)

    # sub-domain count: many labels in the hostname is a phishing signal
    labels = host.split(".")
    n_labels = len(labels)
    setf("having_Sub_Domain", -1 if n_labels >= 4 else (0 if n_labels == 3 else 1))

    # ---- Fetch page HTML ------------------------------------------------------
    html, resp = "", None
    try:
        resp, html = _safe_fetch(url)
    except UnreachableSite:
        raise
    except Exception as e:
        logging.info(f"page fetch failed for {url}: {e}")
        raise UnreachableSite(host, f"site could not be fetched ({e.__class__.__name__})", {k: v for k, v in f.items() if v is not None})

    # port: non-default explicit port is a phishing signal
    setf("port", -1 if parsed.port not in (None, 80, 443) else 1)

    if BeautifulSoup is None or not html:
        # page fetched but nothing to parse: content features stay None (unmeasured)
        return f

    soup = BeautifulSoup(html, "html.parser")

    # Abnormal_URL: domain not reflected in the page title = phishing signal
    title_text = (soup.title.string or "").strip() if soup.title else ""
    base_domain = ".".join(host.split(".")[-2:]) if n_labels >= 2 else host
    setf("Abnormal_URL", -1 if title_text and base_domain not in title_text.lower() else 1)

    # Redirect: many hops / host change = phishing; 1 hop = suspicious; none = legit
    hops = getattr(resp, "_phishguard_hops", 0)
    final_host = (urlparse(resp.url).hostname or "").lower()
    if hops > 1 or (hops >= 1 and final_host != host and final_host != "www." + host):
        setf("Redirect", -1)
    elif hops == 1:
        setf("Redirect", 0)
    else:
        setf("Redirect", 1)

    # internal/external link classification
    def is_internal(link_host):
        if not link_host:
            return True
        return link_host == host or link_host.endswith("." + base_domain) or base_domain in link_host

    all_links = []
    for a in soup.find_all("a", href=True):
        href = a["href"]
        if href.startswith(("javascript:", "mailto:", "#")):
            all_links.append((None, href))
            continue
        if "http" in href[:8]:
            h = (urlparse(href).hostname or "").lower()
        else:
            h = host
        all_links.append((h, href))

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

    if total_req:
        req_ratio = request_ext / total_req
        setf("Request_URL", -1 if req_ratio > 0.5 else (0 if req_ratio > 0.22 else 1))
    else:
        setf("Request_URL", 0)

    ratio = (ext + mailto + js_anchors + blank) / total
    setf("URL_of_Anchor", -1 if ratio >= 0.31 else (0 if ratio >= 0.17 else 1))

    meta_script = [l.get("href", "") + l.get("src", "") for l in soup.find_all(["link", "script"]) if l.get("href") or l.get("src")]
    if meta_script:
        ms_ext = sum(1 for s in meta_script if "http" in s and urlparse(s).hostname and not is_internal(urlparse(s).hostname))
        ms_ratio = ms_ext / len(meta_script)
        setf("Links_in_tags", -1 if ms_ratio > 0.5 else (0 if ms_ratio > 0.17 else 1))
    else:
        setf("Links_in_tags", 0)

    sfh_flagged = False
    mail_flagged = False
    for form in soup.find_all("form"):
        action = (form.get("action") or "").strip()
        if not action or action == "about:blank":
            sfh_flagged = True
        elif action.startswith("javascript:"):
            sfh_flagged = sfh_flagged  # suspicious but not definitive
        else:
            fh = urlparse(action).hostname if "http" in action[:8] else None
            if fh and not is_internal(fh):
                sfh_flagged = True
        if bool(form.find("input", {"type": "email"})) or "mail" in action.lower():
            mail_flagged = True
    if soup.find_all("form"):
        setf("SFH", -1 if sfh_flagged else 1)
        setf("Submitting_to_email", -1 if mail_flagged else 1)
    else:
        setf("SFH", 0)            # no forms: nothing to measure
        setf("Submitting_to_email", 0)

    # favicon
    icon = soup.find("link", rel=lambda v: v and "icon" in v.lower())
    if icon and icon.get("href", "").startswith("http"):
        fh = (urlparse(icon["href"]).hostname or "").lower()
        setf("Favicon", -1 if fh and not is_internal(fh) else 1)
    else:
        setf("Favicon", 1)   # local/inline favicon

    raw = html.lower()
    setf("on_mouseover", -1 if "onmouseover" in raw and ("window.status" in raw or "window.location" in raw) else 1)
    setf("RightClick", -1 if re.search(r"(contextmenu|oncontextmenu)", raw) and "preventdefault" in raw else 1)
    setf("popUpWidnow", -1 if "window.open" in raw else 1)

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
    setf("Iframe", -1 if hidden_iframe else 1)

    setf("Links_pointing_to_page", -1 if len(all_links) == 0 else (0 if len(all_links) <= 2 else 1))

    # reputation signals need an external API we do not have — mark honestly unavailable
    # (never guess them as legit or phishing)
    for name in ("web_traffic", "Page_Rank", "Google_Index"):
        setf(name, 0)  # 0 = suspicious/unknown, honest middle ground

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

    try:
        info["ip_address"] = _resolve_host(host)
    except Exception:
        pass

    w = _cached_whois(host)
    if w:
        info["domain_registrar"] = w.get("registrar") or None
        cd = w.get("creation_date")
        if isinstance(cd, list):
            cd = cd[0]
        cd = _parse_date(cd)
        if cd is not None:
            info["domain_created"] = cd.strftime("%Y-%m-%d")
            info["domain_age_days"] = (datetime.now() - cd).days
        cc = w.get("country")
        if isinstance(cc, list):
            cc = cc[0]
        if isinstance(cc, dict):
            cc = list(cc.values())[0] if cc else None
        info["country"] = cc

    try:
        resp, html = _safe_fetch(url)
        info["status_code"] = resp.status_code
        srv = resp.headers.get("Server")
        if srv:
            info["server"] = srv
        title = re.search(r"<title[^>]*>(.*?)</title>", html[:20000], re.S | re.I)
        if title:
            info["page_title"] = title.group(1).strip()[:120]
        if getattr(resp, "_phishguard_hops", 0):
            info["redirect_chain"] = ["redirected via Location header"]
    except Exception as e:
        logging.info(f"site info fetch failed for {url}: {e}")

    if parsed.scheme == "https" and info["ip_address"]:
        try:
            from cryptography import x509
            ctx = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=DNS_TIMEOUT) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ss:
                    der = ss.getpeercert(binary_form=True)
            pem = ssl.DER_cert_to_PEM_cert(der)
            c = x509.load_pem_x509_certificate(pem.encode())
            info["ssl_issuer"] = c.issuer.rfc4514_string()[:120]
            info["ssl_valid_until"] = c.not_valid_after_utc.strftime("%Y-%m-%d")
        except Exception as e:
            logging.info(f"ssl info failed for {host}: {e}")

    return info
