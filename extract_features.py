from urllib.parse import urlparse

# extract_features.py
from urllib.parse import urlparse
import re
import socket

try:
    import requests
    from bs4 import BeautifulSoup
except Exception:
    requests = None
    BeautifulSoup = None

try:
    import whois
except Exception:
    whois = None


SHORTENERS = {
    "bit.ly","tinyurl.com","goo.gl","ow.ly","t.co","tiny.cc","is.gd","buff.ly","adf.ly",
    "bit.do","mcaf.ee","shorturl.at","rebrand.ly","su.pr","clk.im"
}

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "update", "account", "auth",
    "bank", "paypal", "sbi", "confirm", "reset"
]

def count_suspicious_words(url):
    url = url.lower()
    count = 0
    for word in SUSPICIOUS_KEYWORDS:
        if word in url:
            count += 1
    return count


from urllib.parse import urlparse

def has_many_subdomains(url):
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = parsed.netloc.lower()

    # remove www
    if host.startswith("www."):
        host = host[4:]

    parts = host.split(".")

    # real domains usually have 2 or 3 parts
    return 1 if len(parts) > 3 else 0


# ---------- Helper heuristics ----------
def _has_ip_in_url(url):
    netloc = urlparse(url if '://' in url else 'http://' + url).netloc
    if re.match(r'^\d+\.\d+\.\d+\.\d+$', netloc):
        return 1
    return -1


def _url_length(url):
    L = len(url)
    if L < 54:
        return -1
    if 54 <= L <= 75:
        return 0
    return 1


def _shortening_service(url):
    netloc = urlparse(url if '://' in url else 'http://' + url).netloc.lower()
    return 1 if any(s in netloc for s in SHORTENERS) else -1


def _has_at_symbol(url):
    return 1 if "@" in url else -1


# ✅ FIXED
def _double_slash_redirecting(url):
    u = url if '://' in url else 'http://' + url
    return 1 if u.rfind('//') > 7 else -1


def _prefix_suffix(netloc):
    return 1 if '-' in netloc else -1


def _subdomain_count(netloc):
    parts = netloc.split('.')
    if len(parts) <= 2:
        return -1
    if len(parts) == 3:
        return 0
    return 1


def _ssl_final_state(parsed):
    return 1 if parsed.scheme == "https" else -1


# ---------- SAFE FALLBACK = 0 ----------
def _domain_registration_length(domain):
    if whois is None:
        return 0
    try:
        w = whois.whois(domain)
        cd = w.creation_date
        exp = w.expiration_date
        if isinstance(cd, list): cd = cd[0]
        if isinstance(exp, list): exp = exp[0]
        if not cd or not exp:
            return 0
        return 1 if (exp.year - cd.year) <= 1 else -1
    except:
        return 0


def _favicon_check(soup, domain):
    if soup is None:
        return 0
    icon = soup.find("link", rel=lambda r: r and "icon" in r.lower())
    if icon and icon.get("href"):
        return -1
    return 1


def _port(parsed):
    if ':' in parsed.netloc:
        return 1
    return -1


def _https_token_in_url(url):
    parsed = urlparse(url if '://' in url else 'http://' + url)
    return 1 if "https" in parsed.netloc.lower() and parsed.scheme != "https" else -1


def _analyze_html(url):
    if not requests or not BeautifulSoup:
        return None
    try:
        r = requests.get(url, timeout=5, headers={"User-Agent": "Mozilla/5.0"})
        return BeautifulSoup(r.text, "html.parser")
    except:
        return None


def _request_url_feature(soup, domain):
    return 0 if soup is None else -1


def _url_of_anchor(soup, domain):
    return 0 if soup is None else -1


def _links_in_tags(soup, domain):
    return 0 if soup is None else -1


def _sfh(soup, domain):
    return 0 if soup is None else -1


def _submitting_to_email(soup):
    return -1 if soup is None else -1


def _abnormal_url(url, domain):
    return 1 if len(domain) > 75 else -1


def _redirects_count(url):
    return 0


def _on_mouseover(soup):
    return 0


def _right_click(soup):
    return 0


def _popup_window(soup):
    return 0


def _iframe(soup):
    return 0


def _age_of_domain(domain):
    if whois is None:
        return 0
    try:
        w = whois.whois(domain)
        cd = w.creation_date
        if isinstance(cd, list): cd = cd[0]
        if not cd:
            return 0
        return -1
    except:
        return 0


def _dns_record(domain):
    try:
        socket.gethostbyname(domain)
        return -1
    except:
        return 1


def extract_url_features(url):
    target = url if "://" in url else "http://" + url
    parsed = urlparse(target)
    domain = parsed.netloc.lower()

    soup = _analyze_html(target)

    features = [
        _has_ip_in_url(target),
        _url_length(target),
        _shortening_service(target),
        _has_at_symbol(target),
        _double_slash_redirecting(target),
        _prefix_suffix(domain),
        _subdomain_count(domain),
        _ssl_final_state(parsed),
        _domain_registration_length(domain),
        _favicon_check(soup, domain),
        _port(parsed),
        _https_token_in_url(target),
        _request_url_feature(soup, domain),
        _url_of_anchor(soup, domain),
        _links_in_tags(soup, domain),
        _sfh(soup, domain),
        _submitting_to_email(soup),
        _abnormal_url(target, domain),
        _redirects_count(target),
        _on_mouseover(soup),
        _right_click(soup),
        _popup_window(soup),
        _iframe(soup),
        _age_of_domain(domain),
        _dns_record(domain)
    ]
    
    features.append(count_suspicious_words(url))

    features.append(has_many_subdomains(url))

    print("Total features:", len(features))

    return features



if __name__ == "__main__":
    tests = [
        "https://www.google.com",
        "https://github.com",
        "http://192.168.1.55/login",
        "https://bit.ly/abc"
    ]
    for t in tests:
        print(t, extract_url_features(t))
        

