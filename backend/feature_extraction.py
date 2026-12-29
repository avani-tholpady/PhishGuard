"""
feature_extraction.py
Extracts 12 URL-computable features for phishing detection.
Feature order and column names MUST match what the model was trained on.
"""
import re
from urllib.parse import urlparse
import pandas as pd

SHORTENERS = {
    'bit.ly','goo.gl','tinyurl.com','ow.ly','t.co','is.gd','buff.ly',
    'adf.ly','bit.do','mcaf.ee','su.pr','twit.ac','shorte.st','rb.gy',
    'cutt.ly','shorturl.at','tiny.cc'
}

SECOND_LEVEL_TLDS = {
    'co.uk','org.uk','gov.uk','ac.uk','me.uk','net.uk',
    'co.in','net.in','org.in','gov.in','ac.in','edu.in','res.in','gen.in',
    'co.jp','ne.jp','or.jp','ac.jp','go.jp',
    'com.au','net.au','org.au','edu.au','gov.au',
    'co.nz','org.nz','net.nz','com.br','org.br','net.br',
    'co.za','org.za','com.sg','com.hk','co.kr','com.mx',
    'co.id','com.tr','com.ar','com.cn','com.tw','com.pk',
    'com.my','com.ph','co.th','com.vn','com.eg','com.ng',
}

def get_registered_domain(domain: str) -> str:
    """Extracts the registered brand label, accounting for multi-part ccTLDs."""
    parts = [p for p in domain.lower().split('.') if p]
    if len(parts) >= 3 and f"{parts[-2]}.{parts[-1]}" in SECOND_LEVEL_TLDS:
        return parts[-3]
    if len(parts) >= 2:
        return parts[-2]
    return domain.lower()

# Suspicious words commonly used in phishing URLs
SUSPICIOUS_KEYWORDS = [
    'login', 'signin', 'verify', 'verification', 'update', 'secure',
    'security', 'account', 'banking', 'confirm', 'password', 'credential',
    'wallet', 'support', 'helpdesk', 'recover', 'unlock', 'alert',
    'suspend', 'limited', 'unusual', 'validate', 'authenticate',
]

FEATURE_COLS = [
    'having_IPhaving_IP_Address ',
    'URLURL_Length ',
    'Shortining_Service ',
    'having_At_Symbol ',
    'double_slash_redirecting ',
    'Prefix_Suffix ',
    'having_Sub_Domain ',
    'HTTPS_token ',
    'port ',
    'suspicious_keywords',
    'excessive_dots',
    'long_subdomain',
]

def extract_features(url: str) -> pd.DataFrame:
    """
    Returns a single-row DataFrame with the 9 URL-computable features.
    Encoding: 1 = phishing indicator, -1 = legitimate indicator, 0 = suspicious
    """
    parsed = urlparse(url)
    netloc = (parsed.netloc or '').lower()
    domain_no_port = (parsed.hostname or netloc.split('@')[-1].split(':')[0]).lower().rstrip('.')
    path = parsed.path

    # 1. IP address in URL hostname
    ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    has_ip = bool(re.match(ip_pattern, domain_no_port))
    f1 = 1 if has_ip else -1

    # 2. URL length  (< 54 = legit, 54-75 = suspicious, > 75 = phishing)
    url_len = len(url)
    if url_len < 54:
        f2 = -1
    elif url_len <= 75:
        f2 = 0
    else:
        f2 = 1

    # 3. URL shortening service
    is_short = any(domain_no_port == s or domain_no_port.endswith('.' + s) for s in SHORTENERS)
    f3 = 1 if is_short else -1

    # 4. @ symbol in authority/netloc (browser ignores text before @)
    f4 = 1 if '@' in netloc else -1

    # 5. Double slash in path (redirect)
    f5 = 1 if '//' in path else -1

    # 6. Dash/prefix-suffix in domain
    f6 = 1 if '-' in domain_no_port else -1

    # 7. having_Sub_Domain
    # Relaxed for modern web (accounting for multi-part ccTLDs like .co.uk):
    # 1 or 2 dots (google.com, www.google.com) -> Legitimate (-1)
    # 3 dots (v1.www.google.com) -> Suspicious (0)
    # 4+ dots (login.secure.google.com.evil.net) -> Phishing (1)
    parts = domain_no_port.split('.')
    has_sld = len(parts) >= 3 and f"{parts[-2]}.{parts[-1]}" in SECOND_LEVEL_TLDS
    dot_count = domain_no_port.count('.') - (1 if has_sld else 0)
    if dot_count <= 2:
        f7 = -1
    elif dot_count == 3:
        f7 = 0
    else:
        f7 = 1

    # 8. "https" token used inside domain name (phishing trick)
    f8 = 1 if 'https' in domain_no_port else -1

    # 9. Non-standard port in URL
    try:
        port = parsed.port
        f9 = -1 if port is None or str(port) in {'80', '443'} else 1
    except ValueError:
        f9 = 1

    # 10. Suspicious keywords in URL (login, verify, secure, account, etc.)
    full_url_lower = url.lower()
    f10 = 1 if any(kw in full_url_lower for kw in SUSPICIOUS_KEYWORDS) else -1

    # 11. Excessive dots in domain (> 4 dots = deeply nested subdomain trick)
    dot_count_total = domain_no_port.count('.')
    f11 = 1 if dot_count_total > 4 else -1

    # 12. Unusually long subdomain (> 20 chars before the registered domain)
    suffix_len = 3 if has_sld else 2
    subdomain_part = '.'.join(parts[:-suffix_len]) if len(parts) > suffix_len else ''
    f12 = 1 if len(subdomain_part) > 20 else -1

    row = [f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12]
    return pd.DataFrame([row], columns=FEATURE_COLS)