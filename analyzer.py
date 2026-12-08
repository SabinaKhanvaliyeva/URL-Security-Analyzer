
from urllib.parse import urlparse
import re
import ipaddress


def analyze_url(url):
    result = {
        "score": 0,
        "checks": [],
        "risk": "",
        "color": ""
    }

    url = url.strip()

    # URL formatının yoxlanılması
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    domain = parsed.hostname or ""

    if not domain:
        return {
            "score": 100,
            "checks": ["Etibarsız URL formatı"],
            "risk": "YÜKSƏK",
            "color": "red"
        }

    # 1. HTTPS yoxlanılması
    if parsed.scheme == "https":
        result["checks"].append("HTTPS istifadə olunur")
    else:
        result["score"] += 20
        result["checks"].append("HTTPS istifadə edilmir")

    # 2. IP ünvanı yoxlanılması
    try:
        ipaddress.ip_address(domain)
        result["score"] += 25
        result["checks"].append("Domen əvəzinə IP ünvanı istifadə olunur")
    except ValueError:
        result["checks"].append("Domen adı istifadə olunur")

    # 3. Şübhəli sözlərin yoxlanılması
    suspicious_words = [
        "login", "verify", "free",
        "update", "password", "secure"
    ]

    found = [word for word in suspicious_words if word in url.lower()]

    if found:
        result["score"] += min(len(found) * 10, 30)
        result["checks"].append(
            "Şübhəli sözlər: " + ", ".join(found)
        )
    else:
        result["checks"].append("Şübhəli söz aşkarlanmadı")

    # 4. URL uzunluğunun yoxlanılması
    if len(url) > 100:
        result["score"] += 15
        result["checks"].append("URL həddindən artıq uzundur")
    else:
        result["checks"].append("URL uzunluğu normaldır")

    # 5. Şübhəli simvolların yoxlanılması
    if "@" in url:
        result["score"] += 20
        result["checks"].append("@ simvolu aşkarlandı")
    else:
        result["checks"].append("@ simvolu yoxdur")

    # Risk səviyyəsinin müəyyən edilməsi
    result["score"] = min(result["score"], 100)

    if result["score"] <= 30:
        result["risk"] = "AŞAĞI"
        result["color"] = "green"

    elif result["score"] <= 60:
        result["risk"] = "ORTA"
        result["color"] = "orange"

    else:
        result["risk"] = "YÜKSƏK"
        result["color"] = "red"

    return result
