
import streamlit as st
import socket
import ipaddress
from urllib.parse import urlparse
from datetime import datetime

# ==============================
# PAGE CONFIGURATION
# ==============================

st.set_page_config(
    page_title="URL Security Analyzer",
    page_icon="🛡️",
    layout="wide"
)

# ==============================
# CUSTOM DESIGN
# ==============================

st.markdown("""
<style>
.stApp {
    background-color: #111c30;
    color: #ffffff;
}

h1, h2, h3, h4, p, label {
    color: #ffffff !important;
}

.main-title {
    text-align: center;
    color: #54c9ed !important;
    font-size: 42px;
    font-weight: bold;
}

.subtitle {
    text-align: center;
    color: #cbd5e1 !important;
    font-size: 18px;
    margin-bottom: 45px;
}

.result-card {
    background-color: #1d2d47;
    border: 1px solid #354b69;
    border-radius: 12px;
    padding: 20px;
    margin-bottom: 12px;
}

.low {
    background-color: #d1fae5;
    color: #065f46 !important;
    padding: 18px;
    border-radius: 10px;
    font-weight: bold;
}

.medium {
    background-color: #fef3c7;
    color: #92400e !important;
    padding: 18px;
    border-radius: 10px;
    font-weight: bold;
}

.high {
    background-color: #fee2e2;
    color: #991b1b !important;
    padding: 18px;
    border-radius: 10px;
    font-weight: bold;
}

.check-title {
    color: #ffffff !important;
    font-weight: bold;
    font-size: 18px;
}

.check-description {
    color: #dbeafe !important;
    font-size: 16px;
}

hr {
    border-color: #52647c;
}

.stButton button {
    background-color: #168fca;
    color: white;
    border-radius: 10px;
    height: 48px;
    font-weight: bold;
    border: none;
}

.stButton button:hover {
    background-color: #0876aa;
    color: white;
}
</style>
""", unsafe_allow_html=True)


# ==============================
# SESSION HISTORY
# ==============================

if "history" not in st.session_state:
    st.session_state.history = []


# ==============================
# URL ANALYSIS FUNCTION
# ==============================

def analyze_url(url):

    score = 0
    checks = []

    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    domain = parsed.hostname

    if not domain:
        return None

    def add_check(name, passed, description, points=0):
        nonlocal score

        if not passed:
            score += points

        checks.append({
            "name": name,
            "passed": passed,
            "description": description
        })

    # 1. HTTPS CHECK

    if parsed.scheme == "https":
        add_check(
            "HTTPS yoxlaması",
            True,
            "HTTPS təhlükəsiz bağlantısı istifadə olunur."
        )
    else:
        add_check(
            "HTTPS yoxlaması",
            False,
            "HTTPS istifadə edilmir.",
            20
        )

    # 2. IP ADDRESS CHECK

    try:
        ipaddress.ip_address(domain)
        is_ip = True
    except ValueError:
        is_ip = False

    add_check(
        "IP ünvanı yoxlaması",
        not is_ip,
        "URL IP ünvanı ilə deyil, domen adı ilə göstərilir."
        if not is_ip else
        "Sayt birbaşa IP ünvanı ilə açılır.",
        30
    )

    # 3. SUSPICIOUS KEYWORDS

    keywords = [
        "login",
        "verify",
        "update",
        "secure",
        "banking",
        "free"
    ]

    found_words = [
        word for word in keywords
        if word in url.lower()
    ]

    if found_words:
        score += len(found_words) * 10

    checks.append({
        "name": "Şübhəli sözlərin yoxlanması",
        "passed": len(found_words) == 0,
        "description": (
            "Şübhəli sözlər aşkar edildi: "
            + ", ".join(found_words)
            if found_words else
            "Şübhəli söz aşkar edilmədi."
        )
    })

    # 4. URL LENGTH CHECK

    add_check(
        "URL uzunluğu",
        len(url) <= 100,
        "URL uzunluğu normaldır."
        if len(url) <= 100 else
        "URL həddindən artıq uzundur.",
        10
    )

    # 5. @ SYMBOL CHECK

    add_check(
        "@ simvolu yoxlaması",
        "@" not in url,
        "@ simvolu aşkar edilmədi."
        if "@" not in url else
        "URL daxilində @ simvolu mövcuddur.",
        20
    )

    # 6. SUBDOMAIN CHECK

    subdomains = domain.split(".")

    add_check(
        "Subdomen yoxlaması",
        len(subdomains) <= 3,
        "Subdomen sayı normaldır."
        if len(subdomains) <= 3 else
        "Həddindən artıq subdomen mövcuddur.",
        10
    )

    # 7. PUNYCODE CHECK

    has_punycode = "xn--" in domain.lower()

    add_check(
        "Punycode yoxlaması",
        not has_punycode,
        "Punycode aşkar edilmədi."
        if not has_punycode else
        "Punycode domen aşkar edildi.",
        20
    )

    # 8. DOMAIN EXTENSION CHECK

    suspicious_extensions = [
        ".xyz", ".top", ".click",
        ".work", ".zip", ".tk"
    ]

    suspicious_extension = any(
        domain.lower().endswith(ext)
        for ext in suspicious_extensions
    )

    add_check(
        "Domen sonluğu",
        not suspicious_extension,
        "Domen sonluğu şübhəli siyahıda deyil."
        if not suspicious_extension else
        "Şübhəli domen sonluğu aşkar edildi.",
        15
    )

    # 9. DNS CHECK

    try:
        socket.gethostbyname(domain)

        add_check(
            "DNS yoxlaması",
            True,
            "Domen ünvanı müəyyən edildi."
        )

    except (socket.gaierror, OSError):
        add_check(
            "DNS yoxlaması",
            False,
            "Domen ünvanını müəyyən etmək mümkün olmadı.",
            15
        )

    # ==============================
    # RISK LEVEL
    # ==============================

    score = min(score, 100)

    if score < 30:
        level = "LOW"
        message = "LOW RISK - Ciddi xəbərdarlıq əlamətləri aşkar edilmədi."
        css_class = "low"

    elif score < 60:
        level = "MEDIUM"
        message = "MEDIUM RISK - Şübhəli əlamətlər aşkar edildi."
        css_class = "medium"

    else:
        level = "HIGH"
        message = "HIGH RISK - Yüksək riskli URL əlamətləri aşkar edildi."
        css_class = "high"

    return {
        "url": url,
        "score": score,
        "level": level,
        "message": message,
        "css": css_class,
        "checks": checks,
        "date": datetime.now().strftime("%d.%m.%Y %H:%M")
    }


# ==============================
# HEADER
# ==============================

st.markdown(
    '<h1 class="main-title">🛡️ URL SECURITY ANALYZER</h1>',
    unsafe_allow_html=True
)

st.markdown(
    '<p class="subtitle">Smart URL Threat Detection System</p>',
    unsafe_allow_html=True
)


# ==============================
# URL INPUT
# ==============================

st.subheader("🔎 Enter URL for Security Analysis")

url_input = st.text_input(
    "Website URL",
    placeholder="https://example.com"
)

if st.button("🔍 ANALYZE URL", use_container_width=True):

    if not url_input.strip():
        st.warning("Zəhmət olmasa URL daxil edin.")

    else:
        result = analyze_url(url_input)

        if result is None:
            st.error("Düzgün URL daxil edin.")

        else:
            st.session_state.current_result = result
            st.session_state.history.insert(0, result)


# ==============================
# ANALYSIS RESULTS
# ==============================

if "current_result" in st.session_state:

    result = st.session_state.current_result

    st.divider()

    st.header("📊 Analysis Results")

    col1, col2, col3 = st.columns(3)

    with col1:
        st.metric(
            "Risk Score",
            f"{result['score']}/100"
        )

    with col2:
        st.metric(
            "Risk Level",
            result["level"]
        )

    with col3:
        st.metric(
            "Security Checks",
            len(result["checks"])
        )

    st.progress(result["score"] / 100)

    st.markdown(
        f'<div class="{result["css"]}">'
        f'{result["message"]}'
        f'</div>',
        unsafe_allow_html=True
    )

    # ==============================
    # DETAILED SECURITY CHECKS
    # ==============================

    st.header("🔬 Detailed Security Checks")

    for check in result["checks"]:

        if check["passed"]:
            icon = "✅"
        else:
            icon = "⚠️"

        st.markdown(
            f"""
            <div class="result-card">
                <div class="check-title">
                    {icon} {check["name"]}
                </div>
                <br>
                <div class="check-description">
                    {check["description"]}
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )

    st.caption(
        "Results are based on heuristic URL analysis. "
        "A low score does not guarantee website safety."
    )


# ==============================
# SECURITY STATISTICS
# ==============================

st.divider()

st.header("📈 Security Statistics")

history = st.session_state.history

total = len(history)

low = sum(1 for x in history if x["level"] == "LOW")
medium = sum(1 for x in history if x["level"] == "MEDIUM")
high = sum(1 for x in history if x["level"] == "HIGH")

c1, c2, c3, c4 = st.columns(4)

c1.metric("Total URLs", total)
c2.metric("Low Risk", low)
c3.metric("Medium Risk", medium)
c4.metric("High Risk", high)


# ==============================
# RISK DISTRIBUTION
# ==============================

st.subheader("Risk Distribution")

if total > 0:

    st.write(f"🟢 Low Risk: {low} ({low / total * 100:.1f}%)")
    st.progress(low / total)

    st.write(f"🟡 Medium Risk: {medium} ({medium / total * 100:.1f}%)")
    st.progress(medium / total)

    st.write(f"🔴 High Risk: {high} ({high / total * 100:.1f}%)")
    st.progress(high / total)

else:
    st.info("Hələ analiz edilmiş URL yoxdur.")


# ==============================
# ANALYSIS HISTORY
# ==============================

st.divider()

st.header("📜 Analysis History")

if history:

    for item in history:

        st.markdown(
            f"""
            <div class="result-card">
                <h4>🌐 {item["url"]}</h4>
                <p>Risk Score: {item["score"]}/100</p>
                <p>Risk Level: {item["level"]}</p>
                <p>Time: {item["date"]}</p>
            </div>
            """,
            unsafe_allow_html=True
        )

    if st.button("🗑️ CLEAR HISTORY"):

        st.session_state.history = []

        if "current_result" in st.session_state:
            del st.session_state.current_result

        st.rerun()

else:
    st.info("Analysis history is empty.")


# ==============================
# FOOTER
# ==============================

st.divider()

st.markdown(
    """
    <p style="text-align:center; color:#aab8cc;">
        🛡️ URL Security Analyzer |
        Smart Threat Detection System
    </p>
    """,
    unsafe_allow_html=True
)
