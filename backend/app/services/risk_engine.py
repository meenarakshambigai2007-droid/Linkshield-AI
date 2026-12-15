"""Layer 5: Weighted risk engine and plain-language explanation generator (EN / HI)."""

from __future__ import annotations

from typing import Literal

from app.models import LayerResult, ScanResponse, Verdict

_REASON_TRANSLATIONS_HI: dict[str, str] = {
    "The link uses raw numbers instead of a real website name.": (
        "इस लिंक में असली वेबसाइट के नाम की जगह नंबरों का इस्तेमाल हुआ है।"
    ),
    "The link uses an '@' trick to hide the real destination website.": (
        "यह लिंक '@' का इस्तेमाल करके असली वेबसाइट को छिपा रहा है।"
    ),
    "The website address uses disguised characters to look like another site.": (
        "इस वेबसाइट के पते में नकली अक्षर हैं ताकि यह किसी और साइट जैसी दिखे।"
    ),
    "This is a shortened link that hides where it really goes.": (
        "यह एक छोटा किया गया लिंक है जो असली वेबसाइट को छिपाता है।"
    ),
    "The website ending is commonly used by scam sites.": (
        "इस वेबसाइट का आखिरी हिस्सा अक्सर नकली वेबसाइटों में देखा जाता है।"
    ),
    "The web address uses words like bank, KYC, verify, or prize to lure clicks.": (
        "लिंक में बैंक, KYC, वेरिफाई या इनाम जैसे शब्द लोगों को फंसाने के लिए लिखे हैं।"
    ),
    "The web address has many extra parts before the main name, which is unusual.": (
        "इस वेबसाइट के नाम से पहले कई अतिरिक्त हिस्से जुड़े हैं, जो संदिग्ध है।"
    ),
    "The website name uses multiple dashes, which is common in fake links.": (
        "वेबसाइट के नाम में कई डैश (-) हैं, जो अक्सर नकली लिंक में होते हैं।"
    ),
    "The link is unusually long.": "यह लिंक सामान्य से बहुत लंबा है।",
    "The link connects to an unusual port number.": "यह लिंक एक असामान्य पोर्ट से जुड़ता है।",
    "This website was created very recently, which is common for scams.": (
        "यह वेबसाइट बहुत हाल ही में बनाई गई है, जो अक्सर धोखाधड़ी वाली साइटों में होता है।"
    ),
    "This website is relatively new.": "यह वेबसाइट अभी नई है।",
    "This website's security certificate could not be verified.": (
        "इस वेबसाइट का सुरक्षा प्रमाणपत्र सत्यापित नहीं हो सका।"
    ),
    "This link quietly sends you to a different website.": (
        "यह लिंक आपको चुपचाप किसी दूसरी वेबसाइट पर भेजता है।"
    ),
    "This link points to a private or local network address.": (
        "यह लिंक एक निजी नेटवर्क पते की ओर इशारा करता है।"
    ),
    "This website is on our list of known scam links.": (
        "यह वेबसाइट हमारे ज्ञात धोखाधड़ी वाले लिंक की सूची में है।"
    ),
    "Security databases have flagged this website as dangerous.": (
        "सुरक्षा डेटाबेस ने इस वेबसाइट को खतरनाक बताया है।"
    ),
    "The message tries to scare or rush you into acting fast.": (
        "यह संदेश आपको डराकर या जल्दी करने का दबाव डालकर क्लिक करवाने की कोशिश कर रहा है।"
    ),
    "The message asks for a secret code (OTP), PIN, or money.": (
        "यह संदेश आपसे गुप्त कोड (OTP), पिन या पैसे मांग रहा है।"
    ),
    "The message claims to be from a bank, delivery service, or prize offer.": (
        "यह संदेश बैंक, डिलीवरी सेवा या इनाम का दावा कर रहा है।"
    ),
    "Our AI pattern check sees strong signs of a fake link.": (
        "हमारी जांच में इस लिंक के नकली होने के मजबूत संकेत मिले हैं।"
    ),
    "This web address has an unusual structure compared to normal websites.": (
        "सामान्य वेबसाइटों की तुलना में इस पते की बनावट असामान्य है।"
    ),
}

_ACTIONS: dict[Verdict, dict[str, str]] = {
    Verdict.SCAM: {
        "en": "Do not tap the link. Do not share any OTP, PIN, or money. Delete this message.",
        "hi": "लिंक पर क्लिक न करें। कोई भी OTP, PIN या पैसे साझा न करें। इस संदेश को डिलीट कर दें।",
    },
    Verdict.SUSPICIOUS: {
        "en": (
            "Do not tap this link yet. Check directly with your bank, family, or official app first."
        ),
        "hi": (
            "अभी इस लिंक को न खोलें। पहले सीधे अपने बैंक, परिवार या आधिकारिक ऐप से जांच करें।"
        ),
    },
    Verdict.NO_KNOWN_THREAT: {
        "en": (
            "Nothing dangerous was found, but stay careful and never share an OTP or password."
        ),
        "hi": (
            "कोई ज्ञात खतरा नहीं मिला, फिर भी सावधान रहें और कभी OTP या पासवर्ड साझा न करें।"
        ),
    },
    Verdict.COULD_NOT_CHECK: {
        "en": (
            "We could not fully check this website right now. Do not open it unless you trust the sender."
        ),
        "hi": (
            "अभी इस वेबसाइट की पूरी जांच नहीं हो सकी। जब तक भेजने वाले पर पूरा भरोसा न हो, इसे न खोलें।"
        ),
    },
}


def _translate_reason(reason: str, language: Literal["en", "hi"]) -> str:
    if language == "en":
        return reason
    if reason in _REASON_TRANSLATIONS_HI:
        return _REASON_TRANSLATIONS_HI[reason]
    if reason.startswith("This looks like a fake copy of ") and reason.endswith("'s website."):
        brand = reason[len("This looks like a fake copy of ") : -len("'s website.")]
        return f"यह {brand} की वेबसाइट की नकली कॉपी जैसा दिखता है।"
    if reason.startswith("This link mentions ") and reason.endswith(", but it is not their official website."):
        brand = reason[len("This link mentions ") : -len(", but it is not their official website.")]
        return f"इस लिंक में {brand} का नाम है, लेकिन यह उनकी असली वेबसाइट नहीं है।"
    return reason


def combine_risk(
    url_res: LayerResult,
    domain_res: LayerResult,
    threat_res: LayerResult,
    nlp_res: LayerResult,
    ml_res: LayerResult,
    language: Literal["en", "hi"] = "en",
) -> ScanResponse:
    """Combine detection layer results into a final verdict, score, reasons, and next step."""
    is_official_brand = url_res.details.get("is_official_brand") == 1.0

    # Collect unique plain-language reasons ordered by strongest contributors
    ordered_layers = [threat_res, url_res, nlp_res, domain_res, ml_res]
    seen: set[str] = set()
    reasons: list[str] = []
    for layer in ordered_layers:
        for r in layer.reasons:
            if r not in seen:
                seen.add(r)
                reasons.append(_translate_reason(r, language))

    # 1. Hard threat-database override
    if threat_res.hard_scam:
        return ScanResponse(
            verdict=Verdict.SCAM,
            risk_score=0.96,
            reasons=reasons[:4],
            recommended_action=_ACTIONS[Verdict.SCAM][language],
        )

    # 2. Weighted score across available layers
    weights: list[tuple[float, float]] = [
        (0.30 if ml_res.available else 0.38, url_res.score),
    ]
    if ml_res.available:
        weights.append((0.24, ml_res.score))
    if domain_res.available:
        weights.append((0.20, domain_res.score))
    if nlp_res.available:
        weights.append((0.26, nlp_res.score))

    total_weight = sum(w for w, _ in weights)
    weighted_score = sum(w * s for w, s in weights) / total_weight if total_weight > 0 else 0.0

    # 3. High-risk synergy boosts so strong multi-signal scams are never under-scored
    is_shortener = url_res.details.get("is_shortener") == 1.0
    if url_res.score >= 0.45 and nlp_res.available and nlp_res.score >= 0.50:
        weighted_score = max(weighted_score, 0.80)
    elif url_res.score >= 0.65:
        weighted_score = max(weighted_score, 0.72)
    elif domain_res.available and domain_res.score >= 0.50 and url_res.score >= 0.30:
        weighted_score = max(weighted_score, 0.72)
    elif nlp_res.available and nlp_res.score >= 0.75 and not is_official_brand:
        weighted_score = max(weighted_score, 0.65)
    elif is_shortener and not is_official_brand:
        # Shortened links hide the true destination and should never be marked safe blindly
        weighted_score = max(weighted_score, 0.40)

    # Official verified domain safety calibration: avoid false positives when only benign text exists
    if is_official_brand and url_res.score < 0.2 and (not nlp_res.available or nlp_res.score < 0.5):
        weighted_score = min(weighted_score, 0.15)

    risk_score = round(min(1.0, max(0.0, weighted_score)), 3)

    # 4. Determine Verdict
    if risk_score >= 0.65:
        verdict = Verdict.SCAM
    elif risk_score >= 0.35:
        verdict = Verdict.SUSPICIOUS
    elif not domain_res.available and risk_score < 0.35 and not is_official_brand:
        verdict = Verdict.COULD_NOT_CHECK
        fallback_reason = (
            "We could not reach this website's registration details to verify who owns it."
            if language == "en"
            else "हम इस वेबसाइट के मालिक की जानकारी सत्यापित नहीं कर सके।"
        )
        if fallback_reason not in reasons:
            reasons.insert(0, fallback_reason)
    else:
        verdict = Verdict.NO_KNOWN_THREAT
        if not reasons:
            safe_reason = (
                "The web address looks normal and is not on our scam list."
                if language == "en"
                else "यह वेबसाइट सामान्य दिखती है और हमारी धोखाधड़ी सूची में नहीं है।"
            )
            reasons.append(safe_reason)

    return ScanResponse(
        verdict=verdict,
        risk_score=risk_score,
        reasons=reasons[:4],
        recommended_action=_ACTIONS[verdict][language],
    )
