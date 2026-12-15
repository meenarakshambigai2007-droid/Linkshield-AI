"""Layer 4: Message NLP classifier (TF-IDF + Logistic Regression) for English & Hinglish."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from app.models import LayerResult

# Built-in seed corpus so Phase 1 runs a real TF-IDF + Logistic Regression model
# immediately; Phase 2 (/ml/train_nlp_model.py) trains on a larger corpus and
# exports ml/artifacts/message_nlp.joblib.
_SEED_SCAM_MESSAGES: tuple[str, ...] = (
    "Your bank account will be blocked today! Verify your KYC immediately.",
    "Urgent: Your SBI YONO account is suspended. Update PAN card now or account freeze.",
    "Dear customer, your HDFC account will be closed in 24 hours. Click link to verify.",
    "Share your OTP to stop unauthorized debit of Rs 4999 from your UPI account.",
    "Congratulations! You won a Rs 50,000 lottery prize. Pay Rs 199 processing fee to claim.",
    "Your India Post parcel is held at customs. Pay Rs 45 delivery charge today.",
    "Electricity connection will be disconnected tonight at 9 PM. Update bill payment now.",
    "Aapka bank khata aaj band ho jayega. Turant KYC update karein nahi toh block hoga.",
    "Aapka SBI account suspend hone wala hai. Abhi link par click karke PAN verify karein.",
    "Badhai ho! Aapne 25 lakh ka inam jeeta hai. Claim karne ke liye 500 rupaye bhejein.",
    "Aapka parcel customs mein ruka hai, delivery ke liye turant fee jama karein.",
    "Bijli ka bill jama nahi hua hai, aaj raat connection kat jayega. Turant pay karein.",
    "Apna OTP ya UPI PIN share karein warna aapka wallet block kar diya jayega.",
    "Your KYC is expired. Click here to complete Aadhaar and PAN update within 2 hours.",
    "Free gift voucher worth Rs 10000 waiting! Tap now and enter bank details.",
    "Income tax refund of Rs 14,500 approved. Verify your debit card details now.",
)

_SEED_BENIGN_MESSAGES: tuple[str, ...] = (
    "Hi Mom, I reached home safely. Call me when you are free.",
    "Here is the recipe video you asked for, watch it whenever you have time.",
    "Meeting moved to 4 PM tomorrow. Please check the calendar invite.",
    "Check out today's weather forecast and cricket match schedule on this news page.",
    "Happy birthday! Wishing you good health and happiness this year.",
    "Maa, main ghar pahunch gaya hoon. Khana kha lena.",
    "Kal subah mandir chalna hai kya? Time bata dena.",
    "Yeh photo dekho jo humne pichle hafte li thi.",
    "Please bring milk and vegetables on your way back home.",
    "Here is the official Wikipedia article about solar eclipses.",
    "Your doctor appointment is confirmed for Monday at 10 AM at City Clinic.",
    "Train ticket status and PNR enquiry can be checked on the official railway portal.",
    "Let us meet for tea this evening around 5 PM.",
    "Aaj shaam ko chai pe milte hain, main 5 baje aunga.",
    "Did you see the photos from Priya's wedding? Sharing the album link.",
    "Reminder: school parent teacher meeting is on Saturday morning.",
)

_URGENCY_PATTERNS = re.compile(
    r"\b(urgent|immediately|today|within\s*\d+\s*hours?|tonight|now|hurry|last\s*chance|"
    r"turant|abhi|aaj\s*hi|fauran|jaldi)\b",
    re.IGNORECASE,
)
_THREAT_PATTERNS = re.compile(
    r"\b(blocked?|suspend(?:ed)?|freeze|frozen|closed?|disconnected?|deactivated?|"
    r"penalty|legal\s*action|band\s*ho|kat\s*jayega|ruka\s*hai)\b",
    re.IGNORECASE,
)
_OTP_PAYMENT_PATTERNS = re.compile(
    r"\b(otp|pin|cvv|password|upi|pay\s*rs|processing\s*fee|customs\s*fee|refund|"
    r"paise\s*bheje|jama\s*kare|fee\s*jama|debit\s*card|bank\s*details)\b",
    re.IGNORECASE,
)
_IMPERSONATION_PATTERNS = re.compile(
    r"\b(bank|sbi|hdfc|icici|kyc|aadhaar|pan\s*card|income\s*tax|customs|parcel|"
    r"india\s*post|electricity|bijli|lottery|prize|inam|winner|government)\b",
    re.IGNORECASE,
)


class MessageNLPAnalyzer:
    """Predicts scam intent in SMS/WhatsApp text using TF-IDF + Logistic Regression."""

    def __init__(self, model_path: Path | None = None) -> None:
        self.using_saved_artifact = False
        self.pipeline: Pipeline = self._load_or_bootstrap(model_path)

    def _load_or_bootstrap(self, model_path: Path | None) -> Pipeline:
        if model_path and model_path.exists():
            try:
                loaded = joblib.load(model_path)
                self.using_saved_artifact = True
                return loaded
            except Exception:
                pass

        texts = list(_SEED_SCAM_MESSAGES) + list(_SEED_BENIGN_MESSAGES)
        labels = [1] * len(_SEED_SCAM_MESSAGES) + [0] * len(_SEED_BENIGN_MESSAGES)
        pipeline = Pipeline(
            [
                ("tfidf", TfidfVectorizer(ngram_range=(1, 2), lowercase=True, min_df=1)),
                ("clf", LogisticRegression(C=2.0, max_iter=500, random_state=42)),
            ]
        )
        pipeline.fit(texts, labels)
        return pipeline

    def analyze(self, message_text: str | None) -> LayerResult:
        """Analyze optional message text and return scam probability + plain reasons."""
        if not message_text or not message_text.strip():
            return LayerResult(
                layer="message_nlp",
                score=0.0,
                reasons=[],
                available=False,
                details={"provided": False},
            )

        cleaned = message_text.strip()
        prob_scam = float(self.pipeline.predict_proba([cleaned])[0][1])

        has_urgency = bool(_URGENCY_PATTERNS.search(cleaned))
        has_threat = bool(_THREAT_PATTERNS.search(cleaned))
        has_otp_pay = bool(_OTP_PAYMENT_PATTERNS.search(cleaned))
        has_impersonation = bool(_IMPERSONATION_PATTERNS.search(cleaned))

        cue_count = sum([has_urgency, has_threat, has_otp_pay, has_impersonation])

        # Blend TF-IDF classifier output with explicit Hinglish/English scam cue strength
        cue_score = min(1.0, 0.25 * cue_count)
        combined = min(1.0, round(0.70 * prob_scam + 0.30 * cue_score, 3))
        if cue_count >= 3:
            combined = max(combined, 0.78)

        reasons: list[str] = []
        if has_threat or has_urgency:
            reasons.append("The message tries to scare or rush you into acting fast.")
        if has_otp_pay:
            reasons.append("The message asks for a secret code (OTP), PIN, or money.")
        if has_impersonation and (has_threat or has_urgency or has_otp_pay):
            reasons.append("The message claims to be from a bank, delivery service, or prize offer.")

        return LayerResult(
            layer="message_nlp",
            score=combined,
            reasons=reasons,
            available=True,
            details={
                "provided": True,
                "clf_probability": round(prob_scam, 3),
                "cue_count": cue_count,
                "using_saved_artifact": self.using_saved_artifact,
            },
        )


def build_default_nlp_analyzer(model_path: Path | None = None) -> MessageNLPAnalyzer:
    """Factory for MessageNLPAnalyzer."""
    return MessageNLPAnalyzer(model_path=model_path)
