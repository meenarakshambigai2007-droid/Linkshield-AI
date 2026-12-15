"""Tests for Layer 4: Message NLP classifier (English & Hinglish)."""

from __future__ import annotations

from app.services.message_nlp import MessageNLPAnalyzer


def test_detects_english_bank_scam_message() -> None:
    nlp = MessageNLPAnalyzer()
    res = nlp.analyze(
        "Your bank account will be blocked today! Verify KYC immediately and share OTP."
    )
    assert res.available is True
    assert res.score >= 0.70
    assert len(res.reasons) >= 1


def test_detects_hinglish_scam_message() -> None:
    nlp = MessageNLPAnalyzer()
    res = nlp.analyze(
        "Aapka bank khata aaj band ho jayega. Turant KYC update karein aur OTP share karein."
    )
    assert res.available is True
    assert res.score >= 0.70


def test_benign_message_scores_low() -> None:
    nlp = MessageNLPAnalyzer()
    res = nlp.analyze("Hi Mom, I reached home safely. Let us meet for tea at 5 PM.")
    assert res.available is True
    assert res.score < 0.35


def test_empty_message_marks_unavailable() -> None:
    nlp = MessageNLPAnalyzer()
    res = nlp.analyze(None)
    assert res.available is False
    assert res.score == 0.0
