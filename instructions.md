LinkShield AI

Product Requirements Document

**Tagline:** Scan Before You Click.

**Version:** 2.0 | **Date:** December 15, 2026 | **Focus:** Protecting elderly and non-technical users from scam links

# 1. Overview

LinkShield AI is an AI scam-link detector that checks a link **at the place where the message arrives**, so the user never has to copy it, open another website or touch it. When a message with a risky link comes in, the user sees a clear warning right there: **"This looks like a scam. Do not open."**

# 2. The Problem

- Scam messages (fake bank alerts, KYC updates, prizes, courier fees, UPI requests) arrive every day on SMS and WhatsApp.
- The usual way to check a link is to copy it and paste it into another scam-checking website.
- Elderly people often do not know this method, or find it slow and confusing.
- So they tap the link as soon as the message arrives, and lose money, passwords or OTPs.

**Core insight:** the check must happen automatically, where the message is, with no extra steps.

# 3. The Solution

An AI assistant that sits next to the user's messages and:

1. Detects a link in an incoming message.
2. Analyses the link and the message wording without opening the link.
3. Shows a simple verdict and a reason on the spot.
4. Tells the user exactly what to do next.

**Example**

Message: "Your bank account will be blocked today! Verify now: example-bank-verify.com"

**LinkShield: SCAM WARNING.** This is not your bank's real website. The message is trying to scare you into acting fast. **Do not tap the link. Do not share any OTP.**

# 4. Goals and Non-Goals

## Goals

- Warn the user before they tap a dangerous link, with zero manual steps.
- Make warnings so simple that an elderly person understands them instantly.
- Explain why a link is dangerous in plain language.
- Keep the user's private messages private.

## Non-Goals (version 1)

- Scanning attachments, images or QR codes.
- Blocking calls or detecting voice scams.
- iOS support.
- Replacing antivirus software.

# 5. Target Users

| **User**                                               | **Need**                                                               |
| ------------------------------------------------------ | ---------------------------------------------------------------------- |
| **Primary: elderly users** (60+), low tech knowledge   | Automatic protection, very simple warnings, large text, local language |
| **Secondary: family members** (children or caregivers) | Peace of mind, ability to set up the app for parents, optional alerts  |
| **Tertiary: everyday smartphone users**                | Quick check without leaving the message app                            |

# 6. How It Works

```
Message received (SMS / WhatsApp)
        |
LinkShield detects the link
        |
Analysis: URL checks + domain checks + scam-text AI + threat database
        |
Risk engine: SAFE / SUSPICIOUS / SCAM
        |
Warning shown right there with reason and next step
```

# 7. Platform Strategy

Elderly users mostly use **their phone**, not a computer, so **Android is the main platform**. The Chrome extension for WhatsApp Web is a secondary option.

| **Phase**         | **Platform**         | **How it works**                                                                                                                |
| ----------------- | -------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| **Phase 1 (MVP)** | **Android app**      | Reads incoming message notifications (with the user's permission) and shows a pop-up warning; also supports Share to LinkShield |
| **Phase 2**       | **Chrome extension** | Marks links on WhatsApp Web with a warning badge and a Scan Link button                                                         |
| **Phase 3**       | Improvements         | Family alerts, more languages, voice warnings                                                                                   |

**Technical note:** apps cannot freely read other apps' private chats. On Android, this is done through user-approved permissions (such as notification access or SMS access) and Share, and the app must follow Google Play policies. The exact permission approach is to be finalised in design.

# 8. Features

## 8.1 Must Have

| **ID** | **Feature**                                                                                 |
| ------ | ------------------------------------------------------------------------------------------- |
| F1     | **Automatic link detection** in incoming SMS and WhatsApp messages                          |
| F2     | **Instant pop-up warning** with a verdict: Safe, Suspicious or Scam                         |
| F3     | **Plain-language reason** (for example: "This is not your bank's real website")             |
| F4     | **Clear next step** (for example: "Do not tap. Do not share OTP. Delete this message.")     |
| F5     | **Never opens the link** during analysis                                                    |
| F6     | **Elder-friendly design:** large text, high-contrast colours, red/amber/green, simple icons |
| F7     | **Manual option:** Share any link to LinkShield to check it                                 |

## 8.2 Should Have

| **ID** | **Feature**                                                                         |
| ------ | ----------------------------------------------------------------------------------- |
| F8     | Hindi and other regional language warnings                                          |
| F9     | Read-aloud (voice) warning                                                          |
| F10    | **Family alert:** optional notification to a trusted contact when a scam is blocked |
| F11    | "Report scam" button that helps improve the AI                                      |

## 8.3 Could Have

| **ID** | **Feature**                                                       |
| ------ | ----------------------------------------------------------------- |
| F12    | Chrome extension for WhatsApp Web                                 |
| F13    | Weekly summary: "LinkShield protected you from 3 scams this week" |
| F14    | Scam awareness tips and examples                                  |

# 9. Where the AI Comes In

A simple blacklist is not enough because new scam sites appear every day. LinkShield combines several checks:

| **Layer**               | **What it checks**                                                                        |
| ----------------------- | ----------------------------------------------------------------------------------------- |
| **URL analysis**        | Fake-looking domains, spelling tricks, long or misleading addresses, link shorteners      |
| **Domain intelligence** | How new the domain is, certificate details, lookalikes of banks and government sites      |
| **Machine learning**    | A trained model (Random Forest / XGBoost) that predicts how likely the URL is phishing    |
| **Message AI (NLP)**    | Scam wording: urgency, threats, OTP or payment requests, fake bank or government identity |
| **Threat database**     | Known malicious links, including Google Safe Browsing (subject to its terms)              |
| **Risk engine**         | Combines all signals into one verdict and writes the explanation                          |

## Verdicts

| **Verdict**         | **Colour** | **Meaning**                                           |
| ------------------- | ---------- | ----------------------------------------------------- |
| **Scam**            | Red        | Known or very likely malicious. Do not open.          |
| **Suspicious**      | Amber      | Warning signs found. Do not open until verified.      |
| **No known threat** | Green      | Nothing found, but this is not a guarantee of safety. |
| **Could not check** | Grey       | Not enough information. Be careful.                   |

# 10. User Experience Principles

- **Zero effort:** protection works without the user doing anything.
- **One glance:** a big colour and one short sentence.
- **No jargon:** words like "phishing" and "domain" are avoided or explained simply.
- **Clear action:** every warning ends with what to do next.
- **Calm tone:** informative, not frightening or confusing.

# 11. Privacy and Safety Requirements

- Links are analysed without opening them on the user's phone; redirects are checked only in a secure, isolated environment.
- Message text is processed only as needed, and personal details are not stored.
- Sensitive parts of a link (tokens, session IDs) are removed before any external lookup.
- Data sent outside the device requires user consent, explained in simple words.
- All communication is encrypted.
- The app asks only for the permissions it truly needs and explains each one clearly.
- A clean result is never described as a promise that a link is safe.

# 12. Technology

| **Part**         | **Technology**                                 |
| ---------------- | ---------------------------------------------- |
| Android app      | Kotlin                                         |
| Chrome extension | JavaScript, Manifest V3                        |
| AI backend       | Python (FastAPI)                               |
| Machine learning | scikit-learn, XGBoost, an NLP text classifier  |
| Threat data      | Public phishing datasets, Google Safe Browsing |

# 13. Success Metrics

| **Metric**                                              | **Target**      |
| ------------------------------------------------------- | --------------- |
| Scam link detection rate                                | 90% or higher   |
| Safe links wrongly flagged                              | Below 3%        |
| Time to show warning                                    | Under 3 seconds |
| Elderly testers who understand the warning without help | 90% or higher   |
| Elderly testers who avoid tapping the flagged link      | 85% or higher   |

_These are starting targets and should be adjusted after testing._

# 14. Risks and Solutions

| **Risk**                                          | **Solution**                                                        |
| ------------------------------------------------- | ------------------------------------------------------------------- |
| Android and Play Store limits on reading messages | Use notification access and Share; follow Play policies; test early |
| Too many false alarms make users ignore warnings  | Tune thresholds; separate Scam from Suspicious                      |
| New scams that the AI has not seen                | Combine ML with domain checks; retrain regularly; user reports      |
| Users lose trust if privacy is unclear            | Simple consent screens; minimal data use                            |
| Elderly users find setup difficult                | One-time setup by a family member; guided onboarding                |

# 15. Conclusion

LinkShield AI protects people at the moment of danger: when a scam message arrives and the link is one tap away. Elderly users do not need to copy a link, open another website or understand cybersecurity, because the warning appears right at the message.

By combining URL analysis, domain checks, machine learning, scam-language detection and a threat database, the system gives a clear verdict (Scam, Suspicious, No known threat or Could not check) with a simple reason and a next step. It never opens the link and keeps the user's messages private.

Built Android-first with an elder-friendly design, LinkShield AI turns scam protection from something users must do into something that happens for them. Its aim is simple: **Scan Before You Click**, so that no one has to touch a scam link.