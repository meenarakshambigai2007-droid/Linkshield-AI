"""Builds an English + Hinglish scam vs. benign message dataset for NLP training."""

from __future__ import annotations

import csv
import random
from pathlib import Path

RAW_DIR = Path(__file__).resolve().parent / "raw"
OUTPUT_CSV = RAW_DIR / "nlp_dataset.csv"

_SCAM_TEMPLATES_EN = [
    "Your {bank} account will be blocked {when}! Verify your KYC immediately: {link}",
    "Urgent alert: Your {bank} card is suspended. Update PAN details {when} or account freeze.",
    "Share your OTP right now to stop unauthorized UPI debit of Rs {amt} from your {bank} account.",
    "Congratulations! You won a Rs {amt} lottery prize. Pay Rs {fee} processing fee to claim.",
    "Your India Post parcel is held at customs. Pay Rs {fee} delivery charge {when}.",
    "Electricity connection will be disconnected tonight at 9 PM. Update bill payment now.",
    "Income tax refund of Rs {amt} approved. Verify your debit card and CVV immediately.",
    "Dear customer, your SIM card and KYC expired today. Tap link to avoid deactivation.",
    "You received a cashback reward of Rs {amt}! Enter UPI PIN to receive money in bank.",
    "Police cyber notice: Pay penalty Rs {fee} within 2 hours to avoid legal action.",
]

_SCAM_TEMPLATES_HINGLISH = [
    "Aapka {bank} khata {when} band ho jayega. Turant KYC update karein nahi toh block hoga.",
    "Aapka {bank} account suspend hone wala hai. Abhi link par click karke PAN verify karein.",
    "Badhai ho! Aapne Rs {amt} ka inam jeeta hai. Claim karne ke liye Rs {fee} bhejein.",
    "Aapka parcel customs mein ruka hai, delivery ke liye turant Rs {fee} fee jama karein.",
    "Bijli ka bill jama nahi hua hai, aaj raat connection kat jayega. Turant pay karein.",
    "Apna OTP ya UPI PIN share karein warna aapka wallet block kar diya jayega.",
    "Lottery winner! Aapko Rs {amt} mile hain, turant bank details aur OTP bhejein.",
    "Aapke Aadhaar aur PAN se link nahi hai, aaj hi update karein warna khata freeze hoga.",
]

_BENIGN_TEMPLATES_EN = [
    "Hi Mom, I reached {place} safely. Call me whenever you are free.",
    "Here is the recipe video you asked for, watch it at home tonight.",
    "Doctor appointment is confirmed for {day} at 10 AM at City Clinic.",
    "Check out today's weather forecast and cricket score on this news page.",
    "Happy birthday! Wishing you good health, peace, and happiness this year.",
    "Meeting moved to 4 PM tomorrow. Please check the calendar invite.",
    "Train ticket PNR status can be checked on the official railway website.",
    "Please bring milk, fruits, and vegetables on your way back home.",
    "Sharing the family wedding photos album link with everyone.",
    "Reminder: Parent teacher meeting is scheduled for {day} morning.",
]

_BENIGN_TEMPLATES_HINGLISH = [
    "Maa, main {place} pahunch gaya hoon. Khana kha lena aur aaram karna.",
    "Kal subah mandir chalna hai kya? Time bata dena.",
    "Aaj shaam ko chai pe milte hain, main 5 baje ghar aunga.",
    "Yeh purani family photo dekho jo humne pichle mahine li thi.",
    "Bhai, bazaar se dawai aur doodh lete aana shaam ko.",
    "Papa ka health checkup report normal aaya hai, chinta mat karo.",
    "Diwali ki safai kal subah shuru karenge, sab milkar karenge.",
    "Aaj ka match bahut accha tha, highlights ka link bhej raha hoon.",
]


def generate_nlp_rows(seed: int = 42, repeats: int = 25) -> list[dict]:
    rng = random.Random(seed)
    banks = ["SBI", "HDFC", "ICICI", "Axis Bank", "Paytm", "PhonePe", "Bank"]
    whens = ["today", "within 2 hours", "tonight", "aaj hi", "abhi"]
    places = ["home", "Delhi", "Pune", "office", "station"]
    days = ["Monday", "Wednesday", "Friday", "Saturday"]

    rows: list[dict] = []
    for _ in range(repeats):
        for tmpl in _SCAM_TEMPLATES_EN:
            rows.append(
                {
                    "text": tmpl.format(
                        bank=rng.choice(banks),
                        when=rng.choice(whens),
                        link="http://verify-demo.test",
                        amt=rng.choice(["15,000", "50,000", "25,000"]),
                        fee=rng.choice(["49", "99", "199", "499"]),
                    ),
                    "label": 1,
                    "language": "en",
                }
            )
        for tmpl in _SCAM_TEMPLATES_HINGLISH:
            rows.append(
                {
                    "text": tmpl.format(
                        bank=rng.choice(banks),
                        when=rng.choice(whens),
                        amt=rng.choice(["5 lakh", "25 lakh", "50,000"]),
                        fee=rng.choice(["99", "250", "500"]),
                    ),
                    "label": 1,
                    "language": "hinglish",
                }
            )
        for tmpl in _BENIGN_TEMPLATES_EN:
            rows.append(
                {
                    "text": tmpl.format(place=rng.choice(places), day=rng.choice(days)),
                    "label": 0,
                    "language": "en",
                }
            )
        for tmpl in _BENIGN_TEMPLATES_HINGLISH:
            rows.append(
                {
                    "text": tmpl.format(place=rng.choice(places)),
                    "label": 0,
                    "language": "hinglish",
                }
            )

    rng.shuffle(rows)
    return rows


def main() -> None:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    rows = generate_nlp_rows()
    with OUTPUT_CSV.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=["text", "label", "language"])
        writer.writeheader()
        writer.writerows(rows)
    print(f"Wrote {len(rows)} NLP rows to {OUTPUT_CSV}")


if __name__ == "__main__":
    main()
