# LinkShield AI — Machine Learning Pipeline (`/ml`)

This folder contains dataset preparation, feature extraction, model training, and evaluation scripts for:
1. **URL Phishing Classifier** (`RandomForestClassifier` / `XGBClassifier`)
2. **Domain Anomaly Detector** (`IsolationForest` trained on benign URL structures)
3. **Message Scam NLP Classifier** (`TfidfVectorizer` + `LogisticRegression` for English & Hinglish)

## Public Dataset Sources & Licences

| Dataset | Role | Source | Licence / Terms |
| --- | --- | --- | --- |
| **OpenPhish Community Feed** | Malicious / phishing URLs | `https://openphish.com/feed.txt` | Free community feed for non-commercial research & anti-phishing education |
| **PhishTank Verified Online Feed** | Malicious / phishing URLs | `https://data.phishtank.com/data/online-valid.csv` | Free public anti-phishing data (requires attribution) |
| **Tranco Top 1M** | Benign reference domains & URLs | `https://tranco-list.eu/top-1m.csv.zip` | Academic research open list (CC BY 4.0) |
| **LinkShield Curated Synthetic Corpus** | Offline reproducible benchmark + Hinglish/English scam templates | Built locally by `datasets/fetch_datasets.py` and `datasets/build_nlp_dataset.py` | Safe, non-personal test fixtures |

> **Safety Note:** Raw phishing URL feeds are downloaded only into `ml/datasets/raw/` (gitignored) and are never fetched or opened in a browser.

## Reproducible Commands

```powershell
# 1. Prepare datasets (uses --online to fetch OpenPhish + Tranco when available, or --offline for deterministic safe fixtures)
python ml/datasets/fetch_datasets.py --offline
python ml/datasets/build_nlp_dataset.py

# 2. Train URL classifier + Isolation Forest anomaly detector
python ml/train_url_model.py

# 3. Train English + Hinglish Message NLP classifier
python ml/train_nlp_model.py

# 4. Evaluate on held-out split and write ml/reports/evaluation_report.md
python ml/evaluate.py
```
