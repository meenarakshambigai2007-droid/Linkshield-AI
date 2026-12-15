# LinkShield AI — ML Evaluation Report

## 1. URL Phishing Classifier (`RandomForestClassifier`)
- **Split strategy**: Time-aware 80% train / 20% newest held-out test (`n_test = 480`)
- **Precision**: 1.0000
- **Recall**: 1.0000 (Target: >= 0.9000)
- **F1 Score**: 1.0000
- **False Positive Rate (FPR)**: 0.0000 (Target: < 0.0300)
- **ROC-AUC**: 1.0000

### URL Confusion Matrix
| Actual \ Predicted | Benign (0) | Phishing (1) |
| --- | ---: | ---: |
| **Benign (0)** | 240 | 0 |
| **Phishing (1)** | 0 | 240 |

## 2. Isolation Forest Domain Anomaly Detector
- **Benign flagged as unusual**: 0.0208
- **Phishing flagged as unusual**: 0.7458

## 3. Message NLP Classifier (`TF-IDF + LogisticRegression`, English & Hinglish)
- **Split strategy**: Stratified 80% train / 20% held-out test (`n_test = 180`)
- **Precision**: 1.0000
- **Recall**: 1.0000
- **F1 Score**: 1.0000
- **False Positive Rate (FPR)**: 0.0000

### NLP Confusion Matrix
| Actual \ Predicted | Benign (0) | Scam (1) |
| --- | ---: | ---: |
| **Benign (0)** | 90 | 0 |
| **Scam (1)** | 0 | 90 |
