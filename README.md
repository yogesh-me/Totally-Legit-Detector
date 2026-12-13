# Totally Legit Detector

Totally Legit Detector is a local Flask web app that evaluates SMS messages, emails, and URLs for common scam indicators using transparent heuristic rules and an optional Scikit-learn text classifier.
All inspections, scoring, and history storage run offline on your machine with zero external API keys or cloud dependencies

https://github.com/user-attachments/assets/4b27ffff-840e-4707-add3-89ecacd97391

## Folder Tree

```text
Totally-Legit-Detector/
├── app.py                  # Flask server, web routes, and JSON API endpoints
├── detector.py             # Rule-based heuristic engine and optional ML scorer
├── database.py             # SQLite persistence, filtering, and statistics queries
├── train_model.py          # Standalone TF-IDF + Logistic Regression training script
├── requirements.txt        # Python package dependencies
├── .gitignore
├── README.md
├── data/
│   ├── .gitkeep
│   └── model.joblib        # Optional pre-trained Scikit-learn text pipeline
├── static/
│   ├── css/
│   │   └── style.css       # Flat Swiss-technical dashboard styles
│   └── js/
│       └── app.js          # Demo sample loaders and clear-history confirmation
├── templates/
│   ├── base.html
│   ├── dashboard.html
│   ├── analyze_message.html
│   ├── analyze_url.html
│   ├── result.html
│   ├── history.html
│   ├── statistics.html
│   └── about.html
└── tests/
    ├── test_detector.py
    └── test_app.py
```

## Real vs. Heuristic / Mocked

| Capability | Implementation Status | Notes |
| :--- | :--- | :--- |
| **Message & URL Parsing** | **Real** | Local Python regex extraction and `urllib.parse` / `ipaddress` structural inspection. |
| **SQLite Persistence & History** | **Real** | Parameterized SQLite reads/writes, keyword search, classification filters, and history clearing. |
| **Dashboard KPIs & Statistics** | **Real** | Live counts, averages, and Chart.js distribution computed directly from stored SQLite rows. |
| **Risk Score & Classification** | **Heuristic** | Additive rule weights (`0–100`) mapped to `Safe / Low Risk`, `Suspicious`, and `High Risk` thresholds — not calibrated fraud probabilities. |
| **ML Text Classifier** | **Heuristic (Small Synthetic Dataset)** | Optional TF-IDF + Logistic Regression model (`data/model.joblib`) trained on 50 sample phrases; falls back cleanly to rules if absent. |
| **Threat Intel / Live Link Check** | **Not Implemented (Offline)** | URLs are never fetched, resolved via DNS, or checked against live phishing blocklists. |

## Local Run Steps

1. Navigate to the project folder and create a virtual environment:
   ```bash
   cd Totally-Legit-Detector
   python3 -m venv .venv
   source .venv/bin/activate
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. *(Optional)* Retrain the local ML classifier:
   ```bash
   python train_model.py
   ```
4. Start the Flask app:
   ```bash
   python app.py
   ```
   *(If port `5000` is occupied on macOS, run `PORT=5055 python app.py`.)*
5. Open **http://127.0.0.1:5000** in your browser.

### Run Tests
```bash
python -m unittest discover -s tests
```
