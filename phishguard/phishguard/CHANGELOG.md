# Changelog

## 1.1.0 (current)
- **ML engine** (`src/phishguard/ml_engine.py`): Random Forest classifier trained on synthetic dataset
  of 1 200 rows; heuristic fallback when scikit-learn is absent or model file not found.
- **Training script** (`scripts/train_model.py`): generates `data/training_data.csv` and `data/model.pkl`.
- **ML API**: `/api/analyze/url` and `/api/analyze/email` now return an `ml` block; `/api/ml_status` added.
- **Web dashboard (v2)**: two-view layout (Analyze / Dashboard), circular risk gauge, severity donut chart,
  Rule vs ML bar chart, scan-type split, MITRE ATT&CK tags, ML pill in result header, loading spinner,
  keyboard-accessible drawer with backdrop, improved responsive design.
- **New samples**: 4 additional email samples (crypto wallet phishing, password-expiry, benign payslip,
  card-details phishing); 4 additional URL samples with comments.
- **Tests**: 83 tests total (was 54); new `tests/test_ml_engine.py` with 29 ML engine tests.
- **Docs**: `docs/EXECUTIVE_SUMMARY.md` added; README, DEMO, screenshots guide all updated.

## 1.0.0
- URL rules (9), email rules (7 + per-link URL checks), 0–100 score with Low / Medium / High.
- CLI, text/JSON reports (defanged URLs), local web dashboard and JSON API.
- Safe sample data, demo simulator, pytest suite (54 tests), Docker, GitHub Actions CI.
- Optional local IBM Granite (Ollama) helper script for code review and troubleshooting.
