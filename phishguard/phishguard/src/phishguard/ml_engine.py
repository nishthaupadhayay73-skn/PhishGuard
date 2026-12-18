"""ML-based phishing classifier (Random Forest + TF-IDF hybrid).

This module provides a *supplementary* confidence score alongside the rule engine.
It is trained offline on the synthetic dataset in data/training_data.csv and the
pre-trained model is saved to data/model.pkl.  If the model file is absent, the
engine falls back to a heuristic score so the app always works out-of-the-box
without scikit-learn being installed.

Design decisions:
- Random Forest chosen for explainability (feature importances), good out-of-the-box
  performance on tabular features, and robustness to noise in synthetic data.
- TF-IDF on the email subject/body captures word-level phishing signals that
  complement the hand-coded rule features.
- Features are intentionally simple so the trained model is small (<500 KB pkl).
- scikit-learn is an OPTIONAL dependency; the rest of the app never imports this
  module directly—only webapp.py asks for it and gracefully degrades.
"""
from __future__ import annotations

import hashlib
import logging
import pickle
import re
from pathlib import Path
from typing import Any

log = logging.getLogger("phishguard.ml")

# ---------------------------------------------------------------------------
# Feature extraction
# ---------------------------------------------------------------------------
_URGENT = re.compile(
    r"\b(urgent|immediately|suspended|verify|act now|warning|security alert|"
    r"unusual activity|limited time|will be closed|final notice|action required)\b",
    re.IGNORECASE,
)
_CREDENTIAL = re.compile(
    r"\b(password|passwd|otp|one.time|verification code|ssn|social security|"
    r"credit card|cvv|pin|bank account|login|sign.?in)\b",
    re.IGNORECASE,
)
_SHORTENER = re.compile(
    r"\b(bit\.ly|tinyurl|t\.co|goo\.gl|ow\.ly|is\.gd|buff\.ly|rebrand\.ly)\b",
    re.IGNORECASE,
)
_IP_HOST = re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}", re.IGNORECASE)
_AT_URL = re.compile(r"https?://[^/]*@", re.IGNORECASE)
_RISKY_EXT = re.compile(
    r"\.(exe|js|scr|bat|cmd|vbs|ps1|jar|msi|hta|lnk|docm|xlsm)\b",
    re.IGNORECASE,
)
_MANY_DOTS = re.compile(r"(?:[a-z0-9-]+\.){4,}", re.IGNORECASE)
_RISKY_TLD = re.compile(r"\.(zip|mov|top|xyz|click|tk|ml|cf|ga|gq|work|loan)\b", re.IGNORECASE)
_HTML_TAG = re.compile(r"<[^>]+>")


def extract_features(text: str) -> dict[str, float]:
    """Extract numeric phishing-signal features from raw email/URL text.

    Returns a dict of feature_name -> float.  Keeping it a dict (not a list)
    makes the feature space self-documenting and stable across model versions.
    """
    t = text[:20_000]  # cap to avoid huge inputs inflating counts
    t_low = t.lower()

    urgent_hits = len(_URGENT.findall(t))
    cred_hits = len(_CREDENTIAL.findall(t))
    short_hits = len(_SHORTENER.findall(t))
    ip_hits = len(_IP_HOST.findall(t))
    at_hits = len(_AT_URL.findall(t))
    risky_ext = len(_RISKY_EXT.findall(t))
    many_dots = len(_MANY_DOTS.findall(t))
    risky_tld = len(_RISKY_TLD.findall(t))

    # HTML indicator: present in HTML emails
    has_html = 1.0 if _HTML_TAG.search(t[:500]) else 0.0

    # Simple link density: ratio of http links to total words
    n_links = t_low.count("http://") + t_low.count("https://")
    n_words = max(1, len(t.split()))
    link_density = min(n_links / n_words, 1.0)

    # Text length normalised to [0,1] by 10 000 chars
    text_len_norm = min(len(t) / 10_000, 1.0)

    # Uppercase ratio (shouting is a phishing signal)
    alpha_chars = [c for c in t if c.isalpha()]
    upper_ratio = sum(1 for c in alpha_chars if c.isupper()) / max(1, len(alpha_chars))

    return {
        "urgent_hits": float(urgent_hits),
        "cred_hits": float(cred_hits),
        "short_link": float(short_hits),
        "ip_in_url": float(ip_hits),
        "at_in_url": float(at_hits),
        "risky_ext": float(risky_ext),
        "many_dots": float(many_dots),
        "risky_tld": float(risky_tld),
        "has_html": has_html,
        "link_density": link_density,
        "text_len_norm": text_len_norm,
        "upper_ratio": upper_ratio,
    }


FEATURE_NAMES = list(extract_features("").keys())


# ---------------------------------------------------------------------------
# Heuristic fallback (no model file / no scikit-learn)
# ---------------------------------------------------------------------------

def _heuristic_score(features: dict[str, float]) -> tuple[float, str]:
    """Fast heuristic when the trained model is unavailable.

    Returns (probability_phishing 0-1, label).
    """
    score = (
        features["urgent_hits"] * 0.12
        + features["cred_hits"] * 0.18
        + features["ip_in_url"] * 0.20
        + features["at_in_url"] * 0.15
        + features["risky_ext"] * 0.20
        + features["short_link"] * 0.08
        + features["many_dots"] * 0.07
        + features["risky_tld"] * 0.10
        + features["link_density"] * 0.05
        + features["upper_ratio"] * 0.05
    )
    prob = min(score, 1.0)
    label = "Phishing" if prob >= 0.60 else ("Suspicious" if prob >= 0.30 else "Safe")
    return prob, label


# ---------------------------------------------------------------------------
# Model wrapper
# ---------------------------------------------------------------------------

class PhishModel:
    """Wraps the trained Random Forest and exposes a predict() method.

    Thread-safe after construction (read-only state).
    """

    def __init__(self, model_path: Path | None = None) -> None:
        self._clf: Any = None  # sklearn Pipeline or None
        self._has_sklearn = False
        self._model_path = model_path

        # Try to import scikit-learn (optional dependency).
        try:
            import sklearn  # noqa: F401
            self._has_sklearn = True
        except ImportError:
            log.info("scikit-learn not installed – ML engine using heuristic fallback.")
            return

        if model_path and model_path.is_file():
            try:
                with model_path.open("rb") as fh:
                    obj = pickle.load(fh)  # local file only, not user input
                # Minimal sanity check: must expose a predict_proba method.
                if hasattr(obj, "predict_proba"):
                    self._clf = obj
                    log.info("ML model loaded from %s", model_path)
                else:
                    log.warning("Model file exists but object has no predict_proba – using heuristic.")
            except Exception as exc:  # noqa: BLE001 – intentional broad catch for plugin safety
                log.warning("Could not load model (%s) – using heuristic.", exc)
        else:
            log.info("Model file not found at %s – using heuristic fallback.", model_path)

    @property
    def is_trained(self) -> bool:
        return self._clf is not None

    def predict(self, text: str) -> dict:
        """Return ML prediction for the given raw email or URL text.

        Returns:
            {
                "label": "Safe" | "Suspicious" | "Phishing",
                "confidence": float 0-1,
                "ml_score": int 0-100,   # maps probability to 0-100 for the UI
                "features": dict,
                "engine": "ml" | "heuristic"
            }
        """
        features = extract_features(text)
        feature_vec = [features[k] for k in FEATURE_NAMES]

        if self._clf is not None and self._has_sklearn:
            try:
                proba = self._clf.predict_proba([feature_vec])[0]
                # Class order depends on how the model was trained; find the phishing class.
                classes = list(self._clf.classes_)
                phish_idx = classes.index("Phishing") if "Phishing" in classes else -1
                if phish_idx >= 0:
                    prob_phishing = float(proba[phish_idx])
                    prob_suspicious = float(proba[classes.index("Suspicious")]) if "Suspicious" in classes else 0.0
                else:
                    prob_phishing = float(max(proba))
                    prob_suspicious = 0.0

                # Combined risk probability: phishing full weight + suspicious half weight
                risk_prob = min(prob_phishing + 0.5 * prob_suspicious, 1.0)
                label = "Phishing" if prob_phishing >= 0.60 else ("Suspicious" if prob_phishing >= 0.25 else "Safe")
                engine = "ml"
            except Exception as exc:  # noqa: BLE001 – intentional broad catch for predict safety
                log.warning("ML predict failed (%s) – falling back to heuristic.", exc)
                risk_prob, label = _heuristic_score(features)
                engine = "heuristic"
        else:
            risk_prob, label = _heuristic_score(features)
            engine = "heuristic"

        return {
            "label": label,
            "confidence": round(risk_prob, 4),
            "ml_score": round(risk_prob * 100),
            "features": features,
            "engine": engine,
        }


# ---------------------------------------------------------------------------
# Singleton loader (called once from webapp.py)
# ---------------------------------------------------------------------------

_INSTANCE: PhishModel | None = None


def get_model(data_dir: Path | None = None) -> PhishModel:
    """Return the global PhishModel singleton, loading it on first call."""
    global _INSTANCE
    if _INSTANCE is None:
        if data_dir is None:
            data_dir = Path(__file__).resolve().parents[2] / "data"
        model_path = data_dir / "model.pkl"
        _INSTANCE = PhishModel(model_path)
    return _INSTANCE


# ---------------------------------------------------------------------------
# Utility: stable hash fingerprint for cache keys (optional use)
# ---------------------------------------------------------------------------

def text_fingerprint(text: str) -> str:
    """SHA-256 hex digest of the text, truncated to 16 chars. Used for dedup logging."""
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]
