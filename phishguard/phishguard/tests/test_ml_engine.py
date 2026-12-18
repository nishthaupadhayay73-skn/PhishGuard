"""Tests for the ML engine (ml_engine.py).

These tests cover:
- Feature extraction correctness
- Heuristic fallback scoring
- PhishModel interface (predict returns expected keys)
- Edge cases: empty input, very long input, malformed text
- Model loading when file is absent (graceful fallback)
"""
from __future__ import annotations

import pickle
import sys
from pathlib import Path

# Make the src package importable when running from the project root.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from phishguard.ml_engine import (  # noqa: I001
    FEATURE_NAMES,
    PhishModel,
    _heuristic_score,
    extract_features,
    get_model,
    text_fingerprint,
)


# ── Feature extraction ───────────────────────────────────────────────────────

def test_extract_features_returns_all_named_keys():
    feats = extract_features("hello world")
    assert set(feats.keys()) == set(FEATURE_NAMES)


def test_extract_features_all_zeros_on_clean_text():
    feats = extract_features("Here are your meeting notes. See you tomorrow.")
    assert feats["urgent_hits"] == 0
    assert feats["cred_hits"] == 0
    assert feats["ip_in_url"] == 0
    assert feats["at_in_url"] == 0


def test_extract_features_urgent_hits():
    feats = extract_features("URGENT: act now! Unusual activity. Account suspended immediately.")
    assert feats["urgent_hits"] >= 3


def test_extract_features_credential_hits():
    feats = extract_features("Please enter your password and OTP to verify your account.")
    assert feats["cred_hits"] >= 2


def test_extract_features_ip_in_url():
    feats = extract_features("Visit http://192.0.2.45/login to reset.")
    assert feats["ip_in_url"] == 1


def test_extract_features_at_in_url():
    feats = extract_features("Go to http://paypal.com@192.0.2.45/login now.")
    assert feats["at_in_url"] == 1


def test_extract_features_shortener():
    feats = extract_features("Click here: https://bit.ly/abc123")
    assert feats["short_link"] == 1


def test_extract_features_risky_ext():
    feats = extract_features("Open the file invoice.pdf.exe attached.")
    assert feats["risky_ext"] == 1


def test_extract_features_risky_tld():
    feats = extract_features("Visit https://malware.example.zip for details.")
    assert feats["risky_tld"] == 1


def test_extract_features_many_dots():
    feats = extract_features("Go to a.b.c.d.example.com/login")
    assert feats["many_dots"] >= 1


def test_extract_features_link_density():
    urls = " ".join(f"http://example.test/page/{i}" for i in range(10))
    feats = extract_features(urls)
    assert feats["link_density"] > 0


def test_extract_features_upper_ratio():
    feats = extract_features("ACT NOW YOUR ACCOUNT HAS BEEN SUSPENDED")
    assert feats["upper_ratio"] > 0.8


def test_extract_features_capped_at_one_for_link_density():
    # 1000 http:// in 1000 words → link_density capped at 1.0
    text = " ".join(f"http://a.example.test/{i}" for i in range(1000))
    feats = extract_features(text)
    assert feats["link_density"] <= 1.0


def test_extract_features_very_long_input_capped():
    """Feature extractor must not crash or blow up on a 50 000 character input."""
    long_text = "urgent verify password " * 2500  # ~57 500 chars
    feats = extract_features(long_text)
    assert isinstance(feats, dict)


def test_extract_features_empty_string():
    feats = extract_features("")
    assert all(isinstance(v, float) for v in feats.values())


# ── Heuristic fallback ───────────────────────────────────────────────────────

def test_heuristic_safe_on_clean():
    feats = extract_features("Meeting notes. See agenda attached.")
    prob, label = _heuristic_score(feats)
    assert 0.0 <= prob <= 1.0
    assert label == "Safe"


def test_heuristic_phishing_on_malicious():
    feats = extract_features(
        "URGENT: enter your password and OTP at http://paypal.com@192.0.2.45/login "
        "invoice.pdf.exe attached. Act now or your account will be closed."
    )
    prob, label = _heuristic_score(feats)
    assert label in ("Phishing", "Suspicious")
    assert prob > 0.3


def test_heuristic_probability_bounded():
    feats = extract_features(
        ("urgent " * 20) + "password otp cvv "
        "http://192.0.2.45/x " * 10
        + "invoice.pdf.exe " * 5
    )
    prob, _ = _heuristic_score(feats)
    assert 0.0 <= prob <= 1.0


# ── PhishModel interface ─────────────────────────────────────────────────────

def test_phishmodel_no_model_file_uses_heuristic(tmp_path):
    model = PhishModel(model_path=tmp_path / "nonexistent.pkl")
    result = model.predict("Act now! Enter your password at http://192.0.2.45/login")
    assert "label" in result
    assert "confidence" in result
    assert "ml_score" in result
    assert "features" in result
    assert "engine" in result
    assert result["engine"] == "heuristic"


def test_phishmodel_predict_returns_valid_label(tmp_path):
    model = PhishModel(model_path=tmp_path / "none.pkl")
    for text in [
        "Here are your meeting notes.",
        "Act now! Enter your OTP at http://bit.ly/abc",
        "URGENT: verify your password at http://192.0.2.45/login invoice.pdf.exe",
    ]:
        result = model.predict(text)
        assert result["label"] in ("Safe", "Suspicious", "Phishing")
        assert 0 <= result["ml_score"] <= 100
        assert 0.0 <= result["confidence"] <= 1.0


def test_phishmodel_predict_empty_input(tmp_path):
    model = PhishModel(model_path=tmp_path / "none.pkl")
    result = model.predict("")
    assert result["label"] in ("Safe", "Suspicious", "Phishing")


def test_phishmodel_predict_malformed_input(tmp_path):
    model = PhishModel(model_path=tmp_path / "none.pkl")
    for bad in ["\x00" * 100, "😀" * 500, "\xff\xfe" * 100]:
        result = model.predict(bad)
        assert isinstance(result["label"], str)


def test_phishmodel_corrupt_pkl_falls_back_to_heuristic(tmp_path):
    """A corrupt .pkl file must not crash the app — heuristic fallback should kick in."""
    bad_pkl = tmp_path / "model.pkl"
    bad_pkl.write_bytes(b"this is not a pickle file")
    model = PhishModel(model_path=bad_pkl)
    result = model.predict("hello world")
    assert result["engine"] == "heuristic"


def test_phishmodel_pkl_wrong_object_type_falls_back(tmp_path):
    """A .pkl that is a dict (not a classifier) should use heuristic."""
    not_a_clf = {"key": "value"}
    pkl_path = tmp_path / "model.pkl"
    with pkl_path.open("wb") as fh:
        pickle.dump(not_a_clf, fh)
    model = PhishModel(model_path=pkl_path)
    result = model.predict("hello")
    assert result["engine"] == "heuristic"


def test_phishmodel_is_trained_false_without_model(tmp_path):
    model = PhishModel(model_path=tmp_path / "none.pkl")
    assert model.is_trained is False


# ── Singleton (get_model) ────────────────────────────────────────────────────

def test_get_model_returns_phishmodel_instance(tmp_path):
    # Reset singleton for a clean test
    import phishguard.ml_engine as ml_mod
    original = ml_mod._INSTANCE
    ml_mod._INSTANCE = None
    try:
        m = get_model(data_dir=tmp_path)
        assert isinstance(m, PhishModel)
    finally:
        ml_mod._INSTANCE = original  # restore so other tests are unaffected


# ── Fingerprint ──────────────────────────────────────────────────────────────

def test_text_fingerprint_is_16_char_hex():
    fp = text_fingerprint("hello world")
    assert len(fp) == 16
    assert all(c in "0123456789abcdef" for c in fp)


def test_text_fingerprint_different_for_different_inputs():
    assert text_fingerprint("hello") != text_fingerprint("world")


def test_text_fingerprint_stable():
    assert text_fingerprint("test") == text_fingerprint("test")
