"""Generate a synthetic phishing-detection training dataset and train the ML model.

Produces:
  data/training_data.csv   - 1,200-row labelled dataset (Safe / Suspicious / Phishing)
  data/model.pkl           - trained scikit-learn Pipeline (RF + feature scaling)
  data/model_metrics.json  - classification report and feature importances

Usage:
  python scripts/train_model.py                # train with defaults
  python scripts/train_model.py --samples 2000 # larger dataset
  python scripts/train_model.py --no-train     # only regenerate the CSV

This script is intentionally standalone and only needed if you want to retrain.
The repo ships a pre-trained model.pkl so end users do not need scikit-learn.
Only fake, reserved example domains are used (192.0.2.x, example.test, etc.)
"""
from __future__ import annotations

import argparse
import csv
import json
import pickle
import random
import sys
from pathlib import Path

# Ensure the src package is importable when run directly.
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from phishguard.ml_engine import FEATURE_NAMES, extract_features

DATA_DIR = ROOT / "data"

# ---------------------------------------------------------------------------
# Synthetic data templates
# ---------------------------------------------------------------------------

BENIGN_SUBJECTS = [
    "Your weekly digest", "Team meeting notes", "Updated project timeline",
    "Invoice #1042 from Example Corp", "Welcome to our newsletter",
    "Your order has shipped", "Password reset confirmation",
    "Re: tomorrow's standup", "Library book return reminder",
    "Account statement – March", "New document shared with you",
    "Upcoming maintenance window", "Job application received",
    "Thank you for your feedback", "Subscription renewed",
]

BENIGN_BODIES = [
    "Hi, please find attached the quarterly report. Let us know if you have questions.",
    "Your order #9872 has shipped and will arrive in 3-5 business days.",
    "We wanted to remind you that your library book is due next Friday.",
    "Here are the meeting notes from yesterday's standup: ...",
    "Your password was successfully changed. If you did not make this change, contact support.",
    "Thank you for subscribing. Your next renewal date is 1 January 2027.",
    "Please review the shared document and leave comments by EOD Friday.",
    "The scheduled maintenance window is Sunday 02:00-04:00 UTC.",
    "Your account statement for March is now available in your portal.",
    "We received your job application. We will be in touch within 10 days.",
]

BENIGN_URLS = [
    "https://www.example.com/docs/getting-started",
    "https://docs.example.test/api/reference",
    "https://support.example.test/ticket/12345",
    "https://github.com/example/project",
    "https://portal.example.test/statement/2026-03",
    "https://calendar.example.test/meeting/abc",
    "https://files.example.test/shared/document.pdf",
]

SUSPICIOUS_SUBJECTS = [
    "Action required: verify your account",
    "Your account needs attention",
    "Unusual activity detected",
    "Important: limited time offer",
    "Your account will be closed",
    "Confirm your details",
    "Security notice",
    "Update your payment information",
]

SUSPICIOUS_BODIES = [
    "We noticed unusual activity on your account. Please verify at http://bit.ly/3AbCdEf",
    "Your subscription is about to expire. Click here to update your payment information.",
    "Action required: confirm your login details to avoid disruption.",
    "Limited time: your exclusive offer expires in 24 hours.",
    "We detected unusual sign-in activity. Please review immediately.",
    "Your account requires verification. Visit http://secure.update.account.example.test/verify",
    "Your account will be closed unless you confirm your details within 48 hours.",
    "IMPORTANT: Please update your billing information to continue your service.",
]

PHISHING_SUBJECTS = [
    "URGENT: Your account has been suspended – act now",
    "Final notice: verify your password and OTP immediately",
    "Warning: your bank account has been compromised",
    "URGENT: Unusual sign-in – enter your verification code now",
    "Account suspended – last chance to restore access",
    "Security alert: enter your one-time code to unblock",
    "FINAL WARNING: payment declined – enter card details",
    # Credential-solicitation subjects (bare request, no urgency header)
    "Action required: confirm your ATM PIN",
    "We need your credit card details to process your refund",
    "Verify your user ID and password to continue",
    "Important: share your bank account number to receive payment",
    "Please provide your debit card number and CVV",
    "Confirm your login ID and security code",
    "Your account requires your PIN to be re-verified",
]

PHISHING_BODIES = [
    ("Your account has been suspended due to unusual activity. Act now. "
     "Enter your password and one-time code within 24 hours at http://192.0.2.45/secure/login"),
    ("We have detected a security threat. Send your password and OTP to verify your identity. "
     "Sign in at http://paypal.com@192.0.2.45/login"),
    ("URGENT: Your bank account will be permanently closed unless you confirm your card number and CVV "
     "at http://examplebank.verify-account.example.top/update"),
    ("Final notice: provide your verification code and password immediately. "
     "Click http://bit.ly/abc123 or reply with your login details."),
    ("Unusual activity was detected. Please enter your social security number and PIN "
     "at http://secure-login.examplebank.verify.xn--pypal-4ve.top/account"),
    ("Your account is at risk. Immediately confirm your password and one-time code. "
     "Open attachment invoice_2026.pdf.exe for instructions."),
    ("SECURITY ALERT: We found suspicious login. Enter your password, CVV and OTP at "
     "http://a.b.c.examplebank.example.top/login/verify/update/secure"),

    # ── Credential-solicitation bodies (no urgency/threat, just the ask) ──
    # These are the patterns that previously escaped detection.
    ("Dear customer, please share your ATM PIN and user ID so we can verify your account. "
     "Reply to this email with your details."),
    ("To process your refund we need your credit card number, expiry date and CVV. "
     "Please reply with these details at your earliest convenience."),
    ("Please provide your debit card number and your 4-digit PIN to complete the verification. "
     "This is required by our security team."),
    ("Kindly confirm your login ID and password by clicking the link: http://bit.ly/xYz9Aa"),
    ("We need your bank account number and routing number to transfer your funds. "
     "Please send these by return email."),
    ("Please fill in your user ID, password and one-time code on the form at "
     "http://examplebank.verify.example.top/form"),
    ("To reactivate your account please provide your username, password and your ATM PIN "
     "by replying to this email."),
    ("Verify your account by entering your credit card details and your social security number "
     "at http://192.0.2.100/account/verify"),
    ("Your pin number is required to unlock your account. Please enter your pin and password "
     "at http://bit.ly/unlock99"),
    ("Dear account holder, please send us your security code and your debit card number "
     "to confirm your identity."),
]

# ---------------------------------------------------------------------------
# Data generation
# ---------------------------------------------------------------------------

def _make_row(label: str, subject: str, body: str, url: str = "") -> dict:
    """Combine email fields into a feature-extraction-ready text blob and extract features."""
    text = f"Subject: {subject}\n\n{body}\n{url}".strip()
    features = extract_features(text)
    row: dict = {"label": label, "subject": subject, "body_snippet": body[:120], "url_sample": url}
    row.update(features)
    return row


def generate_dataset(n_per_class: int = 400, seed: int = 42) -> list[dict]:
    """Generate n_per_class rows for each of Safe / Suspicious / Phishing."""
    rng = random.Random(seed)
    rows: list[dict] = []

    # Safe examples
    for _ in range(n_per_class):
        subj = rng.choice(BENIGN_SUBJECTS)
        body = rng.choice(BENIGN_BODIES)
        url = rng.choice(BENIGN_URLS) if rng.random() < 0.6 else ""
        rows.append(_make_row("Safe", subj, body, url))

    # Suspicious examples – mix a couple of triggers but not full phishing
    for _ in range(n_per_class):
        subj = rng.choice(SUSPICIOUS_SUBJECTS)
        body = rng.choice(SUSPICIOUS_BODIES)
        # Occasionally add a shortener or risky TLD to push score up
        url = ""
        if rng.random() < 0.4:
            url = rng.choice(["https://bit.ly/abc", "https://secure.update.example.top/x",
                               "http://library.example.test/account/renew"])
        rows.append(_make_row("Suspicious", subj, body, url))

    # Phishing examples – multiple strong signals
    for _ in range(n_per_class):
        subj = rng.choice(PHISHING_SUBJECTS)
        body = rng.choice(PHISHING_BODIES)
        # Always include a malicious URL pattern
        url = rng.choice([
            "http://192.0.2.45/secure/login",
            "http://paypal.com@192.0.2.45/login",
            "http://examplebank.verify.xn--pypal-4ve.top/account",
            "http://bit.ly/3AbCdEfG",
        ])
        rows.append(_make_row("Phishing", subj, body, url))

    rng.shuffle(rows)
    return rows


def save_csv(rows: list[dict], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        return
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    print(f"Dataset saved: {path}  ({len(rows)} rows)")


# ---------------------------------------------------------------------------
# Training
# ---------------------------------------------------------------------------

def train(rows: list[dict], model_path: Path, metrics_path: Path) -> None:
    """Train a Random Forest pipeline and save it.  Requires scikit-learn."""
    try:
        import numpy as np
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.metrics import classification_report
        from sklearn.model_selection import train_test_split
        from sklearn.pipeline import Pipeline
        from sklearn.preprocessing import StandardScaler
    except ImportError:
        print("scikit-learn is not installed. Run:  pip install scikit-learn", file=sys.stderr)
        sys.exit(1)

    X = np.array([[row[f] for f in FEATURE_NAMES] for row in rows], dtype=float)
    y = np.array([row["label"] for row in rows])

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    clf = Pipeline([
        ("scaler", StandardScaler()),
        ("rf", RandomForestClassifier(
            n_estimators=200,
            max_depth=10,
            min_samples_leaf=3,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1,
        )),
    ])
    clf.fit(X_train, y_train)

    report = classification_report(y_test, clf.predict(X_test), output_dict=True)
    importances = dict(zip(FEATURE_NAMES, clf.named_steps["rf"].feature_importances_.tolist()))

    metrics = {
        "classification_report": report,
        "feature_importances": dict(sorted(importances.items(), key=lambda x: -x[1])),
        "n_train": len(X_train),
        "n_test": len(X_test),
    }

    model_path.parent.mkdir(parents=True, exist_ok=True)
    with model_path.open("wb") as fh:
        pickle.dump(clf, fh, protocol=4)
    metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    acc = report["accuracy"]
    print(f"Model saved: {model_path}")
    print(f"Metrics   : {metrics_path}")
    print(f"Accuracy  : {acc:.1%}  (test set, {len(X_test)} rows)")
    print("Feature importances (top 5):")
    for feat, imp in list(importances.items())[:5]:
        bar = "#" * round(imp * 40)
        print(f"  {feat:<20} {bar} {imp:.3f}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--samples", type=int, default=400, metavar="N",
                    help="rows per class (default 400 → 1200 total)")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--no-train", action="store_true", help="only generate CSV, skip training")
    args = ap.parse_args()

    rows = generate_dataset(n_per_class=args.samples, seed=args.seed)
    save_csv(rows, DATA_DIR / "training_data.csv")

    if not args.no_train:
        train(rows, DATA_DIR / "model.pkl", DATA_DIR / "model_metrics.json")

    return 0


if __name__ == "__main__":
    sys.exit(main())
