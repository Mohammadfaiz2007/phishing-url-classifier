import re
from urllib.parse import urlparse

import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split


def extract_features(url: str) -> dict:
  normalized_url = (
      url if url.startswith(("http://", "https://")) else "http://" + url
  )
  parsed = urlparse(normalized_url)
  hostname = parsed.netloc.lower()
  path = parsed.path.lower()

  has_ip = 1 if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", hostname) else 0

  suspicious_words = [
      "login",
      "verify",
      "update",
      "secure",
      "account",
      "banking",
      "paypal",
      "confirm",
  ]
  keyword_count = sum(
      1 for word in suspicious_words if word in normalized_url.lower()
  )

  return {
      "url_length": len(url),
      "dot_count": url.count("."),
      "hyphen_count": url.count("-"),
      "has_at_symbol": 1 if "@" in url else 0,
      "uses_https": 1 if url.lower().startswith("https://") else 0,
      "has_ip_address": has_ip,
      "subdomain_count": max(0, hostname.count(".") - 1),
      "suspicious_keyword_count": keyword_count,
      "path_length": len(path),
      "digit_count": sum(char.isdigit() for char in url),
  }


def build_starter_dataset() -> pd.DataFrame:
  data = [
      ("https://www.google.com", 0),
      ("https://github.com/explore", 0),
      ("https://www.wikipedia.org/wiki/Python_(programming_language)", 0),
      ("https://docs.python.org/3/library/index.html", 0),
      ("https://www.microsoft.com/en-in", 0),
      ("https://www.apple.com/macbook-air/", 0),
      ("https://stackoverflow.com/questions", 0),
      ("https://www.linkedin.com/feed/", 0),
      ("https://www.youtube.com/watch?v=dQw4w9WgXcQ", 0),
      ("https://www.amazon.in/dp/B09G9FPHY6", 0),
      ("https://www.iitp.ac.in/", 0),
      ("https://scikit-learn.org/stable/index.html", 0),
      ("https://pandas.pydata.org/docs/", 0),
      ("https://www.bbc.com/news", 0),
      ("https://openai.com/research", 0),
      ("https://www.reddit.com/r/learnpython/", 0),
      ("http://192.168.1.45/login/verify-account", 1),
      ("http://paypal-secure-login-update.com/confirm", 1),
      ("http://www.google.com@evil-phishing-site.net/signin", 1),
      ("http://secure-banking-alert-verify-now.xyz/account/update", 1),
      ("http://apple-id-support-verify-2026.tk/login", 1),
      ("http://amazon-account-suspended-confirm.top/verify", 1),
      ("http://login-microsoftonline-secure-auth.info/update", 1),
      ("http://104.21.55.12/banking/confirm-password.html", 1),
      ("http://free-prize-winner-login-claim.ru/account", 1),
      ("http://netbanking-hdfc-update-kyc-now.com/login", 1),
      ("https://verify.account.update.paypal.security-check.xyz/login", 1),
      ("http://instagram-blue-tick-verify-now.cc/login", 1),
      ("http://sbi-kyc-update-urgent-2026.in.net/confirm", 1),
      ("http://support-google-account-recovery-login.ml/verify", 1),
      ("http://login.bank.secure-verify-user-id-8832.com/account", 1),
      ("http://github.security-alert-confirm@bad-domain.biz/login", 1),
  ]

  rows = []
  for url, label in data:
    feats = extract_features(url)
    feats["url"] = url
    feats["label"] = label
    rows.append(feats)

  return pd.DataFrame(rows)


def main():
  print("=" * 55)
  print("        Phishing URL Classifier (Random Forest)")
  print("=" * 55)

  df = build_starter_dataset()
  feature_columns = [col for col in df.columns if col not in ("url", "label")]
  X = df[feature_columns]
  y = df["label"]

  X_train, X_test, y_train, y_test = train_test_split(
      X, y, test_size=0.25, random_state=42, stratify=y
  )

  model = RandomForestClassifier(n_estimators=100, random_state=42)
  model.fit(X_train, y_train)

  y_pred = model.predict(X_test)
  print(f"\nModel Accuracy on Test Set: {accuracy_score(y_test, y_pred):.2%}")
  print("\nClassification Report:")
  print(
      classification_report(
          y_test, y_pred, target_names=["Legitimate", "Phishing"]
      )
  )

  print("-" * 55)
  print("Type a URL to test it (or type 'quit' to exit):")
  while True:
    user_url = input("\nEnter URL: ").strip()
    if user_url.lower() in ("quit", "exit", "q"):
      print("Exiting. Stay safe online!")
      break
    if not user_url:
      continue

    feats = pd.DataFrame([extract_features(user_url)])[feature_columns]
    prediction = model.predict(feats)[0]
    probabilities = model.predict_proba(feats)[0]

    label_text = "PHISHING (Suspicious)" if prediction == 1 else "LEGITIMATE"
    confidence = probabilities[prediction] * 100
    print(f"Prediction: {label_text}  |  Confidence: {confidence:.1f}%")


if __name__ == "__main__":
  main()
