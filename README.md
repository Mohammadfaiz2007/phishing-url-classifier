# Phishing URL Classifier

A beginner-friendly Machine Learning and Cybersecurity project that classifies URLs as **Legitimate** or **Phishing** using a **Random Forest** classifier.

## Features Extracted
- URL length, path length, dot count, hyphen count, and digit count
- Presence of `@` symbol and raw IP address detection
- HTTPS usage and subdomain count
- Suspicious keyword count (`login`, `verify`, `update`, `secure`, `account`, etc.)

## How to Run Locally
```bash
git clone [https://github.com/Mohammadfaiz2007/phishing-url-classifier.git](https://github.com/Mohammadfaiz2007/phishing-url-classifier.git)
cd phishing-url-classifier
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 classifier.py
```

## Note
This starter version uses a small built-in dataset (32 URLs) to demonstrate feature engineering, model evaluation, and live CLI inference.
