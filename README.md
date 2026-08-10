# PhishGuard AI

An AI-powered phishing detection platform designed to identify suspicious websites and email addresses using machine learning, threat intelligence, WHOIS intelligence, and risk-based analysis.

---

## Features

### Website Phishing Detection
- Machine-learning based website classification
- URL feature extraction
- Risk score calculation
- WHOIS domain intelligence
- Domain age analysis
- VirusTotal validation
- Analysis reasons and threat indicators
- Safe, Suspicious, and Phishing classifications

### Email Threat Analysis
- Email address validation
- Suspicious keyword detection
- Brand impersonation / lookalike domain detection
- Domain and WHOIS analysis
- Domain age assessment
- Risk scoring
- Safe, Suspicious, and Phishing classifications

### User Authentication
- User registration
- Login authentication
- Email and password validation
- Duplicate email detection
- Logged-in user session management
- Dynamic username display
- Dynamic user avatar
- Logout functionality

> Authentication data is currently managed through browser `localStorage` for the frontend prototype.

### User Profile
- Dynamic user name
- Email address
- User role
- Account creation date
- User avatar
- Security statistics
- Website scan count
- Email scan count
- Threat count
- Safe scan count

### Modern Cybersecurity UI
- Dark cybersecurity-themed interface
- Responsive layout
- Glassmorphism-style cards
- Cyan security accents
- Soft risk colors
- Interactive result cards
- Responsive profile page
- Font Awesome icons

---

## Detection & Risk Analysis

PhishGuard AI combines multiple indicators to determine the risk level of a website or email.

### Website Analysis

The website scanner can use:

- Machine learning prediction
- URL characteristics
- WHOIS information
- Domain age
- VirusTotal results
- Risk indicators

### Email Analysis

The email analyzer evaluates indicators such as:

- Suspicious username keywords
- Brand impersonation
- Lookalike domains
- Hyphenated domains
- Numeric characters in domains
- Username length
- WHOIS information
- Domain age

The final risk score is mapped to:

| Risk Level | Classification |
|---|---|
|  Low | SAFE |
|  Medium | SUSPICIOUS |
|  High | PHISHING |

---

##  Project Structure

```text
PhishingDetectionSystem/
│
├── backend/
│   ├── app.py
│   ├── config.py
│   ├── email_analyzer.py
│   ├── feature_extractor.py
│   ├── feature_modules/
│   ├── models/
│   ├── services/
│   ├── training/
│   └── data/
│
├── frontend/
│   ├── index.html
│   ├── login.html
│   ├── signup.html
│   ├── profile.html
│   ├── profile.js
│   ├── profile.css
│   ├── auth.js
│   ├── auth.css
│   ├── script.js
│   ├── style.css
│   └── enhancements.css
│
├── datasets/
├── models/
├── notebooks/
├── reports/
├── screenshots/
├── extension/
├── requirements.txt
└── README.md
