# LinkLens

**A web-based suspicious URL and message analysis tool.**

LinkLens is a Python-based project that analyses URLs and text messages to identify potentially suspicious characteristics. It examines different indicators and provides a risk classification along with relevant findings.

## Features

- URL validation and analysis
- Suspicious domain detection
- Text message analysis
- Risk classification: LOW, MEDIUM and HIGH
- Findings explaining detected warning signs
- Web-based interface

## Tech Stack

- Python
- Flask
- HTML
- CSS
- JavaScript

## Project Structure

```text
LinkLens/
├── app.py
├── analyzer.py
├── message_parser.py
├── requirements.txt
├── templates/
│   └── index.html
└── static/
    ├── style.css
    └── script.js
```

## Running Locally

**1. Clone the repository**

```bash
git clone YOUR_REPOSITORY_URL
cd LinkLens
```

**2. Create a virtual environment**

```bash
python -m venv .venv
```

**3. Activate it (Windows PowerShell)**

```powershell
.\.venv\Scripts\Activate.ps1
```

**4. Install dependencies**

```bash
pip install -r requirements.txt
```

**5. Start the application**

```bash
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

## Disclaimer

LinkLens provides indicative risk assessments and cannot guarantee whether a URL or message is safe or malicious.

## Author

Debarpan