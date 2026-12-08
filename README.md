# Forensic Evidence Protection Using Blockchain

A Flask web application for storing forensic evidence and verifying its integrity using a blockchain-style ledger. Each uploaded file is hashed (SHA-256), chained to the previous record, digitally signed, and stored with a smart-contract-style access rule.

## Features

- **Role-based access control:** three roles (`collector`, `police`, `admin`), each with its own dashboard.
- **Evidence upload:** collectors upload files and assign a category. Each file is hashed with SHA-256 and recorded as a new block that links to the previous block's hash.
- **Digital signatures:** every record gets a SHA-512 signature over its hash and timestamp, which can be verified later.
- **Smart contract rules:** each record stores a JSON contract stating who may access it (police and admin only).
- **Unauthorized access alerts:** blocked access attempts are logged and visible to admins.
- **PDF report export:** download a report of the recorded evidence.
- **Admin views:** see all evidence and the unauthorized-access log.

## Tech stack

Python, Flask, Flask-SQLAlchemy (SQLite), ReportLab, HTML/CSS (Jinja2 templates).

## Project structure

```
app.py              Flask app: models, routes, hashing/signature logic
templates/          Jinja2 HTML templates
templates/static/   CSS
requirements.txt    Python dependencies
```

## Getting started

```bash
git clone https://github.com/Harinarayana360/Forensic-Evidence-Protection-Using-Blockchain.git
cd Forensic-Evidence-Protection-Using-Blockchain

python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt

python app.py
```

Then open http://127.0.0.1:5000 in your browser.

## Demo accounts

Created automatically on first run (for local testing only):

| Role      | Username     | Password       |
|-----------|--------------|----------------|
| Admin     | `admin`      | `admin123`     |
| Collector | `collector1` | `collector123` |
| Police    | `police1`    | `police123`    |

You can also register new users from the Register page.

## Security notes

This is an academic/demo project. Before any real use:

- Change or remove the default demo accounts.
- Set a fixed `secret_key` from an environment variable (it is currently random per start, so sessions reset on restart).
- Turn off `debug=True`.
- Sanitize uploaded file names (use `werkzeug.utils.secure_filename`).
- The app deletes and recreates its database on startup, so data does not persist between runs.

## License

See [LICENSE](LICENSE).
