# Forensic Evidence Protection Using Blockchain

A Flask web application for storing forensic evidence and proving it has not been altered. Every uploaded file is hashed (SHA-256) and recorded as a block in a hash-linked chain. Blocks are digitally signed and carry a smart-contract-style access rule. Any edit to a stored record breaks the chain, and the app flags it.

## Features

- **Role-based access control:** three roles, each with its own view.
  - `collector` uploads evidence and sees their own uploads.
  - `police` has read-only access to all evidence.
  - `admin` sees everything, filters by category, exports PDF reports and reviews security logs.
- **Hash-linked ledger:** each block stores the file's SHA-256, the previous block's hash, a timestamp, a category and its own block hash. The block hash covers all of those fields.
- **Tamper detection:** the police and admin evidence pages re-compute the whole chain on every load and show a green "verified" or red "tampered" banner.
- **Digital signatures:** a SHA-512 signature over the evidence hash and timestamp is stored with every record.
- **Smart contract rules:** a JSON contract is stored with each record, stating who may access it.
- **Unauthorized access log:** failed login attempts are recorded with username, IP and time, and shown to admins.
- **PDF report export:** admins can download an evidence report, optionally filtered by category.

## Screenshots

| Login | Upload evidence |
|---|---|
| ![Login](docs/screenshots/login.png) | ![Upload evidence](docs/screenshots/upload-evidence.png) |

**Collector: my evidence**

![My evidence](docs/screenshots/my-evidence.png)

**Police: chain verified**

![Chain verified](docs/screenshots/police-view-verified.png)

**Police: tampering detected.** Here one stored hash was edited directly in the database.

![Tampering detected](docs/screenshots/police-view-tampered.png)

**Admin: unauthorized login log**

![Unauthorized login log](docs/screenshots/unauthorized-logs.png)

## How it works

```mermaid
flowchart LR
    C[Collector] -->|uploads file + category| A[Flask app]
    A -->|SHA-256 of file| H[Evidence hash]
    H --> B[New block]
    P[Previous block hash] --> B
    B -->|block hash over all fields| L[(SQLite ledger)]
    L --> V[Chain verification]
    V -->|valid| OK[Verified banner]
    V -->|mismatch| BAD[Tamper warning]
    OK --> R[Police / Admin views]
    BAD --> R
```

Each block links to the one before it, so changing any past record changes its hash and breaks every later link:

```mermaid
flowchart LR
    G["Block 1<br/>previous: 0<br/>hash: a1f3..."] --> B2["Block 2<br/>previous: a1f3...<br/>hash: 9c2e..."] --> B3["Block 3<br/>previous: 9c2e...<br/>hash: 4d7b..."]
```

## Tech stack

Python, Flask, Flask-SQLAlchemy (SQLite), ReportLab, Bootstrap 5 and Jinja2 templates.

## Project structure

```
app.py              Flask app: models, routes, hashing / chain / signature logic
templates/          Jinja2 HTML templates
docs/screenshots/   Images used in this README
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

Optional environment variables:

| Variable | Purpose |
|---|---|
| `SECRET_KEY` | Fixed session key, so logins survive restarts. A random key is used if unset. |
| `FLASK_DEBUG=1` | Turns on Flask debug mode for local development. It is off by default. |

## Demo accounts

Created automatically on first run, for local testing only:

| Role      | Username     | Password       |
|-----------|--------------|----------------|
| Admin     | `admin`      | `admin123`     |
| Collector | `collector1` | `collector123` |
| Police    | `police1`    | `police123`    |

New users can register as a collector or police. The admin role cannot be self-registered.

## Security notes

This is an academic project, not production software. Before any real use:

- Change or remove the demo accounts.
- Set `SECRET_KEY` and keep debug off.
- The app deletes and recreates its database on startup, so nothing persists between runs.
- The ledger lives in a single SQLite database, so it is tamper-evident but not decentralized. Anyone with database access can rewrite the whole chain consistently.
- Add CSRF protection and an upload size and type policy.

## License

See [LICENSE](LICENSE).
