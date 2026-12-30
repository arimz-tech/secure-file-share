# Secure File Share
A small private file-sharing site: log in, upload a file, choose who can see it. Built to practise web security: build it, attack it, fix it.

```mermaid
flowchart LR
  B[Browser] --> F[Flask app: checks rules] --> D[(SQLite + uploads folder)]
  F --> Q{Owner or shared with you?}
  Q -- yes --> S[Send file]
  Q -- no --> R[404]
```

![My files](screenshots/my-files.png)
![Shared with me](screenshots/shared-with-me.png)

## Setup
Quick start: double-click `run.bat` (Windows) or run `sh run.sh` (macOS, Linux). Or by hand:

    python -m venv .venv
    source .venv/bin/activate        # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    python app.py                    # open http://127.0.0.1:5000
    python -m pytest -v

## Protections
Hashed passwords, CSRF tokens, login/register/share rate limits, server-side permission checks, `?` SQL placeholders, file type and size limits, random stored names, photo metadata removal, security headers, logout that revokes old cookies.

Built with Flask-Login, Flask-WTF (CSRF) and Flask-Limiter.

## Limitations
- Local use only: no HTTPS. Behind HTTPS, also set `SESSION_COOKIE_SECURE=True`.
- Rate limits are per IP, held in memory, and reset on restart.
- No email verification, password reset or virus scanning.
- PDF and text files keep their metadata; PDFs are checked only by their first bytes.
- Delete `instance/` if you change the database layout.

## What I learned
_Write this in your own words._
