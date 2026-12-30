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
- Access control must be checked on the server for every request. Changing a file ID should never give access to someone else's file.
- Logging out in the browser is not enough if a copied cookie still works, so the server must be able to cancel old sessions.
- Uploads need limits on file type, size, image dimensions and number of files.
- Small details can leak information, such as a message saying an email is already registered.
- A passing test on one system can fail on another: an unclosed database broke the tests on Windows but not on Linux.
- Scanners like OWASP ZAP help, but they miss things. The missing upload limit was not reported as an alert.
