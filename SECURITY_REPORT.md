# Security report: Secure File Share

## Scope and method
The app's own code, run locally with fake data. Attacks were scripted as tests using pytest and Flask's test client (`tests/test_app.py`). An OWASP ZAP 2.17.0 quick scan was also run (below). **Burp Suite has not been run.** Severity is a judgement for this small app.

First version: 12 tests run, 4 security tests failed. After fixes: 12 of 12 pass. The app was then moved from hand-written login, CSRF and rate limiting to Flask-Login, Flask-WTF and Flask-Limiter, and all 12 were run again.

## F1. Missing security headers (Low)
- **What:** no Content-Security-Policy, anti-framing or nosniff headers. Pages could be framed (clickjacking), and there was no second line of defence against script injection. The SameSite=Lax cookie already limited the framing risk.
- **Reproduce:** request `/` while logged in and read the response headers.
- **Fix:** add CSP (`default-src 'self'; frame-ancestors 'none'; form-action 'self'`), X-Frame-Options, nosniff, Referrer-Policy (same-origin) and no-store to every response.
- **Proof:** `test_f1_security_headers` failed before, passes now.

## F2. Session cookie still worked after logout (Medium)
- **What:** Flask keeps the session in the cookie, so logout only cleared the browser's copy. A stolen copy stayed valid.
- **Reproduce:** copy the `session` cookie, log out, send the copy from another client. Result: 200 (logged in).
- **Fix:** put a per-user token in the Flask-Login ID, check it on every request, change it on logout (this logs out all devices).
- **Proof:** `test_f2_old_cookie_dies_on_logout`: the replay now redirects to login.

## F3. Registration revealed who has an account (Low)
- **What:** an existing email showed "That email is already registered", helping an attacker build a target list.
- **Reproduce:** register an existing email, then a new one, and compare the responses.
- **Fix:** same message and redirect for both; the password is hashed in both cases; 5 attempts per minute.
- **Proof:** `test_f3_register_does_not_reveal_accounts`.
- **Remaining risk (accepted):** the share form still says when an email has no account, so owners know who really has access. It is limited to 20 attempts per minute. Email invitations would remove this leak.

## F4. Huge images could exhaust the server (Medium)
- **What:** a highly compressed image under the 5 MB limit can expand to a very large size in memory.
- **Reproduce:** upload a blank 6000×5000 PNG (accepted and decoded), then a 20000×10000 one (unhandled `DecompressionBombError`, HTTP 500).
- **Fix:** reject images over 25 megapixels before decoding, and handle Pillow's bomb error.
- **Proof:** `test_f4_huge_image_rejected`.

## Checked, no problem found
| Attack | Result | Test |
|---|---|---|
| Change file ID to reach another user's file | 404 for download, share, delete | `test_other_user_cannot_touch_file` |
| Recipient tries to delete | 404 | `test_shared_user_can_download_only` |
| POST without CSRF token | 400 | `test_csrf_required` |
| Repeated password guessing | 429 on the 6th try | `test_login_rate_limit` |
| SQL injection at login | Refused | `test_sql_injection_login_fails` |
| Wrong type, fake image, oversized file | Rejected | `test_bad_types_and_size` |
| Camera metadata in photos | Removed | `test_photo_metadata_removed` |

## OWASP ZAP quick scan (not logged in)
Result: 0 High, 0 Medium, 1 Low, 4 Informational. This first scan did not log in. ZAP also logged some errors and warnings of its own.

## F5. Server header showed software versions (Low, found by ZAP)
- **What:** responses announced the Werkzeug and Python versions.
- **Reproduce:** `curl -I http://127.0.0.1:5000/login` and read `Server`.
- **Fix:** `python app.py` now sends only `server`.
- **Proof:** the header reads `server` after the change.

ZAP's "potential XSS" note on `csrf_token` is a false positive: that field holds a token the server generates.

## Logged-in testing
Two test accounts (alice, bob), scripted against the running app.

| Attack | What happened |
|---|---|
| Bob downloads, shares or deletes Alice's file | 404 each time |
| HTML in a file name | Not rendered as HTML |
| Path traversal in a file name | Path removed |
| Bob's CSRF token used in Alice's session | 400 |
| Alice's old cookie after logout | Redirected to login |

**ZAP logged-in scan** (spider and active scan with Alice's cookie; logout and delete excluded): 0 High, 0 Medium, 0 Low, 2 Informational. She was still logged in at the end. Share requests often hit the rate limit (429), so that form was only partly tested.

## F6. No limit on uploads (Medium)
- **What:** one account could keep uploading and fill the disk.
- **Reproduce:** upload repeatedly while logged in; the ZAP scan did this many times with no refusal.
- **Fix:** 20 uploads per minute and 100 files per user (at 5 MB each, up to 500 MB per account).
- **Proof:** `test_f6_upload_limits` failed before, passes now.
- **Remaining risk:** someone can still create several accounts.

## Next steps
Repeat the ID and cookie attacks by hand in Burp Suite and add what you find.
