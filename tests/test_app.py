import io, re, sys, tempfile, unittest
from pathlib import Path
from PIL import Image
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import create_app

PW = "correct-horse-9"

def post(c, url, **data):
    token = re.search(r'name="csrf_token" value="([^"]+)"', c.get("/login").text).group(1)
    return c.post(url, data={**data, "csrf_token": token})

class AppTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.app = create_app(self.tmp.name)
        self.a, self.b = self.user("a@x.test"), self.user("b@x.test")

    def test_database_is_closed_after_startup(self):
        import gc, sqlite3
        opened = []
        real = sqlite3.connect
        def spy(*a, **k):
            opened.append(real(*a, **k)); return opened[-1]
        sqlite3.connect = spy
        try:
            with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
                create_app(d)
                for con in opened:
                    with self.assertRaises(sqlite3.ProgrammingError):
                        con.execute("SELECT 1")
        finally:
            sqlite3.connect = real

    def tearDown(self):
        self.tmp.cleanup()

    def user(self, email):
        c = self.app.test_client()
        post(c, "/register", email=email, password=PW)
        post(c, "/login", email=email, password=PW)
        return c

    def upload(self, name="a.txt", body=b"secret"):
        return post(self.a, "/upload", file=(io.BytesIO(body), name))

    def test_other_user_cannot_touch_file(self):
        self.upload()
        self.assertEqual(self.b.get("/download/1").status_code, 404)
        self.assertEqual(post(self.b, "/share/1", email="b@x.test").status_code, 404)
        self.assertEqual(post(self.b, "/delete/1").status_code, 404)

    def test_shared_user_can_download_only(self):
        self.upload()
        post(self.a, "/share/1", email="b@x.test")
        self.assertEqual(self.b.get("/download/1").data, b"secret")
        self.assertEqual(post(self.b, "/delete/1").status_code, 404)

    def test_password_is_hashed(self):
        self.assertNotIn(PW.encode(), (Path(self.tmp.name) / "app.db").read_bytes())

    def test_csrf_required(self):
        self.assertEqual(self.a.post("/logout").status_code, 400)

    def test_login_rate_limit(self):
        c = self.app.test_client()
        codes = [post(c, "/login", email="a@x.test", password="no").status_code for _ in range(6)]
        self.assertEqual(codes[-1], 429)

    def test_sql_injection_login_fails(self):
        c = self.app.test_client()
        post(c, "/login", email="' OR 1=1 --", password="x")
        self.assertEqual(c.get("/").status_code, 302)

    def test_bad_types_and_size(self):
        self.upload("x.exe")
        self.upload("x.png", b"not an image")
        self.assertEqual(self.a.get("/download/1").status_code, 404)
        self.assertEqual(self.upload("big.txt", b"a" * (6 * 1024 * 1024)).status_code, 413)

    def test_photo_metadata_removed(self):
        for ext, fmt in (("jpg", "JPEG"), ("png", "PNG")):
            exif, raw = Image.Exif(), io.BytesIO()
            exif[0x010F] = "SecretCam"
            Image.new("RGB", (8, 8)).save(raw, fmt, exif=exif)
            self.upload("p." + ext, raw.getvalue())
        for fid in (1, 2):
            self.assertNotIn(b"SecretCam", self.a.get(f"/download/{fid}").data)

    # Found by attacking the first version (see SECURITY_REPORT.md)
    def test_f1_security_headers(self):
        h = self.a.get("/").headers
        self.assertIn("frame-ancestors 'none'", h.get("Content-Security-Policy", ""))
        self.assertEqual(h.get("X-Content-Type-Options"), "nosniff")

    def test_f2_old_cookie_dies_on_logout(self):
        stolen = self.a.get_cookie("session").value
        post(self.a, "/logout")
        c = self.app.test_client()
        c.set_cookie("session", stolen)
        self.assertEqual(c.get("/").status_code, 302)

    def test_f3_register_does_not_reveal_accounts(self):
        def seen(email):
            c = self.app.test_client()
            r = post(c, "/register", email=email, password=PW)
            with c.session_transaction() as s:
                return r.status_code, r.location, s.get("_flashes")
        self.assertEqual(seen("a@x.test"), seen("new@x.test"))

    def test_f4_huge_image_rejected(self):
        for size in ((6000, 5000), (20000, 10000)):
            raw = io.BytesIO()
            Image.new("1", size).save(raw, "PNG")
            self.assertEqual(self.upload("bomb.png", raw.getvalue()).status_code, 302)
        self.assertEqual(self.a.get("/download/1").status_code, 404)

    def test_f6_upload_limits(self):
        import sqlite3
        codes = [self.upload().status_code for _ in range(21)]
        self.assertEqual(codes[-1], 429)
        db = sqlite3.connect(Path(self.tmp.name) / "app.db")
        with db:
            db.executemany("INSERT INTO files(owner_id, stored_name, original_name) VALUES(2, 'x', 'x')", [()] * 100)
        post(self.b, "/upload", file=(io.BytesIO(b"x"), "a.txt"))
        self.assertEqual(db.execute("SELECT count(*) FROM files WHERE owner_id=2").fetchone()[0], 100)
        db.close()

if __name__ == "__main__":
    unittest.main()
