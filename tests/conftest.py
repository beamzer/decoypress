import pytest
from starlette.testclient import TestClient

from decoypress.app import create_app
from decoypress.config import Config, User


@pytest.fixture
def cfg(tmp_path):
    assets = tmp_path / "assets"
    for name in ("wp-includes/css/dashicons.min.css", "wp-admin/css/login.min.css"):
        (assets / name).parent.mkdir(parents=True, exist_ok=True)
        (assets / name).write_text("a{background:url(../fonts/x.woff2)}")
    (assets / "readme.html").write_text("<html>readme</html>")
    (tmp_path / "secret.txt").write_text("TOPSECRET")
    return Config(
        data_dir=tmp_path / "data",
        assets_dir=assets,
        url="https://blog.test",
        users=[User(1, "admin", "admin"), User(2, "editor", "Site Editor")],
        min_attempts=3,
        max_attempts=3,
    )


@pytest.fixture
def client(cfg):
    app = create_app(cfg)
    with TestClient(app, base_url="https://blog.test", follow_redirects=False,
                    headers={"X-Real-IP": "203.0.113.7"}) as c:
        c.store = app.honeypot.store
        c.hp = app.honeypot
        yield c


@pytest.fixture
def last(client):
    """The most recently recorded request."""
    def get():
        return client.store.db.execute("SELECT * FROM events ORDER BY id DESC LIMIT 1").fetchone()
    return get


@pytest.fixture
def admin(client):
    for n in range(3):
        r = client.post("/wp-login.php", data={"log": "admin", "pwd": f"guess{n}"})
    assert r.status_code == 302
    return client
