import ipaddress

import pytest
from starlette.testclient import TestClient

from decoypress import analysis, cli, config, reporter
from decoypress.dashboard.app import create_app as create_dashboard

PUBLIC = "8.8.4.4"


@pytest.fixture
def busy(client):
    for n in range(5):
        client.post("/wp-login.php", data={"log": "admin", "pwd": f"<b>{n}|`"}, headers={"X-Real-IP": PUBLIC})
    client.post("/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php",
                files={"upload[]": ("<img src=x>.php", b"<?php /* <script>alert(1)</script> */")},
                headers={"X-Real-IP": PUBLIC, "User-Agent": "<script>alert(2)</script>"})
    client.get("/", headers={"X-Real-IP": "9.9.9.9"})
    return client


@pytest.fixture
def dash(busy, cfg):
    with TestClient(create_dashboard(cfg), base_url="http://127.0.0.1") as c:
        yield c


def test_dashboard_pages_are_safe(dash, busy):
    sha = busy.store.db.execute("SELECT sha256 FROM sightings").fetchone()[0]
    ids = [r[0] for r in busy.store.db.execute("SELECT id FROM events")]
    pages = ["/", "/?days=1", "/?days=90", "/?days=x", "/events", "/events?tag=CVE-2020-25213",
             "/events?severity=attack&ip=" + PUBLIC, "/logins", "/payloads", f"/payloads/{sha}",
             f"/ip/{PUBLIC}", *(f"/events/{i}" for i in ids)]
    for page in pages:
        r = dash.get(page)
        assert r.status_code == 200, page
        assert "<script" not in r.text and "<img" not in r.text and "<b>0" not in r.text, page
        assert "script-src" not in r.headers["content-security-policy"]
        assert r.headers["content-security-policy"].startswith("default-src 'none'")
    assert "&lt;script&gt;" in dash.get(f"/payloads/{sha}").text
    assert dash.get("/events/999").status_code == dash.get("/payloads/x").status_code == 404


def test_dashboard_marks_allowlisted_addresses(busy, cfg):
    sha, event = busy.store.db.execute("SELECT sha256, event_id FROM sightings").fetchone()
    pages = ["/", "/events", "/logins", f"/events/{event}", f"/payloads/{sha}", f"/ip/{PUBLIC}"]
    with TestClient(create_dashboard(cfg), base_url="http://127.0.0.1") as dash:
        assert not [p for p in pages if "Allowlisted" in dash.get(p).text]
        cfg.allow_networks = [ipaddress.ip_network("8.8.0.0/16")]
        assert not [p for p in pages if "Allowlisted" not in dash.get(p).text]
        assert "Allowlisted" not in dash.get("/ip/9.9.9.9").text


def test_dashboard_and_report_show_posts(admin, cfg):
    admin.post("/wp-json/wp/v2/posts", json={
        "title": "<script>alert(1)</script>", "content": "<img src=x> <a href='https://spam.test/x'>go</a>"})
    event, post = admin.store.db.execute("SELECT event_id, id FROM posts").fetchone()
    with TestClient(create_dashboard(cfg), base_url="http://127.0.0.1") as dash:
        for page in ("/posts", f"/posts/{post}", f"/events/{event}", "/ip/203.0.113.7"):
            text = dash.get(page).text
            assert "&lt;script&gt;alert(1)" in text and "spam.test" in text, page
            assert "<script" not in text and "<img" not in text and 'href="https://spam' not in text, page
        assert dash.get("/posts/999").status_code == 404
    assert "| `spam.test` |" in analysis.markdown_report(admin.store.db, 7, "Test")


def test_dashboard_refuses_other_hosts(dash):
    assert dash.get("/", headers={"Host": "evil.test"}).status_code == 400


def test_activity_covers_empty_buckets(busy):
    rows = analysis.activity(busy.store.db, analysis.since(7), 86400)
    assert len(rows) == 8 and sum(r["attack"] for r in rows) == 6


def test_ordinary_visits_are_not_listed_as_targets(client):
    css = "/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=5.7.1"
    for path in ("/", css, "/author/admin/"):
        client.get(path)
    assert analysis.top_tags(client.store.db, analysis.since(1)) == []
    client.get("/wp-content/plugins/contact-form-7/readme.txt")
    tags = {r["tag"] for r in analysis.top_tags(client.store.db, analysis.since(1))}
    assert tags == {"installed-plugin:contact-form-7", "plugin-enumeration"}


def test_report(busy):
    text = analysis.markdown_report(busy.store.db, 7, "Test")
    assert "CVE-2020-25213" in text and f"`{PUBLIC}`" in text
    assert "**5** login attempts" in text


def write_config(tmp_path, cfg, monkeypatch, extra=""):
    path = tmp_path / "c.toml"
    path.write_text('[site]\nurl="https://blog.test"\n' + extra)
    monkeypatch.setenv("DECOYPRESS_DATA", str(cfg.data_dir))
    return str(path)


def test_blocklist(busy, cfg, tmp_path, monkeypatch, capsys):
    path = write_config(tmp_path, cfg, monkeypatch, "[blocklist]\nmin_events=5\n")
    cli.main(["-c", path, "blocklist"])
    assert capsys.readouterr().out.split() == [PUBLIC]
    path = write_config(tmp_path, cfg, monkeypatch,
                        '[blocklist]\nmin_events=5\n[allowlist]\nnetworks=["8.8.0.0/16"]\n')
    cli.main(["-c", path, "blocklist"])
    assert capsys.readouterr().out == ""


def test_abuse_reports(busy, cfg):
    sent = []
    send = lambda key, *a: sent.append(a)  # noqa: E731
    assert reporter.run_once(cfg, busy.store, "", send) == 1  # dry run by default
    assert sent == []
    assert reporter.run_once(cfg, busy.store, "", send) == 0  # and it isn't repeated
    cfg.abuse_dry_run = False
    assert reporter.run_once(cfg, busy.store, "key", send) == 1
    assert reporter.run_once(cfg, busy.store, "key", send) == 0  # cooldown
    [(ip, categories, comment)] = sent
    assert (ip, categories) == (PUBLIC, "18,21")
    assert comment == "WordPress honeypot: 5 WordPress login attempts, 1 web attack requests (CVE-2020-25213)"
    busy.store.db.execute("UPDATE reports SET ts=ts-90000")
    assert reporter.run_once(cfg, busy.store, "key", send) == 1


def test_abuse_reports_skip_private_and_allowlisted(client, cfg):
    cfg.abuse_dry_run = False
    cfg.allow_networks = [ipaddress.ip_network("8.8.0.0/16")]
    for ip in (PUBLIC, "10.0.0.1", "nonsense"):
        for n in range(5):
            client.post("/wp-login.php", data={"log": "x", "pwd": "y"}, headers={"X-Real-IP": ip})
    assert reporter.run_once(cfg, client.store, "k", lambda *a: pytest.fail("sent")) == 0


def test_rate_limit_and_errors_are_retried_later(busy, cfg):
    cfg.abuse_dry_run = False

    def limited(*a):
        raise reporter.RateLimited

    def broken(*a):
        raise OSError("down")

    assert reporter.run_once(cfg, busy.store, "k", limited) == 0
    assert reporter.run_once(cfg, busy.store, "k", broken) == 0
    assert reporter.run_once(cfg, busy.store, "k", lambda *a: None) == 1


def test_example_config_loads():
    cfg = config.load("config.example.toml")
    assert cfg.url == "https://blog.example.org" and len(cfg.users) == 2


@pytest.mark.parametrize("text", ['[sites]\nurl="x"', '[site]\nurl="blog.test"',
                                  "[login]\nmin_attempts=5\nmax_attempts=2", "[site]\nusers=[]"])
def test_config_mistakes_are_reported(tmp_path, text):
    path = tmp_path / "c.toml"
    path.write_text(text)
    with pytest.raises(ValueError):
        config.load(path)
