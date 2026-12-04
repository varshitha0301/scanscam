import json

from app.models import Analysis


def test_home_page_loads_and_contains_tabs(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"Analyse a message or link" in response.data
    assert b"URL" in response.data


def test_health_endpoint_is_lightweight(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.get_json() == {"status": "ok"}


def test_home_and_health_survive_database_initialization_failure(tmp_path):
    from app import create_app

    app = create_app({
        "DATABASE_URL": "sqlite:////proc/phishlens-cannot-write.db",
        "TESTING": True,
    })
    client = app.test_client()

    assert client.get("/health").status_code == 200
    assert client.get("/").status_code == 200


def test_homepage_samples_are_available(client):
    response = client.get("/sample/payroll-update")
    assert response.status_code == 200
    assert b"Authentication-Results" in response.data


def test_unknown_sample_is_rejected(client):
    assert client.get("/sample/../../main").status_code == 404


def test_html_analysis_creates_record_and_redirects(client, app):
    response = client.post("/analyze", data={"type": "email", "content": "Subject: Hello\n\nDear customer, act now"})
    assert response.status_code == 302
    with app.extensions["phishlens_db"].session() as session:
        assert session.query(Analysis).count() == 1


def test_url_tab_submits_url_content(client):
    response = client.post("/analyze", data={"type": "url", "url_content": "paypa1.com"})
    assert response.status_code == 302


def test_api_analyze_returns_scored_payload(client):
    response = client.post("/api/analyze", json={"type": "url", "content": "https://paypa1.com"})
    assert response.status_code == 201
    result = response.get_json()
    assert result["score"] > 0
    assert result["verdict"] in {"Low", "Suspicious", "High Risk"}
    assert result["findings"]
    assert result["iocs"]["urls"]


def test_api_rejects_invalid_type(client):
    response = client.post("/api/analyze", json={"type": "file", "content": "x"})
    assert response.status_code == 400
    assert "error" in response.get_json()


def test_api_rejects_empty_content(client):
    assert client.post("/api/analyze", json={"type": "email", "content": "  "}).status_code == 400


def test_api_rejects_content_over_100kb(client):
    response = client.post("/api/analyze", json={"type": "email", "content": "x" * (100 * 1024 + 1)})
    assert response.status_code == 400
    assert "100 KB" in response.get_json()["error"]


def test_api_history_returns_saved_items(client):
    client.post("/api/analyze", json={"type": "url", "content": "https://example.com"})
    response = client.get("/api/history")
    assert response.status_code == 200
    assert response.get_json()[0]["type"] == "url"


def test_result_page_escapes_user_input(client):
    response = client.post("/api/analyze", json={"type": "email", "content": "Subject: <script>alert(1)</script>\n\nHello"})
    analysis_id = response.get_json()["id"]
    page = client.get(f"/result/{analysis_id}")
    assert b"&lt;script&gt;" in page.data
    assert b"<script>alert(1)</script>" not in page.data


def test_history_search_and_verdict_filter(client):
    client.post("/api/analyze", json={"type": "url", "content": "https://paypa1.xyz/login"})
    assert client.get("/history?q=paypa1").status_code == 200
    assert client.get("/history?verdict=High+Risk").status_code == 200


def test_delete_removes_history_record(client, app):
    response = client.post("/api/analyze", json={"type": "url", "content": "https://example.com"})
    analysis_id = response.get_json()["id"]
    deleted = client.post(f"/history/{analysis_id}/delete")
    assert deleted.status_code == 302
    with app.extensions["phishlens_db"].session() as session:
        assert session.get(Analysis, analysis_id) is None


def test_dashboard_loads_stats_and_charts(client):
    response = client.get("/dashboard")
    assert response.status_code == 200
    assert b"Verdict breakdown" in response.data
    assert b"Analyses per day" in response.data


def test_first_run_seeds_five_sample_analyses(tmp_path):
    from pathlib import Path
    from app import create_app

    app = create_app({
        "DATABASE_URL": f"sqlite:///{tmp_path / 'seeded.db'}",
        "TESTING": False,
    })
    with app.extensions["phishlens_db"].session() as session:
        rows = session.query(Analysis).all()
    assert len(rows) == 5
    assert sum(row.verdict == "High Risk" for row in rows) == 3
    assert sum(row.verdict == "Low" for row in rows) == 2


def test_restarting_app_does_not_duplicate_seed_samples(tmp_path):
    from app import create_app

    database_url = f"sqlite:///{tmp_path / 'seeded-once.db'}"
    first_app = create_app({"DATABASE_URL": database_url, "TESTING": False})
    second_app = create_app({"DATABASE_URL": database_url, "TESTING": False})

    with second_app.extensions["phishlens_db"].session() as session:
        assert session.query(Analysis).count() == 5
