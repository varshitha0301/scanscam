from datetime import datetime, timedelta, timezone

from flask import jsonify, redirect, render_template, request, url_for
from sqlalchemy import desc, select

from .models import Analysis
from .service import analyze_content


def register_routes(app):
    @app.get("/health")
    def health():
        return jsonify({"status": "ok"})

    @app.get("/favicon.ico")
    def favicon():
        return app.send_static_file("favicon.svg")

    @app.get("/")
    def index():
        recent = []
        database = app.extensions.get("phishlens_db")
        if database:
            try:
                with database.session() as session:
                    recent = list(session.scalars(select(Analysis).order_by(desc(Analysis.created_at)).limit(5)))
            except Exception:
                app.logger.exception("Could not load recent analyses for the home page")
        return render_template("index.html", samples=_samples(), recent_analyses=recent, active="analyse")

    @app.get("/sample/<slug>")
    def sample(slug):
        sample_path = app.root_path.rsplit("/", 1)[0] + f"/sample_data/{slug}.txt"
        from pathlib import Path

        path = Path(sample_path)
        allowed = {item["slug"] for item in [
            {"slug": "payroll-update"}, {"slug": "delivery-alert"}, {"slug": "account-warning"},
            {"slug": "team-notes"}, {"slug": "receipt-confirmation"},
        ]}
        if slug not in allowed or not path.is_file():
            return jsonify({"error": "Sample not found."}), 404
        return jsonify({"content": path.read_text(encoding="utf-8")})

    @app.post("/analyze")
    def analyze_page():
        kind = request.form.get("type", "email")
        content = request.form.get("content", "") if kind == "email" else request.form.get("url_content", "")
        error = validate_input(kind, content)
        if error:
            return render_template("index.html", samples=_samples(), active="analyse", error=error, submitted_type=kind, submitted_content=content), 400
        analysis = create_analysis(kind, content)
        return redirect(url_for("result", analysis_id=analysis.id))

    @app.get("/result/<int:analysis_id>")
    def result(analysis_id):
        analysis = get_analysis(analysis_id)
        if not analysis:
            return render_template("not_found.html"), 404
        return render_template("result.html", analysis=analysis, active="")

    @app.get("/history")
    def history():
        query = request.args.get("q", "").strip()
        verdict = request.args.get("verdict", "").strip()
        with app.extensions["phishlens_db"].session() as session:
            statement = select(Analysis).order_by(desc(Analysis.created_at))
            if verdict in {"Low", "Suspicious", "High Risk"}:
                statement = statement.where(Analysis.verdict == verdict)
            if query:
                pattern = f"%{query}%"
                statement = statement.where(
                    Analysis.subject.ilike(pattern) | Analysis.analysis_type.ilike(pattern)
                )
            rows = list(session.scalars(statement))
        return render_template("history.html", analyses=rows, query=query, verdict=verdict, active="history")

    @app.post("/history/<int:analysis_id>/delete")
    def delete_analysis(analysis_id):
        with app.extensions["phishlens_db"].session() as session:
            item = session.get(Analysis, analysis_id)
            if item:
                session.delete(item)
                session.commit()
        return redirect(url_for("history"))

    @app.get("/dashboard")
    def dashboard():
        with app.extensions["phishlens_db"].session() as session:
            analyses = list(session.scalars(select(Analysis).order_by(Analysis.created_at)))
        verdict_counts = {name: sum(a.verdict == name for a in analyses) for name in ("Low", "Suspicious", "High Risk")}
        high_count = verdict_counts["High Risk"]
        indicator_counts = {}
        for analysis in analyses:
            for finding in analysis.findings:
                label = finding.get("indicator", "Unknown")
                indicator_counts[label] = indicator_counts.get(label, 0) + 1
        top_indicators = sorted(indicator_counts.items(), key=lambda item: (-item[1], item[0]))[:10]
        day_counts = {}
        for analysis in analyses:
            key = analysis.created_at.strftime("%Y-%m-%d")
            day_counts[key] = day_counts.get(key, 0) + 1
        today = datetime.now(timezone.utc).date()
        trend = [
            {"day": (today - timedelta(days=i)).strftime("%d %b"), "count": day_counts.get((today - timedelta(days=i)).isoformat(), 0)}
            for i in range(13, -1, -1)
        ]
        return render_template(
            "dashboard.html",
            active="dashboard",
            total=len(analyses),
            high_percent=round(high_count / len(analyses) * 100) if analyses else 0,
            common_indicator=max(indicator_counts, key=indicator_counts.get) if indicator_counts else "—",
            verdict_counts=verdict_counts,
            top_indicators=top_indicators,
            trend=trend,
        )

    @app.post("/api/analyze")
    def api_analyze():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Send a JSON object with type and content."}), 400
        kind, content = payload.get("type"), payload.get("content")
        error = validate_input(kind, content)
        if error:
            return jsonify({"error": error}), 400
        analysis = create_analysis(kind, content)
        return jsonify(serialize_analysis(analysis)), 201

    @app.get("/api/history")
    def api_history():
        with app.extensions["phishlens_db"].session() as session:
            rows = list(session.scalars(select(Analysis).order_by(desc(Analysis.created_at))))
        return jsonify([serialize_history(item) for item in rows])

    @app.errorhandler(413)
    def too_large(_error):
        message = "Input is too large. The maximum size is 100 KB."
        if request.path.startswith("/api/"):
            return jsonify({"error": message}), 413
        return render_template("index.html", samples=_samples(), recent_analyses=[], active="analyse", error=message), 413

    @app.errorhandler(500)
    def server_error(_error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Analysis could not be completed. Please check the input and try again."}), 500
        return render_template("error.html"), 500

    def get_analysis(analysis_id):
        with app.extensions["phishlens_db"].session() as session:
            return session.get(Analysis, analysis_id)

    def create_analysis(kind, content):
        result_data = analyze_content(kind, content)
        item = Analysis(
            analysis_type=kind,
            subject=result_data["subject"],
            content=content,
            score=result_data["score"],
            verdict=result_data["verdict"],
            findings=result_data["findings"],
            iocs=result_data["iocs"],
            attack_techniques=result_data["attack_techniques"],
        )
        with app.extensions["phishlens_db"].session() as session:
            session.add(item)
            session.commit()
            session.refresh(item)
            return item


def validate_input(kind, content):
    if kind not in {"email", "url"}:
        return 'Choose either "email" or "url" for the analysis type.'
    if not isinstance(content, str) or not content.strip():
        return "Add an email or URL before starting the analysis."
    if len(content.encode("utf-8")) > 100 * 1024:
        return "Input is too large. The maximum size is 100 KB."
    return None


def serialize_history(analysis):
    created = analysis.created_at
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    return {
        "id": analysis.id,
        "timestamp": created.isoformat(),
        "type": analysis.analysis_type,
        "subject": analysis.subject,
        "score": analysis.score,
        "verdict": analysis.verdict,
    }


def serialize_analysis(analysis):
    return {
        **serialize_history(analysis),
        "findings": analysis.findings,
        "iocs": analysis.iocs,
        "attack_techniques": analysis.attack_techniques,
    }


def _samples():
    return [
        {"slug": "payroll-update", "label": "Payroll update (suspicious)"},
        {"slug": "delivery-alert", "label": "Delivery alert (suspicious)"},
        {"slug": "account-warning", "label": "Account warning (suspicious)"},
        {"slug": "team-notes", "label": "Team notes (legitimate)"},
        {"slug": "receipt-confirmation", "label": "Receipt confirmation (legitimate)"},
    ]
