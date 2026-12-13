"""
app.py - Main Flask Web Application for FraudGuard
Provides routes for Dashboard, Message Analysis, URL Analysis,
Analysis History, Statistics, Result Details, and About page.
"""

import os
from flask import Flask, render_template, request, redirect, url_for, flash, jsonify
import detector
import database

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or os.urandom(24)

# Initialize database tables on startup
database.init_db()


def _save_url_result(result: dict) -> int:
    """Persist an analyze_url() result in SQLite with normalized detail fields."""
    db_payload = {
        "input_type": "URL",
        "submitted_url": result["submitted_url"],
        "risk_score": result["risk_score"],
        "classification": result["classification"],
        "indicators": result["indicators"],
        "recommendations": result["recommendations"],
        "details": {
            "hostname": result["hostname"],
            "scheme": result["scheme"],
            "is_https": "Yes" if result["is_https"] else "No (Insecure HTTP)",
            "has_ip_host": "Yes (High Risk)" if result["has_ip"] else "No",
            "is_shortener": "Yes" if result["is_shortener"] else "No",
            "suspicious_tld": f".{result['tld']}" if result["is_suspicious_tld"] else "Standard",
            "url_length": f"{result['url_length']} characters"
        }
    }
    return database.save_analysis(db_payload)


@app.route("/")
@app.route("/dashboard")
def dashboard():
    """Main home view with unified search bar, live telemetry, and recent scans."""
    summary = database.get_dashboard_summary()
    recent_activity = database.get_history(limit=3)
    total = summary["total"]
    safe_pct = round((summary["safe"] / total) * 100) if total > 0 else 0
    ml_active = detector.get_ml_model() is not None
    return render_template(
        "dashboard.html",
        active_page="dashboard",
        summary=summary,
        safe_pct=safe_pct,
        ml_active=ml_active,
        recent_activity=recent_activity
    )


@app.route("/analyze", methods=["POST"])
def analyze_unified_view():
    """Unified search bar endpoint handling SMS, Email, General Text, and URLs."""
    raw_query = request.form.get("query", "").strip()
    if not raw_query:
        flash("Please enter a message or URL to analyze.", "error")
        return redirect(url_for("dashboard"))

    result = detector.analyze_any(raw_query)
    if not result.get("is_valid"):
        flash(result.get("error", "Invalid input."), "error")
        return redirect(url_for("dashboard"))

    if result.get("input_type") == "URL":
        analysis_id = _save_url_result(result)
    else:
        analysis_id = database.save_analysis(result)
    return redirect(url_for("view_result", analysis_id=analysis_id))


@app.route("/analyze/message", methods=["GET", "POST"])
def analyze_message_view():
    """Dedicated message analysis page (SMS, Email, General Text)."""
    if request.method == "POST":
        content = request.form.get("content", "").strip()
        input_type = request.form.get("input_type", "SMS")

        if not content:
            flash("Please enter or paste message text before analyzing.", "error")
            return redirect(url_for("analyze_message_view"))

        # Run heuristic and ML detection
        result = detector.analyze_message(content, input_type=input_type)
        if not result.get("is_valid"):
            flash(result.get("error", "Invalid message input."), "error")
            return redirect(url_for("analyze_message_view"))

        # Persist to SQLite
        analysis_id = database.save_analysis(result)
        return redirect(url_for("view_result", analysis_id=analysis_id))

    return render_template("analyze_message.html", active_page="analyze_message")


@app.route("/analyze/url", methods=["GET", "POST"])
def analyze_url_view():
    """Dedicated URL analysis page with transparent heuristics."""
    if request.method == "POST":
        raw_url = request.form.get("url", "").strip()

        if not raw_url:
            flash("Please enter a valid URL before analyzing.", "error")
            return redirect(url_for("analyze_url_view"))

        result = detector.analyze_url(raw_url)
        if not result.get("is_valid"):
            flash(result.get("error", "Invalid or malformed URL."), "error")
            return redirect(url_for("analyze_url_view"))

        analysis_id = _save_url_result(result)
        return redirect(url_for("view_result", analysis_id=analysis_id))

    return render_template("analyze_url.html", active_page="analyze_url")


@app.route("/result/<int:analysis_id>")
def view_result(analysis_id: int):
    """Detailed view for a specific completed analysis."""
    analysis = database.get_analysis_by_id(analysis_id)
    if not analysis:
        flash(f"Analysis #{analysis_id} not found.", "error")
        return redirect(url_for("dashboard"))

    return render_template("result.html", analysis=analysis, active_page="result")


@app.route("/history")
def history_view():
    """History of recent analyses with search and classification filter."""
    classification_filter = request.args.get("filter", "all")
    search_query = request.args.get("q", "").strip()

    records = database.get_history(
        limit=50,
        classification_filter=classification_filter,
        search_query=search_query
    )
    
    return render_template(
        "history.html",
        active_page="history",
        records=records,
        current_filter=classification_filter,
        search_query=search_query
    )


@app.route("/history/clear", methods=["POST"])
def clear_history_action():
    """Clears all stored history records."""
    database.clear_history()
    flash("Analysis history has been successfully cleared.", "success")
    return redirect(url_for("history_view"))


@app.route("/statistics")
def statistics_view():
    """Aggregated metrics, charts, and distribution breakdown."""
    stats = database.get_full_statistics()
    return render_template("statistics.html", active_page="statistics", stats=stats)


@app.route("/about")
def about_view():
    """About project page detailing problem, tech stack, heuristics, and roadmap."""
    return render_template("about.html", active_page="about")


# --- JSON API Endpoints (For AJAX or external testing) ---

@app.route("/api/analyze/message", methods=["POST"])
def api_analyze_message():
    """JSON API endpoint for message analysis."""
    data = request.get_json(silent=True) or request.form
    content = data.get("content", "").strip()
    input_type = data.get("input_type", "General Text")

    if not content:
        return jsonify({"error": "Content cannot be empty", "is_valid": False}), 400

    result = detector.analyze_message(content, input_type=input_type)
    if not result.get("is_valid"):
        return jsonify(result), 400

    analysis_id = database.save_analysis(result)
    result["id"] = analysis_id
    return jsonify(result), 200


@app.route("/api/analyze/url", methods=["POST"])
def api_analyze_url():
    """JSON API endpoint for URL analysis."""
    data = request.get_json(silent=True) or request.form
    url_str = data.get("url", "").strip()

    if not url_str:
        return jsonify({"error": "URL cannot be empty", "is_valid": False}), 400

    result = detector.analyze_url(url_str)
    if not result.get("is_valid"):
        return jsonify(result), 400

    db_payload = {
        "input_type": "URL",
        "submitted_url": result["submitted_url"],
        "risk_score": result["risk_score"],
        "classification": result["classification"],
        "indicators": result["indicators"],
        "recommendations": result["recommendations"],
        "details": {
            "hostname": result["hostname"],
            "scheme": result["scheme"],
            "is_https": result["is_https"],
            "has_ip": result["has_ip"]
        }
    }
    analysis_id = database.save_analysis(db_payload)
    result["id"] = analysis_id
    return jsonify(result), 200


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="127.0.0.1", port=port, debug=True)
