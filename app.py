"""
app.py -- Flask application for TripleThreat Security Lab.

Serves both the Jinja2 template UI and JSON APIs for the React SPA frontend.
"""

import os
import time
from functools import wraps

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    jsonify,
    send_from_directory,
)

import database
import detector
import simulator

# ── App setup ───────────────────────────────────────────────────────────────

app = Flask(__name__)
app.secret_key = "lab-dev-secret-change-in-production"

# Global mode: "vulnerable", "partial", or "secure"
app_mode = {"value": "vulnerable"}

# ── Rate limiting ───────────────────────────────────────────────────────────

MAX_ATTEMPTS = 5
LOCKOUT_SECS = 60
_attempts = {}  # ip -> {"timestamps": [float], "locked_until": float}


def is_rate_limited(ip):
    """Check if an IP is currently locked out (secure mode only)."""
    if app_mode["value"] == "vulnerable":
        return False
    entry = _attempts.get(ip)
    if not entry:
        return False
    if entry.get("locked_until") and time.time() < entry["locked_until"]:
        return True
    return False


def record_attempt(ip, success):
    """Record a login attempt. Lock after MAX_ATTEMPTS failures."""
    if ip not in _attempts:
        _attempts[ip] = {"timestamps": [], "locked_until": 0}
    entry = _attempts[ip]
    if success:
        entry["timestamps"] = []
        entry["locked_until"] = 0
        return
    now = time.time()
    # Keep only recent timestamps
    entry["timestamps"] = [t for t in entry["timestamps"] if now - t < LOCKOUT_SECS]
    entry["timestamps"].append(now)
    if len(entry["timestamps"]) >= MAX_ATTEMPTS:
        entry["locked_until"] = now + LOCKOUT_SECS


def lockout_remaining(ip):
    """Seconds remaining on lockout, or 0."""
    entry = _attempts.get(ip)
    if not entry or not entry.get("locked_until"):
        return 0
    remaining = entry["locked_until"] - time.time()
    return max(0, int(remaining))


# ── Auth decorator ──────────────────────────────────────────────────────────

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Not authenticated"}), 401
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


# ── CORS helper (development) ──────────────────────────────────────────────

@app.after_request
def add_cors_headers(response):
    origin = request.headers.get("Origin", "")
    if "localhost:5173" in origin or "127.0.0.1:5173" in origin:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Headers"] = "Content-Type"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        response.headers["Access-Control-Allow-Credentials"] = "true"
    return response


# ── Helper: wants JSON? ────────────────────────────────────────────────────

def wants_json():
    """Check if the client prefers JSON responses."""
    accept = request.headers.get("Accept", "")
    ct = request.content_type or ""
    return "application/json" in accept or "application/json" in ct


# ═════════════════════════════════════════════════════════════════════════════
#  WEB ROUTES (Jinja2 templates)
# ═════════════════════════════════════════════════════════════════════════════

@app.route("/")
def index():
    if "user" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    mode = app_mode["value"]

    if request.method == "GET":
        return render_template(
            "login.html",
            mode=mode,
            error=None,
            attack_hint=None,
            max_attempts=MAX_ATTEMPTS,
            lockout_secs=LOCKOUT_SECS,
        )

    # POST
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    ip = request.remote_addr

    # If client wants JSON, handle it as API
    if wants_json():
        return _api_login_logic(username, password, ip)

    # Rate limit check (secure/partial mode)
    if mode != "vulnerable" and is_rate_limited(ip):
        remaining = lockout_remaining(ip)
        database.log_event("LOGIN_BLOCKED", f"Rate limited: {username}", ip, True, mode, risk_score=50)
        return render_template(
            "login.html",
            mode=mode,
            error=f"Too many failed attempts. Locked for {remaining}s.",
            attack_hint=None,
            max_attempts=MAX_ATTEMPTS,
            lockout_secs=LOCKOUT_SECS,
        )

    # Detection
    risk = detector.analyze(username + " " + password)

    # Attempt login
    if mode == "vulnerable":
        user = database.login_vulnerable(username, password)
    else:
        user = database.login_secure(username, password)

    if user:
        session["user"] = {
            "id": user["id"],
            "username": user["username"],
        }
        record_attempt(ip, True)
        suspicious = risk["score"] >= 25
        database.log_event(
            "LOGIN_SUCCESS",
            f"User '{user['username']}' logged in (input: {username})",
            ip, suspicious, mode, risk_score=risk["score"],
        )
        return redirect(url_for("dashboard"))
    else:
        record_attempt(ip, False)
        database.log_event(
            "LOGIN_FAILED",
            f"Failed login attempt (input: {username})",
            ip, risk["score"] >= 25, mode, risk_score=risk["score"],
        )
        attack_hint = None
        if risk["score"] >= 25 and mode == "vulnerable":
            attack_hint = "SQL injection detected but executed in vulnerable mode!"
        return render_template(
            "login.html",
            mode=mode,
            error="Invalid username or password.",
            attack_hint=attack_hint,
            max_attempts=MAX_ATTEMPTS,
            lockout_secs=LOCKOUT_SECS,
        )


@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    logs = database.get_logs(limit=200)
    return render_template(
        "dashboard.html",
        user=session["user"],
        logs=logs,
        mode=app_mode["value"],
    )


@app.route("/lab")
@login_required
def lab():
    user = session["user"]
    db_user = database.get_user_by_id(user["id"])
    display_name = db_user["display_name"] if db_user else ""
    return render_template(
        "lab.html",
        user=user,
        mode=app_mode["value"],
        payloads=simulator.get_all_payloads(),
        display_name=display_name or "",
    )


@app.route("/comments", methods=["GET", "POST"])
@login_required
def comments():
    mode = app_mode["value"]
    user = session["user"]
    blocked = False

    if request.method == "POST":
        content = request.form.get("content", "")
        risk = detector.analyze(content)
        ip = request.remote_addr

        if mode == "secure" and risk["score"] >= 25:
            blocked = True
            database.log_event(
                "XSS_BLOCKED",
                f"XSS blocked from {user['username']}: {content[:100]}",
                ip, True, mode, risk_score=risk["score"],
            )
        else:
            database.add_comment(user["username"], content)
            suspicious = risk["score"] >= 25
            database.log_event(
                "COMMENT_POST",
                f"{user['username']} posted comment: {content[:100]}",
                ip, suspicious, mode, risk_score=risk["score"],
            )

    all_comments = database.get_comments()
    return render_template(
        "comments.html",
        user=user,
        comments=all_comments,
        mode=mode,
        blocked=blocked,
    )


@app.route("/profile")
@app.route("/profile/<int:user_id>")
@login_required
def profile(user_id=None):
    mode = app_mode["value"]
    user = session["user"]
    ip = request.remote_addr

    if user_id is None:
        user_id = user["id"]

    is_own = user_id == user["id"]

    # IDOR protection in secure mode
    if mode == "secure" and not is_own:
        database.log_event(
            "IDOR_BLOCKED",
            f"User {user['username']} tried to access profile {user_id}",
            ip, True, mode, risk_score=60,
        )
        return redirect(url_for("profile", user_id=user["id"]))

    if mode == "vulnerable" and not is_own:
        database.log_event(
            "IDOR_ACCESS",
            f"User {user['username']} accessed profile {user_id} via IDOR",
            ip, True, mode, risk_score=60,
        )

    target_user = database.get_user_by_id(user_id)
    if not target_user:
        return redirect(url_for("profile"))

    all_users = database.get_all_users()

    return render_template(
        "profile.html",
        user=user,
        target_user=target_user,
        is_own=is_own,
        all_users=all_users,
        mode=mode,
    )


# ═════════════════════════════════════════════════════════════════════════════
#  API ROUTES (JSON, consumed by templates JS and React SPA)
# ═════════════════════════════════════════════════════════════════════════════

# ── Mode ────────────────────────────────────────────────────────────────────

@app.route("/api/mode", methods=["GET", "POST"])
def api_mode():
    if request.method == "GET":
        return jsonify({"mode": app_mode["value"]})

    data = request.get_json(force=True)
    new_mode = data.get("mode", "").strip().lower()
    if new_mode not in ("vulnerable", "partial", "secure"):
        return jsonify({"error": "Invalid mode"}), 400

    old_mode = app_mode["value"]
    app_mode["value"] = new_mode
    database.set_setting("mode", new_mode)

    ip = request.remote_addr
    database.log_event(
        "MODE_CHANGE",
        f"Mode changed: {old_mode} -> {new_mode}",
        ip, False, new_mode,
    )

    return jsonify({"mode": new_mode, "previous": old_mode})


# ── Logs ────────────────────────────────────────────────────────────────────

@app.route("/api/logs")
@login_required
def api_logs():
    logs = database.get_logs(limit=200)
    return jsonify(logs)


@app.route("/api/logs/clear", methods=["POST"])
@login_required
def api_logs_clear():
    count = database.clear_logs()
    return jsonify({"cleared": count})


# ── Query Visualizer ────────────────────────────────────────────────────────

@app.route("/api/query", methods=["POST"])
@login_required
def api_query():
    data = request.get_json(force=True)
    username = data.get("username", "")
    password = data.get("password", "")
    mode = app_mode["value"]
    ip = request.remote_addr

    vuln_query = simulator.build_vulnerable_query(username, password)
    safe_query = simulator.build_safe_query()

    risk = detector.analyze(username + " " + password)

    # Execute on the current mode
    if mode == "vulnerable":
        user = database.login_vulnerable(username, password)
    else:
        user = database.login_secure(username, password)

    result = "SUCCESS" if user else "FAILED"
    user_obtained = user["username"] if user else None

    database.log_event(
        "QUERY_VIZ",
        f"Query visualizer: {username} (result: {result})",
        ip, risk["score"] >= 25, mode, risk_score=risk["score"],
    )

    return jsonify({
        "vulnerable_query": vuln_query,
        "safe_query": safe_query,
        "param_note": f"Parameters: ['{username}'] -- password checked via bcrypt",
        "result": result,
        "user_obtained": user_obtained,
        "risk": risk,
    })


# ── Payloads ────────────────────────────────────────────────────────────────

@app.route("/api/payloads")
@login_required
def api_payloads():
    """Return the payload library with credentials stripped."""
    payloads = simulator.get_all_payloads()
    safe = []
    for p in payloads:
        sp = dict(p)
        sp.pop("username", None)
        sp.pop("password", None)
        safe.append(sp)
    return jsonify(safe)


# ── Attack Simulator ───────────────────────────────────────────────────────

@app.route("/api/attack", methods=["POST"])
@login_required
def api_attack():
    data = request.get_json(force=True)
    payload_id = data.get("payload_id", "")
    mode = app_mode["value"]
    ip = request.remote_addr

    result = simulator.run_attack(payload_id, mode)
    if "error" in result:
        return jsonify(result), 400

    database.log_event(
        "ATTACK_SIM",
        f"Attack '{result['payload']['name']}' -> {result['result']}",
        ip, True, mode, risk_score=result["risk"]["score"],
    )

    return jsonify(result)


# ── Blind SQLi ──────────────────────────────────────────────────────────────

@app.route("/api/blind")
@login_required
def api_blind():
    username = request.args.get("username", "")
    mode_override = request.args.get("mode_override", app_mode["value"])
    ip = request.remote_addr

    if mode_override == "vulnerable":
        probe = database.blind_probe_vulnerable(username)
    else:
        probe = database.blind_probe_secure(username)

    risk = detector.analyze(username)

    database.log_event(
        "BLIND_PROBE",
        f"Blind probe: {username} (found: {probe['found']})",
        ip, risk["score"] >= 25, mode_override, risk_score=risk["score"],
    )

    return jsonify({**probe, "mode": mode_override, "risk": risk})


# ── Second-Order Injection ──────────────────────────────────────────────────

@app.route("/api/second-order/store", methods=["POST"])
@login_required
def api_second_order_store():
    data = request.get_json(force=True)
    display_name = data.get("display_name", "")
    user = session["user"]

    database.set_display_name(user["id"], display_name)

    return jsonify({"success": True, "display_name": display_name})


@app.route("/api/second-order/query")
@login_required
def api_second_order_query():
    user = session["user"]
    mode = app_mode["value"]
    ip = request.remote_addr

    db_user = database.get_user_by_id(user["id"])
    display_name = db_user["display_name"] if db_user else ""

    if mode == "vulnerable":
        result_user = database.second_order_query_vulnerable(display_name)
    else:
        result_user = database.second_order_query_secure(display_name)

    risk = detector.analyze(display_name)

    database.log_event(
        "SECOND_ORDER",
        f"Second-order query with display_name='{display_name}' -> {'found' if result_user else 'none'}",
        ip, risk["score"] >= 25, mode, risk_score=risk["score"],
    )

    return jsonify({
        "display_name": display_name,
        "user": result_user["username"] if result_user else None,
        "mode": mode,
        "risk": risk,
    })


# ── Detection Engine ───────────────────────────────────────────────────────

@app.route("/api/detect")
def api_detect():
    text = request.args.get("text", "")
    result = detector.analyze(text)
    return jsonify(result)


# ═════════════════════════════════════════════════════════════════════════════
#  NEW API ROUTES (React SPA)
# ═════════════════════════════════════════════════════════════════════════════

@app.route("/api/me")
def api_me():
    """Return current session user and mode, or 401."""
    if "user" not in session:
        return jsonify({"error": "Not authenticated"}), 401
    return jsonify({"user": session["user"], "mode": app_mode["value"]})


@app.route("/api/login", methods=["POST"])
def api_login():
    """JSON login endpoint for the React SPA."""
    data = request.get_json(force=True)
    username = data.get("username", "")
    password = data.get("password", "")
    ip = request.remote_addr
    return _api_login_logic(username, password, ip)


def _api_login_logic(username, password, ip):
    """Shared JSON login logic for /api/login and /login with JSON accept."""
    mode = app_mode["value"]

    # Rate limit check
    if mode != "vulnerable" and is_rate_limited(ip):
        remaining = lockout_remaining(ip)
        database.log_event("LOGIN_BLOCKED", f"Rate limited: {username}", ip, True, mode, risk_score=50)
        return jsonify({
            "success": False,
            "error": f"Too many failed attempts. Locked for {remaining}s.",
            "user": None,
        }), 429

    risk = detector.analyze(username + " " + password)

    if mode == "vulnerable":
        user = database.login_vulnerable(username, password)
    else:
        user = database.login_secure(username, password)

    if user:
        session["user"] = {
            "id": user["id"],
            "username": user["username"],
        }
        record_attempt(ip, True)
        database.log_event(
            "LOGIN_SUCCESS",
            f"User '{user['username']}' logged in via API (input: {username})",
            ip, risk["score"] >= 25, mode, risk_score=risk["score"],
        )
        return jsonify({
            "success": True,
            "user": session["user"],
            "error": None,
        })
    else:
        record_attempt(ip, False)
        database.log_event(
            "LOGIN_FAILED",
            f"Failed API login attempt (input: {username})",
            ip, risk["score"] >= 25, mode, risk_score=risk["score"],
        )
        return jsonify({
            "success": False,
            "user": None,
            "error": "Invalid username or password.",
        }), 401


@app.route("/api/comments", methods=["GET"])
@login_required
def api_comments_get():
    """Return comments list as JSON."""
    comments = database.get_comments()
    return jsonify({
        "comments": comments,
        "mode": app_mode["value"],
    })


@app.route("/api/comments", methods=["POST"])
@login_required
def api_comments_post():
    """Post a new comment via JSON."""
    data = request.get_json(force=True)
    content = data.get("content", "")
    user = session["user"]
    mode = app_mode["value"]
    ip = request.remote_addr

    risk = detector.analyze(content)

    if mode == "secure" and risk["score"] >= 25:
        database.log_event(
            "XSS_BLOCKED",
            f"XSS blocked from {user['username']}: {content[:100]}",
            ip, True, mode, risk_score=risk["score"],
        )
        return jsonify({
            "success": False,
            "blocked": True,
            "comment": None,
        })

    database.add_comment(user["username"], content)
    suspicious = risk["score"] >= 25
    database.log_event(
        "COMMENT_POST",
        f"{user['username']} posted comment via API: {content[:100]}",
        ip, suspicious, mode, risk_score=risk["score"],
    )

    return jsonify({
        "success": True,
        "blocked": False,
        "comment": {
            "author": user["username"],
            "content": content,
            "created_at": None,  # will be set by DB default
        },
    })


@app.route("/api/users")
@login_required
def api_users():
    """Return list of users (id and username only)."""
    users = database.get_all_users()
    return jsonify({
        "users": [{"id": u["id"], "username": u["username"]} for u in users],
    })


@app.route("/api/profile/<int:user_id>")
@login_required
def api_profile(user_id):
    """Return profile data as JSON."""
    mode = app_mode["value"]
    user = session["user"]
    ip = request.remote_addr
    is_own = user_id == user["id"]

    # IDOR protection in secure mode
    if mode == "secure" and not is_own:
        database.log_event(
            "IDOR_BLOCKED",
            f"User {user['username']} tried to access profile {user_id} via API",
            ip, True, mode, risk_score=60,
        )
        return jsonify({"error": "Access denied", "is_own": False}), 403

    if mode == "vulnerable" and not is_own:
        database.log_event(
            "IDOR_ACCESS",
            f"User {user['username']} accessed profile {user_id} via API IDOR",
            ip, True, mode, risk_score=60,
        )

    target_user = database.get_user_by_id(user_id)
    if not target_user:
        return jsonify({"error": "User not found"}), 404

    all_users = database.get_all_users()

    # In secure mode, strip sensitive fields
    user_data = dict(target_user)
    if mode == "secure":
        user_data.pop("password_plain", None)
        user_data.pop("password_hash", None)

    return jsonify({
        "user": user_data,
        "is_own": is_own,
        "mode": mode,
        "all_users": [{"id": u["id"], "username": u["username"]} for u in all_users],
    })


# ── SPA catch-all ───────────────────────────────────────────────────────────

SPA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frontend", "dist")


@app.route("/app/")
@app.route("/app/<path:path>")
def spa(path=""):
    # Serve static assets from frontend/dist
    if path and os.path.isfile(os.path.join(SPA_DIR, path)):
        return send_from_directory(SPA_DIR, path)
    # Fallback to index.html for client-side routing
    return send_from_directory(SPA_DIR, "index.html")


# ═════════════════════════════════════════════════════════════════════════════
#  Startup
# ═════════════════════════════════════════════════════════════════════════════

database.init_db()

# Load persisted mode from settings
saved_mode = database.get_setting("mode")
if saved_mode in ("vulnerable", "partial", "secure"):
    app_mode["value"] = saved_mode

if __name__ == "__main__":
    app.run(debug=True, port=5000)
