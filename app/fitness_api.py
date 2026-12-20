"""FitTrack lab API - assessment target (Weeks 8-10).

!!! INTENTIONALLY VULNERABLE - FOR LOCAL LAB USE ONLY !!!

Routes under /api/v1/... contain deliberate flaws:
  * Excessive data exposure (OWASP API3:2019) - full database rows are
    serialised to the client (Week 7).
  * Mass assignment (OWASP API6:2019) - request JSON bound straight onto
    database columns (Week 7).
  * Broken Object Level Authorization on NON-USER objects (API1:2019) -
    any authenticated user can read any gym class (incl. private rosters)
    or any workout plan (incl. premium / draft) by id (Week 8).
  * Broken Function Level Authorization (API5:2019) - member tokens can call
    coach/owner-only functions: delete anyone's workout, edit any class
    roster (Week 8).
  * Unrestricted Resource Consumption / Lack of Rate Limiting (API4:2019) -
    login has only a naive per-IP limiter keyed on a spoofable header, and
    password reset has no limit at all; the reset code is a low-entropy,
    predictable 6-digit number (Week 8).

Routes under /api/v2/... are the hardened equivalents (object- and
function-level checks enforced, strong single-use reset tokens, no
enumeration). Application-level RATE LIMITING is added in Week 11; it is
deliberately absent here so Week 8 can report the gap on the live target.

The server binds to 127.0.0.1 only. Never expose it to a network.
Start with TLS (self-signed) using:  python fitness_api.py --tls
"""
import logging
import os
import platform
import re
import secrets
import sys
import time
import traceback
import uuid
from functools import wraps

from importlib.metadata import version as pkg_version

from flask import Flask, g, jsonify, request
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.serving import WSGIRequestHandler

import db

app = Flask(__name__)
app.json.sort_keys = False
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("fittrack")

db.init_all()
TOKENS = {"v1": {}, "v2": {}}          # token -> user id, per API version

# v1 "security" state (intentionally weak - see findings).
V1_LOGIN_HITS = {}                     # spoofable-key -> [timestamps]
V1_LOGIN_LIMIT = 5                     # per 60s, per key
V1_RESET_SEQ = 100000                  # reset codes count UP from here (predictable)
V1_RESETS = {}                         # username -> code (plaintext, no expiry)


def version():
    return "v1" if request.path.startswith("/api/v1/") else \
           "v2" if request.path.startswith("/api/v2/") else None


@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.post("/lab/reset")
def lab_reset():
    """Rebuild both databases so test runs are repeatable (loopback only)."""
    if request.remote_addr not in ("127.0.0.1", "::1"):
        return jsonify({"error": "forbidden"}), 403
    db.init_all()
    TOKENS["v1"].clear()
    TOKENS["v2"].clear()
    V1_LOGIN_HITS.clear()
    V1_RESETS.clear()
    global V1_RESET_SEQ
    V1_RESET_SEQ = 100000
    return jsonify({"status": "reset"})


# =========================================================================== #
# v1 - VULNERABLE ENDPOINTS
# =========================================================================== #
def v1_conn():
    return db.connect(db.DB_V1)


def v1_exec(conn, query, params=()):
    g.last_query, g.last_params = query, list(params)
    return conn.execute(query, params)


def v1_columns(conn, table):
    return [r["name"] for r in conn.execute(f"PRAGMA table_info({table})")]


def v1_auth(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        token = request.args.get("token") or \
            request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        uid = TOKENS["v1"].get(token)
        if not uid:
            return jsonify({"error": "missing or invalid token",
                            "hint": "send ?token=<token> or Authorization: Bearer"}), 401
        g.uid = uid
        return fn(*a, **kw)
    return wrapper


def v1_user_row(conn, uid):
    row = v1_exec(conn, "SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    return dict(row) if row else None


# --- Login: naive rate limit keyed on a SPOOFABLE header (finding) -------- #
@app.post("/api/v1/login")
def v1_login():
    # The limiter keys on X-Forwarded-For if present, so an attacker rotates
    # that header to reset the counter. It is also per-IP (not per-account),
    # and never locks the account, so brute force and credential stuffing work.
    key = request.headers.get("X-Forwarded-For", request.remote_addr)
    now = time.time()
    hits = [t for t in V1_LOGIN_HITS.get(key, []) if now - t < 60]
    if len(hits) >= V1_LOGIN_LIMIT:
        V1_LOGIN_HITS[key] = hits
        return jsonify({"error": "too many attempts, slow down"}), 429
    hits.append(now)
    V1_LOGIN_HITS[key] = hits

    data = request.get_json(force=True, silent=True) or {}
    conn = v1_conn()
    row = v1_exec(conn, "SELECT * FROM users WHERE username = ?",
                  (data.get("username"),)).fetchone()
    if not row:
        return jsonify({"error": f"user '{data.get('username')}' does not exist"}), 404
    if row["password"] != data.get("password"):
        return jsonify({"error": f"wrong password for user '{row['username']}'"}), 401
    token = secrets.token_hex(16)
    TOKENS["v1"][token] = row["id"]
    return jsonify({"message": "login successful", "token": token, "user": dict(row)})


# --- Password reset: predictable code, no rate limit, enumeration (finding) #
@app.post("/api/v1/password-reset")
def v1_password_reset():
    global V1_RESET_SEQ
    data = request.get_json(force=True, silent=True) or {}
    username = data.get("username")
    conn = v1_conn()
    row = v1_exec(conn, "SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if not row:
        # Reveals which usernames exist (enumeration).
        return jsonify({"error": f"no account for '{username}'"}), 404
    V1_RESET_SEQ += 1
    code = f"{V1_RESET_SEQ:06d}"       # 6 digits, SEQUENTIAL -> predictable
    V1_RESETS[username] = code         # no expiry, single global sequence
    # Code echoed back "for testing" - and it is guessable even when it isn't.
    return jsonify({"message": "reset code issued", "username": username,
                    "reset_code": code})


@app.post("/api/v1/password-reset/verify")
def v1_password_reset_verify():
    # No attempt limit -> a 6-digit code (or the predictable next value) is
    # brute-forceable in well under a minute.
    data = request.get_json(force=True, silent=True) or {}
    username, code = data.get("username"), str(data.get("code", ""))
    if V1_RESETS.get(username) == code:
        return jsonify({"message": "code accepted", "reset_grant": secrets.token_hex(8)})
    return jsonify({"error": "invalid code"}), 400


# --- Own profile / users (Week 7 excessive exposure) ---------------------- #
@app.get("/api/v1/users/me")
@v1_auth
def v1_me():
    return jsonify(v1_user_row(v1_conn(), g.uid))


@app.get("/api/v1/users/<int:uid>")
@v1_auth
def v1_user_public(uid):
    row = v1_user_row(v1_conn(), uid)
    if not row:
        return jsonify({"error": f"user {uid} not found in table 'users' ({db.DB_V1})"}), 404
    return jsonify(row)


@app.get("/api/v1/leaderboard")
def v1_leaderboard():
    rows = v1_exec(v1_conn(),
                   "SELECT * FROM users ORDER BY reward_points DESC").fetchall()
    return jsonify({"leaderboard": [dict(r) for r in rows]})


# --- Gym classes: BOLA on a NON-USER resource (finding) ------------------- #
@app.get("/api/v1/classes")
@v1_auth
def v1_classes():
    rows = v1_exec(v1_conn(), "SELECT id, title, schedule, location FROM gym_classes").fetchall()
    return jsonify({"classes": [dict(r) for r in rows]})


@app.get("/api/v1/classes/<int:cid>")
@v1_auth
def v1_class(cid):
    # No check that the caller is enrolled or owns the class: private rosters,
    # internal notes and the coach's phone number leak to any logged-in user.
    row = v1_exec(v1_conn(), "SELECT * FROM gym_classes WHERE id = ?", (cid,)).fetchone()
    if not row:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(row))


# --- Workout plans: BOLA + paywall / draft bypass (finding) --------------- #
@app.get("/api/v1/plans/<int:pid>")
@v1_auth
def v1_plan(pid):
    # Premium (paywalled) and draft (private) plans are returned to anyone.
    row = v1_exec(v1_conn(), "SELECT * FROM workout_plans WHERE id = ?", (pid,)).fetchone()
    if not row:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(row))


# --- Workouts: BFLA/BOLA - anyone can delete anyone's workout (finding) --- #
@app.get("/api/v1/workouts/<workout_id>")
@v1_auth
def v1_workout(workout_id):
    wid = int(workout_id)
    conn = v1_conn()
    w = v1_exec(conn, "SELECT * FROM workouts WHERE id = ?", (wid,)).fetchone()
    if not w:
        return jsonify({"error": "not found"}), 404
    out = dict(w)
    out["owner"] = v1_user_row(conn, w["user_id"])
    return jsonify(out)


@app.delete("/api/v1/workouts/<int:wid>")
@v1_auth
def v1_delete_workout(wid):
    # No ownership check: any member deletes any workout by id.
    conn = v1_conn()
    w = v1_exec(conn, "SELECT * FROM workouts WHERE id = ?", (wid,)).fetchone()
    if not w:
        return jsonify({"error": "not found"}), 404
    v1_exec(conn, "DELETE FROM workouts WHERE id = ?", (wid,))
    conn.commit()
    return jsonify({"message": f"workout {wid} deleted"})


# --- Class roster edit: coach-only FUNCTION callable by members (finding) - #
@app.post("/api/v1/classes/<int:cid>/roster")
@v1_auth
def v1_class_roster(cid):
    # No role/owner check: a free member can add themselves to a private,
    # paid cohort or tamper with another coach's roster.
    data = request.get_json(force=True, silent=True) or {}
    conn = v1_conn()
    row = v1_exec(conn, "SELECT * FROM gym_classes WHERE id = ?", (cid,)).fetchone()
    if not row:
        return jsonify({"error": "not found"}), 404
    roster = [x for x in (row["roster"] or "").split(",") if x]
    roster.append(str(data.get("member", "")))
    v1_exec(conn, "UPDATE gym_classes SET roster = ? WHERE id = ?",
            (",".join(roster), cid))
    conn.commit()
    return jsonify({"message": "roster updated", "roster": roster})


# --- Mass assignment (Week 7) --------------------------------------------- #
@app.put("/api/v1/users/me")
@v1_auth
def v1_update_me():
    data = request.get_json(force=True, silent=True) or {}
    conn = v1_conn()
    cols = [c for c in v1_columns(conn, "users") if c != "id"]
    updates = {k: v for k, v in data.items() if k in cols}
    if updates:
        sets = ", ".join(f"{k} = ?" for k in updates)
        v1_exec(conn, f"UPDATE users SET {sets} WHERE id = ?",
                (*updates.values(), g.uid))
        conn.commit()
    return jsonify({"message": "profile updated", "updated": list(updates),
                    "user": v1_user_row(conn, g.uid)})


@app.post("/api/v1/register")
def v1_register():
    data = request.get_json(force=True, silent=True) or {}
    conn = v1_conn()
    cols = [c for c in v1_columns(conn, "users") if c != "id"]
    fields = {k: v for k, v in data.items() if k in cols}
    fields.setdefault("created_at", "now")
    query = (f"INSERT INTO users ({', '.join(fields)}) "
             f"VALUES ({', '.join('?' * len(fields))})")
    cur = v1_exec(conn, query, tuple(fields.values()))
    conn.commit()
    return jsonify({"message": "registered", "user": v1_user_row(conn, cur.lastrowid)}), 201


@app.post("/api/v1/workouts")
@v1_auth
def v1_create_workout():
    data = request.get_json(force=True, silent=True) or {}
    conn = v1_conn()
    cols = [c for c in v1_columns(conn, "workouts") if c != "id"]
    fields = {k: v for k, v in data.items() if k in cols}
    fields.setdefault("user_id", g.uid)
    fields.setdefault("points", int(fields.get("duration_min", 0) or 0))
    fields.setdefault("created_at", "now")
    cur = v1_exec(conn, f"INSERT INTO workouts ({', '.join(fields)}) "
                        f"VALUES ({', '.join('?' * len(fields))})",
                  tuple(fields.values()))
    if "points" in fields:
        v1_exec(conn, "UPDATE users SET reward_points = reward_points + ? WHERE id = ?",
                (fields["points"], fields["user_id"]))
    conn.commit()
    w = v1_exec(conn, "SELECT * FROM workouts WHERE id = ?", (cur.lastrowid,)).fetchone()
    return jsonify({"message": "workout logged", "workout": dict(w)}), 201


@app.get("/api/v1/admin/users")
@v1_auth
def v1_admin_users():
    me = v1_user_row(v1_conn(), g.uid)
    if not (me["is_admin"] or me["role"] == "admin"):
        return jsonify({"error": "admin only"}), 403
    rows = v1_exec(v1_conn(), "SELECT * FROM users").fetchall()
    return jsonify({"users": [dict(r) for r in rows]})


@app.get("/api/v1/premium/plan")
@v1_auth
def v1_premium_plan():
    me = v1_user_row(v1_conn(), g.uid)
    if me["subscription_tier"] not in ("premium", "enterprise", "coach"):
        return jsonify({"error": "premium subscription required"}), 402
    return jsonify({"plan": "12-week marathon build", "tier": me["subscription_tier"]})


# =========================================================================== #
# v2 - HARDENED ENDPOINTS
# =========================================================================== #
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[A-Za-z]{2,}$")
ACTIVITIES = {"running", "cycling", "yoga", "strength", "rowing", "swimming"}
RESET_TTL = 900                         # seconds


def v2_conn():
    return db.connect(db.DB_V2)


def bad_request(msg="invalid input", **extra):
    return jsonify({"error": msg, **extra}), 400


def v2_auth(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if "token" in request.args:
            return bad_request("credentials must be sent in the Authorization header")
        token = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        uid = TOKENS["v2"].get(token)
        if not uid:
            return jsonify({"error": "unauthorised"}), 401
        g.uid = uid
        return fn(*a, **kw)
    return wrapper


def v2_user(conn, uid):
    return conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()


def view_login(u):
    return {"id": u["id"], "username": u["username"], "display_name": u["display_name"]}


def view_self(u):
    return {"id": u["id"], "username": u["username"],
            "display_name": u["display_name"], "email": db.decrypt(u["email_enc"]),
            "role": u["role"], "subscription_tier": u["subscription_tier"],
            "reward_points": u["reward_points"], "is_verified": bool(u["is_verified"]),
            "weight_kg": float(db.decrypt(u["weight_kg_enc"])) if u["weight_kg_enc"] else None,
            "resting_hr": int(db.decrypt(u["resting_hr_enc"])) if u["resting_hr_enc"] else None,
            "card_last4": u["card_last4"]}


def view_public(u):
    return {"id": u["id"], "username": u["username"],
            "display_name": u["display_name"], "reward_points": u["reward_points"],
            "member_since": (u["created_at"] or "")[:7]}


def view_workout(w, owner_username, is_owner):
    out = {"id": w["id"], "owner": owner_username, "activity": w["activity"],
           "duration_min": w["duration_min"], "calories": w["calories"],
           "points": w["points"], "verified_by_coach": bool(w["verified_by_coach"]),
           "created_at": w["created_at"]}
    if is_owner:
        out["notes"] = w["notes"]
        out["gps_start"] = w["gps_start"]
    return out


def view_class_public(c):
    return {"id": c["id"], "title": c["title"], "schedule": c["schedule"],
            "location": c["location"], "capacity": c["capacity"]}


def view_class_full(c):
    out = view_class_public(c)
    out["roster"] = [x for x in (c["roster"] or "").split(",") if x]
    out["notes"] = c["notes"]
    return out


def view_plan(p):
    return {"id": p["id"], "owner_id": p["owner_id"], "title": p["title"],
            "is_premium": bool(p["is_premium"]), "body": p["body"]}


def view_admin(u):
    return {"id": u["id"], "username": u["username"], "role": u["role"],
            "subscription_tier": u["subscription_tier"],
            "is_verified": bool(u["is_verified"])}


def is_enrolled(c, username):
    return username in [x for x in (c["roster"] or "").split(",") if x]


def validate(data, schema):
    if not isinstance(data, dict):
        return None, bad_request("JSON object expected")
    unexpected = sorted(set(data) - set(schema))
    if unexpected:
        log.warning("mass-assignment attempt blocked on %s: %s", request.path, unexpected)
        return None, bad_request("unexpected fields", fields=unexpected)
    for field, (types, check) in schema.items():
        if field in data and (isinstance(data[field], bool) or
                              not isinstance(data[field], types) or
                              not check(data[field])):
            return None, bad_request(f"invalid value for '{field}'")
    return data, None


PROFILE_SCHEMA = {
    "display_name": (str, lambda v: 1 <= len(v) <= 40),
    "weight_kg": ((int, float), lambda v: 20 <= v <= 400),
    "resting_hr": (int, lambda v: 25 <= v <= 220),
}
REGISTER_SCHEMA = {
    "username": (str, lambda v: bool(USERNAME_RE.match(v))),
    "email": (str, lambda v: bool(EMAIL_RE.match(v))),
    "password": (str, lambda v: 10 <= len(v) <= 128),
}
WORKOUT_SCHEMA_REQ = {
    "activity": (str, lambda v: v in ACTIVITIES),
    "duration_min": (int, lambda v: 1 <= v <= 600),
    "calories": (int, lambda v: 0 <= v <= 5000),
    "notes": (str, lambda v: len(v) <= 200),
}


@app.post("/api/v2/login")
def v2_login():
    data = request.get_json(silent=True) or {}
    username, password = data.get("username"), data.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        return bad_request()
    u = v2_conn().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if not u or not check_password_hash(u["password_hash"], password):
        return jsonify({"error": "invalid username or password"}), 401
    token = secrets.token_hex(32)
    TOKENS["v2"][token] = u["id"]
    return jsonify({"token": token, "user": view_login(u)})


@app.post("/api/v2/password-reset")
def v2_password_reset():
    # Always the same generic answer (no enumeration). The token is 256 bits of
    # CSPRNG entropy, stored only as a SHA-256 hash with a short expiry, and is
    # never returned in the body (it would be emailed out of band).
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    generic = {"message": "if that account exists, a reset link has been sent"}
    if isinstance(username, str):
        conn = v2_conn()
        u = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if u:
            token = secrets.token_urlsafe(32)
            conn.execute("UPDATE users SET password_reset_token_sha256 = ?, "
                         "password_reset_expires = ? WHERE id = ?",
                         (db.sha256(token), str(int(time.time()) + RESET_TTL), u["id"]))
            conn.commit()
            log.info("password reset requested for uid=%s (token delivered out of band)", u["id"])
    return jsonify(generic)


@app.get("/api/v2/users/me")
@v2_auth
def v2_me():
    return jsonify(view_self(v2_user(v2_conn(), g.uid)))


@app.get("/api/v2/users/<int:uid>")
@v2_auth
def v2_user_public(uid):
    u = v2_user(v2_conn(), uid)
    if not u:
        return jsonify({"error": "not found"}), 404
    return jsonify(view_public(u))


@app.get("/api/v2/leaderboard")
def v2_leaderboard():
    rows = v2_conn().execute(
        "SELECT id, username, display_name, reward_points FROM users "
        "ORDER BY reward_points DESC").fetchall()
    return jsonify({"leaderboard": [
        {"rank": i, "username": r["username"], "display_name": r["display_name"],
         "reward_points": r["reward_points"]} for i, r in enumerate(rows, 1)]})


@app.get("/api/v2/classes")
@v2_auth
def v2_classes():
    conn = v2_conn()
    me = v2_user(conn, g.uid)
    rows = conn.execute("SELECT * FROM gym_classes").fetchall()
    out = []
    for c in rows:
        # Public classes are listed to everyone; private ones only to the
        # owning coach, enrolled members, or an admin.
        if (not c["is_private"] or me["role"] == "admin"
                or c["coach_id"] == g.uid or is_enrolled(c, me["username"])):
            out.append(view_class_public(c))
    return jsonify({"classes": out})


@app.get("/api/v2/classes/<int:cid>")
@v2_auth
def v2_class(cid):
    conn = v2_conn()
    me = v2_user(conn, g.uid)
    c = conn.execute("SELECT * FROM gym_classes WHERE id = ?", (cid,)).fetchone()
    if not c:
        return jsonify({"error": "not found"}), 404
    owner_or_staff = me["role"] == "admin" or c["coach_id"] == g.uid
    if c["is_private"] and not (owner_or_staff or is_enrolled(c, me["username"])):
        return jsonify({"error": "forbidden"}), 403
    # Roster / internal notes only for the coach or an admin.
    return jsonify(view_class_full(c) if owner_or_staff else view_class_public(c))


@app.get("/api/v2/plans/<int:pid>")
@v2_auth
def v2_plan(pid):
    conn = v2_conn()
    me = v2_user(conn, g.uid)
    p = conn.execute("SELECT * FROM workout_plans WHERE id = ?", (pid,)).fetchone()
    if not p:
        return jsonify({"error": "not found"}), 404
    is_owner = p["owner_id"] == g.uid or me["role"] == "admin"
    if p["is_draft"] and not is_owner:
        return jsonify({"error": "not found"}), 404          # hide drafts entirely
    if p["is_premium"] and not is_owner and \
            me["subscription_tier"] not in ("premium", "enterprise", "coach"):
        return jsonify({"error": "premium subscription required"}), 402
    return jsonify(view_plan(p))


@app.get("/api/v2/workouts/<int:workout_id>")
@v2_auth
def v2_workout(workout_id):
    conn = v2_conn()
    w = conn.execute("SELECT * FROM workouts WHERE id = ?", (workout_id,)).fetchone()
    if not w:
        return jsonify({"error": "not found"}), 404
    owner = v2_user(conn, w["user_id"])
    return jsonify(view_workout(w, owner["username"], w["user_id"] == g.uid))


@app.delete("/api/v2/workouts/<int:wid>")
@v2_auth
def v2_delete_workout(wid):
    conn = v2_conn()
    w = conn.execute("SELECT * FROM workouts WHERE id = ?", (wid,)).fetchone()
    if not w:
        return jsonify({"error": "not found"}), 404
    me = v2_user(conn, g.uid)
    if w["user_id"] != g.uid and me["role"] != "admin":
        return jsonify({"error": "forbidden"}), 403          # owner / admin only
    conn.execute("DELETE FROM workouts WHERE id = ?", (wid,))
    conn.commit()
    return jsonify({"message": "deleted"})


@app.post("/api/v2/classes/<int:cid>/roster")
@v2_auth
def v2_class_roster(cid):
    conn = v2_conn()
    me = v2_user(conn, g.uid)
    c = conn.execute("SELECT * FROM gym_classes WHERE id = ?", (cid,)).fetchone()
    if not c:
        return jsonify({"error": "not found"}), 404
    # Function restricted to the owning coach or an admin.
    if not (me["role"] == "admin" or c["coach_id"] == g.uid):
        return jsonify({"error": "forbidden"}), 403
    data, err = validate(request.get_json(silent=True),
                         {"member": (str, lambda v: bool(USERNAME_RE.match(v)))})
    if err:
        return err
    roster = [x for x in (c["roster"] or "").split(",") if x]
    if data["member"] not in roster:
        roster.append(data["member"])
    conn.execute("UPDATE gym_classes SET roster = ? WHERE id = ?", (",".join(roster), cid))
    conn.commit()
    return jsonify({"message": "roster updated", "roster": roster})


@app.put("/api/v2/users/me")
@v2_auth
def v2_update_me():
    data, err = validate(request.get_json(silent=True), PROFILE_SCHEMA)
    if err:
        return err
    conn = v2_conn()
    if "display_name" in data:
        conn.execute("UPDATE users SET display_name = ? WHERE id = ?",
                     (data["display_name"], g.uid))
    if "weight_kg" in data:
        conn.execute("UPDATE users SET weight_kg_enc = ? WHERE id = ?",
                     (db.encrypt(data["weight_kg"]), g.uid))
    if "resting_hr" in data:
        conn.execute("UPDATE users SET resting_hr_enc = ? WHERE id = ?",
                     (db.encrypt(data["resting_hr"]), g.uid))
    conn.commit()
    return jsonify({"message": "profile updated", "user": view_self(v2_user(conn, g.uid))})


@app.post("/api/v2/register")
def v2_register():
    data, err = validate(request.get_json(silent=True), REGISTER_SCHEMA)
    if err:
        return err
    if set(data) != set(REGISTER_SCHEMA):
        return bad_request("username, email and password are required")
    conn = v2_conn()
    if conn.execute("SELECT 1 FROM users WHERE username = ?", (data["username"],)).fetchone():
        return jsonify({"error": "username unavailable"}), 409
    cur = conn.execute(
        "INSERT INTO users (username, email_enc, password_hash, display_name, role, "
        "is_verified, subscription_tier, reward_points, created_at) "
        "VALUES (?, ?, ?, ?, 'member', 0, 'free', 0, datetime('now'))",
        (data["username"], db.encrypt(data["email"]),
         generate_password_hash(data["password"]), data["username"]))
    conn.commit()
    return jsonify({"message": "registered",
                    "user": view_login(v2_user(conn, cur.lastrowid))}), 201


@app.post("/api/v2/workouts")
@v2_auth
def v2_create_workout():
    data, err = validate(request.get_json(silent=True), WORKOUT_SCHEMA_REQ)
    if err:
        return err
    if not {"activity", "duration_min", "calories"} <= set(data):
        return bad_request("activity, duration_min and calories are required")
    conn = v2_conn()
    points = data["duration_min"]
    cur = conn.execute(
        "INSERT INTO workouts (user_id, activity, duration_min, calories, points, "
        "verified_by_coach, notes, created_at) VALUES (?, ?, ?, ?, ?, 0, ?, datetime('now'))",
        (g.uid, data["activity"], data["duration_min"], data["calories"], points,
         data.get("notes")))
    conn.execute("UPDATE users SET reward_points = reward_points + ? WHERE id = ?",
                 (points, g.uid))
    conn.commit()
    w = conn.execute("SELECT * FROM workouts WHERE id = ?", (cur.lastrowid,)).fetchone()
    me = v2_user(conn, g.uid)
    return jsonify({"message": "workout logged",
                    "workout": view_workout(w, me["username"], True)}), 201


@app.get("/api/v2/admin/users")
@v2_auth
def v2_admin_users():
    conn = v2_conn()
    if v2_user(conn, g.uid)["role"] != "admin":
        return jsonify({"error": "forbidden"}), 403
    return jsonify({"users": [view_admin(u) for u in conn.execute("SELECT * FROM users")]})


@app.get("/api/v2/premium/plan")
@v2_auth
def v2_premium_plan():
    me = v2_user(v2_conn(), g.uid)
    if me["subscription_tier"] not in ("premium", "enterprise", "coach"):
        return jsonify({"error": "premium subscription required"}), 402
    return jsonify({"plan": "12-week marathon build"})


# =========================================================================== #
# Error handling and transport headers
# =========================================================================== #
@app.errorhandler(Exception)
def handle_error(e):
    if version() == "v1":
        server = {"python": sys.version, "flask": pkg_version("flask"),
                  "platform": platform.platform()}
        if isinstance(e, HTTPException):
            return jsonify({"error": e.description, "server": server}), e.code
        return jsonify({
            "error": f"{type(e).__name__}: {e}",
            "query": g.get("last_query"),
            "params": g.get("last_params"),
            "database": db.DB_V1,
            "traceback": traceback.format_exc().splitlines(),
            "server": server,
        }), 500
    if isinstance(e, HTTPException):
        return jsonify({"error": e.name.lower()}), e.code
    incident = uuid.uuid4().hex[:12]
    log.exception("unhandled error, incident=%s path=%s", incident, request.path)
    return jsonify({"error": "internal error", "incident": incident}), 500


@app.after_request
def transport_headers(resp):
    if version() == "v1":
        resp.headers["Access-Control-Allow-Origin"] = "*"
        resp.headers["X-Powered-By"] = f"Flask/{pkg_version('flask')} Python/{platform.python_version()}"
    elif version() == "v2":
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Pragma"] = "no-cache"
        resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


class QuietHandler(WSGIRequestHandler):
    def version_string(self):
        return "FitTrack"


if __name__ == "__main__":
    print("[!] Intentionally vulnerable lab API - binding to 127.0.0.1 only")
    tls = "adhoc" if "--tls" in sys.argv else None
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False, ssl_context=tls,
            request_handler=QuietHandler)
