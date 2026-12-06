"""Online Attendance Monitoring System (Flask + SQLite).
Run:  pip install -r requirements.txt  then  python app.py
"""
import os, secrets, sqlite3
from datetime import datetime
from functools import wraps
from flask import Flask, g, session, request, redirect, url_for, render_template, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE, "attendance.db")
KEY_PATH = os.path.join(BASE, "secret.key")
STATUSES = ["present", "late", "absent", "excused"]
LATE_AFTER_MIN = 15

app = Flask(__name__)
if not os.path.exists(KEY_PATH):
    with open(KEY_PATH, "w") as f:
        f.write(secrets.token_hex(32))
app.secret_key = open(KEY_PATH).read().strip()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL, full_name TEXT NOT NULL,
  password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','teacher','student')));
CREATE TABLE IF NOT EXISTS classes(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
  teacher_id INTEGER NOT NULL REFERENCES users(id));
CREATE TABLE IF NOT EXISTS enrollments(
  class_id INTEGER NOT NULL REFERENCES classes(id) ON DELETE CASCADE,
  student_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY(class_id, student_id));
CREATE TABLE IF NOT EXISTS sessions_att(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  class_id INTEGER NOT NULL REFERENCES classes(id) ON DELETE CASCADE,
  code TEXT NOT NULL, opened_at TEXT NOT NULL, is_open INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS attendance(
  session_id INTEGER NOT NULL REFERENCES sessions_att(id) ON DELETE CASCADE,
  student_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status TEXT NOT NULL CHECK(status IN ('present','late','absent','excused')),
  checked_at TEXT NOT NULL, PRIMARY KEY(session_id, student_id));
"""

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

@app.teardown_appcontext
def close_db(_):
    conn = g.pop("db", None)
    if conn:
        conn.close()

def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(SCHEMA)
    if not conn.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
        conn.execute("INSERT INTO users(username,full_name,password_hash,role) VALUES(?,?,?,?)",
                     ("admin", "System Admin", generate_password_hash("admin123"), "admin"))
        print("Created default admin -> username: admin  password: admin123 (change it!)")
    conn.commit(); conn.close()

def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def role_required(role):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if session.get("role") != role:
                return redirect(url_for("login"))
            return fn(*a, **kw)
        return wrapper
    return deco

@app.before_request
def csrf_protect():
    if request.method == "POST":
        if not secrets.compare_digest(session.get("csrf", ""), request.form.get("csrf", "")):
            abort(400, "Invalid request.")

@app.context_processor
def inject():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return {"csrf_token": session["csrf"], "me": session, "STATUSES": STATUSES}

@app.route("/")
def index():
    return redirect(url_for(session["role"]) if session.get("role") else url_for("login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        u = db().execute("SELECT * FROM users WHERE username=?", (request.form["username"].strip(),)).fetchone()
        if u and check_password_hash(u["password_hash"], request.form["password"]):
            session.clear()
            session.update(user_id=u["id"], full_name=u["full_name"], role=u["role"], csrf=secrets.token_hex(16))
            return redirect(url_for(u["role"]))
        error = "Wrong username or password."
    return render_template("login.html", error=error)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# ---------------- Admin ----------------
@app.route("/admin", methods=["GET", "POST"])
@role_required("admin")
def admin():
    d = db()
    if request.method == "POST":
        action, f = request.form.get("action"), request.form
        try:
            if action == "user":
                role = f["role"] if f["role"] in ("teacher", "student") else "student"
                d.execute("INSERT INTO users(username,full_name,password_hash,role) VALUES(?,?,?,?)",
                          (f["username"].strip(), f["full_name"].strip(), generate_password_hash(f["password"]), role))
                flash("User added.")
            elif action == "class":
                d.execute("INSERT INTO classes(name,teacher_id) VALUES(?,?)", (f["name"].strip(), int(f["teacher_id"])))
                flash("Class added.")
            elif action == "enroll":
                d.execute("INSERT OR IGNORE INTO enrollments(class_id,student_id) VALUES(?,?)",
                          (int(f["class_id"]), int(f["student_id"])))
                flash("Student enrolled.")
            d.commit()
        except (sqlite3.IntegrityError, ValueError, KeyError):
            flash("Could not save. The username may already exist.", "err")
        return redirect(url_for("admin"))
    teachers = d.execute("SELECT id, full_name FROM users WHERE role='teacher' ORDER BY full_name").fetchall()
    students = d.execute("SELECT id, full_name FROM users WHERE role='student' ORDER BY full_name").fetchall()
    classes = d.execute("""SELECT c.id, c.name, t.full_name teacher,
        (SELECT COUNT(*) FROM enrollments WHERE class_id=c.id) n
        FROM classes c JOIN users t ON t.id=c.teacher_id ORDER BY c.name""").fetchall()
    return render_template("admin.html", teachers=teachers, students=students, classes=classes)

# ---------------- Teacher ----------------
def own_session(sid):
    return db().execute("""SELECT s.* FROM sessions_att s JOIN classes c ON c.id=s.class_id
                           WHERE s.id=? AND c.teacher_id=?""", (sid, session["user_id"])).fetchone()

@app.route("/teacher", methods=["GET", "POST"])
@role_required("teacher")
def teacher():
    d, uid = db(), session["user_id"]
    if request.method == "POST":
        action = request.form.get("action")
        if action == "open":
            c = d.execute("SELECT id FROM classes WHERE id=? AND teacher_id=?",
                          (request.form["class_id"], uid)).fetchone()
            if c:
                code = secrets.token_hex(3).upper()
                d.execute("INSERT INTO sessions_att(class_id,code,opened_at) VALUES(?,?,?)", (c["id"], code, now()))
                d.commit()
                flash(f"Session started. Students check in with code {code}.")
        elif action == "close" and own_session(request.form["session_id"]):
            d.execute("UPDATE sessions_att SET is_open=0 WHERE id=?", (request.form["session_id"],))
            d.commit(); flash("Session closed.")
        return redirect(url_for("teacher"))
    data = []
    for c in d.execute("SELECT * FROM classes WHERE teacher_id=? ORDER BY name", (uid,)).fetchall():
        report = d.execute("""SELECT u.full_name, COUNT(s.id) total,
            COALESCE(SUM(a.status IN ('present','late')),0) att
            FROM enrollments e JOIN users u ON u.id=e.student_id
            LEFT JOIN sessions_att s ON s.class_id=e.class_id
            LEFT JOIN attendance a ON a.session_id=s.id AND a.student_id=u.id
            WHERE e.class_id=? GROUP BY u.id ORDER BY u.full_name""", (c["id"],)).fetchall()
        rows = [dict(r, rate=round(r["att"] / r["total"] * 100) if r["total"] else None) for r in report]
        sess = d.execute("SELECT * FROM sessions_att WHERE class_id=? ORDER BY opened_at DESC LIMIT 5", (c["id"],)).fetchall()
        data.append({"cls": c, "report": rows, "sessions": sess})
    return render_template("teacher.html", data=data)

@app.route("/teacher/session/<int:sid>", methods=["GET", "POST"])
@role_required("teacher")
def session_view(sid):
    s = own_session(sid)
    if not s:
        abort(404)
    d = db()
    if request.method == "POST":
        status = request.form.get("status")
        if status in STATUSES:
            d.execute("""INSERT INTO attendance(session_id,student_id,status,checked_at) VALUES(?,?,?,?)
                         ON CONFLICT(session_id,student_id) DO UPDATE SET status=excluded.status""",
                      (sid, int(request.form["student_id"]), status, now()))
            d.commit(); flash("Saved.")
        return redirect(url_for("session_view", sid=sid))
    roster = d.execute("""SELECT u.id, u.full_name, COALESCE(a.status,'absent') status
        FROM enrollments e JOIN users u ON u.id=e.student_id
        LEFT JOIN attendance a ON a.session_id=? AND a.student_id=u.id
        WHERE e.class_id=? ORDER BY u.full_name""", (sid, s["class_id"])).fetchall()
    return render_template("session.html", s=s, roster=roster)

# ---------------- Student ----------------
@app.route("/student", methods=["GET", "POST"])
@role_required("student")
def student():
    d, uid = db(), session["user_id"]
    if request.method == "POST":
        code = request.form.get("code", "").strip().upper()
        s = d.execute("""SELECT s.* FROM sessions_att s
            JOIN enrollments e ON e.class_id=s.class_id AND e.student_id=?
            WHERE s.code=? AND s.is_open=1""", (uid, code)).fetchone()
        if not s:
            flash("Code not valid, or the session is closed.", "err")
        else:
            mins = (datetime.now() - datetime.strptime(s["opened_at"], "%Y-%m-%d %H:%M:%S")).total_seconds() / 60
            status = "late" if mins > LATE_AFTER_MIN else "present"
            cur = d.execute("INSERT OR IGNORE INTO attendance(session_id,student_id,status,checked_at) VALUES(?,?,?,?)",
                            (s["id"], uid, status, now()))
            d.commit()
            flash(f"Checked in as {status}." if cur.rowcount else "You already checked in for this session.")
        return redirect(url_for("student"))
    hist = d.execute("""SELECT c.name, s.opened_at, COALESCE(a.status,'absent') status
        FROM enrollments e JOIN sessions_att s ON s.class_id=e.class_id
        JOIN classes c ON c.id=s.class_id
        LEFT JOIN attendance a ON a.session_id=s.id AND a.student_id=e.student_id
        WHERE e.student_id=? ORDER BY s.opened_at DESC""", (uid,)).fetchall()
    return render_template("student.html", hist=hist)

init_db()
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5001,debug=False)
