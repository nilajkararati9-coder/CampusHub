import os
import secrets
import sqlite3
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

DATABASE = os.path.join(app.root_path, "db.sqlite")
PER_PAGE = 8
DEPARTMENTS = ["CSE", "ISE", "ECE", "EEE", "ME", "CV"]
SEMESTERS = list(range(1, 9))


# ---------- Database ----------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('admin', 'student'))
        );
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usn TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            department TEXT NOT NULL,
            semester INTEGER NOT NULL CHECK (semester BETWEEN 1 AND 8),
            email TEXT NOT NULL,
            phone TEXT NOT NULL
        );
    """)

    with db:
        for username, password, role in [
            ("admin", "admin123", "admin"),
            ("student", "student123", "student"),
        ]:
            db.execute(
                "INSERT OR IGNORE INTO users (username, password, role) VALUES (?, ?, ?)",
                (username, generate_password_hash(password), role),
            )

        # Sample records, added only when the table is empty
        if db.execute("SELECT COUNT(*) FROM students").fetchone()[0] == 0:
            names = ["Aarav Patil", "Diya Kulkarni", "Rohan Desai", "Sneha Joshi",
                     "Kiran Naik", "Meera Hegde", "Arjun Shetty", "Pooja Kamat",
                     "Vikram Rao", "Ananya Bhat", "Nikhil Jadhav", "Isha Pai",
                     "Rahul Gouda", "Kavya Angadi", "Sameer Mulla", "Tanvi Sawant",
                     "Manoj Biradar", "Shreya Katti"]
            for i, name in enumerate(names):
                dept = DEPARTMENTS[i % len(DEPARTMENTS)]
                db.execute(
                    "INSERT INTO students (usn, name, department, semester, email, phone) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (f"2XX23{dept}{i + 1:03d}", name, dept, (i * 3) % 8 + 1,
                     f"student{i + 1}@example.com", f"90000000{i + 1:02d}"),
                )


# ---------- Security helpers ----------
def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = session.get("_csrf", "")
        sent = request.form.get("_csrf", "")
        if not token or not secrets.compare_digest(token.encode(), sent.encode()):
            abort(400, "Invalid or expired form. Reload the page and try again.")


@app.context_processor
def inject_globals():
    return dict(csrf_token=csrf_token, DEPARTMENTS=DEPARTMENTS, SEMESTERS=SEMESTERS)


def login_required(view_func):
    @wraps(view_func)
    def wrapper(*args, **kwargs):
        if "user" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)
    return wrapper


def admin_required(view_func):
    @wraps(view_func)
    @login_required
    def wrapper(*args, **kwargs):
        if session.get("role") != "admin":
            flash("Only administrators can do that.", "danger")
            return redirect(url_for("home"))
        return view_func(*args, **kwargs)
    return wrapper


# ---------- Form helpers ----------
def read_student_form():
    data = {key: request.form.get(key, "").strip()
            for key in ("usn", "name", "department", "semester", "email", "phone")}
    data["usn"] = data["usn"].upper()

    errors = []
    if not (data["usn"].isalnum() and 5 <= len(data["usn"]) <= 15):
        errors.append("USN must be 5 to 15 letters and digits.")
    if not 2 <= len(data["name"]) <= 80:
        errors.append("Name must be 2 to 80 characters.")
    if data["department"] not in DEPARTMENTS:
        errors.append("Select a valid department.")
    if data["semester"] not in [str(s) for s in SEMESTERS]:
        errors.append("Select a valid semester.")
    if "@" not in data["email"] or len(data["email"]) > 120:
        errors.append("Enter a valid email address.")
    if not (data["phone"].isdigit() and len(data["phone"]) == 10):
        errors.append("Phone number must be 10 digits.")
    return data, errors


def find_student(student_id):
    row = get_db().execute("SELECT * FROM students WHERE id = ?", (student_id,)).fetchone()
    if row is None:
        abort(404, "Student not found.")
    return dict(row)


# ---------- Routes ----------
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = get_db().execute(
            "SELECT * FROM users WHERE username = ?", (username,)).fetchone()

        if user and check_password_hash(user["password"], password):
            session.clear()
            session["user"] = user["username"]
            session["role"] = user["role"]
            flash(f"Welcome, {user['username']}!", "success")
            return redirect(url_for("home"))
        flash("Invalid username or password.", "danger")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/home")
@login_required
def home():
    total = get_db().execute("SELECT COUNT(*) FROM students").fetchone()[0]
    return render_template("home.html", total=total)


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    dept = dict(db.execute(
        "SELECT department, COUNT(*) FROM students GROUP BY department").fetchall())
    sem = dict(db.execute(
        "SELECT semester, COUNT(*) FROM students GROUP BY semester").fetchall())

    dept_counts = [dept.get(d, 0) for d in DEPARTMENTS]
    sem_counts = [sem.get(s, 0) for s in SEMESTERS]
    total = sum(dept_counts)

    return render_template(
        "dashboard.html",
        total=total,
        dept_counts=dept_counts,
        sem_counts=sem_counts,
        active_departments=sum(1 for c in dept_counts if c),
        active_semesters=sum(1 for c in sem_counts if c),
        largest=max(dept, key=dept.get) if dept else "-",
    )


@app.route("/students")
@login_required
def view():
    q = request.args.get("q", "").strip()
    department = request.args.get("department", "")
    semester = request.args.get("semester", type=int)

    clauses, params = [], []
    if q:
        safe = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        clauses.append("(name LIKE ? ESCAPE '\\' OR usn LIKE ? ESCAPE '\\')")
        params += [f"%{safe}%", f"%{safe}%"]
    if department in DEPARTMENTS:
        clauses.append("department = ?")
        params.append(department)
    if semester in SEMESTERS:
        clauses.append("semester = ?")
        params.append(semester)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    db = get_db()
    total = db.execute(f"SELECT COUNT(*) FROM students {where}", params).fetchone()[0]
    pages = max(1, (total + PER_PAGE - 1) // PER_PAGE)
    page = min(max(request.args.get("page", 1, type=int), 1), pages)
    offset = (page - 1) * PER_PAGE

    students = db.execute(
        f"SELECT * FROM students {where} ORDER BY usn LIMIT ? OFFSET ?",
        params + [PER_PAGE, offset]).fetchall()

    filters = {"q": q, "department": department, "semester": semester or ""}
    return render_template("view.html", students=students, total=total,
                           page=page, pages=pages, offset=offset, filters=filters)


@app.route("/students/add", methods=["GET", "POST"])
@admin_required
def add():
    student = {}
    if request.method == "POST":
        student, errors = read_student_form()
        if not errors:
            try:
                db = get_db()
                with db:
                    db.execute(
                        "INSERT INTO students (usn, name, department, semester, email, phone) "
                        "VALUES (:usn, :name, :department, :semester, :email, :phone)",
                        student)
                flash("Student added successfully.", "success")
                return redirect(url_for("view"))
            except sqlite3.IntegrityError:
                errors.append("A student with this USN already exists.")
        for error in errors:
            flash(error, "danger")
    return render_template("add.html", student=student)


@app.route("/students/<int:student_id>/update", methods=["GET", "POST"])
@admin_required
def update(student_id):
    student = find_student(student_id)
    if request.method == "POST":
        student, errors = read_student_form()
        if not errors:
            try:
                db = get_db()
                with db:
                    db.execute(
                        "UPDATE students SET usn=:usn, name=:name, department=:department, "
                        "semester=:semester, email=:email, phone=:phone WHERE id=:id",
                        {**student, "id": student_id})
                flash("Student updated successfully.", "success")
                return redirect(url_for("view"))
            except sqlite3.IntegrityError:
                errors.append("A student with this USN already exists.")
        for error in errors:
            flash(error, "danger")
    return render_template("update.html", student=student)


@app.route("/students/<int:student_id>/delete", methods=["GET", "POST"])
@admin_required
def delete(student_id):
    student = find_student(student_id)
    if request.method == "POST":
        db = get_db()
        with db:
            db.execute("DELETE FROM students WHERE id = ?", (student_id,))
        flash(f"{student['name']} was deleted.", "success")
        return redirect(url_for("view"))
    return render_template("delete.html", student=student)


with app.app_context():
    init_db()

if __name__ == "__main__":
    app.run(debug=False)