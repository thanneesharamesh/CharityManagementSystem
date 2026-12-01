import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

from flask import Flask, render_template, request, redirect, url_for, flash
from werkzeug.security import generate_password_hash, check_password_hash

APP_NAME = "Charity Management"
DB_PATH = "users.db"
TABLE_NAME = "users"

app = Flask(__name__)
app.config["SECRET_KEY"] = "iaw901327Aads"

@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH)
    try:
        with conn:
            yield conn
    finally:
        conn.close()

def init_db():
    with get_db() as conn:
        conn.execute(f"""
                    CREATE TABLE IF NOT EXISTS {TABLE_NAME} (
                    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    full_name VARCHAR(100) NOT NULL,
                    email VARCHAR(100) NOT NULL UNIQUE,
                    password VARCHAR(255) NOT NULL,
                    phone VARCHAR(15) NOT NULL,
                    role VARCHAR(20) NOT NULL,
                    register_date DATE NOT NULL,
                    status VARCHAR(20) NOT NULL
                    )
                    """)
@app.route("/")
def index():
    return redirect(url_for("login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Email and password cannot be blank.")
            return render_template("login.html", app_name=APP_NAME)

        with get_db() as conn:
            row = conn.execute(
                f"SELECT user_id, full_name, password FROM {TABLE_NAME} WHERE email = ?",
                (email,),
            ).fetchone()

        if row and check_password_hash(row[2], password):
            return redirect(url_for("donate_page", full_name=row[1]))

        flash("Invalid email or password.")

    return render_template("login.html", app_name=APP_NAME)

@app.route("/donate", methods=["GET"])
def donate_page():
    full_name = request.args.get("full_name", "")
    return render_template("donate.html", app_name=APP_NAME, full_name=full_name)

@app.route("/assistance-distribution")
def assistance_distribution_page():
    full_name = request.args.get("full_name", "")
    return render_template("assistance-distribution.html", app_name=APP_NAME, full_name=full_name)

@app.route("/donor-beneficiary-management")
def donor_beneficiary_management_page():
    full_name = request.args.get("full_name", "")
    return render_template("donor-beneficiary-management.html", app_name=APP_NAME, full_name=full_name)

@app.route("/fundraising-campaign")
def fundraising_campaign_page():
    full_name = request.args.get("full_name", "")
    return render_template("fundraising-campaign.html", app_name=APP_NAME, full_name=full_name)

@app.route("/request-aid")
def request_aid_page():
    full_name = request.args.get("full_name", "")
    return render_template("request-aid.html", app_name=APP_NAME, full_name=full_name)

@app.route("/volunteer-registration")
def volunteer_registration_page():
    full_name = request.args.get("full_name", "")
    return render_template("volunteer-registration.html", app_name=APP_NAME, full_name=full_name)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not all([full_name, email, password, confirm_password]):
            flash("All fields are required.")
            return render_template("create-account.html", app_name=APP_NAME)

        if password != confirm_password:
            flash("Passwords do not match.")
            return render_template("create-account.html", app_name=APP_NAME)

        if len(password) < 8:
            flash("Password must be at least 8 characters.")
            return render_template("create-account.html", app_name=APP_NAME)

        password_hash = generate_password_hash(password)
        register_date = datetime.now(timezone.utc).date().isoformat()

        try:
            with get_db() as conn:
                conn.execute(
                    f"""
                    INSERT INTO {TABLE_NAME}
                    (full_name, email, password, phone, role, register_date, status)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (full_name, email, password_hash, "", "User", register_date, "Active"),
                )

            flash("Registration successful", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Email already exists.")

            return render_template("create-account.html", app_name=APP_NAME)

    return render_template("create-account.html", app_name=APP_NAME)

if __name__ == "__main__":
    init_db()
    app.run(debug=True)

