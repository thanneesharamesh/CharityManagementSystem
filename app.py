import os
import re
import secrets
import unicodedata
from io import BytesIO
from decimal import Decimal, InvalidOperation
from datetime import date, datetime, timezone
from functools import wraps
from urllib.parse import urlsplit
from uuid import UUID

from dotenv import load_dotenv
from flask import Flask, render_template, request, redirect, url_for, flash, session, send_file
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from supabase import ClientOptions, create_client
from supabase_auth.errors import AuthApiError, AuthError, AuthWeakPasswordError

APP_NAME = "Charity Management"
ASSISTANCE_TYPES = {
    "food": "Food Pack",
    "medical": "Medical Kit",
    "hygiene": "Hygiene Kit",
    "voucher": "Cash Voucher",
}
INITIAL_ASSISTANCE_STOCK = {
    "Food Pack": 145,
    "Medical Kit": 62,
    "Hygiene Kit": 98,
    "Cash Voucher": 30,
}
ROLE_HOME_ENDPOINTS = {
    "User": "donate_page",
    "Admin": "donor_beneficiary_management_page",
}
EMAIL_PATTERN = re.compile(
    r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
    r"\.[A-Za-z]{2,63}"
)


def valid_phone_number(phone):
    allowed_characters = set("+0123456789 ().-")
    if not phone or any(character not in allowed_characters for character in phone):
        return False
    if phone.count("+") > 1 or ("+" in phone and not phone.startswith("+")):
        return False
    if not re.fullmatch(r"\+?(?:[0-9(])[0-9 ().-]*[0-9]", phone):
        return False

    digits = [character for character in phone if character in "0123456789"]
    return 7 <= len(digits) <= 15 and bool(digits)

load_dotenv()

database_url = os.environ.get("DATABASE_URL")
if not database_url:
    raise RuntimeError("DATABASE_URL is missing; set it in the project .env file.")

secret_key = os.environ.get("SECRET_KEY")
if not secret_key:
    raise RuntimeError("SECRET_KEY is missing; set it in the project .env file.")

supabase_url = os.environ.get("SUPABASE_URL")
if not supabase_url:
    raise RuntimeError("SUPABASE_URL is missing; set it in the project .env file.")

supabase_key = os.environ.get("SUPABASE_KEY")
if not supabase_key:
    raise RuntimeError("SUPABASE_KEY is missing; set it in the project .env file.")

app_base_url = os.environ.get(
    "APP_BASE_URL", "http://127.0.0.1:5000"
).strip().rstrip("/")
parsed_app_base_url = urlsplit(app_base_url)
if (
    parsed_app_base_url.scheme not in {"http", "https"}
    or not parsed_app_base_url.netloc
    or parsed_app_base_url.path not in {"", "/"}
    or parsed_app_base_url.query
    or parsed_app_base_url.fragment
    or parsed_app_base_url.username
    or parsed_app_base_url.password
):
    raise RuntimeError(
        "APP_BASE_URL must be an HTTP(S) origin, such as https://charity.example.com."
    )

url = make_url(database_url)
if url.drivername not in {"postgresql", "postgresql+psycopg"}:
    raise RuntimeError("DATABASE_URL must use a PostgreSQL connection URL.")
if not url.host or "@" in url.host:
    raise RuntimeError(
        "DATABASE_URL is malformed; URL-encode reserved characters in the password."
    )
if not url.username or not url.password:
    raise RuntimeError("DATABASE_URL must include the database username and password.")
if url.drivername == "postgresql":
    url = url.set(drivername="postgresql+psycopg")

engine = create_engine(url, pool_pre_ping=True)
supabase = create_client(supabase_url, supabase_key)
supabase_password_reset = create_client(
    supabase_url,
    supabase_key,
    options=ClientOptions(
        flow_type="implicit",
        auto_refresh_token=False,
        persist_session=False,
    ),
)
app = Flask(__name__)
app.config["SECRET_KEY"] = secret_key
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024 + 64 * 1024


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login"))

        if session.get("role") not in ROLE_HOME_ENDPOINTS:
            session.clear()
            return redirect(url_for("login"))

        return view(*args, **kwargs)

    return wrapped


def role_required(required_role):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if session.get("role") != required_role:
                flash("You do not have permission to access that page.")
                home_endpoint = ROLE_HOME_ENDPOINTS[session["role"]]
                return redirect(url_for(home_endpoint))

            return view(*args, **kwargs)

        return wrapped

    return decorator


def auth_form_csrf_token():
    if "_auth_form_csrf" not in session:
        session["_auth_form_csrf"] = secrets.token_urlsafe(32)
    return session["_auth_form_csrf"]


def valid_auth_form_csrf():
    expected_token = session.get("_auth_form_csrf")
    submitted_token = request.form.get("csrf", "")
    return bool(expected_token and submitted_token) and secrets.compare_digest(
        expected_token, submitted_token
    )


def init_db():
    with engine.begin() as conn:
        def column_exists(table_name, column_name):
            return conn.execute(
                text("""
                    SELECT EXISTS (
                        SELECT 1
                        FROM information_schema.columns
                        WHERE table_schema = current_schema()
                          AND table_name = :table_name
                          AND column_name = :column_name
                    )
                """),
                {"table_name": table_name, "column_name": column_name},
            ).scalar_one()

        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS users (
                user_id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                auth_user_id UUID UNIQUE,
                full_name VARCHAR(100) NOT NULL,
                email VARCHAR(100) NOT NULL UNIQUE,
                phone VARCHAR(15) NOT NULL,
                role VARCHAR(20) NOT NULL,
                register_date DATE NOT NULL,
                status VARCHAR(20) NOT NULL
            )
        """))
        if not column_exists("users", "auth_user_id"):
            conn.execute(text("""
                ALTER TABLE users
                ADD COLUMN auth_user_id UUID
            """))
        if column_exists("users", "password"):
            conn.execute(text("ALTER TABLE users DROP COLUMN password"))
        conn.execute(text("""
            CREATE UNIQUE INDEX IF NOT EXISTS users_auth_user_id_key
            ON users (auth_user_id)
        """))
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS aid_requests (
                request_id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                auth_user_id UUID NOT NULL
                    REFERENCES users (auth_user_id) ON DELETE CASCADE,
                assistance_type VARCHAR(50) NOT NULL
                    CHECK (assistance_type IN ('Food Pack', 'Medical Kit', 'Hygiene Kit', 'Cash Voucher')),
                quantity INTEGER NOT NULL CHECK (quantity > 0),
                details TEXT NOT NULL CHECK (length(trim(details)) > 0),
                reason TEXT,
                submitted_date DATE NOT NULL DEFAULT CURRENT_DATE,
                status VARCHAR(20) NOT NULL DEFAULT 'Pending Review'
                    CHECK (status IN ('Pending Review', 'Approved', 'Rejected', 'Cancelled'))
            )
        """))
        conn.execute(text("""
            ALTER TABLE aid_requests
            ADD COLUMN IF NOT EXISTS quantity INTEGER NOT NULL DEFAULT 1
                CHECK (quantity > 0)
        """))
        if not column_exists("aid_requests", "reason"):
            conn.execute(text("""
                ALTER TABLE aid_requests
                ADD COLUMN reason TEXT
            """))
        conn.execute(text("""
            UPDATE aid_requests
            SET reason = 'Not provided'
            WHERE reason IS NULL OR length(trim(reason)) = 0
        """))
        conn.execute(text("""
            ALTER TABLE aid_requests
            ALTER COLUMN reason SET NOT NULL
        """))
        conn.execute(text("""
            DO $$
            BEGIN
                IF NOT EXISTS (
                    SELECT 1
                    FROM pg_constraint
                    WHERE conname = 'aid_requests_reason_not_blank'
                      AND conrelid = 'aid_requests'::regclass
                ) THEN
                    ALTER TABLE aid_requests
                    ADD CONSTRAINT aid_requests_reason_not_blank
                    CHECK (length(trim(reason)) > 0);
                END IF;
            END
            $$;
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS aid_requests_user_date_idx
            ON aid_requests (auth_user_id, submitted_date DESC, request_id DESC)
        """))
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS fundraising_campaigns (
                campaign_id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                campaign_name VARCHAR(100) NOT NULL,
                description VARCHAR(500) NOT NULL,
                target_amount NUMERIC(12, 2) NOT NULL CHECK (target_amount > 0),
                start_date DATE NOT NULL,
                end_date DATE NOT NULL CHECK (end_date >= start_date),
                progress_percentage NUMERIC(7, 2) NOT NULL DEFAULT 0
                    CHECK (progress_percentage >= 0 AND progress_percentage <= 100),
                status VARCHAR(20) NOT NULL
                    CHECK (status IN ('Upcoming', 'Active', 'Completed', 'Cancelled'))
            )
        """))
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS volunteers (
                user_id INTEGER PRIMARY KEY REFERENCES users(user_id) ON DELETE RESTRICT,
                skills VARCHAR(500) NOT NULL CHECK (length(trim(skills)) > 0),
                availability VARCHAR(50) NOT NULL CHECK (availability IN ('Weekdays','Weekends','Flexible')),
                registration_date DATE NOT NULL DEFAULT CURRENT_DATE,
                status VARCHAR(20) NOT NULL DEFAULT 'Registered' CHECK (status IN ('Registered','Withdrawn'))
            )
        """))
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS volunteer_assignments (
                assignment_id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                volunteer_id INTEGER NOT NULL REFERENCES volunteers(user_id) ON DELETE RESTRICT,
                campaign_id INTEGER NOT NULL REFERENCES fundraising_campaigns(campaign_id) ON DELETE RESTRICT,
                role VARCHAR(100) NOT NULL CHECK (length(trim(role)) > 0),
                assignment_date DATE NOT NULL,
                status VARCHAR(20) NOT NULL CHECK (status IN ('Assigned','Completed','Cancelled')),
                UNIQUE (volunteer_id,campaign_id,assignment_date,role)
            )
        """))
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS volunteer_applications (
                application_id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                volunteer_id INTEGER NOT NULL REFERENCES volunteers(user_id) ON DELETE RESTRICT,
                campaign_id INTEGER NOT NULL REFERENCES fundraising_campaigns(campaign_id) ON DELETE RESTRICT,
                applied_date DATE NOT NULL DEFAULT CURRENT_DATE,
                status VARCHAR(20) NOT NULL DEFAULT 'Pending'
                    CHECK (status IN ('Pending','Approved','Rejected','Withdrawn')),
                UNIQUE (volunteer_id, campaign_id)
            )
        """))
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS donors (
                user_id INTEGER PRIMARY KEY
                    REFERENCES users (user_id) ON DELETE CASCADE,
                donor_type VARCHAR(20) NOT NULL
                    CHECK (donor_type IN ('Individual', 'Organisation')),
                address VARCHAR(255) NOT NULL,
                CONSTRAINT donors_address_check
                    CHECK (length(trim(address)) > 0)
            )
        """))
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS beneficiary (
                user_id INTEGER PRIMARY KEY
                    REFERENCES users (user_id) ON DELETE CASCADE,
                household_size INTEGER NOT NULL CHECK (household_size > 0),
                income NUMERIC(10, 2) NOT NULL CHECK (income >= 0),
                needs VARCHAR(500) NOT NULL CHECK (length(trim(needs)) > 0),
                eligibility_status VARCHAR(20) NOT NULL DEFAULT 'Pending'
                    CHECK (eligibility_status IN ('Pending', 'Eligible', 'Not Eligible'))
            )
        """))
        if conn.execute(
            text("""
                SELECT is_nullable = 'YES'
                FROM information_schema.columns
                WHERE table_schema = current_schema()
                  AND table_name = 'donors'
                  AND column_name = 'address'
            """)
        ).scalar_one():
            conn.execute(text("""
                ALTER TABLE donors
                ALTER COLUMN address SET NOT NULL
            """))
        conn.execute(text("""
            DO $$
            BEGIN
                IF NOT EXISTS (
                    SELECT 1
                    FROM pg_constraint
                    WHERE conname = 'donors_address_check'
                      AND conrelid = 'donors'::regclass
                ) THEN
                    ALTER TABLE donors
                    ADD CONSTRAINT donors_address_check
                    CHECK (length(trim(address)) > 0);
                END IF;
            END
            $$
        """))
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS donations (
                donation_id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                donor_id INTEGER NOT NULL
                    REFERENCES donors (user_id) ON DELETE RESTRICT,
                campaign_id INTEGER
                    REFERENCES fundraising_campaigns (campaign_id) ON DELETE RESTRICT,
                donation_type VARCHAR(20) NOT NULL
                    CHECK (donation_type IN ('Monetary', 'In kind')),
                amount NUMERIC(12, 2)
                    CHECK (amount IS NULL OR amount > 0),
                item_description VARCHAR(255),
                donation_date DATE NOT NULL,
                status VARCHAR(20) NOT NULL DEFAULT 'Pending'
                    CHECK (status IN ('Pending', 'Verified', 'Rejected')),
                notes TEXT,
                CONSTRAINT donations_type_details_check CHECK (
                    (donation_type = 'Monetary' AND amount IS NOT NULL)
                    OR (donation_type = 'In kind' AND item_description IS NOT NULL
                        AND length(trim(item_description)) > 0)
                )
            )
        """))
        if conn.execute(
            text("""
                SELECT is_nullable = 'NO'
                FROM information_schema.columns
                WHERE table_schema = current_schema()
                  AND table_name = 'donations'
                  AND column_name = 'campaign_id'
            """)
        ).scalar_one():
            conn.execute(text("""
                ALTER TABLE donations
                ALTER COLUMN campaign_id DROP NOT NULL
            """))
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS donation_receipts (
                donation_id INTEGER PRIMARY KEY
                    REFERENCES donations (donation_id) ON DELETE CASCADE,
                file_name VARCHAR(255) NOT NULL,
                mime_type VARCHAR(100) NOT NULL CHECK (mime_type = 'application/pdf'),
                file_data BYTEA NOT NULL
                    CHECK (octet_length(file_data) <= 10485760),
                uploaded_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """))
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS distribution_records (
                record_id VARCHAR(20) PRIMARY KEY,
                beneficiary VARCHAR(120),
                assistance_type VARCHAR(50) NOT NULL
                    CHECK (assistance_type IN ('Food Pack', 'Medical Kit', 'Hygiene Kit', 'Cash Voucher')),
                quantity INTEGER NOT NULL CHECK (quantity > 0),
                distribution_date DATE NOT NULL,
                notes TEXT NOT NULL DEFAULT '',
                reason TEXT NOT NULL DEFAULT 'Not provided'
                    CONSTRAINT distribution_records_reason_not_blank
                    CHECK (length(trim(reason)) > 0)
            )
        """))
        conn.execute(text("""
            ALTER TABLE distribution_records
            ALTER COLUMN beneficiary DROP NOT NULL
        """))
        if not column_exists("distribution_records", "reason"):
            conn.execute(text("""
                ALTER TABLE distribution_records
                ADD COLUMN reason TEXT
            """))
        conn.execute(text("""
            UPDATE distribution_records
            SET reason = 'Not provided'
            WHERE reason IS NULL OR length(trim(reason)) = 0
        """))
        conn.execute(text("""
            ALTER TABLE distribution_records
            ALTER COLUMN reason SET NOT NULL
        """))
        conn.execute(text("""
            DO $$
            BEGIN
                IF NOT EXISTS (
                    SELECT 1
                    FROM pg_constraint
                    WHERE conname = 'distribution_records_reason_not_blank'
                      AND conrelid = 'distribution_records'::regclass
                ) THEN
                    ALTER TABLE distribution_records
                    ADD CONSTRAINT distribution_records_reason_not_blank
                    CHECK (length(trim(reason)) > 0);
                END IF;
            END
            $$;
        """))
        conn.execute(
            text("""
                INSERT INTO distribution_records
                    (record_id, beneficiary, assistance_type, quantity, distribution_date, notes, reason)
                VALUES
                    (:record_id, :beneficiary, :assistance_type, :quantity, :distribution_date, :notes, :reason)
                ON CONFLICT (record_id) DO NOTHING
            """),
            [
                {
                    "record_id": "DIST-001",
                    "beneficiary": "Ahmad bin Ali",
                    "assistance_type": "Food Pack",
                    "quantity": 3,
                    "distribution_date": date(2026, 11, 18),
                    "notes": "",
                    "reason": "Beneficiary requested food assistance.",
                },
                {
                    "record_id": "DIST-002",
                    "beneficiary": "Siti Nurhaliza",
                    "assistance_type": "Medical Kit",
                    "quantity": 1,
                    "distribution_date": date(2026, 11, 20),
                    "notes": "",
                    "reason": "Beneficiary requested medical assistance.",
                },
                {
                    "record_id": "DIST-003",
                    "beneficiary": "Tan Wei Ming",
                    "assistance_type": "Cash Voucher",
                    "quantity": 2,
                    "distribution_date": date(2026, 11, 22),
                    "notes": "",
                    "reason": "Beneficiary requested financial assistance.",
                },
            ],
        )
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS assistance_history (
                record_id VARCHAR(20) PRIMARY KEY
                    REFERENCES distribution_records (record_id) ON DELETE CASCADE,
                assistance_type VARCHAR(50) NOT NULL
                    CHECK (assistance_type IN ('Food Pack', 'Medical Kit', 'Hygiene Kit', 'Cash Voucher')),
                quantity INTEGER NOT NULL CHECK (quantity > 0),
                received_date DATE NOT NULL,
                status VARCHAR(20) NOT NULL DEFAULT 'Received'
            )
        """))
        conn.execute(text("""
            ALTER TABLE assistance_history
            DROP CONSTRAINT IF EXISTS assistance_history_record_id_fkey
        """))
        conn.execute(text("""
            CREATE INDEX IF NOT EXISTS assistance_history_date_idx
            ON assistance_history (received_date DESC, record_id DESC)
        """))
        conn.execute(text("""
            INSERT INTO assistance_history
                (record_id, assistance_type, quantity, received_date)
            SELECT record_id, assistance_type, quantity, distribution_date
            FROM distribution_records
            ON CONFLICT (record_id) DO NOTHING
        """))
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS assistance_inventory (
                assistance_type VARCHAR(50) PRIMARY KEY,
                remaining_quantity INTEGER NOT NULL CHECK (remaining_quantity >= 0)
            )
        """))
        conn.execute(
            text("""
                INSERT INTO assistance_inventory (assistance_type, remaining_quantity)
                VALUES (:assistance_type, :remaining_quantity)
                ON CONFLICT (assistance_type) DO NOTHING
            """),
            [
                {
                    "assistance_type": assistance_type,
                    "remaining_quantity": quantity,
                }
                for assistance_type, quantity in INITIAL_ASSISTANCE_STOCK.items()
            ],
        )


@app.route("/")
def index():
    home_endpoint = ROLE_HOME_ENDPOINTS.get(session.get("role"))
    if session.get("user_id") and home_endpoint:
        return redirect(url_for(home_endpoint))
    return redirect(url_for("login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        home_endpoint = ROLE_HOME_ENDPOINTS.get(session.get("role"))
        if session.get("user_id") and home_endpoint:
            return redirect(url_for(home_endpoint))

    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Email and password cannot be blank.")
            return render_template("login.html", app_name=APP_NAME)

        try:
            auth_response = supabase.auth.sign_in_with_password(
                {"email": email, "password": password}
            )
        except AuthApiError as error:
            if error.status == 400:
                flash("Invalid email or password.")
            else:
                app.logger.error("Supabase sign-in failed: %s", error.message)
                flash("Sign-in is temporarily unavailable. Please try again.")
            return render_template("login.html", app_name=APP_NAME)

        auth_user = auth_response.user
        if not auth_user:
            app.logger.error("Supabase sign-in returned no authenticated user.")
            flash("Sign-in failed. Please try again.")
            return render_template("login.html", app_name=APP_NAME)

        with engine.connect() as conn:
            row = conn.execute(
                text("""
                    SELECT full_name, role
                    FROM users
                    WHERE auth_user_id = :auth_user_id
                """),
                {"auth_user_id": UUID(auth_user.id)},
            ).mappings().first()

        if not row and auth_user.email_confirmed_at:
            with engine.begin() as conn:
                row = conn.execute(
                    text("""
                        UPDATE users
                        SET auth_user_id = :auth_user_id
                        WHERE email = :email AND auth_user_id IS NULL
                        RETURNING full_name, role
                    """),
                    {
                        "auth_user_id": UUID(auth_user.id),
                        "email": auth_user.email,
                    },
                ).mappings().first()

        if not row:
            app.logger.error(
                "Authenticated Supabase user %s has no application profile.",
                auth_user.id,
            )
            flash("Your account profile could not be found. Please contact support.")
            return render_template("login.html", app_name=APP_NAME)

        role = row["role"].strip().title()
        home_endpoint = ROLE_HOME_ENDPOINTS.get(role)
        if not home_endpoint:
            app.logger.error(
                "Authenticated user %s has unsupported application role %s.",
                auth_user.id,
                row["role"],
            )
            flash("Your account role is not configured. Please contact support.")
            return render_template("login.html", app_name=APP_NAME)

        session.clear()
        session["user_id"] = str(auth_user.id)
        session["full_name"] = row["full_name"]
        session["role"] = role
        return redirect(url_for(home_endpoint))

    return render_template("login.html", app_name=APP_NAME)


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        if not valid_auth_form_csrf():
            flash("Your form session expired. Reload and try again.", "error")
            return redirect(url_for("forgot_password"))

        email = request.form.get("email", "").strip()
        if len(email) > 254 or not EMAIL_PATTERN.fullmatch(email):
            flash("Enter a valid email address.", "error")
            return render_template(
                "forgot-password.html",
                app_name=APP_NAME,
                csrf=auth_form_csrf_token(),
                email=email,
            )

        try:
            supabase_password_reset.auth.reset_password_for_email(
                email,
                {
                    "redirect_to": (
                        f"{app_base_url}{url_for('reset_password')}"
                    )
                },
            )
        except AuthError:
            app.logger.exception("Supabase password reset email request failed.")
            flash(
                "Password reset could not be requested right now. Please try again later.",
                "error",
            )
        else:
            flash(
                "If an account exists for that email, password reset instructions will be sent.",
                "success",
            )
        return redirect(url_for("forgot_password"))

    return render_template(
        "forgot-password.html",
        app_name=APP_NAME,
        csrf=auth_form_csrf_token(),
        email="",
    )


@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    def render_reset_form(access_token="", refresh_token=""):
        return render_template(
            "reset-password.html",
            app_name=APP_NAME,
            csrf=auth_form_csrf_token(),
            access_token=access_token,
            refresh_token=refresh_token,
        ), {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}

    if request.method == "POST":
        if not valid_auth_form_csrf():
            flash("Your form session expired. Request a new reset link.", "error")
            return redirect(url_for("forgot_password"))

        access_token = request.form.get("access_token", "").strip()
        refresh_token = request.form.get("refresh_token", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not access_token or not refresh_token:
            flash("Open the password reset link from your email to continue.", "error")
            return render_reset_form()
        if len(password) < 8:
            flash("Password must be at least 8 characters.", "error")
            return render_reset_form(access_token, refresh_token)
        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_reset_form(access_token, refresh_token)

        try:
            reset_client = create_client(supabase_url, supabase_key)
            reset_client.auth.set_session(access_token, refresh_token)
            reset_client.auth.update_user({"password": password})
        except AuthWeakPasswordError:
            flash("Choose a stronger password and try again.", "error")
            return render_reset_form(access_token, refresh_token)
        except AuthApiError:
            app.logger.exception("Supabase rejected a password reset.")
            flash(
                "The reset link may be invalid or expired. Request a new one and try again.",
                "error",
            )
            return redirect(url_for("forgot_password"))
        except AuthError:
            app.logger.exception("Supabase password reset failed.")
            flash("Password reset is temporarily unavailable. Please try again.", "error")
            return redirect(url_for("forgot_password"))

        session.clear()
        flash("Your password has been updated. Sign in with your new password.", "success")
        return redirect(url_for("login"))

    return render_reset_form()


@app.route("/donate")
@role_required("User")
def donate_page():
    return render_template("donate.html")


@app.route("/donate/new", methods=["GET", "POST"])
@role_required("User")
def donate_new_page():
    if request.method == "POST":
        return submit_donation()

    campaigns = load_active_campaigns()

    return render_template("donate-new.html", campaigns=campaigns)


def load_active_campaigns():
    try:
        with engine.connect() as conn:
            return conn.execute(
                text("""
                    SELECT campaign_id, campaign_name
                    FROM fundraising_campaigns
                    WHERE status = 'Active'
                      AND start_date <= CURRENT_DATE
                      AND end_date >= CURRENT_DATE
                    ORDER BY campaign_name
                """)
            ).mappings().all()
    except SQLAlchemyError:
        app.logger.exception("Could not load active fundraising campaigns.")
        flash("Campaigns are temporarily unavailable. Please try again.")
        return []


def submit_donation():
    campaign_id_value = request.form.get("campaign", "").strip()
    campaign_id = None
    donation_type_value = request.form.get("donation_type", "").strip()
    donor_type = request.form.get("donor_type", "").strip()
    address = request.form.get("address", "").strip()
    amount_value = request.form.get("amount", "").strip()
    item_description = request.form.get("items", "").strip()
    donation_date_value = (
        request.form.get("financial_date", "").strip()
        if donation_type_value == "Financial"
        else request.form.get("preferred_date", "").strip()
    )
    notes = request.form.get("notes", "").strip()
    receipt = request.files.get("receipt")

    errors = []
    if campaign_id_value != "organization":
        try:
            campaign_id = int(campaign_id_value)
            if campaign_id <= 0:
                raise ValueError
        except ValueError:
            campaign_id = None
            errors.append("Choose the organization or a valid active campaign.")

    if donation_type_value not in {"Financial", "Non-Financial"}:
        errors.append("Choose a valid donation type.")
    if donor_type not in {"Individual", "Organisation"}:
        errors.append("Choose whether you are donating as an individual or organisation.")
    if not address or len(address) > 255:
        errors.append("Enter an address of 1 to 255 characters.")
    if len(notes) > 2000:
        errors.append("Additional notes must be 2,000 characters or fewer.")

    donation_date = None
    try:
        donation_date = date.fromisoformat(donation_date_value)
        if donation_date > date.today():
            errors.append("Donation date cannot be in the future.")
    except ValueError:
        errors.append("Enter a valid donation date.")

    amount = None
    if donation_type_value == "Financial":
        try:
            amount = Decimal(amount_value)
            if not amount.is_finite() or amount <= 0 or amount > Decimal("9999999999.99"):
                raise InvalidOperation
            if amount.as_tuple().exponent < -2:
                raise InvalidOperation
        except (InvalidOperation, ValueError):
            errors.append("Enter a valid donation amount greater than zero with up to 2 decimal places.")
    elif donation_type_value == "Non-Financial":
        if not item_description or len(item_description) > 255:
            errors.append("Describe donated items in 1 to 255 characters.")
        amount = None
    if donation_type_value == "Financial":
        item_description = None

    receipt_data = None
    receipt_name = None
    if receipt and receipt.filename:
        receipt_name = os.path.basename(receipt.filename)
        if len(receipt_name) > 255:
            errors.append("Receipt filename must be 255 characters or fewer.")
        receipt_data = receipt.read(10 * 1024 * 1024 + 1)
        if len(receipt_data) > 10 * 1024 * 1024:
            errors.append("PDF receipts must be 10 MB or smaller.")
        elif (
            not receipt_name.lower().endswith(".pdf")
            or receipt.mimetype != "application/pdf"
            or not receipt_data.startswith(b"%PDF-")
        ):
            errors.append("Upload a valid PDF receipt.")
        if donation_type_value != "Financial":
            errors.append("Receipts can only be attached to financial donations.")

    if errors:
        for error in errors:
            flash(error)
        return redirect(url_for("donate_new_page"))

    try:
        auth_user_id = UUID(session["user_id"])
        with engine.begin() as conn:
            donor = conn.execute(
                text("""
                    SELECT user_id
                    FROM users
                    WHERE auth_user_id = :auth_user_id AND status = 'Active'
                """),
                {"auth_user_id": auth_user_id},
            ).mappings().first()
            if not donor:
                flash("Your active account profile could not be found.")
                return redirect(url_for("donate_new_page"))

            if campaign_id is not None:
                campaign = conn.execute(
                    text("""
                        SELECT campaign_id
                        FROM fundraising_campaigns
                        WHERE campaign_id = :campaign_id
                          AND status = 'Active'
                          AND start_date <= :donation_date
                          AND end_date >= :donation_date
                    """),
                    {"campaign_id": campaign_id, "donation_date": donation_date},
                ).mappings().first()
                if not campaign:
                    flash("That campaign is not active for the selected donation date.")
                    return redirect(url_for("donate_new_page"))

            conn.execute(
                text("""
                    INSERT INTO donors (user_id, donor_type, address)
                    VALUES (:user_id, :donor_type, :address)
                    ON CONFLICT (user_id) DO UPDATE
                    SET donor_type = EXCLUDED.donor_type,
                        address = EXCLUDED.address
                """),
                {
                    "user_id": donor["user_id"],
                    "donor_type": donor_type,
                    "address": address,
                },
            )
            donation = conn.execute(
                text("""
                    INSERT INTO donations
                        (donor_id, campaign_id, donation_type, amount,
                         item_description, donation_date, notes)
                    VALUES
                        (:donor_id, :campaign_id, :donation_type, :amount,
                         :item_description, :donation_date, :notes)
                    RETURNING donation_id
                """),
                {
                    "donor_id": donor["user_id"],
                    "campaign_id": campaign_id,
                    "donation_type": (
                        "Monetary" if donation_type_value == "Financial" else "In kind"
                    ),
                    "amount": amount,
                    "item_description": item_description,
                    "donation_date": donation_date,
                    "notes": notes or None,
                },
            ).mappings().one()

            if receipt_data:
                conn.execute(
                    text("""
                        INSERT INTO donation_receipts
                            (donation_id, file_name, mime_type, file_data)
                        VALUES
                            (:donation_id, :file_name, 'application/pdf', :file_data)
                    """),
                    {
                        "donation_id": donation["donation_id"],
                        "file_name": receipt_name,
                        "file_data": receipt_data,
                    },
                )
    except SQLAlchemyError:
        app.logger.exception(
            "Could not save donation for authenticated user %s.",
            session.get("user_id"),
        )
        flash("Your donation could not be saved. Please try again.")
        return redirect(url_for("donate_new_page"))

    flash(
        "Donation submitted successfully. It is pending verification.",
        "success",
    )
    return redirect(url_for("donate_new_page"))


@app.errorhandler(413)
def handle_upload_too_large(error):
    if (
        request.path == url_for("donor_beneficiary_management_page")
        and session.get("role") == "Admin"
    ):
        flash("PDF receipts must be 10 MB or smaller.", "error")
        return redirect(url_for(
            "donor_beneficiary_management_page",
            section="donations",
            view="donation-add",
        ))
    if request.path in {
        url_for("donate_new_page"),
        url_for("save_pending_donation"),
    } and session.get("role") == "User":
        flash("PDF receipts must be 10 MB or smaller.")
        endpoint = (
            "donate_update_page"
            if request.path == url_for("save_pending_donation")
            else "donate_new_page"
        )
        return redirect(url_for(endpoint))
    return "Request is too large.", 413


@app.route("/donate/update")
@role_required("User")
def donate_update_page():
    selected_donation_id = request.args.get("donation_id", type=int)
    if request.args.get("donation_id") and (
        selected_donation_id is None or selected_donation_id <= 0
    ):
        flash("Choose a valid pending donation.")
        selected_donation_id = None

    return render_pending_donations(selected_donation_id)


def render_pending_donations(selected_donation_id=None, form_values=None):
    try:
        auth_user_id = UUID(session["user_id"])
        with engine.connect() as conn:
            pending_donations = [
                dict(donation)
                for donation in conn.execute(
                    text("""
                        SELECT d.donation_id, d.campaign_id,
                               COALESCE(c.campaign_name, 'Organization (general fund)')
                                   AS campaign_name,
                               d.donation_type, d.amount, d.item_description,
                               d.donation_date, d.notes, donor.donor_type,
                               donor.address, r.file_name AS receipt_file_name
                        FROM donations d
                        JOIN donors donor ON donor.user_id = d.donor_id
                        JOIN users u ON u.user_id = donor.user_id
                        LEFT JOIN fundraising_campaigns c
                            ON c.campaign_id = d.campaign_id
                        LEFT JOIN donation_receipts r
                            ON r.donation_id = d.donation_id
                        WHERE u.auth_user_id = :auth_user_id
                          AND d.status = 'Pending'
                        ORDER BY d.donation_date DESC, d.donation_id DESC
                    """),
                    {"auth_user_id": auth_user_id},
                ).mappings().all()
            ]

            selected_donation = next(
                (
                    donation
                    for donation in pending_donations
                    if donation["donation_id"] == selected_donation_id
                ),
                None,
            )
            if selected_donation_id and not selected_donation:
                flash("That donation is no longer available to update.")
            if not selected_donation and pending_donations:
                selected_donation = pending_donations[0]

            campaigns = []
            if selected_donation:
                campaigns = [
                    dict(campaign)
                    for campaign in conn.execute(
                        text("""
                            SELECT campaign_id, campaign_name
                            FROM fundraising_campaigns
                            WHERE status = 'Active'
                               OR campaign_id = :current_campaign_id
                            ORDER BY campaign_name
                        """),
                        {
                            "current_campaign_id": selected_donation["campaign_id"],
                        },
                    ).mappings().all()
                ]
    except SQLAlchemyError:
        app.logger.exception(
            "Could not load pending donations for authenticated user %s.",
            session.get("user_id"),
        )
        flash("Pending donations are temporarily unavailable. Please try again.")
        pending_donations = []
        selected_donation = None
        campaigns = []

    if form_values is None:
        form_values = request.form if request.method == "POST" else {}
    return render_template(
        "donate-update.html",
        pending_donations=pending_donations,
        selected_donation=selected_donation,
        campaigns=campaigns,
        form_values=form_values or {},
        today=date.today().isoformat(),
    )


@app.route("/donate/update/save", methods=["POST"])
@role_required("User")
def save_pending_donation():
    donation_id_value = request.form.get("donation_id", "").strip()
    campaign_id_value = request.form.get("campaign_id", "").strip()
    try:
        donation_id = int(donation_id_value)
        if donation_id <= 0:
            raise ValueError
    except ValueError:
        flash("Choose a valid pending donation.")
        return redirect(url_for("donate_update_page"))

    if campaign_id_value == "organization":
        campaign_id = None
    else:
        try:
            campaign_id = int(campaign_id_value)
            if campaign_id <= 0:
                raise ValueError
        except ValueError:
            flash("Choose the organization or a valid campaign.")
            return render_pending_donations(donation_id, request.form)

    detail_value = request.form.get("details", "").strip()
    donation_date_value = request.form.get("donation_date", "").strip()
    donor_type = request.form.get("donor_type", "").strip()
    address = request.form.get("address", "").strip()
    notes = request.form.get("notes", "").strip()
    receipt = request.files.get("receipt")
    errors = []
    donation_date = None
    try:
        donation_date = date.fromisoformat(donation_date_value)
        if donation_date > date.today():
            errors.append("Donation date cannot be in the future.")
    except ValueError:
        errors.append("Enter a valid donation date.")

    if donor_type not in {"Individual", "Organisation"}:
        errors.append("Choose whether you are donating as an individual or organisation.")
    if not address or len(address) > 255:
        errors.append("Enter an address of 1 to 255 characters.")
    if len(notes) > 2000:
        errors.append("Additional notes must be 2,000 characters or fewer.")

    receipt_data = None
    receipt_name = None
    if receipt and receipt.filename:
        receipt_name = os.path.basename(receipt.filename)
        if len(receipt_name) > 255:
            errors.append("Receipt filename must be 255 characters or fewer.")
        receipt_data = receipt.read(10 * 1024 * 1024 + 1)
        if len(receipt_data) > 10 * 1024 * 1024:
            errors.append("PDF receipts must be 10 MB or smaller.")
        elif (
            not receipt_name.lower().endswith(".pdf")
            or receipt.mimetype != "application/pdf"
            or not receipt_data.startswith(b"%PDF-")
        ):
            errors.append("Upload a valid PDF receipt.")

    try:
        auth_user_id = UUID(session["user_id"])
        with engine.begin() as conn:
            donation = conn.execute(
                text("""
                    SELECT d.donation_id, d.donor_id, d.campaign_id,
                           d.donation_type, d.donation_date
                    FROM donations d
                    JOIN donors donor ON donor.user_id = d.donor_id
                    JOIN users u ON u.user_id = donor.user_id
                    WHERE d.donation_id = :donation_id
                      AND u.auth_user_id = :auth_user_id
                      AND d.status = 'Pending'
                    FOR UPDATE OF d, donor
                """),
                {
                    "donation_id": donation_id,
                    "auth_user_id": auth_user_id,
                },
            ).mappings().first()
            if not donation:
                flash("That donation is no longer available to update.")
                return redirect(url_for("donate_update_page"))

            if receipt_data and donation["donation_type"] != "Monetary":
                errors.append("Receipts can only be attached to financial donations.")

            amount = None
            item_description = None
            if donation["donation_type"] == "Monetary":
                try:
                    amount = Decimal(detail_value)
                    if (
                        not amount.is_finite()
                        or amount <= 0
                        or amount > Decimal("9999999999.99")
                        or amount.as_tuple().exponent < -2
                    ):
                        raise InvalidOperation
                except (InvalidOperation, ValueError):
                    errors.append(
                        "Enter a valid donation amount greater than zero "
                        "with up to 2 decimal places."
                    )
            else:
                item_description = detail_value
                if not item_description or len(item_description) > 255:
                    errors.append("Describe donated items in 1 to 255 characters.")

            if campaign_id is not None and donation_date is not None:
                campaign = conn.execute(
                    text("""
                        SELECT campaign_id
                        FROM fundraising_campaigns
                        WHERE campaign_id = :campaign_id
                          AND start_date <= :donation_date
                          AND end_date >= :donation_date
                          AND (
                              status = 'Active'
                              OR campaign_id = :current_campaign_id
                          )
                    """),
                    {
                        "campaign_id": campaign_id,
                        "donation_date": donation_date,
                        "current_campaign_id": donation["campaign_id"],
                    },
                ).mappings().first()
                if not campaign:
                    errors.append(
                        "Choose an active campaign that covers the donation date."
                    )

            if not errors:
                updated_donation = conn.execute(
                    text("""
                        UPDATE donations
                        SET campaign_id = :campaign_id,
                            amount = :amount,
                            item_description = :item_description,
                            donation_date = :donation_date,
                            notes = :notes
                        WHERE donation_id = :donation_id
                          AND donor_id = :donor_id
                          AND status = 'Pending'
                        RETURNING donation_id
                    """),
                    {
                        "campaign_id": campaign_id,
                        "amount": amount,
                        "item_description": item_description,
                        "donation_date": donation_date,
                        "notes": notes or None,
                        "donation_id": donation_id,
                        "donor_id": donation["donor_id"],
                    },
                ).mappings().first()
                if not updated_donation:
                    flash(
                        "That donation is no longer pending and could not be updated."
                    )
                    return redirect(url_for("donate_update_page"))
                conn.execute(
                    text("""
                        UPDATE donors
                        SET donor_type = :donor_type,
                            address = :address
                        WHERE user_id = :donor_id
                    """),
                    {
                        "donor_type": donor_type,
                        "address": address,
                        "donor_id": donation["donor_id"],
                    },
                )
                if receipt_data:
                    conn.execute(
                        text("""
                            INSERT INTO donation_receipts
                                (donation_id, file_name, mime_type, file_data)
                            VALUES
                                (:donation_id, :file_name, 'application/pdf', :file_data)
                            ON CONFLICT (donation_id) DO UPDATE
                            SET file_name = EXCLUDED.file_name,
                                mime_type = EXCLUDED.mime_type,
                                file_data = EXCLUDED.file_data,
                                uploaded_at = CURRENT_TIMESTAMP
                        """),
                        {
                            "donation_id": donation_id,
                            "file_name": receipt_name,
                            "file_data": receipt_data,
                        },
                    )
    except SQLAlchemyError:
        app.logger.exception(
            "Could not update pending donation %s for authenticated user %s.",
            donation_id,
            session.get("user_id"),
        )
        flash("Your donation could not be updated. Please try again.")
        return redirect(
            url_for("donate_update_page", donation_id=donation_id)
        )

    if errors:
        for error in errors:
            flash(error)
        return render_pending_donations(donation_id, request.form)

    flash("Pending donation updated successfully.", "success")
    return redirect(url_for("donate_update_page", donation_id=donation_id))


@app.route("/donate/history")
@role_required("User")
def donate_history_page():
    donation_type_options = {
        "financial": "Monetary",
        "non-financial": "In kind",
    }
    status_options = {
        "pending": "Pending",
        "verified": "Verified",
        "rejected": "Rejected",
    }
    history_filters = {
        "search": request.args.get("search", "").strip(),
        "type": request.args.get("type", "").strip().lower(),
        "status": request.args.get("status", "pending").strip().lower(),
        "date_from": request.args.get("date_from", "").strip(),
        "date_to": request.args.get("date_to", "").strip(),
        "sort": request.args.get("sort", "latest").strip().lower(),
    }
    if len(history_filters["search"]) > 100:
        flash("Search terms must be 100 characters or fewer.")
        history_filters["search"] = history_filters["search"][:100]
    if history_filters["type"] and history_filters["type"] not in donation_type_options:
        flash("Choose a valid donation type filter.")
        history_filters["type"] = ""
    if history_filters["status"] and history_filters["status"] not in status_options:
        flash("Choose a valid donation status filter.")
        history_filters["status"] = ""
    if history_filters["sort"] not in {"latest", "oldest"}:
        flash("Choose a valid sort order.")
        history_filters["sort"] = "latest"

    date_from = None
    date_to = None
    if history_filters["date_from"]:
        try:
            date_from = date.fromisoformat(history_filters["date_from"])
        except ValueError:
            flash("Enter a valid start date.")
            history_filters["date_from"] = ""
    if history_filters["date_to"]:
        try:
            date_to = date.fromisoformat(history_filters["date_to"])
        except ValueError:
            flash("Enter a valid end date.")
            history_filters["date_to"] = ""
    if date_from and date_to and date_from > date_to:
        flash("The start date must be on or before the end date.")
        date_from = None
        date_to = None
        history_filters["date_from"] = ""
        history_filters["date_to"] = ""

    page = request.args.get("page", default=1, type=int)
    if page is None or page < 1:
        page = 1
    page_size = 10
    search_pattern = f"%{history_filters['search']}%" if history_filters["search"] else None
    params = {"auth_user_id": UUID(session["user_id"])}
    where_conditions = ["u.auth_user_id = :auth_user_id"]
    donation_type = donation_type_options.get(history_filters["type"])
    if donation_type:
        where_conditions.append("d.donation_type = :donation_type")
        params["donation_type"] = donation_type
    status = status_options.get(history_filters["status"])
    if status:
        where_conditions.append("d.status = :status")
        params["status"] = status
    if date_from:
        where_conditions.append("d.donation_date >= :date_from")
        params["date_from"] = date_from
    if date_to:
        where_conditions.append("d.donation_date <= :date_to")
        params["date_to"] = date_to
    if search_pattern:
        where_conditions.append("""
            (
                CAST(d.donation_id AS TEXT) ILIKE :search_pattern
                OR 'DON-' || CAST(d.donation_id AS TEXT) ILIKE :search_pattern
                OR COALESCE(c.campaign_name, 'Organization (general fund)')
                    ILIKE :search_pattern
            )
        """)
        params["search_pattern"] = search_pattern
    where_clause = "WHERE " + " AND ".join(where_conditions)
    records_load_error = False
    donations = []
    total_donations = 0
    try:
        with engine.connect() as conn:
            total_donations = conn.execute(
                text(f"""
                    SELECT COUNT(*)
                    FROM donations d
                    JOIN donors donor ON donor.user_id = d.donor_id
                    JOIN users u ON u.user_id = donor.user_id
                    LEFT JOIN fundraising_campaigns c
                      ON c.campaign_id = d.campaign_id
                    {where_clause}
                """),
                params,
            ).scalar_one()

            total_pages = max(1, (total_donations + page_size - 1) // page_size)
            page = min(page, total_pages)
            direction = "ASC" if history_filters["sort"] == "oldest" else "DESC"
            donations = [
                dict(donation)
                for donation in conn.execute(
                    text(f"""
                        SELECT d.donation_id,
                               COALESCE(c.campaign_name, 'Organization (general fund)')
                                   AS campaign_name,
                               d.donation_type,
                               d.amount, d.item_description, d.donation_date,
                               d.status
                        FROM donations d
                        JOIN donors donor ON donor.user_id = d.donor_id
                        JOIN users u ON u.user_id = donor.user_id
                        LEFT JOIN fundraising_campaigns c
                          ON c.campaign_id = d.campaign_id
                        {where_clause}
                        ORDER BY d.donation_date {direction}, d.donation_id {direction}
                        LIMIT :limit OFFSET :offset
                    """),
                    {
                        **params,
                        "limit": page_size,
                        "offset": (page - 1) * page_size,
                    },
                ).mappings().all()
            ]
    except SQLAlchemyError:
        app.logger.exception(
            "Could not load donation history for authenticated user %s.",
            session.get("user_id"),
        )
        flash("Donation history is temporarily unavailable. Please try again.")
        records_load_error = True
        total_donations = 0
        total_pages = 1
        donations = []

    for donation in donations:
        donation["type_label"] = (
            "Financial" if donation["donation_type"] == "Monetary" else "Non-Financial"
        )
        donation["details"] = (
            f"RM {donation['amount']:.2f}"
            if donation["donation_type"] == "Monetary"
            else donation["item_description"]
        )
        donation["status_label"] = (
            "Pending Verification"
            if donation["status"] == "Pending"
            else donation["status"]
        )
        donation["status_class"] = {
            "Pending": "badge-yellow",
            "Verified": "badge-green",
            "Rejected": "badge-red",
        }[donation["status"]]

    first_result = (page - 1) * page_size + 1 if total_donations else 0
    last_result = min(page * page_size, total_donations)
    pagination_pages = range(
        max(1, page - 2),
        min(total_pages, page + 2) + 1,
    )
    return render_template(
        "donate-history.html",
        donations=donations,
        history_filters=history_filters,
        page=page,
        total_pages=total_pages,
        total_donations=total_donations,
        first_result=first_result,
        last_result=last_result,
        pagination_pages=pagination_pages,
        records_load_error=records_load_error,
    )


@app.route("/assistance-distribution")
@role_required("Admin")
def assistance_distribution_page():
    remaining_stock = {}
    pending_aid_request_count = None
    try:
        with engine.connect() as conn:
            remaining_stock = {
                row["assistance_type"]: row["remaining_quantity"]
                for row in conn.execute(
                    text("""
                        SELECT assistance_type, remaining_quantity
                        FROM assistance_inventory
                    """)
                ).mappings().all()
            }
            pending_aid_request_count = conn.execute(
                text("""
                    SELECT COUNT(*)
                    FROM aid_requests
                    WHERE status = 'Pending Review'
                """)
            ).scalar_one()
    except SQLAlchemyError:
        app.logger.exception("Could not load assistance inventory or pending aid requests.")
        flash(
            "Assistance inventory or pending aid requests could not be loaded. Please try again.",
            "error",
        )

    return render_template(
        "assistance-distribution.html",
        remaining_stock=remaining_stock,
        pending_aid_request_count=pending_aid_request_count,
    )


@app.route("/assistance-distribution/distribution-records")
@role_required("Admin")
def distribution_records_page():
    aid_request_id_value = request.args.get("aid_request_id", "").strip()
    if not aid_request_id_value:
        return render_distribution_records_page()

    try:
        aid_request_id = int(aid_request_id_value)
        if aid_request_id < 1 or aid_request_id > 9223372036854775807:
            raise ValueError
    except ValueError:
        flash("Select a valid aid request to fulfill.", "error")
        return redirect(url_for("request_aid_page"))

    try:
        with engine.connect() as conn:
            aid_request = conn.execute(
                text("""
                    SELECT r.request_id, r.assistance_type, r.quantity, r.details, r.reason,
                           u.full_name AS requester_name
                    FROM aid_requests r
                    LEFT JOIN users u ON u.auth_user_id = r.auth_user_id
                    WHERE r.request_id = :request_id
                      AND r.status = 'Pending Review'
                """),
                {"request_id": aid_request_id},
            ).mappings().first()
    except SQLAlchemyError:
        app.logger.exception("Could not load aid request %s for fulfillment.", aid_request_id)
        flash("The aid request could not be loaded. Please try again.", "error")
        return redirect(url_for("request_aid_page"))

    if not aid_request:
        flash("Only pending aid requests can be fulfilled.", "error")
        return redirect(url_for("request_aid_page"))

    assistance_type_id = next(
        (
            type_id
            for type_id, type_name in ASSISTANCE_TYPES.items()
            if type_name == aid_request["assistance_type"]
        ),
        "",
    )
    form_values = {
        "aid_request_id": aid_request["request_id"],
        "beneficiary": aid_request["requester_name"] or "Unknown user",
        "assistance_type": assistance_type_id,
        "quantity": aid_request["quantity"],
        "distribution_date": date.today().isoformat(),
        "notes": aid_request["details"],
        "reason": aid_request["reason"],
    }
    flash(
        f"Complete the distribution details to approve aid request REQ-{aid_request_id}.",
        "info",
    )
    return render_distribution_records_page(form_values)


@app.route("/assistance-distribution/assistance-records", methods=["GET", "POST"])
@role_required("Admin")
def assistance_records_page():
    if request.method == "POST":
        assistance_type = request.form.get("assistance_type", "").strip()
        quantity_value = request.form.get("quantity", "").strip()
        received_date_value = request.form.get("received_date", "").strip()

        try:
            quantity = int(quantity_value)
        except ValueError:
            quantity = None
        try:
            received_date = date.fromisoformat(received_date_value)
        except ValueError:
            received_date = None

        if assistance_type not in ASSISTANCE_TYPES:
            error = "Select a valid assistance type."
        elif quantity is None or quantity < 1 or quantity > 2147483647:
            error = "Quantity must be a whole number greater than zero."
        elif received_date is None:
            error = "Enter a valid received date."
        else:
            error = None

        if error:
            flash(error, "error")
            return redirect(url_for("assistance_records_page"))

        assistance_name = ASSISTANCE_TYPES[assistance_type]
        saved_record_id = None
        try:
            with engine.begin() as conn:
                inventory_row = conn.execute(
                    text("""
                        SELECT remaining_quantity
                        FROM assistance_inventory
                        WHERE assistance_type = :assistance_type
                        FOR UPDATE
                    """),
                    {"assistance_type": assistance_name},
                ).mappings().first()

                if inventory_row is None:
                    error = "Inventory is unavailable for this assistance type. Please try again."
                elif quantity > 2147483647 - inventory_row["remaining_quantity"]:
                    error = "The received quantity would exceed the supported inventory limit."
                else:
                    conn.execute(
                        text("LOCK TABLE assistance_history IN EXCLUSIVE MODE")
                    )
                    next_id = conn.execute(
                        text("""
                            SELECT COALESCE(
                                MAX(CAST(SUBSTRING(record_id FROM 5) AS BIGINT)),
                                0
                            ) + 1
                            FROM assistance_history
                            WHERE record_id ~ '^RCV-[0-9]+$'
                        """)
                    ).scalar_one()
                    conn.execute(
                        text("""
                            UPDATE assistance_inventory
                            SET remaining_quantity = remaining_quantity + :quantity
                            WHERE assistance_type = :assistance_type
                        """),
                        {
                            "assistance_type": assistance_name,
                            "quantity": quantity,
                        },
                    )
                    saved_record_id = f"RCV-{next_id:03d}"
                    conn.execute(
                        text("""
                            INSERT INTO assistance_history
                                (record_id, assistance_type, quantity, received_date)
                            VALUES
                                (:record_id, :assistance_type, :quantity, :received_date)
                        """),
                        {
                            "record_id": saved_record_id,
                            "assistance_type": assistance_name,
                            "quantity": quantity,
                            "received_date": received_date,
                        },
                    )
        except SQLAlchemyError:
            app.logger.exception("Could not save received assistance record.")
            flash("The received assistance record could not be saved. Please try again.", "error")
            return redirect(url_for("assistance_records_page"))

        if error:
            flash(error, "error")
        else:
            flash(f"Received assistance record {saved_record_id} saved.", "success")
        return redirect(url_for("assistance_records_page"))

    records_load_error = False
    remaining_stock = {}
    try:
        with engine.connect() as conn:
            assistance_history = [
                dict(record)
                for record in conn.execute(
                    text("""
                        SELECT record_id, assistance_type, quantity, received_date, status
                        FROM assistance_history
                        ORDER BY received_date DESC, record_id DESC
                    """)
                ).mappings().all()
            ]
            remaining_stock = {
                row["assistance_type"]: row["remaining_quantity"]
                for row in conn.execute(
                    text("""
                        SELECT assistance_type, remaining_quantity
                        FROM assistance_inventory
                    """)
                ).mappings().all()
            }
    except SQLAlchemyError:
        app.logger.exception("Could not load assistance history.")
        flash("Assistance history could not be loaded. Please try again.", "error")
        assistance_history = []
        records_load_error = True

    return render_template(
        "assistance-records.html",
        assistance_history=assistance_history,
        remaining_stock=remaining_stock,
        assistance_types=ASSISTANCE_TYPES,
        records_load_error=records_load_error,
    )


def render_distribution_records_page(form_values=None):
    records_load_error = False
    try:
        with engine.connect() as conn:
            distribution_records = [
                dict(record)
                for record in conn.execute(
                    text("""
                        SELECT record_id, beneficiary, assistance_type, quantity,
                               distribution_date, notes, reason
                        FROM distribution_records
                        ORDER BY distribution_date DESC, record_id
                    """)
                ).mappings().all()
            ]
            remaining_stock = {
                row["assistance_type"]: row["remaining_quantity"]
                for row in conn.execute(
                    text("""
                        SELECT assistance_type, remaining_quantity
                        FROM assistance_inventory
                    """)
                ).mappings().all()
            }
    except SQLAlchemyError:
        app.logger.exception("Could not load distribution records or inventory.")
        flash("Distribution records or inventory could not be loaded. Please try again.", "error")
        distribution_records = []
        remaining_stock = {}
        records_load_error = True

    return render_template(
        "distribution-records.html",
        distribution_records=distribution_records,
        remaining_stock=remaining_stock,
        records_load_error=records_load_error,
        assistance_types=ASSISTANCE_TYPES,
        form_values=form_values or {},
    )


@app.route("/assistance-distribution/create-record", methods=["POST"])
@role_required("Admin")
def create_distribution_record():
    aid_request_id_value = request.form.get("aid_request_id", "").strip()
    aid_request_id = None
    aid_request_id_error = None
    if aid_request_id_value:
        try:
            aid_request_id = int(aid_request_id_value)
            if aid_request_id < 1 or aid_request_id > 9223372036854775807:
                raise ValueError
        except ValueError:
            aid_request_id_error = "Select a valid aid request to fulfill."

    beneficiary = request.form.get("beneficiary", "").strip()
    assistance_type = request.form.get("assistance_type", "").strip()
    quantity_value = request.form.get("quantity", "").strip()
    distribution_date_value = request.form.get("distribution_date", "").strip()
    notes = request.form.get("notes", "").strip()
    reason = request.form.get("reason", "").strip()
    form_values = {
        "beneficiary": beneficiary,
        "assistance_type": assistance_type,
        "quantity": quantity_value,
        "distribution_date": distribution_date_value,
        "notes": notes,
        "reason": reason,
        "aid_request_id": aid_request_id_value,
    }

    try:
        quantity = int(quantity_value)
    except ValueError:
        quantity = None

    try:
        distribution_date = date.fromisoformat(distribution_date_value)
    except ValueError:
        distribution_date = None

    if aid_request_id_error:
        error = aid_request_id_error
    elif not beneficiary:
        error = "Enter a beneficiary name."
    elif any(not (character.isalpha() or character == " ") for character in beneficiary):
        error = "Beneficiary name can contain letters and spaces only."
    elif len(beneficiary) > 120:
        error = "Beneficiary name must be 120 characters or fewer."
    elif assistance_type not in ASSISTANCE_TYPES:
        error = "Select a valid assistance type."
    elif quantity is None or quantity < 1 or quantity > 2147483647:
        error = "Quantity must be a whole number greater than zero."
    elif distribution_date is None:
        error = "Enter a valid distribution date."
    elif len(notes) < 10 or len(notes) > 2000:
        error = "Enter a complete address of 10 to 2,000 characters."
    elif not reason or len(reason) > 2000:
        error = "Enter a reason of 1 to 2,000 characters."
    else:
        error = None

    if error:
        flash(error, "error")
        return render_distribution_records_page(form_values)

    creation_error = None
    try:
        with engine.begin() as conn:
            if aid_request_id is not None:
                pending_request = conn.execute(
                    text("""
                        SELECT request_id
                        FROM aid_requests
                        WHERE request_id = :request_id
                          AND status = 'Pending Review'
                        FOR UPDATE
                    """),
                    {"request_id": aid_request_id},
                ).mappings().first()
                if not pending_request:
                    creation_error = "Only pending aid requests can be fulfilled."

            if creation_error is None:
                conn.execute(text("LOCK TABLE distribution_records IN EXCLUSIVE MODE"))
                next_id = conn.execute(
                    text("""
                        SELECT COALESCE(
                            MAX(CAST(SUBSTRING(record_id FROM 6) AS BIGINT)),
                            0
                        ) + 1
                        FROM distribution_records
                        WHERE record_id ~ '^DIST-[0-9]+$'
                    """),
                ).scalar_one()
                distribution_type = ASSISTANCE_TYPES[assistance_type]
                remaining_quantity = conn.execute(
                    text("""
                        SELECT remaining_quantity
                        FROM assistance_inventory
                        WHERE assistance_type = :assistance_type
                        FOR UPDATE
                    """),
                    {"assistance_type": distribution_type},
                ).scalar_one_or_none()
                if remaining_quantity is None:
                    app.logger.error(
                        "Inventory row is missing for assistance type %s.",
                        distribution_type,
                    )
                    creation_error = (
                        "Inventory is unavailable for this assistance type. Please try again."
                    )
                elif quantity > remaining_quantity:
                    creation_error = (
                        f"Only {remaining_quantity} {distribution_type} units remain; "
                        f"requested quantity is {quantity}."
                    )
                else:
                    conn.execute(
                        text("""
                            UPDATE assistance_inventory
                            SET remaining_quantity = remaining_quantity - :quantity
                            WHERE assistance_type = :assistance_type
                        """),
                        {
                            "assistance_type": distribution_type,
                            "quantity": quantity,
                        },
                    )
                    record_id = f"DIST-{next_id:03d}"
                    saved_record_id = conn.execute(
                        text("""
                            INSERT INTO distribution_records
                                (record_id, beneficiary, assistance_type, quantity, distribution_date, notes, reason)
                            VALUES
                                (:record_id, :beneficiary, :assistance_type, :quantity, :distribution_date, :notes, :reason)
                            RETURNING record_id
                        """),
                        {
                            "record_id": record_id,
                            "beneficiary": beneficiary,
                            "assistance_type": distribution_type,
                            "quantity": quantity,
                            "distribution_date": distribution_date,
                            "notes": notes,
                            "reason": reason,
                        },
                    ).scalar_one()
                    conn.execute(
                        text("""
                            INSERT INTO assistance_history
                                (record_id, assistance_type, quantity, received_date)
                            VALUES
                                (:record_id, :assistance_type, :quantity, :received_date)
                        """),
                        {
                            "record_id": saved_record_id,
                            "assistance_type": distribution_type,
                            "quantity": quantity,
                            "received_date": distribution_date,
                        },
                    )
                    if aid_request_id is not None:
                        conn.execute(
                            text("""
                                UPDATE aid_requests
                                SET status = 'Approved'
                                WHERE request_id = :request_id
                                  AND status = 'Pending Review'
                                RETURNING request_id
                            """),
                            {"request_id": aid_request_id},
                        ).scalar_one()
    except SQLAlchemyError:
        app.logger.exception("Could not create distribution record.")
        flash("The distribution record could not be saved. Please try again.", "error")
        return render_distribution_records_page(form_values)

    if creation_error:
        flash(creation_error, "error")
        return render_distribution_records_page(form_values)

    if aid_request_id is not None:
        flash(
            f"Distribution record {saved_record_id} created; "
            f"aid request REQ-{aid_request_id} approved.",
            "success",
        )
    else:
        flash(f"Distribution record {saved_record_id} created.", "success")
    return redirect(url_for("distribution_records_page"))


@app.route("/assistance-distribution/delete-record", methods=["POST"])
@role_required("Admin")
def delete_distribution_record():
    record_id = request.form.get("record_id", "").strip()
    if not record_id:
        flash("Select a distribution record to delete.", "error")
        return redirect(url_for("distribution_records_page"))

    deleted_record_id = None
    inventory_error = False
    try:
        with engine.begin() as conn:
            existing_record = conn.execute(
                text("""
                    SELECT assistance_type, quantity
                    FROM distribution_records
                    WHERE record_id = :record_id
                    FOR UPDATE
                """),
                {"record_id": record_id},
            ).mappings().first()

            if existing_record is not None:
                inventory_row = conn.execute(
                    text("""
                        SELECT assistance_type
                        FROM assistance_inventory
                        WHERE assistance_type = :assistance_type
                        FOR UPDATE
                    """),
                    {"assistance_type": existing_record["assistance_type"]},
                ).mappings().first()

                if inventory_row is None:
                    app.logger.error(
                        "Inventory row is missing while deleting distribution record %s.",
                        record_id,
                    )
                    inventory_error = True
                else:
                    conn.execute(
                        text("""
                            UPDATE assistance_inventory
                            SET remaining_quantity = remaining_quantity + :quantity
                            WHERE assistance_type = :assistance_type
                        """),
                        {
                            "quantity": existing_record["quantity"],
                            "assistance_type": existing_record["assistance_type"],
                        },
                    )
                    conn.execute(
                        text("""
                            DELETE FROM assistance_history
                            WHERE record_id = :record_id
                        """),
                        {"record_id": record_id},
                    )
                    deleted_record_id = conn.execute(
                        text("""
                            DELETE FROM distribution_records
                            WHERE record_id = :record_id
                            RETURNING record_id
                        """),
                        {"record_id": record_id},
                    ).scalar_one_or_none()
    except SQLAlchemyError:
        app.logger.exception("Could not delete distribution record %s.", record_id)
        flash("The distribution record could not be deleted. Please try again.", "error")
        return redirect(url_for("distribution_records_page"))

    if inventory_error:
        flash("Inventory is unavailable; the distribution record was not deleted.", "error")
    elif deleted_record_id is None:
        flash("The distribution record could not be found.", "error")
    else:
        flash(
            f"Distribution record {deleted_record_id} deleted and stock restored.",
            "success",
        )
    return redirect(url_for("distribution_records_page"))


@app.route("/assistance-distribution/update-record", methods=["POST"])
@role_required("Admin")
def update_distribution_record():
    record_id = request.form.get("record_id", "").strip()
    beneficiary_value = request.form.get("beneficiary")
    beneficiary = beneficiary_value.strip() if beneficiary_value is not None else None
    assistance_type = request.form.get("assistance_type", "").strip()
    quantity_value = request.form.get("quantity", "").strip()
    distribution_date_value = request.form.get("distribution_date", "").strip()
    notes = request.form.get("notes", "").strip()
    reason = request.form.get("reason", "").strip()

    try:
        quantity = int(quantity_value)
    except ValueError:
        quantity = None

    try:
        distribution_date = date.fromisoformat(distribution_date_value)
    except ValueError:
        distribution_date = None

    if not record_id:
        error = "Select a distribution record to update."
    elif beneficiary is not None and not beneficiary:
        error = "Enter a beneficiary name."
    elif beneficiary is not None and any(
        not (character.isalpha() or character == " ") for character in beneficiary
    ):
        error = "Beneficiary name can contain letters and spaces only."
    elif beneficiary is not None and len(beneficiary) > 120:
        error = "Beneficiary name must be 120 characters or fewer."
    elif assistance_type not in ASSISTANCE_TYPES:
        error = "Select a valid assistance type."
    elif quantity is None or quantity < 1 or quantity > 2147483647:
        error = "Quantity must be a whole number greater than zero."
    elif distribution_date is None:
        error = "Enter a valid distribution date."
    elif len(notes) < 10 or len(notes) > 2000:
        error = "Enter a complete address of 10 to 2,000 characters."
    elif not reason or len(reason) > 2000:
        error = "Enter a reason of 1 to 2,000 characters."
    else:
        error = None

    if error:
        flash(error, "error")
        return redirect(url_for("distribution_records_page"))

    stock_error = None
    try:
        with engine.begin() as conn:
            existing_record = conn.execute(
                text("""
                    SELECT beneficiary, assistance_type, quantity
                    FROM distribution_records
                    WHERE record_id = :record_id
                    FOR UPDATE
                """),
                {
                    "record_id": record_id,
                },
            ).mappings().first()
            if existing_record is None:
                updated_record_id = None
            else:
                old_assistance_type = existing_record["assistance_type"]
                new_assistance_type = ASSISTANCE_TYPES[assistance_type]
                inventory_rows = conn.execute(
                    text("""
                        SELECT assistance_type, remaining_quantity
                        FROM assistance_inventory
                        WHERE assistance_type IN (:old_type, :new_type)
                        ORDER BY assistance_type
                        FOR UPDATE
                    """),
                    {
                        "old_type": old_assistance_type,
                        "new_type": new_assistance_type,
                    },
                ).mappings().all()
                inventory = {
                    row["assistance_type"]: row["remaining_quantity"]
                    for row in inventory_rows
                }
                if old_assistance_type not in inventory or new_assistance_type not in inventory:
                    app.logger.error(
                        "Inventory row is missing while updating distribution record %s.",
                        record_id,
                    )
                    stock_error = "Inventory is unavailable for this update. Please try again."
                    updated_record_id = None
                else:
                    available_quantity = inventory[new_assistance_type]
                    if old_assistance_type == new_assistance_type:
                        available_quantity += existing_record["quantity"]

                    if quantity > available_quantity:
                        stock_error = (
                            f"Only {available_quantity} {new_assistance_type} units would remain "
                            f"available; requested quantity is {quantity}."
                        )
                        updated_record_id = None
                    else:
                        stock_adjustments = {
                            old_assistance_type: existing_record["quantity"],
                        }
                        stock_adjustments[new_assistance_type] = (
                            stock_adjustments.get(new_assistance_type, 0) - quantity
                        )
                        for assistance_type_name, adjustment in stock_adjustments.items():
                            if adjustment:
                                conn.execute(
                                    text("""
                                        UPDATE assistance_inventory
                                        SET remaining_quantity = remaining_quantity + :adjustment
                                        WHERE assistance_type = :assistance_type
                                    """),
                                    {
                                        "assistance_type": assistance_type_name,
                                        "adjustment": adjustment,
                                    },
                                )

                        updated_record_id = conn.execute(
                            text("""
                                UPDATE distribution_records
                                SET beneficiary = :beneficiary,
                                    assistance_type = :assistance_type,
                                    quantity = :quantity,
                                    distribution_date = :distribution_date,
                                    notes = :notes,
                                    reason = :reason
                                WHERE record_id = :record_id
                                RETURNING record_id
                            """),
                            {
                                "record_id": record_id,
                                "beneficiary": (
                                    existing_record["beneficiary"]
                                    if beneficiary is None
                                    else beneficiary
                                ),
                                "assistance_type": new_assistance_type,
                                "quantity": quantity,
                                "distribution_date": distribution_date,
                                "notes": notes,
                                "reason": reason,
                            },
                        ).scalar_one_or_none()
                        if updated_record_id is not None:
                            conn.execute(
                                text("""
                                    INSERT INTO assistance_history
                                        (record_id, assistance_type, quantity, received_date)
                                    SELECT record_id, assistance_type, quantity, distribution_date
                                    FROM distribution_records
                                    WHERE record_id = :record_id
                                    ON CONFLICT (record_id) DO UPDATE
                                    SET assistance_type = EXCLUDED.assistance_type,
                                        quantity = EXCLUDED.quantity,
                                        received_date = EXCLUDED.received_date
                                """),
                                {"record_id": record_id},
                            )
    except SQLAlchemyError:
        app.logger.exception("Could not update distribution record.")
        flash("The distribution record could not be updated. Please try again.", "error")
        return redirect(url_for("distribution_records_page"))

    if stock_error:
        flash(stock_error, "error")
        return redirect(url_for("distribution_records_page"))

    if updated_record_id is None:
        flash("The distribution record could not be found.", "error")
    else:
        flash(
            f"Distribution record {updated_record_id} and current stock updated.",
            "success",
        )
        return redirect(
            url_for("distribution_records_page")
        )
    return redirect(url_for("distribution_records_page"))


def adjust_assistance_inventory(conn, old_type, old_quantity, new_type, new_quantity):
    inventory_rows = conn.execute(
        text("""
            SELECT assistance_type, remaining_quantity
            FROM assistance_inventory
            WHERE assistance_type IN (:old_type, :new_type)
            ORDER BY assistance_type
            FOR UPDATE
        """),
        {"old_type": old_type, "new_type": new_type},
    ).mappings().all()
    inventory = {
        row["assistance_type"]: row["remaining_quantity"]
        for row in inventory_rows
    }

    if old_type not in inventory or new_type not in inventory:
        app.logger.error("Inventory row is missing while updating assistance history.")
        return "Inventory is unavailable for this update. Please try again."

    available_quantity = inventory[new_type]
    if old_type == new_type:
        available_quantity += old_quantity
    if new_quantity > available_quantity:
        return (
            f"Only {available_quantity} {new_type} units would remain available; "
            f"requested quantity is {new_quantity}."
        )

    adjustments = {old_type: old_quantity}
    adjustments[new_type] = adjustments.get(new_type, 0) - new_quantity
    for assistance_type, adjustment in adjustments.items():
        if adjustment:
            conn.execute(
                text("""
                    UPDATE assistance_inventory
                    SET remaining_quantity = remaining_quantity + :adjustment
                    WHERE assistance_type = :assistance_type
                """),
                {
                    "adjustment": adjustment,
                    "assistance_type": assistance_type,
                },
            )
    return None


@app.route("/assistance-distribution/update-assistance-history", methods=["POST"])
@role_required("Admin")
def update_assistance_history_record():
    record_id = request.form.get("record_id", "").strip()
    assistance_type = request.form.get("assistance_type", "").strip()
    quantity_value = request.form.get("quantity", "").strip()
    received_date_value = request.form.get("distribution_date", "").strip()

    try:
        quantity = int(quantity_value)
    except ValueError:
        quantity = None

    try:
        received_date = date.fromisoformat(received_date_value)
    except ValueError:
        received_date = None

    if not record_id:
        error = "Select an assistance history record to update."
    elif assistance_type not in ASSISTANCE_TYPES:
        error = "Select a valid assistance type."
    elif quantity is None or quantity < 1 or quantity > 2147483647:
        error = "Quantity must be a whole number greater than zero."
    elif received_date is None:
        error = "Enter a valid received date."
    else:
        error = None

    if error:
        flash(error, "error")
        return redirect(url_for("assistance_distribution_page"))

    stock_error = None
    saved_record = None
    try:
        with engine.begin() as conn:
            distribution = conn.execute(
                text("""
                    SELECT assistance_type, quantity
                    FROM distribution_records
                    WHERE record_id = :record_id
                    FOR UPDATE
                """),
                {"record_id": record_id},
            ).mappings().first()
            history = conn.execute(
                text("""
                    SELECT assistance_type, quantity, status
                    FROM assistance_history
                    WHERE record_id = :record_id
                    FOR UPDATE
                """),
                {"record_id": record_id},
            ).mappings().first()

            if distribution is None:
                saved_record = None
            else:
                old_type = history["assistance_type"] if history else distribution["assistance_type"]
                old_quantity = history["quantity"] if history else distribution["quantity"]
                new_type = ASSISTANCE_TYPES[assistance_type]
                if history is None or history["status"] == "Received":
                    stock_error = adjust_assistance_inventory(
                        conn,
                        old_type,
                        old_quantity,
                        new_type,
                        quantity,
                    )

                if stock_error is None:
                    if history:
                        saved_record = conn.execute(
                            text("""
                                UPDATE assistance_history
                                SET assistance_type = :assistance_type,
                                    quantity = :quantity,
                                    received_date = :received_date
                                WHERE record_id = :record_id
                                RETURNING record_id
                            """),
                            {
                                "record_id": record_id,
                                "assistance_type": new_type,
                                "quantity": quantity,
                                "received_date": received_date,
                            },
                        ).mappings().first()
                    else:
                        saved_record = conn.execute(
                            text("""
                                INSERT INTO assistance_history
                                    (record_id, assistance_type, quantity, received_date)
                                VALUES
                                    (:record_id, :assistance_type, :quantity, :received_date)
                                RETURNING record_id
                            """),
                            {
                                "record_id": record_id,
                                "assistance_type": new_type,
                                "quantity": quantity,
                                "received_date": received_date,
                            },
                        ).mappings().first()

                    if saved_record:
                        conn.execute(
                            text("""
                                UPDATE distribution_records
                                SET assistance_type = :assistance_type,
                                    quantity = :quantity,
                                    distribution_date = :received_date
                                WHERE record_id = :record_id
                            """),
                            {
                                "record_id": record_id,
                                "assistance_type": new_type,
                                "quantity": quantity,
                                "received_date": received_date,
                            },
                        )
    except SQLAlchemyError:
        app.logger.exception("Could not save assistance history record %s.", record_id)
        flash("The assistance history record could not be saved. Please try again.", "error")
        return redirect(url_for("assistance_distribution_page"))

    if stock_error:
        flash(stock_error, "error")
        return redirect(url_for("assistance_distribution_page"))
    elif saved_record is None:
        flash("The selected distribution record could not be found.", "error")
        return redirect(url_for("assistance_distribution_page"))
    else:
        flash(
            f"Assistance history record {saved_record['record_id']} updated.",
            "success",
        )
    return redirect(url_for("assistance_distribution_page", _anchor="assistance-history"))


@app.route("/donor-beneficiary-management", methods=["GET", "POST"])
@role_required("Admin")
def donor_beneficiary_management_page():
    section_views = {
        "donors": "donor-records",
        "donations": "donation-records",
        "beneficiaries": "beneficiary-records",
        "eligibility": None,
    }

    def redirect_to_section(section, view=None, **values):
        return redirect(url_for(
            "donor_beneficiary_management_page",
            section=section,
            view=view or section_views[section],
            **values,
        ))

    if request.method == "POST":
        action = request.form.get("action", "")
        try:
            if (
                not session.get("module_csrf")
                or request.form.get("csrf") != session.get("module_csrf")
            ):
                raise ValueError("Your form session expired. Reload and try again.")

            if action in {"donor_create", "donor_update"}:
                full_name = module_field("full_name", 100)
                email = module_field("email", 100)
                phone = module_field("phone", 15)
                donor_type = module_choice(
                    "donor_type", ("Individual", "Organisation")
                )
                address = module_field("address", 255)
                valid_name_characters = all(
                    character.isalpha()
                    or unicodedata.category(character).startswith("M")
                    or character in " .'-’"
                    for character in full_name
                )
                if (
                    not valid_name_characters
                    or not any(character.isalpha() for character in full_name)
                ):
                    raise ValueError("Enter a valid donor name.")
                if not EMAIL_PATTERN.fullmatch(email):
                    raise ValueError("Enter a valid email address.")
                if not valid_phone_number(phone) or len(phone) > 15:
                    raise ValueError("Enter a valid contact number.")

                with engine.begin() as conn:
                    if action == "donor_create":
                        duplicate_email = conn.execute(
                            text("""
                                SELECT 1 FROM users
                                WHERE lower(email) = lower(:email)
                            """),
                            {"email": email},
                        ).first()
                        if duplicate_email:
                            raise ValueError("That email address is already in use.")
                        user_id = conn.execute(
                            text("""
                                INSERT INTO users
                                    (full_name, email, phone, role, register_date, status)
                                VALUES
                                    (:full_name, :email, :phone, 'User', :register_date, 'Active')
                                RETURNING user_id
                            """),
                            {
                                "full_name": full_name,
                                "email": email,
                                "phone": phone,
                                "register_date": date.today(),
                            },
                        ).scalar_one()
                        conn.execute(
                            text("""
                                INSERT INTO donors (user_id, donor_type, address)
                                VALUES (:user_id, :donor_type, :address)
                            """),
                            {
                                "user_id": user_id,
                                "donor_type": donor_type,
                                "address": address,
                            },
                        )
                    else:
                        user_id = module_id(request.form.get("user_id", ""))
                        donor = conn.execute(
                            text("""
                                SELECT d.user_id, u.email, u.auth_user_id
                                FROM donors d
                                JOIN users u ON u.user_id = d.user_id
                                WHERE d.user_id = :user_id
                                FOR UPDATE
                            """),
                            {"user_id": user_id},
                        ).mappings().first()
                        if donor is None:
                            raise ValueError("The donor record could not be found.")
                        if donor["auth_user_id"] is not None and email != donor["email"]:
                            raise ValueError(
                                "The email for a linked account must be changed through account settings."
                            )
                        duplicate_email = conn.execute(
                            text("""
                                SELECT 1 FROM users
                                WHERE lower(email) = lower(:email)
                                  AND user_id <> :user_id
                            """),
                            {"email": email, "user_id": user_id},
                        ).first()
                        if duplicate_email:
                            raise ValueError("That email address is already in use.")
                        conn.execute(
                            text("""
                                UPDATE users
                                SET full_name = :full_name,
                                    email = CASE WHEN auth_user_id IS NULL
                                        THEN :email ELSE email END,
                                    phone = :phone
                                WHERE user_id = :user_id
                            """),
                            {
                                "full_name": full_name,
                                "email": email,
                                "phone": phone,
                                "user_id": user_id,
                            },
                        )
                        conn.execute(
                            text("""
                                UPDATE donors
                                SET donor_type = :donor_type, address = :address
                                WHERE user_id = :user_id
                            """),
                            {
                                "donor_type": donor_type,
                                "address": address,
                                "user_id": user_id,
                            },
                        )
                flash(
                    "Donor record saved successfully.",
                    "success",
                )
                return redirect_to_section("donors")

            if action == "donor_delete":
                user_id = module_id(request.form.get("user_id", ""))
                with engine.begin() as conn:
                    donation_count = conn.execute(
                        text("""
                            SELECT COUNT(*) FROM donations WHERE donor_id = :user_id
                        """),
                        {"user_id": user_id},
                    ).scalar_one()
                    if donation_count:
                        raise ValueError(
                            "This donor has donation records and cannot be deleted."
                        )
                    deleted_id = conn.execute(
                        text("""
                            DELETE FROM donors
                            WHERE user_id = :user_id
                            RETURNING user_id
                        """),
                        {"user_id": user_id},
                    ).scalar_one_or_none()
                    if deleted_id is None:
                        raise ValueError("The donor record could not be found.")
                flash("Donor record deleted.", "success")
                return redirect_to_section("donors")

            if action in {"donation_create", "donation_update"}:
                donor_id = module_id(request.form.get("donor_id", ""))
                donation_type = module_choice(
                    "donation_type", ("Monetary", "In kind")
                )
                status = module_choice(
                    "status", ("Pending", "Verified", "Rejected")
                )
                donation_date = module_date("donation_date")
                if donation_date > date.today():
                    raise ValueError("Donation date cannot be in the future.")

                campaign_id_value = request.form.get("campaign_id", "").strip()
                campaign_id = (
                    None if campaign_id_value == "organization"
                    else module_id(campaign_id_value)
                )
                amount = None
                item_description = None
                if donation_type == "Monetary":
                    try:
                        amount = Decimal(module_field("amount", 20))
                    except InvalidOperation as error:
                        raise ValueError("Enter a valid donation amount.") from error
                    if (
                        not amount.is_finite()
                        or amount <= 0
                        or amount > Decimal("9999999999.99")
                        or amount.as_tuple().exponent < -2
                    ):
                        raise ValueError(
                            "Enter an amount greater than zero with up to 2 decimal places."
                        )
                else:
                    item_description = module_field("item_description", 255)

                notes = request.form.get("notes", "").strip()
                if len(notes) > 2000:
                    raise ValueError("Notes must be 2,000 characters or fewer.")

                receipt = request.files.get("receipt")
                receipt_data = None
                receipt_name = None
                if receipt and receipt.filename:
                    receipt_name = os.path.basename(receipt.filename)
                    receipt_data = receipt.read(10 * 1024 * 1024 + 1)
                    if len(receipt_name) > 255:
                        raise ValueError("Receipt filename must be 255 characters or fewer.")
                    if len(receipt_data) > 10 * 1024 * 1024:
                        raise ValueError("PDF receipts must be 10 MB or smaller.")
                    if (
                        not receipt_name.lower().endswith(".pdf")
                        or receipt.mimetype != "application/pdf"
                        or not receipt_data.startswith(b"%PDF-")
                    ):
                        raise ValueError("Upload a valid PDF receipt.")
                    if donation_type != "Monetary":
                        raise ValueError("Receipts can only be attached to financial donations.")

                donation_id = None
                with engine.begin() as conn:
                    if not conn.execute(
                        text("SELECT 1 FROM donors WHERE user_id = :donor_id"),
                        {"donor_id": donor_id},
                    ).first():
                        raise ValueError("Choose an existing donor.")
                    current_campaign_id = None
                    if action == "donation_update":
                        donation_id = module_id(request.form.get("donation_id", ""))
                        current_donation = conn.execute(
                            text("""
                                SELECT campaign_id
                                FROM donations
                                WHERE donation_id = :donation_id
                                FOR UPDATE
                            """),
                            {"donation_id": donation_id},
                        ).mappings().first()
                        if current_donation is None:
                            raise ValueError("The donation record could not be found.")
                        current_campaign_id = current_donation["campaign_id"]
                    if campaign_id is not None:
                        campaign = conn.execute(
                            text("""
                                SELECT campaign_id
                                FROM fundraising_campaigns
                                WHERE campaign_id = :campaign_id
                                  AND (
                                      status <> 'Cancelled'
                                      OR campaign_id = :current_campaign_id
                                  )
                                  AND start_date <= :donation_date
                                  AND end_date >= :donation_date
                            """),
                            {
                                "campaign_id": campaign_id,
                                "current_campaign_id": current_campaign_id,
                                "donation_date": donation_date,
                            },
                        ).first()
                        if not campaign:
                            raise ValueError(
                                "Choose a campaign that covers the donation date."
                            )

                    if action == "donation_create":
                        donation_id = conn.execute(
                            text("""
                                INSERT INTO donations
                                    (donor_id, campaign_id, donation_type, amount,
                                     item_description, donation_date, status, notes)
                                VALUES
                                    (:donor_id, :campaign_id, :donation_type, :amount,
                                     :item_description, :donation_date, :status, :notes)
                                RETURNING donation_id
                            """),
                            {
                                "donor_id": donor_id,
                                "campaign_id": campaign_id,
                                "donation_type": donation_type,
                                "amount": amount,
                                "item_description": item_description,
                                "donation_date": donation_date,
                                "status": status,
                                "notes": notes or None,
                            },
                        ).scalar_one()
                    else:
                        updated_id = conn.execute(
                            text("""
                                UPDATE donations
                                SET donor_id = :donor_id,
                                    campaign_id = :campaign_id,
                                    donation_type = :donation_type,
                                    amount = :amount,
                                    item_description = :item_description,
                                    donation_date = :donation_date,
                                    status = :status,
                                    notes = :notes
                                WHERE donation_id = :donation_id
                                RETURNING donation_id
                            """),
                            {
                                "donor_id": donor_id,
                                "campaign_id": campaign_id,
                                "donation_type": donation_type,
                                "amount": amount,
                                "item_description": item_description,
                                "donation_date": donation_date,
                                "status": status,
                                "notes": notes or None,
                                "donation_id": donation_id,
                            },
                        ).scalar_one_or_none()
                        if updated_id is None:
                            raise ValueError("The donation record could not be found.")

                    if receipt_data:
                        conn.execute(
                            text("""
                                INSERT INTO donation_receipts
                                    (donation_id, file_name, mime_type, file_data)
                                VALUES
                                    (:donation_id, :file_name, 'application/pdf', :file_data)
                                ON CONFLICT (donation_id) DO UPDATE
                                SET file_name = EXCLUDED.file_name,
                                    mime_type = EXCLUDED.mime_type,
                                    file_data = EXCLUDED.file_data,
                                    uploaded_at = CURRENT_TIMESTAMP
                            """),
                            {
                                "donation_id": donation_id,
                                "file_name": receipt_name,
                                "file_data": receipt_data,
                            },
                        )
                    elif donation_type == "In kind":
                        conn.execute(
                            text("""
                                DELETE FROM donation_receipts
                                WHERE donation_id = :donation_id
                            """),
                            {"donation_id": donation_id},
                        )
                flash("Donation record saved successfully.", "success")
                return redirect_to_section("donations")

            if action == "donation_delete":
                donation_id = module_id(request.form.get("donation_id", ""))
                with engine.begin() as conn:
                    deleted_id = conn.execute(
                        text("""
                            DELETE FROM donations
                            WHERE donation_id = :donation_id
                            RETURNING donation_id
                        """),
                        {"donation_id": donation_id},
                    ).scalar_one_or_none()
                    if deleted_id is None:
                        raise ValueError("The donation record could not be found.")
                flash("Donation record deleted.", "success")
                return redirect_to_section("donations")

            if action in {"beneficiary_create", "beneficiary_update"}:
                user_id = module_id(request.form.get("user_id", ""))
                try:
                    household_size = int(module_field("household_size", 10))
                except ValueError as error:
                    raise ValueError("Household size must be a whole number greater than zero.") from error
                if household_size < 1 or household_size > 2147483647:
                    raise ValueError("Household size must be a whole number greater than zero.")
                try:
                    income = Decimal(module_field("income", 20))
                except InvalidOperation as error:
                    raise ValueError("Enter a valid monthly household income.") from error
                if (
                    not income.is_finite()
                    or income < 0
                    or income > Decimal("99999999.99")
                    or income.as_tuple().exponent < -2
                ):
                    raise ValueError(
                        "Income must be zero or more with up to 2 decimal places."
                    )
                needs = module_field("needs", 500)

                with engine.begin() as conn:
                    if action == "beneficiary_create":
                        eligible_user = conn.execute(
                            text("""
                                SELECT user_id
                                FROM users
                                WHERE user_id = :user_id
                                  AND role = 'User'
                                  AND status = 'Active'
                            """),
                            {"user_id": user_id},
                        ).first()
                        if not eligible_user:
                            raise ValueError("Choose an active user account.")
                        conn.execute(
                            text("""
                                INSERT INTO beneficiary
                                    (user_id, household_size, income, needs)
                                VALUES
                                    (:user_id, :household_size, :income, :needs)
                            """),
                            {
                                "user_id": user_id,
                                "household_size": household_size,
                                "income": income,
                                "needs": needs,
                            },
                        )
                    elif conn.execute(
                        text("""
                            UPDATE beneficiary
                            SET household_size = :household_size,
                                income = :income,
                                needs = :needs
                            WHERE user_id = :user_id
                            RETURNING user_id
                        """),
                        {
                            "user_id": user_id,
                            "household_size": household_size,
                            "income": income,
                            "needs": needs,
                        },
                    ).scalar_one_or_none() is None:
                        raise ValueError("The beneficiary record could not be found.")
                flash("Beneficiary record saved successfully.", "success")
                return redirect_to_section("beneficiaries")

            if action == "beneficiary_delete":
                user_id = module_id(request.form.get("user_id", ""))
                with engine.begin() as conn:
                    deleted_id = conn.execute(
                        text("""
                            DELETE FROM beneficiary
                            WHERE user_id = :user_id
                            RETURNING user_id
                        """),
                        {"user_id": user_id},
                    ).scalar_one_or_none()
                    if deleted_id is None:
                        raise ValueError("The beneficiary record could not be found.")
                flash("Beneficiary record deleted.", "success")
                return redirect_to_section("beneficiaries")

            if action == "beneficiary_assess":
                user_id = module_id(request.form.get("user_id", ""))
                eligibility_status = module_choice(
                    "eligibility_status",
                    ("Pending", "Eligible", "Not Eligible"),
                )
                with engine.begin() as conn:
                    updated_id = conn.execute(
                        text("""
                            UPDATE beneficiary
                            SET eligibility_status = :eligibility_status
                            WHERE user_id = :user_id
                            RETURNING user_id
                        """),
                        {
                            "user_id": user_id,
                            "eligibility_status": eligibility_status,
                        },
                    ).scalar_one_or_none()
                    if updated_id is None:
                        raise ValueError("The beneficiary record could not be found.")
                flash("Eligibility assessment updated.", "success")
                return redirect_to_section("eligibility")

            raise ValueError("Unknown donor, donation, or beneficiary operation.")
        except (ValueError, InvalidOperation) as error:
            flash(str(error), "error")
        except IntegrityError:
            app.logger.exception("Donor, donation, or beneficiary constraint violation.")
            flash(
                "The record conflicts with existing data or related records.",
                "error",
            )
        except SQLAlchemyError:
            app.logger.exception("Donor, donation, or beneficiary database operation failed.")
            flash("The record could not be saved. Please try again.", "error")

        section = request.form.get("section", "donors")
        if section not in section_views:
            section = "donors"
        view = request.form.get("view", section_views[section])
        return redirect_to_section(section, view)

    section = request.args.get("section", "")
    if section not in section_views:
        section = ""
    view = request.args.get("view", "")
    allowed_views = {
        "donor-add", "donor-records",
        "donation-add", "donation-records",
        "beneficiary-add", "beneficiary-records", "eligibility",
    }
    if view not in allowed_views:
        view = ""

    edit_ids = {}
    for query_name, section_name, view_name in (
        ("edit_donor", "donors", "donor-add"),
        ("edit_donation", "donations", "donation-add"),
        ("edit_beneficiary", "beneficiaries", "beneficiary-add"),
    ):
        value = request.args.get(query_name, "").strip()
        if value:
            try:
                edit_ids[query_name] = module_id(value)
                section, view = section_name, view_name
            except ValueError:
                flash("Choose a valid record to update.", "error")

    page_size = 10

    def filter_values(prefix, allowed_sorts):
        search = request.args.get(f"{prefix}_search", "").strip()
        if len(search) > 100:
            search = search[:100]
            flash("Search terms must be 100 characters or fewer.", "error")
        sort = request.args.get(f"{prefix}_sort", "latest").strip()
        if sort not in allowed_sorts:
            sort = "latest"
        page = request.args.get(f"{prefix}_page", default=1, type=int) or 1
        return {"search": search, "sort": sort, "page": max(page, 1)}

    donor_filters = filter_values(
        "donor", {"latest", "oldest", "name_asc", "name_desc"}
    )
    donation_filters = filter_values("donation", {"latest", "oldest"})
    beneficiary_filters = filter_values(
        "beneficiary", {"latest", "oldest", "name_asc", "name_desc"}
    )
    donation_filters.update({
        "type": request.args.get("donation_type", "").strip(),
        "status": request.args.get("donation_status", "Pending").strip(),
        "date_from": request.args.get("donation_date_from", "").strip(),
        "date_to": request.args.get("donation_date_to", "").strip(),
    })
    if donation_filters["type"] not in {"", "Monetary", "In kind"}:
        donation_filters["type"] = ""
        flash("Choose a valid donation type filter.", "error")
    if donation_filters["status"] not in {"", "Pending", "Verified", "Rejected"}:
        donation_filters["status"] = ""
        flash("Choose a valid donation status filter.", "error")
    for key in ("date_from", "date_to"):
        if donation_filters[key]:
            try:
                date.fromisoformat(donation_filters[key])
            except ValueError:
                donation_filters[key] = ""
                flash("Choose a valid donation date filter.", "error")
    if (
        donation_filters["date_from"]
        and donation_filters["date_to"]
        and donation_filters["date_from"] > donation_filters["date_to"]
    ):
        donation_filters["date_from"] = ""
        donation_filters["date_to"] = ""
        flash("The start date must be on or before the end date.", "error")

    beneficiary_filters["status"] = request.args.get(
        "beneficiary_status", ""
    ).strip()
    if beneficiary_filters["status"] not in {
        "", "Pending", "Eligible", "Not Eligible"
    }:
        beneficiary_filters["status"] = ""
        flash("Choose a valid eligibility status filter.", "error")
    eligibility_filters = filter_values(
        "eligibility", {"latest", "oldest", "name_asc", "name_desc"}
    )
    eligibility_filters["status"] = request.args.get(
        "eligibility_status", "Pending"
    ).strip()
    if eligibility_filters["status"] not in {
        "", "Pending", "Eligible", "Not Eligible"
    }:
        eligibility_filters["status"] = ""
        flash("Choose a valid eligibility status filter.", "error")
    donors = []
    donations = []
    beneficiaries = []
    eligibility_records = []
    users_for_beneficiary = []
    donor_choices = []
    campaigns = []
    editing_donor = None
    editing_donation = None
    editing_beneficiary = None
    stats = {
        "donor_count": 0,
        "verified_financial_total": Decimal("0.00"),
        "beneficiary_count": 0,
        "pending_assessments": 0,
    }
    records_load_error = False

    def page_info(prefix, filters, total):
        total_pages = max(1, (total + page_size - 1) // page_size)
        filters["page"] = min(filters["page"], total_pages)
        return {
            "page": filters["page"],
            "total_pages": total_pages,
            "first": (filters["page"] - 1) * page_size + 1 if total else 0,
            "last": min(filters["page"] * page_size, total),
            "total": total,
            "pages": range(
                max(1, filters["page"] - 2),
                min(total_pages, filters["page"] + 2) + 1,
            ),
        }

    try:
        with engine.connect() as conn:
            stats_row = conn.execute(text("""
                SELECT
                    (SELECT COUNT(*) FROM donors) AS donor_count,
                    (SELECT COALESCE(SUM(amount), 0)
                     FROM donations
                     WHERE donation_type = 'Monetary' AND status = 'Verified')
                        AS verified_financial_total,
                    (SELECT COUNT(*) FROM beneficiary) AS beneficiary_count,
                    (SELECT COUNT(*) FROM beneficiary
                     WHERE eligibility_status = 'Pending') AS pending_assessments
            """)).mappings().one()
            stats.update(dict(stats_row))

            donor_search = f"%{donor_filters['search']}%" if donor_filters["search"] else None
            donor_conditions = ""
            donor_params = {}
            if donor_search:
                donor_conditions = """
                    WHERE u.full_name ILIKE :search
                       OR u.email ILIKE :search
                       OR u.phone ILIKE :search
                       OR CAST(u.user_id AS TEXT) ILIKE :search
                """
                donor_params["search"] = donor_search
            donor_total = conn.execute(
                text(f"""
                    SELECT COUNT(*)
                    FROM donors d JOIN users u ON u.user_id = d.user_id
                    {donor_conditions}
                """),
                donor_params,
            ).scalar_one()
            donor_pages = page_info("donor", donor_filters, donor_total)
            donor_order = {
                "oldest": "u.user_id ASC",
                "name_asc": "u.full_name ASC, u.user_id ASC",
                "name_desc": "u.full_name DESC, u.user_id DESC",
            }.get(donor_filters["sort"], "u.user_id DESC")
            donors = conn.execute(
                text(f"""
                    SELECT u.user_id, u.full_name, u.email, u.phone,
                           d.donor_type, d.address,
                           COUNT(dn.donation_id) AS donation_count,
                           COALESCE(SUM(dn.amount)
                               FILTER (WHERE dn.donation_type = 'Monetary'), 0)
                               AS financial_total
                    FROM donors d
                    JOIN users u ON u.user_id = d.user_id
                    LEFT JOIN donations dn ON dn.donor_id = d.user_id
                    {donor_conditions}
                    GROUP BY u.user_id, d.user_id
                    ORDER BY {donor_order}
                    LIMIT :limit OFFSET :offset
                """),
                {
                    **donor_params,
                    "limit": page_size,
                    "offset": (donor_pages["page"] - 1) * page_size,
                },
            ).mappings().all()

            donation_search = (
                f"%{donation_filters['search']}%"
                if donation_filters["search"] else None
            )
            donation_conditions = ""
            donation_params = {}
            donation_condition_list = []
            if donation_search:
                donation_condition_list.append("""
                    (
                        CAST(d.donation_id AS TEXT) ILIKE :search
                        OR u.full_name ILIKE :search
                        OR COALESCE(c.campaign_name, 'Organization (general fund)')
                           ILIKE :search
                    )
                """)
                donation_params["search"] = donation_search
            if donation_filters["type"]:
                donation_condition_list.append("d.donation_type = :donation_type")
                donation_params["donation_type"] = donation_filters["type"]
            if donation_filters["status"]:
                donation_condition_list.append("d.status = :donation_status")
                donation_params["donation_status"] = donation_filters["status"]
            if donation_filters["date_from"]:
                donation_condition_list.append("d.donation_date >= :donation_date_from")
                donation_params["donation_date_from"] = date.fromisoformat(
                    donation_filters["date_from"]
                )
            if donation_filters["date_to"]:
                donation_condition_list.append("d.donation_date <= :donation_date_to")
                donation_params["donation_date_to"] = date.fromisoformat(
                    donation_filters["date_to"]
                )
            if donation_condition_list:
                donation_conditions = "WHERE " + " AND ".join(donation_condition_list)
            donation_total = conn.execute(
                text(f"""
                    SELECT COUNT(*)
                    FROM donations d
                    JOIN donors donor ON donor.user_id = d.donor_id
                    JOIN users u ON u.user_id = donor.user_id
                    LEFT JOIN fundraising_campaigns c ON c.campaign_id = d.campaign_id
                    {donation_conditions}
                """),
                donation_params,
            ).scalar_one()
            donation_pages = page_info(
                "donation", donation_filters, donation_total
            )
            donation_order = (
                "d.donation_date ASC, d.donation_id ASC"
                if donation_filters["sort"] == "oldest"
                else "d.donation_date DESC, d.donation_id DESC"
            )
            donations = conn.execute(
                text(f"""
                    SELECT d.donation_id, d.donor_id, d.campaign_id,
                           d.donation_type, d.amount, d.item_description,
                           d.donation_date, d.status, d.notes,
                           u.full_name AS donor_name,
                           COALESCE(c.campaign_name, 'Organization (general fund)')
                               AS campaign_name,
                           r.file_name AS receipt_file_name
                    FROM donations d
                    JOIN donors donor ON donor.user_id = d.donor_id
                    JOIN users u ON u.user_id = donor.user_id
                    LEFT JOIN fundraising_campaigns c ON c.campaign_id = d.campaign_id
                    LEFT JOIN donation_receipts r ON r.donation_id = d.donation_id
                    {donation_conditions}
                    ORDER BY {donation_order}
                    LIMIT :limit OFFSET :offset
                """),
                {
                    **donation_params,
                    "limit": page_size,
                    "offset": (donation_pages["page"] - 1) * page_size,
                },
            ).mappings().all()

            beneficiary_search = (
                f"%{beneficiary_filters['search']}%"
                if beneficiary_filters["search"] else None
            )
            beneficiary_conditions = ""
            beneficiary_params = {}
            beneficiary_condition_list = []
            if beneficiary_search:
                beneficiary_condition_list.append("""
                    (
                        u.full_name ILIKE :search
                        OR u.phone ILIKE :search
                        OR CAST(b.user_id AS TEXT) ILIKE :search
                        OR b.needs ILIKE :search
                    )
                """)
                beneficiary_params["search"] = beneficiary_search
            if beneficiary_filters["status"]:
                beneficiary_condition_list.append(
                    "b.eligibility_status = :eligibility_status"
                )
                beneficiary_params["eligibility_status"] = beneficiary_filters["status"]
            if beneficiary_condition_list:
                beneficiary_conditions = (
                    "WHERE " + " AND ".join(beneficiary_condition_list)
                )
            beneficiary_total = conn.execute(
                text(f"""
                    SELECT COUNT(*)
                    FROM beneficiary b JOIN users u ON u.user_id = b.user_id
                    {beneficiary_conditions}
                """),
                beneficiary_params,
            ).scalar_one()
            beneficiary_pages = page_info(
                "beneficiary", beneficiary_filters, beneficiary_total
            )
            beneficiary_order = {
                "oldest": "u.user_id ASC",
                "name_asc": "u.full_name ASC, u.user_id ASC",
                "name_desc": "u.full_name DESC, u.user_id DESC",
            }.get(beneficiary_filters["sort"], "u.user_id DESC")
            beneficiaries = conn.execute(
                text(f"""
                    SELECT b.user_id, b.household_size, b.income, b.needs,
                           b.eligibility_status, u.full_name, u.phone, u.email
                    FROM beneficiary b JOIN users u ON u.user_id = b.user_id
                    {beneficiary_conditions}
                    ORDER BY {beneficiary_order}
                    LIMIT :limit OFFSET :offset
                """),
                {
                    **beneficiary_params,
                    "limit": page_size,
                    "offset": (beneficiary_pages["page"] - 1) * page_size,
                },
            ).mappings().all()

            eligibility_search = (
                f"%{eligibility_filters['search']}%"
                if eligibility_filters["search"] else None
            )
            eligibility_condition_list = []
            eligibility_params = {}
            if eligibility_search:
                eligibility_condition_list.append("""
                    (
                        u.full_name ILIKE :search
                        OR u.phone ILIKE :search
                        OR CAST(b.user_id AS TEXT) ILIKE :search
                    )
                """)
                eligibility_params["search"] = eligibility_search
            if eligibility_filters["status"]:
                eligibility_condition_list.append(
                    "b.eligibility_status = :eligibility_status"
                )
                eligibility_params["eligibility_status"] = eligibility_filters["status"]
            eligibility_conditions = (
                "WHERE " + " AND ".join(eligibility_condition_list)
                if eligibility_condition_list else ""
            )
            eligibility_total = conn.execute(
                text(f"""
                    SELECT COUNT(*)
                    FROM beneficiary b JOIN users u ON u.user_id = b.user_id
                    {eligibility_conditions}
                """),
                eligibility_params,
            ).scalar_one()
            eligibility_pages = page_info(
                "eligibility", eligibility_filters, eligibility_total
            )
            eligibility_order = {
                "oldest": "u.user_id ASC",
                "name_asc": "u.full_name ASC, u.user_id ASC",
                "name_desc": "u.full_name DESC, u.user_id DESC",
            }.get(eligibility_filters["sort"], "u.user_id DESC")
            eligibility_records = conn.execute(
                text(f"""
                    SELECT b.user_id, b.household_size, b.income, b.needs,
                           b.eligibility_status, u.full_name, u.phone
                    FROM beneficiary b JOIN users u ON u.user_id = b.user_id
                    {eligibility_conditions}
                    ORDER BY {eligibility_order}
                    LIMIT :limit OFFSET :offset
                """),
                {
                    **eligibility_params,
                    "limit": page_size,
                    "offset": (eligibility_pages["page"] - 1) * page_size,
                },
            ).mappings().all()

            users_for_beneficiary = conn.execute(text("""
                SELECT u.user_id, u.full_name, u.email, u.phone
                FROM users u
                WHERE u.role = 'User'
                  AND u.status = 'Active'
                  AND NOT EXISTS (
                      SELECT 1 FROM beneficiary b WHERE b.user_id = u.user_id
                  )
                ORDER BY u.full_name
            """)).mappings().all()
            donor_choices = conn.execute(text("""
                SELECT u.user_id, u.full_name, u.email
                FROM donors d JOIN users u ON u.user_id = d.user_id
                ORDER BY u.full_name
            """)).mappings().all()
            campaigns = conn.execute(text("""
                SELECT campaign_id, campaign_name, start_date, end_date, status
                FROM fundraising_campaigns
                WHERE status <> 'Cancelled'
                   OR campaign_id = (
                       SELECT campaign_id
                       FROM donations
                       WHERE donation_id = :editing_donation_id
                   )
                ORDER BY campaign_name
            """), {
                "editing_donation_id": edit_ids.get("edit_donation"),
            }).mappings().all()

            if "edit_donor" in edit_ids:
                editing_donor = conn.execute(
                    text("""
                        SELECT d.user_id, d.donor_type, d.address,
                               u.full_name, u.email, u.phone, u.auth_user_id
                        FROM donors d JOIN users u ON u.user_id = d.user_id
                        WHERE d.user_id = :user_id
                    """),
                    {"user_id": edit_ids["edit_donor"]},
                ).mappings().first()
                if editing_donor is None:
                    flash("The donor record could not be found.", "error")
                    section, view = "", ""
            if "edit_donation" in edit_ids:
                editing_donation = conn.execute(
                    text("""
                        SELECT d.*, u.full_name AS donor_name,
                               r.file_name AS receipt_file_name
                        FROM donations d
                        JOIN donors donor ON donor.user_id = d.donor_id
                        JOIN users u ON u.user_id = donor.user_id
                        LEFT JOIN donation_receipts r
                            ON r.donation_id = d.donation_id
                        WHERE d.donation_id = :donation_id
                    """),
                    {"donation_id": edit_ids["edit_donation"]},
                ).mappings().first()
                if editing_donation is None:
                    flash("The donation record could not be found.", "error")
                    section, view = "", ""
            if "edit_beneficiary" in edit_ids:
                editing_beneficiary = conn.execute(
                    text("""
                        SELECT b.*, u.full_name, u.phone, u.email
                        FROM beneficiary b
                        JOIN users u ON u.user_id = b.user_id
                        WHERE b.user_id = :user_id
                    """),
                    {"user_id": edit_ids["edit_beneficiary"]},
                ).mappings().first()
                if editing_beneficiary is None:
                    flash("The beneficiary record could not be found.", "error")
                    section, view = "", ""
                else:
                    users_for_beneficiary = list(users_for_beneficiary) + [
                        {
                            "user_id": editing_beneficiary["user_id"],
                            "full_name": editing_beneficiary["full_name"],
                            "email": editing_beneficiary["email"],
                            "phone": editing_beneficiary["phone"],
                        }
                    ]
    except SQLAlchemyError:
        app.logger.exception("Could not load donor, donation, and beneficiary records.")
        flash("Management records could not be loaded. Please try again.", "error")
        records_load_error = True
        donor_pages = page_info("donor", donor_filters, 0)
        donation_pages = page_info("donation", donation_filters, 0)
        beneficiary_pages = page_info("beneficiary", beneficiary_filters, 0)
        eligibility_pages = page_info("eligibility", eligibility_filters, 0)

    return render_template(
        "donor-beneficiary-management.html",
        csrf=module_csrf(),
        section=section,
        view=view,
        stats=stats,
        donors=donors,
        donations=donations,
        beneficiaries=beneficiaries,
        eligibility_records=eligibility_records,
        users_for_beneficiary=users_for_beneficiary,
        donor_choices=donor_choices,
        campaigns=campaigns,
        donor_filters=donor_filters,
        donation_filters=donation_filters,
        beneficiary_filters=beneficiary_filters,
        eligibility_filters=eligibility_filters,
        donor_pages=donor_pages,
        donation_pages=donation_pages,
        beneficiary_pages=beneficiary_pages,
        eligibility_pages=eligibility_pages,
        editing_donor=editing_donor,
        editing_donation=editing_donation,
        editing_beneficiary=editing_beneficiary,
        records_load_error=records_load_error,
        today=date.today().isoformat(),
    )


@app.route("/donor-beneficiary-management/donation/<int:donation_id>/receipt")
@role_required("Admin")
def download_admin_donation_receipt(donation_id):
    try:
        with engine.connect() as conn:
            receipt = conn.execute(
                text("""
                    SELECT r.file_name, r.mime_type, r.file_data
                    FROM donation_receipts r
                    JOIN donations d ON d.donation_id = r.donation_id
                    WHERE r.donation_id = :donation_id
                """),
                {"donation_id": donation_id},
            ).mappings().first()
    except SQLAlchemyError:
        app.logger.exception(
            "Could not load receipt for donation %s for admin %s.",
            donation_id,
            session.get("user_id"),
        )
        flash("The receipt could not be loaded. Please try again.", "error")
        return redirect_to_donation_records()

    if not receipt:
        flash("No receipt is attached to that donation.", "error")
        return redirect_to_donation_records()
    return send_file(
        BytesIO(receipt["file_data"]),
        mimetype=receipt["mime_type"],
        as_attachment=True,
        download_name=receipt["file_name"],
    )


def redirect_to_donation_records():
    return redirect(url_for(
        "donor_beneficiary_management_page",
        section="donations",
        view="donation-records",
    ))


@app.route("/request-aid", methods=["GET", "POST"])
@login_required
def request_aid_page():
    is_admin = session.get("role") == "Admin"
    if request.method == "POST":
        if is_admin:
            request_id_value = request.form.get("review_request_id", "").strip()
            review_action = request.form.get("review_action", "").strip()
            try:
                request_id = int(request_id_value)
                if request_id < 1 or request_id > 9223372036854775807:
                    raise ValueError
            except ValueError:
                flash("Select a valid aid request to review.", "error")
                return redirect(url_for("request_aid_page"))

            if review_action == "approve":
                return redirect(
                    url_for("distribution_records_page", aid_request_id=request_id)
                )

            status_by_action = {"reject": "Rejected"}
            status = status_by_action.get(review_action)
            if status is None:
                flash("Choose whether to approve or reject the request.", "error")
                return redirect(url_for("request_aid_page"))

            try:
                with engine.begin() as conn:
                    reviewed_request = conn.execute(
                        text("""
                            UPDATE aid_requests
                            SET status = :status
                            WHERE request_id = :request_id
                              AND status = 'Pending Review'
                            RETURNING request_id
                        """),
                        {"request_id": request_id, "status": status},
                    ).mappings().first()
            except SQLAlchemyError:
                app.logger.exception(
                    "Could not review aid request %s as %s.",
                    request_id,
                    status,
                )
                flash("The aid request could not be reviewed. Please try again.", "error")
                return redirect(url_for("request_aid_page"))

            if reviewed_request:
                flash(
                    f"Aid request REQ-{reviewed_request['request_id']} marked {status}.",
                    "success",
                )
            else:
                flash("Only pending aid requests can be reviewed.", "error")
            return redirect(url_for("request_aid_page"))

        delete_request_id_value = request.form.get("delete_request_id", "").strip()
        if delete_request_id_value:
            try:
                delete_request_id = int(delete_request_id_value)
                if delete_request_id < 1 or delete_request_id > 9223372036854775807:
                    raise ValueError
            except ValueError:
                flash("Select a valid aid request to delete.", "error")
                return redirect(url_for("request_aid_history_page"))

            try:
                with engine.begin() as conn:
                    deleted_request = conn.execute(
                        text("""
                            DELETE FROM aid_requests
                            WHERE request_id = :request_id
                              AND auth_user_id = :auth_user_id
                              AND status = 'Pending Review'
                            RETURNING request_id
                        """),
                        {
                            "request_id": delete_request_id,
                            "auth_user_id": UUID(session["user_id"]),
                        },
                    ).mappings().first()
            except SQLAlchemyError:
                app.logger.exception(
                    "Could not delete aid request %s for authenticated user %s.",
                    delete_request_id,
                    session.get("user_id"),
                )
                flash("The aid request could not be deleted. Please try again.", "error")
                return redirect(url_for("request_aid_history_page"))

            if deleted_request:
                flash(
                    f"Aid request REQ-{deleted_request['request_id']} deleted.",
                    "success",
                )
            else:
                flash("Only your pending aid requests can be deleted.", "error")
            return redirect(url_for("request_aid_history_page"))

        request_id_value = request.form.get("request_id", "").strip()
        request_id = None
        if request_id_value:
            try:
                request_id = int(request_id_value)
                if request_id < 1 or request_id > 9223372036854775807:
                    raise ValueError
            except ValueError:
                flash("Select a valid aid request to update.", "error")
                return redirect(url_for("request_aid_submit_page"))

        assistance_type = request.form.get("request_type", "").strip()
        quantity_value = request.form.get("quantity", "").strip()
        details = request.form.get("request_details", "").strip()
        reason = request.form.get("request_reason", "").strip()

        if assistance_type not in ASSISTANCE_TYPES:
            flash("Choose a valid assistance type.", "error")
            return redirect(url_for("request_aid_submit_page"))
        try:
            quantity = int(quantity_value)
        except ValueError:
            quantity = None
        if quantity is None or quantity < 1 or quantity > 2147483647:
            flash("Enter a whole-number quantity greater than zero.", "error")
            return redirect(url_for("request_aid_submit_page"))
        address_parts = [part.strip() for part in re.split(r"[,\n]+", details) if part.strip()]
        if len(details) < 10 or len(details) > 2000 or len(address_parts) < 2:
            flash(
                "Enter the full address: House/Block No., Street Name, City, State/Province, Postal Code.",
                "error",
            )
            return redirect(url_for("request_aid_submit_page"))
        if not reason or len(reason) > 2000:
            flash("Enter a reason of 1 to 2,000 characters.", "error")
            return redirect(url_for("request_aid_submit_page"))

        try:
            with engine.begin() as conn:
                if request_id is not None:
                    saved_request = conn.execute(
                        text("""
                            UPDATE aid_requests
                            SET assistance_type = :assistance_type,
                                quantity = :quantity,
                                details = :details,
                                reason = :reason
                            WHERE request_id = :request_id
                              AND auth_user_id = :auth_user_id
                              AND status = 'Pending Review'
                            RETURNING request_id
                        """),
                        {
                            "request_id": request_id,
                            "auth_user_id": UUID(session["user_id"]),
                            "assistance_type": ASSISTANCE_TYPES[assistance_type],
                            "quantity": quantity,
                            "details": details,
                            "reason": reason,
                        },
                    ).mappings().first()
                else:
                    saved_request = conn.execute(
                        text("""
                            INSERT INTO aid_requests
                                (auth_user_id, assistance_type, quantity, details, reason)
                            SELECT auth_user_id, :assistance_type, :quantity, :details, :reason
                            FROM users
                            WHERE auth_user_id = :auth_user_id AND status = 'Active'
                            RETURNING request_id
                        """),
                        {
                            "auth_user_id": UUID(session["user_id"]),
                            "assistance_type": ASSISTANCE_TYPES[assistance_type],
                            "quantity": quantity,
                            "details": details,
                            "reason": reason,
                        },
                    ).mappings().first()
        except SQLAlchemyError:
            app.logger.exception(
                "Could not save aid request for authenticated user %s.",
                session.get("user_id"),
            )
            flash("The aid request could not be saved. Please try again.", "error")
            return redirect(url_for("request_aid_submit_page"))

        if not saved_request:
            if request_id is not None:
                flash("Only your pending aid requests can be updated.", "error")
            else:
                flash("Your active account profile could not be found.", "error")
            return redirect(url_for("request_aid_submit_page"))

        if request_id is not None:
            flash(f"Aid request REQ-{saved_request['request_id']} updated.", "success")
        else:
            flash(
                f"Aid request REQ-{saved_request['request_id']} submitted successfully.",
                "success",
            )
        return redirect(url_for("request_aid_history_page"))

    if not is_admin:
        return render_template("request-aid-hub.html")

    try:
        with engine.connect() as conn:
            aid_requests = conn.execute(
                text("""
                    SELECT r.request_id, r.assistance_type, r.quantity, r.details,
                           r.submitted_date, r.status,
                           COALESCE(u.full_name, 'Unknown user') AS requester_name
                    FROM aid_requests r
                    LEFT JOIN users u ON u.auth_user_id = r.auth_user_id
                    ORDER BY r.submitted_date DESC, r.request_id DESC
                """)
            ).mappings().all()
    except SQLAlchemyError:
        app.logger.exception(
            "Could not load aid requests for authenticated user %s.",
            session.get("user_id"),
        )
        flash("Aid requests could not be loaded. Please try again.", "error")
        aid_requests = []

    return render_template(
        "request-aid.html",
        aid_requests=aid_requests,
        assistance_types=ASSISTANCE_TYPES,
        editing_request=None,
        is_admin=True,
    )


@app.route("/request-aid/submit")
@role_required("User")
def request_aid_submit_page():
    editing_request = None
    edit_request_id_value = request.args.get("edit", "").strip()
    if edit_request_id_value:
        try:
            edit_request_id = int(edit_request_id_value)
            if edit_request_id < 1 or edit_request_id > 9223372036854775807:
                raise ValueError
        except ValueError:
            flash("Select a valid aid request to update.", "error")
            return redirect(url_for("request_aid_history_page"))

        try:
            with engine.connect() as conn:
                editing_request = conn.execute(
                    text("""
                        SELECT request_id, assistance_type, quantity, details, reason, status
                        FROM aid_requests
                        WHERE request_id = :request_id
                          AND auth_user_id = :auth_user_id
                          AND status = 'Pending Review'
                    """),
                    {
                        "request_id": edit_request_id,
                        "auth_user_id": UUID(session["user_id"]),
                    },
                ).mappings().first()
        except SQLAlchemyError:
            app.logger.exception(
                "Could not load aid request %s for authenticated user %s.",
                edit_request_id,
                session.get("user_id"),
            )
            flash("The aid request could not be loaded. Please try again.", "error")
            return redirect(url_for("request_aid_history_page"))

        if editing_request is None:
            flash("Only your pending aid requests can be updated.", "error")
            return redirect(url_for("request_aid_history_page"))

    return render_template(
        "request-aid-submit.html",
        assistance_types=ASSISTANCE_TYPES,
        editing_request=editing_request,
    )


@app.route("/request-aid/history")
@role_required("User")
def request_aid_history_page():
    requests_load_error = False
    try:
        with engine.connect() as conn:
            aid_requests = conn.execute(
                text("""
                    SELECT request_id, assistance_type, quantity, details, reason,
                           submitted_date, status
                    FROM aid_requests
                    WHERE auth_user_id = :auth_user_id
                    ORDER BY submitted_date DESC, request_id DESC
                """),
                {"auth_user_id": UUID(session["user_id"])},
            ).mappings().all()
    except SQLAlchemyError:
        app.logger.exception(
            "Could not load aid requests for authenticated user %s.",
            session.get("user_id"),
        )
        flash("Your aid requests could not be loaded. Please try again.", "error")
        aid_requests = []
        requests_load_error = True

    return render_template(
        "request-aid-history.html",
        aid_requests=aid_requests,
        requests_load_error=requests_load_error,
    )


def module_id(value):
    if not value.isdecimal() or len(value) > 10 or not 0 < int(value) <= 2147483647:
        raise ValueError('Invalid record ID.')
    return int(value)


def module_field(name, limit):
    value = request.form.get(name, '').strip()
    if not value or len(value) > limit:
        raise ValueError(f'{name} is required (maximum {limit} characters).')
    return value


def module_choice(name, choices):
    value = module_field(name, 50)
    if value not in choices:
        raise ValueError(f'Invalid {name}.')
    return value


def module_date(name):
    return date.fromisoformat(module_field(name, 10))


@app.route('/fundraising-campaign', methods=['GET', 'POST'])
@role_required('Admin')
def fundraising_campaign_page():
    tab = request.values.get('tab', 'campaign')
    if tab not in ('campaign', 'assignment'):
        tab = 'campaign'
    if request.method == 'POST':
        try:
            if request.form.get('csrf') != session.get('module_csrf') or not session.get('module_csrf'):
                raise ValueError('Invalid form session. Reload and try again.')
            action = request.form.get('action')
            with engine.begin() as conn:
                conn.execute(text('LOCK TABLE fundraising_campaigns, volunteers, volunteer_assignments, volunteer_applications IN SHARE ROW EXCLUSIVE MODE'))
                if action in ('campaign_create', 'campaign_update'):
                    p = dict(name=module_field('name',100), description=module_field('description',500), start=module_date('startDate'), end=module_date('endDate'), status=module_choice('status', ('Upcoming','Active','Completed','Cancelled')))
                    p['target'] = Decimal(module_field('target', 20))
                    if not p['target'].is_finite() or not 0 < p['target'] <= Decimal('9999999999.99') or p['target'] != p['target'].quantize(Decimal('.01')) or p['end'] < p['start']:
                        raise ValueError('Enter a valid target amount and campaign date range.')
                    if action == 'campaign_create':
                        conn.execute(text('INSERT INTO fundraising_campaigns (campaign_name,description,target_amount,start_date,end_date,status) VALUES (:name,:description,:target,:start,:end,:status)'),p)
                    else:
                        p['id'] = module_id(request.form.get('id',''))
                        if conn.execute(text('SELECT 1 FROM volunteer_assignments WHERE campaign_id=:id AND (assignment_date < :start OR assignment_date > :end) LIMIT 1'),p).first():
                            raise ValueError('Campaign dates must include existing assignments.')
                        if conn.execute(text('UPDATE fundraising_campaigns SET campaign_name=:name,description=:description,target_amount=:target,start_date=:start,end_date=:end,status=:status WHERE campaign_id=:id'),p).rowcount != 1:
                            raise ValueError('Campaign not found.')
                elif action == 'campaign_delete':
                    if conn.execute(text('DELETE FROM fundraising_campaigns WHERE campaign_id=:id'), {'id':module_id(request.form.get('id',''))}).rowcount != 1:
                        raise ValueError('Campaign not found.')
                elif action in ('assignment_create','assignment_update'):
                    p = dict(volunteer=module_id(request.form.get('volunteerId','')), campaign=module_id(request.form.get('campaignId','')), role=module_field('role',100), day=module_date('date'), status=module_choice('status',('Assigned','Completed','Cancelled')))
                    if action == 'assignment_update':
                        p['id'] = module_id(request.form.get('id',''))
                    campaign = conn.execute(text('SELECT * FROM fundraising_campaigns WHERE campaign_id=:campaign'),p).mappings().first()
                    volunteer_status = conn.execute(text('SELECT status FROM volunteers WHERE user_id=:volunteer'),p).scalar()
                    if not campaign or not volunteer_status or not campaign['start_date'] <= p['day'] <= campaign['end_date']:
                        raise ValueError('Select a valid volunteer, campaign and assignment date within the campaign period.')
                    if p['status']=='Assigned' and (volunteer_status!='Registered' or campaign['status'] not in ('Active','Upcoming')):
                        raise ValueError('New active assignments require a registered volunteer and an active or upcoming campaign.')
                    if action == 'assignment_create':
                        conn.execute(text('INSERT INTO volunteer_assignments (volunteer_id,campaign_id,role,assignment_date,status) VALUES (:volunteer,:campaign,:role,:day,:status)'),p)
                    elif conn.execute(text('UPDATE volunteer_assignments SET volunteer_id=:volunteer,campaign_id=:campaign,role=:role,assignment_date=:day,status=:status WHERE assignment_id=:id'),p).rowcount != 1:
                        raise ValueError('Assignment not found.')
                elif action in ('application_approve', 'application_reject'):
                    p = {'id': module_id(request.form.get('id',''))}
                    application = conn.execute(text("""
                        SELECT a.*, c.start_date, c.end_date, c.status AS campaign_status,
                               v.status AS volunteer_status, v.availability
                        FROM volunteer_applications a
                        JOIN fundraising_campaigns c USING(campaign_id)
                        JOIN volunteers v ON v.user_id=a.volunteer_id
                        WHERE application_id=:id AND a.status='Pending'
                    """), p).mappings().first()
                    if not application:
                        raise ValueError('Pending application not found.')
                    if action == 'application_approve':
                        p.update(volunteer=application['volunteer_id'], campaign=application['campaign_id'],
                                 role=module_field('role',100), day=module_date('date'))
                        if application['volunteer_status'] != 'Registered' or application['campaign_status'] not in ('Active','Upcoming') or not max(date.today(), application['start_date']) <= p['day'] <= application['end_date']:
                            raise ValueError('Select a future or current date within an open campaign.')
                        if (application['availability']=='Weekdays' and p['day'].weekday()>=5) or (application['availability']=='Weekends' and p['day'].weekday()<5):
                            raise ValueError('Assignment date must match volunteer availability.')
                        if conn.execute(text("SELECT 1 FROM volunteer_assignments WHERE volunteer_id=:volunteer AND assignment_date=:day AND status='Assigned'"),p).first():
                            raise ValueError('Volunteer already has an assignment on this date.')
                        conn.execute(text("INSERT INTO volunteer_assignments (volunteer_id,campaign_id,role,assignment_date,status) VALUES (:volunteer,:campaign,:role,:day,'Assigned')"),p)
                    p['status'] = 'Approved' if action == 'application_approve' else 'Rejected'
                    conn.execute(text('UPDATE volunteer_applications SET status=:status WHERE application_id=:id'),p)
                elif action == 'assignment_delete':
                    if conn.execute(text('DELETE FROM volunteer_assignments WHERE assignment_id=:id'),{'id':module_id(request.form.get('id',''))}).rowcount != 1:
                        raise ValueError('Assignment not found.')
                else:
                    raise ValueError('Unknown operation.')
            flash('Record saved successfully.', 'success')
        except (ValueError, InvalidOperation) as e:
            flash(str(e), 'error')
        except IntegrityError:
            flash('Cannot save or delete this record: duplicate or related records exist.', 'error')
        except SQLAlchemyError:
            app.logger.exception('Fundraising operation failed')
            flash('Database operation failed. Please try again.', 'error')
        return redirect(url_for('fundraising_campaign_page',tab=tab))
    with engine.connect() as conn:
        campaigns = conn.execute(text('''SELECT c.*, COALESCE(d.raised,0) AS raised,
            ROUND(LEAST(100,COALESCE(d.raised,0)*100/c.target_amount),2) AS progress
            FROM fundraising_campaigns c LEFT JOIN (SELECT campaign_id,SUM(amount) AS raised FROM donations WHERE status='Verified' AND donation_type='Monetary' GROUP BY campaign_id) d USING(campaign_id) ORDER BY c.campaign_id DESC''')).mappings().all()
        volunteers = conn.execute(text('SELECT v.*,u.full_name FROM volunteers v JOIN users u USING(user_id) ORDER BY u.full_name')).mappings().all()
        assignments = conn.execute(text('SELECT a.*,u.full_name,c.campaign_name FROM volunteer_assignments a JOIN users u ON u.user_id=a.volunteer_id JOIN fundraising_campaigns c USING(campaign_id) ORDER BY assignment_id DESC')).mappings().all()
        applications = conn.execute(text("""SELECT a.*,u.full_name,c.campaign_name,v.skills,v.availability FROM volunteer_applications a JOIN users u ON u.user_id=a.volunteer_id JOIN volunteers v ON v.user_id=a.volunteer_id JOIN fundraising_campaigns c USING(campaign_id) ORDER BY a.application_id DESC""")).mappings().all()
    return render_template('fundraising-campaign.html', applications=applications, campaigns=campaigns, volunteers=volunteers, assignments=assignments, tab=tab, csrf=module_csrf(), edit_campaign=next((c for c in campaigns if str(c['campaign_id'])==request.args.get('edit_campaign')),None), edit_assignment=next((a for a in assignments if str(a['assignment_id'])==request.args.get('edit_assignment')),None))


def module_csrf():
    if not session.get('module_csrf'):
        session['module_csrf'] = os.urandom(32).hex()
    return session['module_csrf']


@app.route('/volunteer-registration', methods=['GET','POST'])
@role_required('User')
def volunteer_registration_page():
    try:
        with engine.begin() as conn:
            if request.method == 'POST':
                conn.execute(text('LOCK TABLE fundraising_campaigns, volunteers, volunteer_assignments, volunteer_applications IN SHARE ROW EXCLUSIVE MODE'))
            user = conn.execute(text("SELECT user_id FROM users WHERE auth_user_id=:auth AND status='Active'"),{'auth':UUID(session['user_id'])}).scalar()
            if user is None:
                flash('Active account profile not found.','error')
                return redirect(url_for('profile_page'))
            p={'id':user}
            if request.method == 'POST':
                if not session.get('module_csrf') or request.form.get('csrf') != session['module_csrf']:
                    raise ValueError('Invalid form session. Reload and try again.')
                action=request.form.get('action')
                if action in ('register','update'):
                    p.update(
                        skills=module_field('skills',500),
                        availability=module_choice('availability',('Weekdays','Weekends','Flexible')),
                        registration_date=module_date('registration_date'),
                    )
                    if p['registration_date'] > date.today():
                        raise ValueError('Registration date cannot be in the future.')
                    if action=='register':
                        result=conn.execute(text("""
                            INSERT INTO volunteers
                                (user_id,skills,availability,registration_date)
                            VALUES
                                (:id,:skills,:availability,:registration_date)
                            ON CONFLICT (user_id) DO UPDATE
                            SET skills=EXCLUDED.skills,
                                availability=EXCLUDED.availability,
                                registration_date=EXCLUDED.registration_date,
                                status='Registered'
                            WHERE volunteers.status='Withdrawn'
                        """),p)
                    else:
                        result=conn.execute(text("""
                            UPDATE volunteers
                            SET skills=:skills,
                                availability=:availability,
                                registration_date=:registration_date
                            WHERE user_id=:id AND status='Registered'
                        """),p)
                    if result.rowcount != 1:
                        raise ValueError('Registration already exists or is unavailable.')
                elif action in ('apply_campaign','withdraw_application'):
                    if action == 'apply_campaign':
                        p['campaign'] = module_id(request.form.get('campaign_id',''))
                        if conn.execute(text("SELECT status FROM volunteers WHERE user_id=:id"),p).scalar() != 'Registered':
                            raise ValueError('Register as a volunteer first.')
                        if not conn.execute(text("SELECT 1 FROM fundraising_campaigns WHERE campaign_id=:campaign AND status IN ('Active','Upcoming') AND end_date>=CURRENT_DATE"),p).first():
                            raise ValueError('Campaign is not accepting applications.')
                        if conn.execute(text("SELECT 1 FROM volunteer_assignments WHERE volunteer_id=:id AND campaign_id=:campaign AND status IN ('Assigned','Completed')"),p).first():
                            raise ValueError('You already have an assignment for this campaign.')
                        result = conn.execute(text("""INSERT INTO volunteer_applications (volunteer_id,campaign_id) VALUES (:id,:campaign)
                            ON CONFLICT (volunteer_id,campaign_id) DO UPDATE SET status='Pending',applied_date=CURRENT_DATE
                            WHERE volunteer_applications.status IN ('Withdrawn','Rejected')"""),p)
                    else:
                        p['application'] = module_id(request.form.get('application_id',''))
                        result = conn.execute(text("UPDATE volunteer_applications SET status='Withdrawn' WHERE application_id=:application AND volunteer_id=:id AND status='Pending'"),p)
                    if result.rowcount != 1:
                        raise ValueError('Application already exists or is unavailable.')
                elif action=='withdraw':
                    if conn.execute(text("SELECT 1 FROM volunteer_assignments WHERE volunteer_id=:id AND status='Assigned' LIMIT 1"),p).first():
                        raise ValueError('You cannot withdraw while you have active assignments.')
                    conn.execute(text("UPDATE volunteer_applications SET status='Withdrawn' WHERE volunteer_id=:id AND status='Pending'"),p)
                    conn.execute(text("UPDATE volunteers SET status='Withdrawn' WHERE user_id=:id"),p)
                else:
                    raise ValueError('Unknown operation.')
                flash('Volunteer registration saved successfully.','success')
            else:
                volunteer=conn.execute(text('SELECT * FROM volunteers WHERE user_id=:id'),p).mappings().first()
                assignments=conn.execute(text('SELECT a.*,c.campaign_name,c.description FROM volunteer_assignments a JOIN fundraising_campaigns c USING(campaign_id) WHERE volunteer_id=:id ORDER BY assignment_date DESC'),p).mappings().all()
                available_campaigns=conn.execute(text("""SELECT c.* FROM fundraising_campaigns c WHERE c.status IN ('Active','Upcoming') AND c.end_date>=CURRENT_DATE AND NOT EXISTS (SELECT 1 FROM volunteer_applications a WHERE a.campaign_id=c.campaign_id AND a.volunteer_id=:id AND a.status IN ('Pending','Approved')) AND NOT EXISTS (SELECT 1 FROM volunteer_assignments a WHERE a.campaign_id=c.campaign_id AND a.volunteer_id=:id AND a.status IN ('Assigned','Completed')) ORDER BY c.start_date"""),p).mappings().all()
                applications=conn.execute(text("SELECT a.*,c.campaign_name FROM volunteer_applications a JOIN fundraising_campaigns c USING(campaign_id) WHERE volunteer_id=:id ORDER BY application_id DESC"),p).mappings().all()
                return render_template('volunteer-registration.html',available_campaigns=available_campaigns,applications=applications,volunteer=volunteer,assignments=assignments,csrf=module_csrf(),tab=request.args.get('tab'),editing=request.args.get('edit')=='1')
    except ValueError as e:
        flash(str(e),'error')
    except SQLAlchemyError:
        app.logger.exception('Volunteer operation failed')
        flash('Database operation failed. Please try again.','error')
        if request.method=='GET':
            return redirect(url_for('donate_page'))
    if request.method == 'POST':
        return redirect(url_for('volunteer_registration_page', tab='assignments' if request.form.get('action') in ('apply_campaign','withdraw_application') else 'volunteer'))
    return redirect(url_for('volunteer_registration_page'))

@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile_page():
    auth_user_id = UUID(session["user_id"])
    with engine.connect() as conn:
        profile = conn.execute(
            text("""
                SELECT full_name, email, phone, role
                FROM users
                WHERE auth_user_id = :auth_user_id
            """),
            {"auth_user_id": auth_user_id},
        ).mappings().first()

    if not profile:
        app.logger.error(
            "Authenticated user %s has no application profile.",
            session["user_id"],
        )
        session.clear()
        flash("Your account profile could not be found. Please sign in again.")
        return redirect(url_for("login"))

    profile = dict(profile)
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        phone = request.form.get("phone", "").strip()
        profile["full_name"] = full_name
        profile["phone"] = phone

        if not full_name or not phone:
            flash("Name and phone number cannot be blank.")
        elif len(full_name) > 100:
            flash("Name must be 100 characters or fewer.")
        elif len(phone) > 15:
            flash("Phone number must be 15 characters or fewer.")
        else:
            with engine.begin() as conn:
                updated_profile = conn.execute(
                    text("""
                        UPDATE users
                        SET full_name = :full_name, phone = :phone
                        WHERE auth_user_id = :auth_user_id
                        RETURNING full_name
                    """),
                    {
                        "auth_user_id": auth_user_id,
                        "full_name": full_name,
                        "phone": phone,
                    },
                ).mappings().first()

            if not updated_profile:
                app.logger.error(
                    "Could not update profile for authenticated user %s.",
                    session["user_id"],
                )
                flash("Your profile could not be updated. Please try again.")
            else:
                session["full_name"] = updated_profile["full_name"]
                flash("Profile updated.", "success")
                return redirect(url_for("profile_page"))

    return render_template(
        "profile.html",
        profile=profile,
        home_endpoint=ROLE_HOME_ENDPOINTS[session["role"]],
    )


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        full_name = " ".join(
            unicodedata.normalize("NFC", request.form.get("full_name", "")).split()
        )
        phone = request.form.get("phone", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        form_values = {
            "full_name": full_name,
            "phone": phone,
            "email": email,
        }

        def render_registration_form():
            return render_template(
                "create-account.html",
                app_name=APP_NAME,
                form_values=form_values,
            )

        if not all([full_name, phone, email, password, confirm_password]):
            flash("All fields are required.")
            return render_registration_form()

        valid_name_characters = all(
            character.isalpha()
            or unicodedata.category(character).startswith("M")
            or character in " .'-’"
            for character in full_name
        )
        if (
            not full_name
            or len(full_name) > 100
            or not valid_name_characters
            or not any(character.isalpha() for character in full_name)
        ):
            flash("Enter a valid full name.")
            return render_registration_form()

        if not valid_phone_number(phone) or len(phone) > 15:
            flash("Enter a valid phone number.")
            return render_registration_form()

        if len(email) > 100 or not EMAIL_PATTERN.fullmatch(email):
            flash("Enter a valid email address with a domain ending such as .com or .org.")
            return render_registration_form()

        if password != confirm_password:
            flash("Passwords do not match.")
            return render_registration_form()

        if len(password) < 8:
            flash("Password must be at least 8 characters.")
            return render_registration_form()

        register_date = datetime.now(timezone.utc).date()

        try:
            auth_response = supabase.auth.sign_up({
                "email": email,
                "password": password,
                "options": {"data": {"full_name": full_name}},
            })
        except AuthApiError as error:
            if error.code == "user_already_exists":
                flash("Email already exists.")
            else:
                app.logger.error("Supabase sign-up failed: %s", error.message)
                flash("Registration is temporarily unavailable. Please try again.")
            return render_registration_form()

        auth_user = auth_response.user
        if not auth_user:
            app.logger.error("Supabase sign-up returned no user.")
            flash("Registration failed. Please try again.")
            return render_registration_form()

        auth_user_id = UUID(auth_user.id)
        email_verified = auth_user.email_confirmed_at is not None
        try:
            profile_saved = False
            with engine.begin() as conn:
                result = conn.execute(
                    text("""
                        INSERT INTO users
                        (auth_user_id, full_name, email, phone, role, register_date, status)
                        VALUES
                        (:auth_user_id, :full_name, :email, :phone, :role, :register_date, :status)
                        ON CONFLICT (email) DO UPDATE
                        SET auth_user_id = EXCLUDED.auth_user_id
                        WHERE users.auth_user_id IS NULL AND :email_verified
                        RETURNING user_id
                    """),
                    {
                        "auth_user_id": auth_user_id,
                        "full_name": full_name,
                        "email": email,
                        "phone": phone,
                        "role": "User",
                        "register_date": register_date,
                        "status": "Active",
                        "email_verified": email_verified,
                    },
                ).first()
                profile_saved = result is not None
                if not profile_saved:
                    existing = conn.execute(
                        text("SELECT auth_user_id FROM users WHERE email = :email"),
                        {"email": email},
                    ).mappings().first()
                    profile_saved = bool(
                        existing
                        and (
                            existing["auth_user_id"] == auth_user_id
                            or (
                                existing["auth_user_id"] is None
                                and not email_verified
                            )
                        )
                    )

            if not profile_saved:
                app.logger.error(
                    "Could not link an application profile to Supabase user %s.",
                    auth_user.id,
                )
                flash(
                    "Your account was created, but its profile could not be linked. "
                    "Please contact support."
                )
                return render_registration_form()

            if email_verified:
                flash("Registration successful", "success")
            else:
                flash(
                    "Registration successful. Check your email to confirm "
                    "your account before signing in.",
                    "success",
                )
            return redirect(url_for("login"))
        except IntegrityError:
            app.logger.exception(
                "Could not save or link an application profile for Supabase user %s.",
                auth_user.id,
            )
            flash(
                "Your account was created, but its profile could not be saved or linked. "
                "Please contact support."
            )
            return render_registration_form()

    return render_template("create-account.html", app_name=APP_NAME, form_values={})

if __name__ == "__main__":
    init_db()
    app.run(debug=True)