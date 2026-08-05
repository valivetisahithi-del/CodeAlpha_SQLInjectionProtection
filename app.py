from flask import Flask, render_template, request, redirect, url_for, session
import sqlite3
import re
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "sqlinjectionproject123"


# ---------------- DATABASE CONNECTION ----------------
def get_db_connection():
    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    return conn


# ---------------- SQL INJECTION DETECTION ----------------
def detect_sql_injection(text):

    suspicious_patterns = [
        r"(--)",
        r"(;)",
        r"(\bor\b)",
        r"(\band\b)",
        r"(union)",
        r"(select)",
        r"(drop)",
        r"(insert)",
        r"(delete)",
        r"(update)",
        r"(')"
    ]

    for pattern in suspicious_patterns:
        if re.search(pattern, text, re.IGNORECASE):
            return True

    return False


# ---------------- HOME ----------------
@app.route("/")
def home():
    return redirect(url_for("login"))


# ---------------- REGISTER PAGE ----------------
@app.route("/register", methods=["GET"])
def register_page():
    return render_template("register.html")


# ---------------- REGISTER ----------------
@app.route("/register", methods=["POST"])
def register():

    username = request.form["username"]
    email = request.form["email"]
    password = request.form["password"]

    hashed_password = generate_password_hash(password)

    conn = get_db_connection()

    duplicate = conn.execute(
        "SELECT * FROM users WHERE username=? OR email=?",
        (username, email)
    ).fetchone()

    if duplicate:

        conn.close()

        return render_template(
            "register.html",
            message="User Already Exists!"
        )

    conn.execute(
        "INSERT INTO users(username,email,password) VALUES(?,?,?)",
        (username, email, hashed_password)
    )

    conn.commit()
    conn.close()

    return redirect(url_for("login"))


# ---------------- LOGIN ----------------
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        # Detect SQL Injection
        if detect_sql_injection(username) or detect_sql_injection(password):

            conn = get_db_connection()

            conn.execute(
                """
                INSERT INTO attack_logs(attack_input)
                VALUES(?)
                """,
                (username,)
            )

            conn.commit()
            conn.close()

            return render_template(
                "login.html",
                message="⚠ Security Alert! SQL Injection Attempt Detected."
            )

        conn = get_db_connection()

        user = conn.execute(
            "SELECT * FROM users WHERE username=?",
            (username,)
        ).fetchone()

        conn.close()

        if user and check_password_hash(user["password"], password):

            session["user"] = username

            return redirect(url_for("dashboard"))

        return render_template(
            "login.html",
            message="Invalid Username or Password!"
        )

    return render_template("login.html")


# ---------------- DASHBOARD ----------------
@app.route("/dashboard")
def dashboard():

    if "user" not in session:
        return redirect(url_for("login"))

    conn = get_db_connection()

    total_users = conn.execute(
        "SELECT COUNT(*) FROM users"
    ).fetchone()[0]

    total_attacks = conn.execute(
        "SELECT COUNT(*) FROM attack_logs"
    ).fetchone()[0]

    conn.close()

    return render_template(
        "dashboard.html",
        total_users=total_users,
        total_attacks=total_attacks
    )


# ---------------- REGISTERED USERS ----------------
@app.route("/users")
def users():

    if "user" not in session:
        return redirect(url_for("login"))

    conn = get_db_connection()

    users = conn.execute(
        """
        SELECT id, username, email
        FROM users
        ORDER BY id ASC
        """
    ).fetchall()

    conn.close()

    return render_template(
        "users.html",
        users=users
    )


# ---------------- ATTACK LOGS ----------------
@app.route("/attack_logs")
def attack_logs():

    if "user" not in session:
        return redirect(url_for("login"))

    conn = get_db_connection()

    logs = conn.execute(
        """
        SELECT * FROM attack_logs
        ORDER BY attack_time DESC
        """
    ).fetchall()

    conn.close()

    return render_template(
        "attack_logs.html",
        logs=logs
    )


# ---------------- LOGOUT ----------------
@app.route("/logout")
def logout():

    session.clear()

    return redirect(url_for("login"))


# ---------------- RUN APP ----------------
if __name__ == "__main__":
    app.run(debug=True)