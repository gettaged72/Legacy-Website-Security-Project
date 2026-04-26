from flask import Flask, request, redirect, url_for, render_template_string, flash
import sqlite3
from pathlib import Path
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "dev-only-secret"
DB_PATH = Path(__file__).with_name("secure_users.db")


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_conn() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        """)
        conn.commit()


BASE_HTML = """
<!doctype html>
<html>
<head>
    <title>{{ title }}</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 900px; margin: 40px auto; line-height: 1.5; }
        .box { border: 1px solid #ccc; border-radius: 8px; padding: 16px; margin-bottom: 20px; }
        input { padding: 8px; margin: 6px 0; width: 100%%; max-width: 320px; }
        button, a.button { display: inline-block; padding: 8px 12px; text-decoration: none; border: 1px solid #666; border-radius: 6px; background: #f3f3f3; color: black; }
        table { border-collapse: collapse; width: 100%%; }
        th, td { border: 1px solid #ccc; padding: 8px; text-align: left; word-break: break-all; }
        .nav a { margin-right: 12px; }
        .danger { color: #9b1c1c; }
        .ok { color: #0b5d1e; }
        ul.flashes { padding-left: 18px; }
    </style>
</head>
<body>
    <div class="nav box">
        <a href="{{ url_for('index') }}">Home</a>
        <a href="{{ url_for('register') }}">Register</a>
        <a href="{{ url_for('login') }}">Login</a>
        <a href="{{ url_for('users') }}">View Stored Data</a>
        <a href="{{ url_for('reset') }}">Reset DB</a>
    </div>

    {% with messages = get_flashed_messages() %}
      {% if messages %}
        <div class="box">
            <strong>Messages</strong>
            <ul class="flashes">
            {% for message in messages %}
              <li>{{ message }}</li>
            {% endfor %}
            </ul>
        </div>
      {% endif %}
    {% endwith %}

    {{ content|safe }}
</body>
</html>
"""


def page(title: str, content: str):
    return render_template_string(BASE_HTML, title=title, content=content)


@app.route("/")
def index():
    return page(
        "Secure Demo",
        """
        <div class="box">
            <h1>Secure Login Demo</h1>
            <p class="ok"><strong>This version stores passwords securely.</strong></p>
            <p>Passwords are stored using Werkzeug's password hashing, which includes a random salt and a slow password hashing function.</p>
            <p>That means two users can choose the same password and still end up with different stored values.</p>
            <p><strong>Try this demo:</strong></p>
            <ol>
                <li>Create two users with the same password.</li>
                <li>Open <em>View Stored Data</em>.</li>
                <li>Notice the stored hashes are different.</li>
            </ol>
        </div>
        """
    )


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Username and password are required.")
            return redirect(url_for("register"))

        password_hash = generate_password_hash(password)

        try:
            with get_conn() as conn:
                conn.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, password_hash),
                )
                conn.commit()
            flash(f"Registered {username}.")
            return redirect(url_for("users"))
        except sqlite3.IntegrityError:
            flash("That username already exists.")
            return redirect(url_for("register"))

    return page(
        "Register - Secure",
        """
        <div class="box">
            <h2>Register</h2>
            <form method="post">
                <label>Username</label><br>
                <input name="username" placeholder="alice" required><br>
                <label>Password</label><br>
                <input name="password" type="password" placeholder="password123" required><br>
                <button type="submit">Create Account</button>
            </form>
        </div>
        """
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    result = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        with get_conn() as conn:
            user = conn.execute(
                "SELECT * FROM users WHERE username = ?",
                (username,),
            ).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            result = "<p class='ok'><strong>Login success.</strong> The password matched after secure verification.</p>"
        else:
            result = "<p class='danger'><strong>Login failed.</strong></p>"

    return page(
        "Login - Secure",
        f"""
        <div class="box">
            <h2>Login</h2>
            <form method="post">
                <label>Username</label><br>
                <input name="username" placeholder="alice" required><br>
                <label>Password</label><br>
                <input name="password" type="password" placeholder="password123" required><br>
                <button type="submit">Login</button>
            </form>
        </div>
        <div class="box">
            {result}
        </div>
        """
    )


@app.route("/users")
def users():
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, username, password_hash FROM users ORDER BY id"
        ).fetchall()

    table_rows = "".join(
        f"<tr><td>{row['id']}</td><td>{row['username']}</td><td>{row['password_hash']}</td></tr>"
        for row in rows
    ) or "<tr><td colspan='3'>No users yet.</td></tr>"

    return page(
        "Stored Data - Secure",
        f"""
        <div class="box">
            <h2>Stored Data</h2>
            <p class="ok">Notice: even if two users pick the same password, the stored hashes should still differ because of salting.</p>
            <table>
                <thead>
                    <tr><th>ID</th><th>Username</th><th>Stored password_hash</th></tr>
                </thead>
                <tbody>{table_rows}</tbody>
            </table>
        </div>
        """
    )


@app.route("/reset")
def reset():
    if DB_PATH.exists():
        DB_PATH.unlink()
    init_db()
    flash("Secure demo database reset.")
    return redirect(url_for("index"))


if __name__ == "__main__":
    init_db()
    app.run(debug=True, port=5001)
