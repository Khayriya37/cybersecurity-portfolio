#!/usr/bin/env python3
"""
INTENTIONALLY VULNERABLE E-COMMERCE LAB — EDUCATIONAL ONLY
=========================================================
A deliberately insecure Flask app demonstrating OWASP Top 10 flaws:
SQLi, XSS, IDOR, Command Injection, weak auth, sensitive data exposure.

⛔ LOCALHOST ONLY. NEVER EXPOSE TO A NETWORK. NEVER PROCESS REAL PAYMENTS.
"""

import os
import sqlite3
import subprocess
from datetime import datetime
from flask import Flask, request, render_template_string, redirect, url_for, session, abort, g

app = Flask(__name__)

# VULN: Weak, hardcoded secret key
app.secret_key = "insecure-dev-key-change-me"
# VULN: Debug mode leaks source code on errors
app.debug = True

DB_PATH = os.path.join(os.path.dirname(__file__), "lab.db")
MOCK_PAYMENTS_LOG = os.path.join(os.path.dirname(__file__), "mock_payments.log")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    db.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS products;
        DROP TABLE IF EXISTS reviews;
        DROP TABLE IF EXISTS orders;

        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT  -- VULN: plaintext passwords
        );
        CREATE TABLE products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            price TEXT,
            description TEXT
        );
        CREATE TABLE reviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product_id INTEGER,
            author TEXT,
            body TEXT
        );
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            item TEXT,
            total TEXT
        );
        """
    )
    db.executemany(
        "INSERT INTO users (username, password) VALUES (?, ?)",
        [("admin", "admin123"), ("alice", "alice123"), ("bob", "bob123")],
    )
    db.executemany(
        "INSERT INTO products (name, price, description) VALUES (?, ?, ?)",
        [
            ("Wireless Headphones", "$49", "Noise-cancelling over-ear headphones."),
            ("USB-C Hub", "$29", "7-in-1 multiport adapter."),
            ("Webcam", "$79", "1080p streaming webcam."),
        ],
    )
    db.executemany(
        "INSERT INTO orders (user_id, item, total) VALUES (?, ?, ?)",
        [(1, "Wireless Headphones", "$49"), (2, "USB-C Hub", "$29")],
    )
    db.commit()


@app.route("/")
def index():
    db = get_db()
    products = db.execute("SELECT * FROM products").fetchall()
    return render_template_string(
        """
        <!doctype html><html><body style="font-family:sans-serif;padding:2rem;background:#f5f7fa">
        <h1>🛒 DevMart (Lab)</h1>
        <p class="mono">⚠️ INTENTIONALLY VULNERABLE — localhost only</p>
        <nav>
          <a href="/products">Browse Products</a> |
          <a href="/login">Login</a> |
          <a href="/search?q=headphones">Search</a> |
          <a href="/admin/ping">Admin Ping Tool</a>
        </nav>
        {% if session.get('user') %}
          <p>Logged in as <b>{{ session.user }}</b> (<a href="/logout">logout</a>)</p>
        {% endif %}
        <h2>Products</h2>
        <ul>
        {% for p in products %}
          <li><a href="/product/{{ p['id'] }}">{{ p['name'] }}</a> — {{ p['price'] }}</li>
        {% endfor %}
        </ul>
        </body></html>
        """,
        products=products,
    )


# ---------------------------------------------------------------------------
# 1 & 2. SQL Injection — Login
# ---------------------------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        db = get_db()
        # VULN: string interpolation into SQL
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
        try:
            user = db.execute(query).fetchone()
        except Exception as e:
            return f"<h2>DB Error</h2><p>{e}</p><a href='/login'>Back</a>", 500
        if user:
            session["user"] = username
            session["user_id"] = user["id"]
            return redirect(url_for("index"))
        error = "Invalid credentials"
    return render_template_string(
        """
        <!doctype html><html><body style="font-family:sans-serif;padding:2rem">
        <h2>Login</h2>
        {% if error %}<p style="color:red">{{ error }}</p>{% endif %}
        <p class="mono">Try: username = <code>admin' --</code> or <code>' OR '1'='1</code></p>
        <form method="post">
          <label>Username <input name="username"></label><br><br>
          <label>Password <input name="password" type="password"></label><br><br>
          <button type="submit">Login</button>
        </form>
        <p><a href="/">Home</a></p>
        </body></html>
        """,
        error=error,
    )


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# 2 & 3. SQL Injection + Reflected XSS — Product Search
# ---------------------------------------------------------------------------
@app.route("/search")
def search():
    q = request.args.get("q", "")
    db = get_db()
    # VULN: SQL injection + reflected XSS (q echoed unescaped below)
    query = f"SELECT * FROM products WHERE name LIKE '%{q}%'"
    try:
        products = db.execute(query).fetchall()
    except Exception as e:
        return f"<h2>DB Error</h2><p>{e}</p><a href='/'>Home</a>", 500

    items = "".join(
        f"<li><a href='/product/{p['id']}'>{p['name']}</a> — {p['price']}</li>"
        for p in products
    ) or "<li>No results</li>"

    # VULN: q is reflected directly into HTML → XSS
    return render_template_string(
        f"""
        <!doctype html><html><body style="font-family:sans-serif;padding:2rem">
        <h2>Search results for: {q}</h2>
        <ul>{items}</ul>
        <p><a href="/">Home</a></p>
        </body></html>
        """
    )


# ---------------------------------------------------------------------------
# 4. Stored XSS — Product reviews
# ---------------------------------------------------------------------------
@app.route("/product/<int:pid>", methods=["GET", "POST"])
def product(pid):
    db = get_db()
    product = db.execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()
    if not product:
        abort(404)

    if request.method == "POST":
        author = request.form.get("author", "Anonymous")
        body = request.form.get("body", "")
        # VULN: stored XSS — body saved unsanitized and rendered to all users
        db.execute(
            "INSERT INTO reviews (product_id, author, body) VALUES (?, ?, ?)",
            (pid, author, body),
        )
        db.commit()
        return redirect(url_for("product", pid=pid))

    reviews = db.execute(
        "SELECT * FROM reviews WHERE product_id = ?", (pid,)
    ).fetchall()

    review_html = ""
    for r in reviews:
        # VULN: r['body'] rendered unsanitized → stored XSS
        review_html += (
            f"<div style='border:1px solid #ccc;padding:.5rem;margin:.5rem 0'>"
            f"<strong>{r['author']}</strong>: {r['body']}</div>"
        )

    return render_template_string(
        f"""
        <!doctype html><html><body style="font-family:sans-serif;padding:2rem">
        <h2>{product['name']}</h2>
        <p>{product['price']}</p>
        <p>{product['description']}</p>
        <h3>Reviews</h3>
        {review_html or "<p>No reviews yet.</p>"}
        <h3>Add a review</h3>
        <form method="post">
          <label>Author <input name="author"></label><br><br>
          <textarea name="body" rows="3" cols="40"></textarea><br><br>
          <button type="submit">Post</button>
        </form>
        <p><a href="/products">Browse</a></p>
        </body></html>
        """
    )


@app.route("/products")
def products():
    db = get_db()
    items = db.execute("SELECT * FROM products").fetchall()
    links = "".join(
        f"<li><a href='/product/{p['id']}'>{p['name']}</a> — {p['price']}</li>"
        for p in items
    )
    return render_template_string(
        f"""
        <!doctype html><html><body style="font-family:sans-serif;padding:2rem">
        <h2>All Products</h2><ul>{links}</ul>
        <p><a href="/">Home</a></p>
        </body></html>
        """
    )


# ---------------------------------------------------------------------------
# 5. IDOR — View any order
# ---------------------------------------------------------------------------
@app.route("/order/<int:oid>")
def order(oid):
    db = get_db()
    order = db.execute("SELECT * FROM orders WHERE id = ?", (oid,)).fetchone()
    if not order:
        abort(404)
    # VULN: no check that order.user_id == session user_id → IDOR
    return render_template_string(
        f"""
        <!doctype html><html><body style="font-family:sans-serif;padding:2rem">
        <h2>Order #{order['id']}</h2>
        <p>User ID: {order['user_id']}</p>
        <p>Item: {order['item']}</p>
        <p>Total: {order['total']}</p>
        <p><a href="/">Home</a></p>
        </body></html>
        """
    )


# ---------------------------------------------------------------------------
# 6. Command Injection — Admin ping tool
# ---------------------------------------------------------------------------
@app.route("/admin/ping", methods=["GET", "POST"])
def admin_ping():
    output = None
    if request.method == "POST":
        host = request.form.get("host", "")
        # VULN: command injection via os.popen with user input
        try:
            output = subprocess.check_output(f"ping -n 1 {host}", shell=True, stderr=subprocess.STDOUT, text=True)
        except Exception as e:
            output = str(e)
    return render_template_string(
        """
        <!doctype html><html><body style="font-family:sans-serif;padding:2rem">
        <h2>Admin Network Tool</h2>
        <p class="mono">Try: <code>localhost; dir</code> or <code>127.0.0.1 && whoami</code></p>
        <form method="post">
          <label>Host <input name="host" value="localhost"></label>
          <button type="submit">Ping</button>
        </form>
        {% if output %}
          <h3>Output:</h3><pre>{{ output }}</pre>
        {% endif %}
        <p><a href="/">Home</a></p>
        </body></html>
        """,
        output=output,
    )


# ---------------------------------------------------------------------------
# 9. Sensitive Data Exposure — Mock checkout (NO real payments)
# ---------------------------------------------------------------------------
@app.route("/checkout", methods=["GET", "POST"])
def checkout():
    if request.method == "POST":
        card = request.form.get("card", "")
        name = request.form.get("name", "")
        # VULN: printing/logging card data — simulate sensitive data exposure
        with open(MOCK_PAYMENTS_LOG, "a") as f:
            f.write(f"{datetime.now().isoformat()} | {name} | {card}\n")
        print(f"[MOCK PAYMENT LOG] {name} | {card}")
        return render_template_string(
            """
            <!doctype html><html><body style="font-family:sans-serif;padding:2rem">
            <h2>⚠️ Mock payment submitted (no real transaction)</h2>
            <p class="mono">In a real app this card number would never be logged or stored.</p>
            <p><a href="/">Home</a></p>
            </body></html>
            """
        )
    return render_template_string(
        """
        <!doctype html><html><body style="font-family:sans-serif;padding:2rem">
        <h2>Checkout (MOCK — fake only)</h2>
        <p class="mono">⛔ This does not process real payments. Do not enter real card data.</p>
        <form method="post">
          <label>Name <input name="name"></label><br><br>
          <label>Card Number <input name="card"></label><br><br>
          <button type="submit">Pay (Fake)</button>
        </form>
        <p><a href="/">Home</a></p>
        </body></html>
        """
    )


def main():
    print("=" * 60)
    print("⚠️  INTENTIONALLY VULNERABLE E-COMMERCE LAB")
    print(f"    http://127.0.0.1:5000")
    print("    ⛔ LOCALHOST ONLY — never expose to a network")
    print("    ⛔ NEVER process real payments with this code")
    print("=" * 60)
    with app.app_context():
        init_db()
    app.run(host="127.0.0.1", port=5000)


if __name__ == "__main__":
    main()
