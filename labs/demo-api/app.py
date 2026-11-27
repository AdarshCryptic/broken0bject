"""broken0bject demo API — a tiny deliberately vulnerable Flask app.

Lab-only, localhost only. Two seeded users, three seeded orders.

- Alice (User A): id 1, token ``broken0bject-alice-token``
- Bob   (User B): id 2, token ``broken0bject-bob-token``

Vulnerable mode (default): /users/<id>, /orders/<id>,
/orders?user_id=, and /invoices?invoice= return the object to ANY
authenticated user — classic BOLA / IDOR.

Fixed mode: set BROKEN0BJECT_FIXED=1. The same endpoints then check
ownership and return 403 when the caller does not own the object.
Run broken0bject against both modes to see CONFIRMED findings turn SAFE.

/products/<id> is public on purpose — broken0bject should mark it REVIEW,
not CONFIRMED (the spec marks it x-broken0bject-public).

Run:
    python app.py            # vulnerable, http://127.0.0.1:5000
    BROKEN0BJECT_FIXED=1 python app.py   # fixed version
"""
from __future__ import annotations

import os

from flask import Flask, jsonify, request

app = Flask(__name__)

FIXED = os.environ.get("BROKEN0BJECT_FIXED", "0") == "1"

TOKENS = {
    "broken0bject-alice-token": {"id": 1, "name": "Alice", "email": "alice@example.local"},
    "broken0bject-bob-token": {"id": 2, "name": "Bob", "email": "bob@example.local"},
}

USERS = {
    1: {"id": 1, "name": "Alice", "email": "alice@example.local", "role": "user"},
    2: {"id": 2, "name": "Bob", "email": "bob@example.local", "role": "user"},
}

ORDERS = {
    101: {"id": 101, "user_id": 1, "item": "Laptop stand", "amount": 49.99},
    102: {"id": 102, "user_id": 2, "item": "USB-C hub", "amount": 29.99},
    103: {"id": 103, "user_id": 1, "item": "Keyboard", "amount": 89.00},
}

INVOICES = {
    "INV-101": {"invoice": "INV-101", "user_id": 1, "total": 49.99, "status": "paid"},
    "INV-102": {"invoice": "INV-102", "user_id": 2, "total": 29.99, "status": "paid"},
}

PRODUCTS = {
    1: {"id": 1, "name": "Laptop stand", "price": 49.99},
    2: {"id": 2, "name": "USB-C hub", "price": 29.99},
}


def current_user():
    auth = request.headers.get("Authorization", "")
    token = auth.removeprefix("Bearer ").strip()
    return TOKENS.get(token)


def require_auth():
    user = current_user()
    if user is None:
        return None, (jsonify({"error": "unauthorized"}), 401)
    return user, None


def forbidden():
    return jsonify({"error": "forbidden"}), 403


@app.route("/")
def index():
    return jsonify({"service": "broken0bject-demo-api", "fixed": FIXED})


@app.route("/users/<int:user_id>")
def get_user(user_id: int):
    user, error = require_auth()
    if error:
        return error
    if FIXED and user["id"] != user_id:
        return forbidden()
    target = USERS.get(user_id)
    if target is None:
        return jsonify({"error": "not found"}), 404
    return jsonify(target)


@app.route("/orders/<int:order_id>")
def get_order(order_id: int):
    user, error = require_auth()
    if error:
        return error
    order = ORDERS.get(order_id)
    if order is None:
        return jsonify({"error": "not found"}), 404
    if FIXED and order["user_id"] != user["id"]:
        return forbidden()
    return jsonify(order)


@app.route("/orders")
def list_orders():
    user, error = require_auth()
    if error:
        return error
    user_id = request.args.get("user_id", type=int)
    if user_id is None:
        return jsonify([o for o in ORDERS.values() if o["user_id"] == user["id"]])
    if FIXED and user_id != user["id"]:
        return forbidden()
    return jsonify([o for o in ORDERS.values() if o["user_id"] == user_id])


@app.route("/invoices")
def get_invoice():
    user, error = require_auth()
    if error:
        return error
    invoice_id = request.args.get("invoice", "")
    invoice = INVOICES.get(invoice_id)
    if invoice is None:
        return jsonify({"error": "not found"}), 404
    if FIXED and invoice["user_id"] != user["id"]:
        return forbidden()
    return jsonify(invoice)


@app.route("/products/<int:product_id>")
def get_product(product_id: int):
    product = PRODUCTS.get(product_id)
    if product is None:
        return jsonify({"error": "not found"}), 404
    return jsonify(product)


if __name__ == "__main__":
    print(f"broken0bject demo API — fixed={FIXED} — http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000)
