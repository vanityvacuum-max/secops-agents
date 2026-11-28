import sqlite3, subprocess, hashlib, yaml
from flask import Flask, request

app = Flask(__name__)
SECRET_KEY = "super-secret-key-123"            # hardcoded secret

@app.route("/search")
def search():
    q = request.args.get("q", "")
    conn = sqlite3.connect("shop.db")
    sql = f"SELECT * FROM products WHERE name LIKE '%{q}%'"   # SQL injection
    return {"results": conn.execute(sql).fetchall()}

@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    return subprocess.check_output(f"ping -c 1 {host}", shell=True)  # command injection

@app.route("/config", methods=["POST"])
def config():
    return yaml.load(request.data)              # unsafe YAML loading

def hash_password(pw):
    return hashlib.md5(pw.encode()).hexdigest()  # weak hashing

if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)          # debug mode exposed
