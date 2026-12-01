import os
import sqlite3
from flask import Flask, request, session, jsonify

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", os.urandom(24))
DB_PATH = os.path.join(os.path.dirname(__file__), "clinica_vuln.db")


def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("DROP TABLE IF EXISTS usuarios")
    cur.execute("DROP TABLE IF EXISTS expedientes")
    cur.execute("CREATE TABLE usuarios (id INTEGER PRIMARY KEY, username TEXT, password TEXT, rol TEXT)")
    cur.execute("CREATE TABLE expedientes (id INTEGER PRIMARY KEY, paciente TEXT, diagnostico TEXT, medico_id INTEGER)")
    # Datos ficticios exclusivamente para laboratorio academico
    cur.execute("INSERT INTO usuarios VALUES (1, 'dr_garcia', 'demo123', 'medico')")
    cur.execute("INSERT INTO usuarios VALUES (2, 'dr_lopez', 'demo456', 'medico')")
    cur.execute("INSERT INTO expedientes VALUES (101, 'Juan Perez (Ficticio)', 'Hipertension controlada', 1)")
    cur.execute("INSERT INTO expedientes VALUES (102, 'Maria Gomez (Ficticio)', 'Diabetes tipo 2', 2)")
    conn.commit()
    conn.close()


@app.route("/")
def index():
    return """
    <h1>Laboratorio Parte A - App Vulnerable (Flask)</h1>
    <ul>
      <li>POST /login (Vulnerable a SQL Injection)</li>
      <li>GET /buscar?q=texto (Vulnerable a Cross-Site Scripting - XSS)</li>
      <li>GET /api/expediente/102 (Vulnerable a IDOR/BOLA)</li>
    </ul>
    """


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or request.form
    username = data.get("username", "")
    password = data.get("password", "")
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    # VULNERABLE A SQL INJECTION: concatenacion directa sin parametrizar
    query = f"SELECT id, username, rol FROM usuarios WHERE username = '{username}' AND password = '{password}'"
    row = cur.execute(query).fetchone()
    conn.close()
    if row:
        session["user_id"] = row[0]
        session["username"] = row[1]
        return jsonify({"estado": "login_exitoso", "user_id": row[0], "username": row[1]}), 200
    return jsonify({"error": "Credenciales invalidas"}), 401


@app.route("/buscar", methods=["GET"])
def buscar():
    q = request.args.get("q", "")
    # VULNERABLE A XSS REFLEJADO: insercion directa en HTML sin escapar
    return f"<html><body><h2>Resultados de busqueda para: {q}</h2></body></html>", 200


@app.route("/api/expediente/<int:exp_id>", methods=["GET"])
def ver_expediente(exp_id):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    # VULNERABLE A IDOR/BOLA: no valida sesion ni pertenencia del recurso (medico_id)
    row = cur.execute("SELECT id, paciente, diagnostico, medico_id FROM expedientes WHERE id = ?", (exp_id,)).fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "No encontrado"}), 404
    return jsonify({"id": row[0], "paciente": row[1], "diagnostico": row[2], "medico_id": row[3]}), 200


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
