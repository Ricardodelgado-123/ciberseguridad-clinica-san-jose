import hashlib
import logging
import os
import re
import sqlite3
from flask import Flask, request, session, jsonify, render_template_string

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", os.urandom(24))
BASE_DIR = os.path.dirname(__file__)
DB_PATH = os.path.join(BASE_DIR, "clinica_segura.db")
LOG_PATH = os.path.join(BASE_DIR, "flask_security.log")

logging.basicConfig(
    filename=LOG_PATH,
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)


def hash_pwd(texto):
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("DROP TABLE IF EXISTS usuarios")
    cur.execute("DROP TABLE IF EXISTS expedientes")
    cur.execute("CREATE TABLE usuarios (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT, rol TEXT)")
    cur.execute("CREATE TABLE expedientes (id INTEGER PRIMARY KEY, paciente TEXT, diagnostico TEXT, medico_id INTEGER)")
    # Datos ficticios exclusivamente para laboratorio academico
    cur.execute("INSERT INTO usuarios VALUES (1, 'dr_garcia', ?, 'medico')", (hash_pwd("demo123"),))
    cur.execute("INSERT INTO usuarios VALUES (2, 'dr_lopez', ?, 'medico')", (hash_pwd("demo456"),))
    cur.execute("INSERT INTO expedientes VALUES (101, 'Juan Perez (Ficticio)', 'Hipertension controlada', 1)")
    cur.execute("INSERT INTO expedientes VALUES (102, 'Maria Gomez (Ficticio)', 'Diabetes tipo 2', 2)")
    conn.commit()
    conn.close()


@app.after_request
def cabeceras_seguridad(response):
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


@app.route("/")
def index():
    return """
    <h1>Laboratorio Parte A - App Segura Corregida (Flask)</h1>
    <ul>
      <li>POST /login (Corregido: consultas SQL parametrizadas + hash SHA-256)</li>
      <li>GET /buscar?q=texto (Corregido: auto-escapado Jinja2 + CSP)</li>
      <li>GET /api/expediente/102 (Corregido: autenticacion + control de propiedad IDOR/BOLA)</li>
    </ul>
    """


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or request.form
    username = str(data.get("username", ""))
    password = str(data.get("password", ""))

    if re.search(r"('|--|;|\bor\b|\bunion\b)", username, re.IGNORECASE):
        logging.warning("SQLI_BLOQUEADO | Intento de inyeccion SQL en /login con usuario=%s", username)

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    # CORRECCION SQLi: consulta parametrizada
    row = cur.execute(
        "SELECT id, username, rol FROM usuarios WHERE username = ? AND password_hash = ?",
        (username, hash_pwd(password))
    ).fetchone()
    conn.close()

    if row:
        session["user_id"] = row[0]
        session["username"] = row[1]
        logging.info("LOGIN_EXITOSO | Usuario autenticado: %s (id=%s)", row[1], row[0])
        return jsonify({"estado": "login_exitoso", "user_id": row[0], "username": row[1]}), 200

    logging.warning("LOGIN_FALLIDO | Credenciales rechazadas para usuario=%s", username)
    return jsonify({"error": "Credenciales invalidas"}), 401


@app.route("/buscar", methods=["GET"])
def buscar():
    q = request.args.get("q", "")
    if re.search(r"(<script|onerror=|onload=|javascript:)", q, re.IGNORECASE):
        logging.warning("XSS_DETECTADO | Payload neutralizado en /buscar: %s", q)

    # CORRECCION XSS: Jinja2 escapa automaticamente la variable {{ q }}
    plantilla = "<html><body><h2>Resultados de busqueda para: {{ q }}</h2></body></html>"
    return render_template_string(plantilla, q=q), 200


@app.route("/api/expediente/<int:exp_id>", methods=["GET"])
def ver_expediente(exp_id):
    if "user_id" not in session:
        logging.warning("ACCESO_NO_AUTENTICADO | Intento sin sesion a /api/expediente/%s", exp_id)
        return jsonify({"error": "No autenticado"}), 401

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    row = cur.execute(
        "SELECT id, paciente, diagnostico, medico_id FROM expedientes WHERE id = ?",
        (exp_id,)
    ).fetchone()
    conn.close()

    if not row:
        return jsonify({"error": "No encontrado"}), 404

    # CORRECCION IDOR/BOLA: validar que el expediente pertenezca al medico en sesion
    if row[3] != session["user_id"]:
        logging.error(
            "IDOR_BLOQUEADO | Usuario %s (id=%s) intento acceder al expediente %s (medico_id=%s)",
            session.get("username"), session.get("user_id"), exp_id, row[3]
        )
        return jsonify({"error": "Acceso prohibido: recurso no pertenece al usuario autenticado"}), 403

    logging.info("CONSULTA_AUTORIZADA | Usuario %s consulto expediente %s", session.get("username"), exp_id)
    return jsonify({"id": row[0], "paciente": row[1], "diagnostico": row[2]}), 200


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5001, debug=False)
