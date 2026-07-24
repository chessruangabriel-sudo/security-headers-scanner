"""
app.py
Aplicação Flask: Security Headers Scanner
Analisa os headers HTTP de segurança de qualquer site público.
"""

import os
import sqlite3
from datetime import datetime

from flask import Flask, render_template, request, redirect, url_for, flash
from dotenv import load_dotenv

from scanner import escanear_url

load_dotenv()

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-troque-em-producao")

DB_PATH = os.path.join(os.path.dirname(__file__), "history.db")


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            nota TEXT NOT NULL,
            pontuacao INTEGER NOT NULL,
            data TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()


def salvar_scan(url: str, nota: str, pontuacao: int):
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT INTO scans (url, nota, pontuacao, data) VALUES (?, ?, ?, ?)",
        (url, nota, pontuacao, datetime.utcnow().isoformat()),
    )
    conn.commit()
    conn.close()


def buscar_historico(limite: int = 10):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    linhas = conn.execute(
        "SELECT url, nota, pontuacao, data FROM scans ORDER BY id DESC LIMIT ?",
        (limite,),
    ).fetchall()
    conn.close()
    return linhas


@app.route("/", methods=["GET"])
def index():
    historico = buscar_historico()
    return render_template("index.html", historico=historico)


@app.route("/scan", methods=["POST"])
def scan():
    url = request.form.get("url", "").strip()

    if not url:
        flash("Digite uma URL para analisar.")
        return redirect(url_for("index"))

    resultado = escanear_url(url)

    if resultado.get("erro"):
        flash(resultado["erro"])
        return redirect(url_for("index"))

    salvar_scan(resultado["url_analisada"], resultado["nota"], resultado["pontuacao"])

    return render_template("result.html", r=resultado)


if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_DEBUG", "False") == "True"
    app.run(debug=debug, port=port)
else:
    init_db()