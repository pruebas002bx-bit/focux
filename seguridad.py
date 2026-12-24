"""Sesiones, contraseñas y control de acceso de FOCUX."""
import hashlib
import hmac
import os
import time
from collections import defaultdict, deque
from datetime import timedelta
from functools import wraps

from flask import jsonify, redirect, request, session
from werkzeug.security import check_password_hash, generate_password_hash

# Hash de la contraseña de administrador que ya se usaba. Defina ADMIN_PASSWORD para cambiarla.
ADMIN_HASH_ANTERIOR = "scrypt:32768:8:1$deyiXoe6o23fAPr8$ba4f54081fd3b322867ef2d23e827fa4143b755b02afd4791589021248199316676a5f568e157a7ef65c629dac93ff5e276b34fd05af86ca3830b928f29e9c5c"

RUTAS_PUBLICAS = {
    "/favicon.ico",
    "/", "/index.html", "/Index.html", "/Tablero.html", "/health", "/login", "/register", "/logout",
    "/focux_messages", "/admin/available-databases", "/admin/login",
    "/cuenta/recuperar", "/cuenta/restablecer", "/cuenta/confirmar", "/cuenta/reenviar",
}
# Llevan una clave secreta en la dirección.
PREFIJOS_PUBLICOS = ("/static/", "/ver/", "/calendario/")
RUTAS_ADMIN = {"/telegram/stats", "/telegram/test-message", "/telegram/notify-advanced"}
MAX_IA_DIARIO = int(os.getenv("IA_MAX_DIARIO", "40"))
CAMPOS_IDENTIDAD = ("email", "me", "user_email", "sharer_email", "owner_email", "remover_by_email")


def normalizar(email):
    return str(email or "").lower().strip()


# --- Contraseñas ------------------------------------------------------------

def cifrar(password):
    return generate_password_hash(password)


def esta_cifrada(guardada):
    return str(guardada or "").startswith(("scrypt:", "pbkdf2:"))


def password_correcta(guardada, recibida):
    """Acepta contraseñas cifradas y las antiguas en texto plano."""
    if not guardada or not recibida:
        return False
    if esta_cifrada(guardada):
        return check_password_hash(guardada, recibida)
    return hmac.compare_digest(str(guardada).encode(), str(recibida).encode())


def password_admin_correcta(recibida):
    configurada = os.getenv("ADMIN_PASSWORD")
    if configurada:
        return hmac.compare_digest(configurada.encode(), str(recibida or "").encode())
    return check_password_hash(ADMIN_HASH_ANTERIOR, str(recibida or ""))


# --- Límite de intentos -----------------------------------------------------

_usos = defaultdict(deque)


def excede_limite(clave, maximo, segundos):
    """True si 'clave' ya hizo 'maximo' usos en los últimos 'segundos'."""
    ahora = time.monotonic()
    if len(_usos) > 5000:
        for k in [k for k, v in _usos.items() if not v or ahora - v[-1] > 86400]:
            del _usos[k]
    usos = _usos[clave]
    while usos and ahora - usos[0] > segundos:
        usos.popleft()
    if len(usos) >= maximo:
        return True
    usos.append(ahora)
    return False


def limitar_ia(funcion):
    @wraps(funcion)
    def envuelta(*args, **kwargs):
        quien = session.get("email") or "admin"
        if excede_limite(f"ia:{quien}", 15, 60):
            return jsonify(success=False, message="Vas muy rápido. Espera un minuto antes de usar la IA otra vez."), 429
        # El plan gratuito se comparte entre todos: así una persona no lo agota.
        if excede_limite(f"ia-dia:{quien}", MAX_IA_DIARIO, 86400):
            return jsonify(success=False, message="Llegaste al máximo de consultas a la IA por hoy."), 429
        return funcion(*args, **kwargs)
    return envuelta


# --- Control de acceso ------------------------------------------------------

def _identidades_reclamadas():
    fuentes = [request.args, request.form]
    if request.is_json:
        cuerpo = request.get_json(silent=True)
        if isinstance(cuerpo, dict):
            fuentes.append(cuerpo)
    for fuente in fuentes:
        for campo in CAMPOS_IDENTIDAD:
            if fuente.get(campo):
                yield normalizar(fuente.get(campo))


def _verificar_acceso():
    ruta = request.path
    if request.method == "OPTIONS" or ruta in RUTAS_PUBLICAS or ruta.startswith(PREFIJOS_PUBLICOS):
        return None

    if ruta.startswith("/admin/") or ruta in RUTAS_ADMIN:
        if session.get("admin"):
            return None
        if ruta.endswith(".html"):
            return redirect("/?admin=1")
        return jsonify(success=False, message="Inicia sesión como administrador."), 401

    if request.endpoint is None:
        return None  # Flask responderá 404 o 405

    actual = session.get("email")
    if not actual:
        return jsonify(success=False, message="Tu sesión terminó. Vuelve a ingresar."), 401
    if any(email != actual for email in _identidades_reclamadas()):
        return jsonify(success=False, message="No puedes actuar en nombre de otro usuario."), 403
    return None


def configurar(app):
    clave = os.getenv("SECRET_KEY")
    if not clave:
        # Estable entre reinicios sin pedir configuración extra.
        clave = hashlib.sha256(f"focux:{os.getenv('DATABASE_URL') or os.urandom(16)}".encode()).hexdigest()
    app.config.update(
        SECRET_KEY=clave,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=bool(os.getenv("RENDER")),
        PERMANENT_SESSION_LIFETIME=timedelta(days=14),
        MAX_CONTENT_LENGTH=16 * 1024 * 1024,
    )
    app.before_request(_verificar_acceso)
