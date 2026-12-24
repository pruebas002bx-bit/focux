"""Recuperar la contraseña, confirmar el correo y elegir los avisos que recibe cada persona."""
import hashlib
import json
import secrets

import gevent
from flask import jsonify, render_template, request, session

import avisos
from rutas_extra import Fallo, cuerpo, cursor_db, extra, normalizar
from seguridad import cifrar, excede_limite

HORAS = {"clave": 1, "confirmar": 72, "clave-admin": 24}
SIN_CORREO = "La recuperación por correo todavía no está activada. Pídele al administrador un enlace para cambiar tu contraseña."


def _huella(clave):
    return hashlib.sha256(str(clave or "").encode()).hexdigest()


def _crear_enlace(cur, email, tipo):
    """Guarda solo la huella: quien lea la base de datos no puede usar los enlaces."""
    clave = secrets.token_urlsafe(32)
    uso = "clave" if tipo == "clave-admin" else tipo
    cur.execute("DELETE FROM enlaces_correo WHERE email = %s AND tipo = %s", (email, uso))
    cur.execute(
        "INSERT INTO enlaces_correo (huella, email, tipo, vence) VALUES (%s, %s, %s, now() + %s * interval '1 hour')",
        (_huella(clave), email, uso, HORAS[tipo]),
    )
    ruta = "confirmar" if tipo == "confirmar" else "restablecer"
    return f"{avisos.url_publica()}/cuenta/{ruta}?t={clave}"


def _dueno_del_enlace(cur, clave, tipo, gastar=False):
    orden = "DELETE FROM enlaces_correo WHERE huella = %s AND tipo = %s AND vence > now() RETURNING email" if gastar else \
        "SELECT email FROM enlaces_correo WHERE huella = %s AND tipo = %s AND vence > now()"
    cur.execute(orden, (_huella(clave), tipo))
    fila = cur.fetchone()
    return fila["email"] if fila else None


def pedir_confirmacion(email, nombre=""):
    """Envía el correo de confirmación. Si no se pudo enviar, la cuenta queda abierta para no dejar a nadie por fuera."""
    if not avisos.correo_activo():
        return False
    with cursor_db() as cur:
        enlace = _crear_enlace(cur, email, "confirmar")
    enviado = avisos.enviar_correo(
        email, "Confirma tu correo", f"Hola{', ' + nombre if nombre else ''}.\n\nTu cuenta de Focux ya está creada. "
        "Solo falta confirmar que este correo es tuyo para que puedas entrar a tus tableros.", ("Confirmar mi correo", enlace),
        nota="El enlace sirve durante 3 días. Si no creaste esta cuenta, ignora este mensaje.", mostrar_enlace=True,
        motivo="Recibes este correo porque alguien creó una cuenta en Focux con esta dirección.",
    )
    if enviado:
        with cursor_db() as cur:
            cur.execute("UPDATE users SET correo_pendiente = TRUE WHERE email = %s", (email,))
    return enviado


@extra.post("/cuenta/reenviar")
def reenviar_confirmacion():
    email = normalizar(cuerpo().get("correo"))
    if excede_limite(f"reenviar:{email}", 3, 3600) or excede_limite(f"reenviar-ip:{request.remote_addr}", 10, 3600):
        raise Fallo("Ya te enviamos varios correos. Revisa tu bandeja y el correo no deseado.", 429)
    with cursor_db() as cur:
        cur.execute("SELECT first_name FROM users WHERE email = %s AND correo_pendiente", (email,))
        fila = cur.fetchone()
    if fila:
        gevent.spawn(pedir_confirmacion, email, fila["first_name"])
    return jsonify(success=True, message="Si la cuenta está por confirmar, te llegará otro correo en unos minutos.")


@extra.get("/cuenta/confirmar")
def confirmar_correo():
    with cursor_db() as cur:
        email = _dueno_del_enlace(cur, request.args.get("t"), "confirmar")
        if email:
            # El enlace sigue sirviendo hasta vencer: algunos correos lo abren antes para revisarlo.
            cur.execute("UPDATE users SET correo_pendiente = FALSE WHERE email = %s", (email,))
    return render_template("cuenta.html", modo="confirmado" if email else "vencido")


@extra.post("/cuenta/recuperar")
def recuperar_clave():
    email = normalizar(cuerpo().get("correo"))
    if "@" not in email:
        raise Fallo("Escribe tu correo.")
    if not avisos.correo_activo():
        raise Fallo(SIN_CORREO, 503)
    if excede_limite(f"recuperar:{email}", 3, 3600) or excede_limite(f"recuperar-ip:{request.remote_addr}", 10, 3600):
        raise Fallo("Ya te enviamos varios correos. Revisa tu bandeja y el correo no deseado.", 429)
    # En segundo plano y con la misma respuesta siempre: así nadie averigua qué correos tienen cuenta.
    gevent.spawn(_enviar_recuperacion, email)
    return jsonify(success=True, message="Si ese correo tiene una cuenta, te llegará un enlace en unos minutos.")


def _enviar_recuperacion(email):
    with cursor_db() as cur:
        cur.execute("SELECT first_name FROM users WHERE email = %s", (email,))
        fila = cur.fetchone()
        if not fila:
            return
        enlace = _crear_enlace(cur, email, "clave")
    avisos.enviar_correo(
        email, "Cambia tu contraseña", f"Hola, {fila['first_name'] or 'te escribimos de Focux'}.\n\nRecibimos una solicitud para cambiar la contraseña "
        "de tu cuenta. Usa el botón para elegir una nueva.", ("Elegir una contraseña nueva", enlace), mostrar_enlace=True,
        nota="El enlace sirve durante 1 hora y una sola vez. Si no lo pediste, ignora este mensaje: tu contraseña sigue igual.",
    )


@extra.get("/cuenta/restablecer")
def pagina_restablecer():
    with cursor_db() as cur:
        email = _dueno_del_enlace(cur, request.args.get("t"), "clave")
    return render_template("cuenta.html", modo="clave" if email else "vencido", email=email)


@extra.post("/cuenta/restablecer")
def restablecer_clave():
    datos = cuerpo()
    nueva = str(datos.get("password") or "")
    if len(nueva) < 8:
        raise Fallo("La contraseña debe tener al menos 8 caracteres.")
    if excede_limite(f"restablecer:{request.remote_addr}", 15, 3600):
        raise Fallo("Demasiados intentos. Espera un rato.", 429)
    with cursor_db() as cur:
        email = _dueno_del_enlace(cur, datos.get("t"), "clave", gastar=True)
        if not email:
            raise Fallo("El enlace venció o ya se usó. Pide uno nuevo.", 410)
        # Quien abre el enlace demostró que el correo es suyo.
        cur.execute("UPDATE users SET password = %s, correo_pendiente = FALSE WHERE email = %s", (cifrar(nueva), email))
    gevent.spawn(avisos.avisar_cambio_de_clave, email)
    return jsonify(success=True, message="Tu contraseña cambió. Ya puedes ingresar.")


# --- Preferencias -----------------------------------------------------------

@extra.route("/cuenta/avisos", methods=["GET", "POST"])
def mis_avisos():
    with cursor_db() as cur:
        if request.method == "POST":
            datos = cuerpo()
            elegidas = {k: bool(datos[k]) for k in avisos.PREFERENCIAS if k in datos}
            cur.execute("UPDATE users SET avisos = COALESCE(avisos, '{}') || %s::jsonb WHERE email = %s",
                        (json.dumps(elegidas), session["email"]))
        cur.execute("SELECT avisos, telegram_chat_id FROM users WHERE email = %s", (session["email"],))
        fila = cur.fetchone()
    if not fila:
        raise Fallo("Tu cuenta ya no existe.", 404)
    return jsonify(
        success=True, avisos=avisos.preferencias(fila["avisos"]),
        correo_activo=avisos.correo_activo(), telegram_conectado=bool(fila["telegram_chat_id"]),
    )


# --- Administración ---------------------------------------------------------

@extra.post("/admin/user/enlace-clave")
def enlace_de_clave():
    """Para ayudar a alguien que no puede recibir el correo."""
    email = normalizar(cuerpo().get("email"))
    with cursor_db() as cur:
        cur.execute("SELECT 1 FROM users WHERE email = %s", (email,))
        if not cur.fetchone():
            raise Fallo("Usuario no encontrado.", 404)
        enlace = _crear_enlace(cur, email, "clave-admin")
    return jsonify(success=True, enlace=enlace)


@extra.post("/admin/correo/prueba")
def probar_correo():
    para = normalizar(cuerpo().get("para"))
    if "@" not in para:
        raise Fallo("Escribe el correo que recibirá la prueba.")
    if not avisos.correo_activo():
        raise Fallo("Faltan BREVO_API_KEY o CORREO_REMITENTE en el servidor.", 503)
    if not avisos.enviar_correo(para, "Prueba de Focux", "Los correos de Focux ya funcionan. Así se verán la confirmación de cuenta, el cambio de contraseña y los avisos."):
        raise Fallo("El servicio de correo rechazó el envío. Revisa la clave, el remitente y los Logs de Render.", 502)
    return jsonify(success=True, message="Correo enviado. Revisa también el correo no deseado.")
