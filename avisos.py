"""Notificaciones dentro de la app y por Telegram."""
import html
import os
import re
from datetime import datetime, timedelta, timezone

import requests
from jinja2 import Environment, FileSystemLoader

ETIQUETAS_TELEGRAM = re.compile(r"&lt;(/?)(b|i|u|s|strong|em|code)&gt;")


def crear_notificaciones(cur, emails, titulo, mensaje, tipo, admin_id=None):
    """Guarda una notificación por usuario y devuelve lo que hay que emitir a cada uno."""
    creadas = []
    for email in emails:
        cur.execute(
            """INSERT INTO user_notifications (user_email, title, message, type, admin_notification_id)
               VALUES (%s, %s, %s, %s, %s) RETURNING id, created_at""",
            (email, titulo, mensaje, tipo, admin_id),
        )
        fila = cur.fetchone()
        creadas.append((email, {
            "id": fila["id"], "title": titulo, "message": mensaje, "type": tipo,
            "timestamp": fila["created_at"].isoformat(),
        }))
    return creadas


def texto_telegram(texto):
    """Escapa el texto y conserva solo los formatos sencillos que admite Telegram."""
    return ETIQUETAS_TELEGRAM.sub(r"<\1\2>", html.escape(texto or "", quote=False))


def enviar_telegram(chat_id, mensaje, imagen=None):
    token = os.getenv("TELEGRAM_BOT_TOKEN")
    if not token:
        print("⚠️ TELEGRAM_BOT_TOKEN no está configurado.")
        return False
    texto = texto_telegram(mensaje)
    if imagen and len(texto) <= 1024:
        metodo, cuerpo = "sendPhoto", {"photo": imagen, "caption": texto}
    else:
        metodo, cuerpo = "sendMessage", {"text": texto[:4096]}
    try:
        r = requests.post(
            f"https://api.telegram.org/bot{token}/{metodo}",
            json={"chat_id": chat_id, "parse_mode": "HTML", **cuerpo}, timeout=8,
        )
        if not r.ok:
            print(f"🚨 Telegram rechazó el mensaje a {chat_id}: {r.status_code}")
        return r.ok
    except requests.RequestException as e:
        # El detalle de la excepción incluye la URL con el token: no se registra.
        print(f"🚨 No se pudo contactar con Telegram: {type(e).__name__}")
        return False


# --- Correo -----------------------------------------------------------------
# Render bloquea el envío por SMTP en el plan gratuito, así que se usa la API web de Brevo.

def correo_activo():
    return bool(os.getenv("BREVO_API_KEY") and os.getenv("CORREO_REMITENTE"))


def url_publica():
    """Dirección de FOCUX para los enlaces de los correos. Nunca se toma de la visita: podría estar falsificada."""
    return (os.getenv("URL_PUBLICA") or os.getenv("RENDER_EXTERNAL_URL") or "http://localhost:8080").rstrip("/")


# Los correos no muestran SVG: llevan el logo en PNG, desde la dirección pública de FOCUX.
LOGO = "/static/logo-texto-correo.png"
_plantillas = Environment(loader=FileSystemLoader(os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")), autoescape=True)


def html_del_correo(titulo, texto, boton=None, nota=None, motivo=None, mostrar_enlace=False):
    return _plantillas.get_template("correo.html").render(
        titulo=titulo, parrafos=[p.strip() for p in texto.split("\n\n") if p.strip()] or [titulo], boton=boton, nota=nota,
        mostrar_enlace=mostrar_enlace, motivo=motivo or "Recibes este correo porque tienes una cuenta en Focux.",
        logo=url_publica() + LOGO, sitio=url_publica(), anio=datetime.now().year,
    )


def enviar_correo(para, titulo, texto, boton=None, responder_a=None, **detalles):
    """Envía un correo con el diseño de FOCUX. `boton` es (texto, dirección). Devuelve True si el servicio lo aceptó."""
    if not correo_activo():
        return False
    nota = detalles.get("nota")
    cuerpo = {
        "sender": {"name": "Focux", "email": os.getenv("CORREO_REMITENTE")},
        "to": [{"email": para}],
        "subject": " ".join(titulo.split())[:200],
        "htmlContent": html_del_correo(titulo, texto, boton, **detalles),
        "textContent": texto + (f"\n\n{boton[0]}: {boton[1]}" if boton else "") + (f"\n\n{nota}" if nota else ""),
    }
    if responder_a:
        cuerpo["replyTo"] = {"email": responder_a}
    try:
        r = requests.post(
            "https://api.brevo.com/v3/smtp/email", json=cuerpo, timeout=10,
            headers={"api-key": os.getenv("BREVO_API_KEY"), "accept": "application/json"},
        )
        if not r.ok:
            print(f"🚨 El servicio de correo rechazó el envío: {r.status_code} {r.text[:200]}")
        return r.ok
    except requests.RequestException as e:
        print(f"🚨 No se pudo contactar con el servicio de correo: {type(e).__name__}")
        return False


MESES = ["enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto", "septiembre", "octubre", "noviembre", "diciembre"]


def avisar_cambio_de_clave(email):
    """Si alguien más cambió la contraseña, el dueño de la cuenta se entera y puede recuperarla."""
    m = datetime.now(timezone(timedelta(hours=-5)))
    enviar_correo(
        email, "Tu contraseña cambió",
        f"La contraseña de tu cuenta {email} se cambió el {m.day} de {MESES[m.month - 1]} de {m.year} a las {m:%H:%M}, hora de Colombia.\n\n"
        "Si fuiste tú, no tienes que hacer nada más.",
        ("Ingresar a Focux", f"{url_publica()}/?ingresar=1"),
        nota="¿No fuiste tú? Entra a Focux, elige «¿Olvidaste tu contraseña?» y crea una nueva de inmediato.",
    )


# --- Avisos a personas, por todos sus canales -------------------------------

PREFERENCIAS = {"correo": True, "telegram": True, "recordatorios": True, "resumen": True}


def preferencias(guardadas):
    return {**PREFERENCIAS, **{k: bool(v) for k, v in (guardadas or {}).items() if k in PREFERENCIAS}}


def preparar_avisos(cur, emails, titulo, mensaje, tipo):
    """Guarda el aviso dentro de la app y devuelve lo que `entregar_avisos` envía después de confirmar los cambios."""
    if not emails:
        return []
    cur.execute("SELECT email, telegram_chat_id, avisos FROM users WHERE email = ANY(%s)", (sorted(set(emails)),))
    personas = {f["email"]: dict(f) for f in cur.fetchall()}
    return [
        {"email": email, "aviso": aviso, "telegram": personas[email]["telegram_chat_id"],
         "preferencias": preferencias(personas[email]["avisos"])}
        for email, aviso in crear_notificaciones(cur, personas, titulo, mensaje, tipo)
    ]


def entregar_avisos(socketio, avisos):
    """En vivo y, según lo que cada persona eligió, por correo y Telegram. Se ejecuta en segundo plano."""
    for a in avisos:
        socketio.emit("new_notification", a["aviso"], room=a["email"])
    for a in avisos:
        titulo, mensaje = a["aviso"]["title"], a["aviso"]["message"]
        if a["telegram"] and a["preferencias"]["telegram"]:
            enviar_telegram(a["telegram"], f"<b>{titulo}</b>\n\n{mensaje}")
        if a["preferencias"]["correo"]:
            enviar_correo(a["email"], titulo, mensaje, ("Abrir Focux", f"{url_publica()}/Tablero.html"),
                         motivo="Puedes elegir qué avisos recibes en Focux: abre un tablero, entra a «Más» y luego a «Avisos y calendario».")
