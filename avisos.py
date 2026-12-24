"""Notificaciones dentro de la app y por Telegram."""
import html
import os
import re

import requests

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
