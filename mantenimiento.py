"""Estado de la base de datos, limpieza de cuentas y señal para que el servidor no se duerma."""
import json
import os
import traceback

import gevent
import psycopg2
import requests

from db import get_db_connection

SEGUNDOS_ENTRE_SENALES = 10 * 60
CORREO = "LOWER(TRIM(email))"

# Datos de las personas. Se conservan los asistentes del panel, los mensajes de FOCUX,
# los tableros creados con IA desde el panel y la configuración de cada base.
TABLAS_DE_CUENTAS = (
    "reunion_frases", "reunion_personas", "reuniones", "chat_archivos", "chat_miembros", "chat_grupo_mensajes", "chat_grupos", "chat_bloqueos", "chat_contactos",
    "papelera", "actividad", "enlaces_correo", "envios",
    "user_notifications", "assistant_sharing", "direct_messages", "conversations", "board_chats",
    "board_references", "document_files", "documents", "notes", "collaborators", "boards", "users",
)


def explicar_error_de_base(error):
    """(mensaje para mostrar, código HTTP). El detalle completo queda en los registros."""
    traceback.print_exc()
    if isinstance(error, (psycopg2.OperationalError, RuntimeError)):
        return "FOCUX no puede conectarse a su base de datos. Avísale al administrador.", 503
    codigo = getattr(error, "pgcode", None) or type(error).__name__
    return f"No se pudo completar la operación (código {codigo}). Avísale al administrador.", 500


def estado_de_la_base():
    """Diagnóstico para el panel de administración."""
    conn = None
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            cur.execute(f"SELECT COUNT(*) AS n, COUNT(*) - COUNT(DISTINCT {CORREO}) AS repetidas FROM users")
            usuarios = cur.fetchone()
            cur.execute("SELECT COUNT(*) AS n FROM boards WHERE borrado_en IS NULL")
            tableros = cur.fetchone()["n"]
        return {"conectada": True, "usuarios": usuarios["n"], "repetidas": usuarios["repetidas"], "tableros": tableros}
    except (psycopg2.Error, RuntimeError) as error:
        traceback.print_exc()
        detalle = (str(error).strip().splitlines() or [type(error).__name__])[0]
        return {"conectada": False, "detalle": detalle[:300]}
    finally:
        if conn:
            conn.close()


def respaldar_cuentas(cur):
    """Copia en JSON de lo que se va a borrar, sin contraseñas ni el contenido de los archivos."""
    copia = {}
    for tabla in TABLAS_DE_CUENTAS:
        if tabla in ("document_files", "chat_archivos"):
            continue
        cur.execute(f"SELECT * FROM {tabla}")
        copia[tabla] = [{k: v for k, v in dict(fila).items() if k != "password"} for fila in cur.fetchall()]
    cur.execute("SELECT * FROM assistants WHERE owner_email IS NOT NULL")
    copia["assistants"] = [dict(fila) for fila in cur.fetchall()]
    return json.dumps(copia, ensure_ascii=False, indent=2, default=str)


def borrar_todas_las_cuentas(cur):
    """Borra a todos los usuarios con sus tableros y chats. Devuelve cuántas cuentas había."""
    cur.execute("SELECT COUNT(*) AS n FROM users")
    cuentas = cur.fetchone()["n"]
    for tabla in TABLAS_DE_CUENTAS:
        cur.execute(f"DELETE FROM {tabla}")
    cur.execute("DELETE FROM assistants WHERE owner_email IS NOT NULL")
    cur.execute(f"CREATE UNIQUE INDEX IF NOT EXISTS idx_users_correo_unico ON users ({CORREO})")
    return cuentas


def _tocar_base():
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
    finally:
        conn.close()


def _enviar_senales(url):
    while True:
        gevent.sleep(SEGUNDOS_ENTRE_SENALES)
        # Cada señal va por separado: si una falla, la otra se envía igual.
        try:
            requests.get(url, timeout=30)
        except requests.RequestException as error:
            print(f"⚠️  No se pudo enviar la señal al servidor: {error}")
        try:
            _tocar_base()
        except (psycopg2.Error, RuntimeError) as error:
            print(f"⚠️  No se pudo enviar la señal a la base de datos: {error}")


def mantener_despierto():
    """Señal para que no se apaguen por falta de uso ni el servidor ni la base de datos.

    Render duerme el servicio gratuito tras 15 minutos sin visitas que entren por su
    dirección pública, y Aiven puede apagar una base gratuita que nadie consulta.
    """
    direccion = os.getenv("RENDER_EXTERNAL_URL")
    if direccion:
        gevent.spawn(_enviar_senales, direccion.rstrip("/") + "/health")
