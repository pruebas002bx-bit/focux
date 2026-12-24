"""Rutas que la interfaz usaba y que no existían en el servidor."""
import csv
import io
import json
import os
import re
import traceback
import zipfile
from contextlib import contextmanager
from datetime import datetime, timezone
from xml.etree import ElementTree

import gevent
from flask import Blueprint, Response, jsonify, request, session

import cambios
import ia
import mantenimiento
from avisos import (
    avisar_cambio_de_clave, correo_activo, crear_notificaciones, entregar_avisos, enviar_correo, enviar_telegram,
)
from db import get_db_connection
from seguridad import (
    cifrar, esta_cifrada, excede_limite, limitar_ia, normalizar, password_admin_correcta, password_correcta,
)

extra = Blueprint("extra", __name__)
MAX_PDF = 10 * 1024 * 1024
CATEGORIAS = {"Personal", "Laboral", "Institucional"}
_socketio = None


class Fallo(Exception):
    def __init__(self, mensaje, codigo=400):
        super().__init__(mensaje)
        self.mensaje, self.codigo = mensaje, codigo


@extra.errorhandler(Fallo)
def _responder_fallo(e):
    return jsonify(success=False, message=e.mensaje), e.codigo


@extra.errorhandler(ia.ErrorIA)
def _responder_fallo_ia(e):
    return jsonify(success=False, message=str(e)), 503


@extra.errorhandler(Exception)
def _responder_error(e):
    codigo = getattr(e, "code", None)
    if isinstance(codigo, int):
        return jsonify(success=False, message=getattr(e, "description", "Solicitud no válida.")), codigo
    traceback.print_exc()
    return jsonify(success=False, message="Error interno del servidor."), 500


def registrar(app, socketio):
    global _socketio
    _socketio = socketio
    app.register_blueprint(extra)


@contextmanager
def cursor_db():
    """Cursor con commit al terminar y rollback si algo falla."""
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            yield cur
        conn.commit()
    except BaseException:
        if not conn.closed:
            conn.rollback()
        raise
    finally:
        conn.close()


def avisar_cuentas(emails, evento):
    """Avisa en vivo a las cuentas que tengan FOCUX abierto."""
    for email in emails:
        _socketio.emit(evento, room=email)


def enviar_consecuencias(board_id, resultado):
    """Después de guardar: avisa en vivo a todos y envía en segundo plano los avisos y correos."""
    if resultado.para_otros:
        _socketio.emit(
            "board_changes", {"board_id": board_id, "autor": resultado.autor, "cambios": resultado.para_otros}, room=str(board_id))
    if resultado.avisos:
        gevent.spawn(entregar_avisos, _socketio, resultado.avisos)
    for para, titulo, texto in resultado.correos:
        if not excede_limite(f"correo-tablero:{board_id}", cambios.MAX_CORREOS_POR_TABLERO, 86400):
            gevent.spawn(enviar_correo, para, titulo, texto, responder_a=resultado.autor)


def en_segundo_plano(avisos):
    if avisos:
        gevent.spawn(entregar_avisos, _socketio, avisos)


def ahora():
    return datetime.now(timezone.utc).isoformat()


def cuerpo():
    datos = request.get_json(silent=True)
    return datos if isinstance(datos, dict) else {}


def exigir_acceso(cur, board_id, editar=False):
    if not str(board_id or "").isdigit():
        raise Fallo("Falta el tablero.")
    cur.execute(
        "SELECT permission_level FROM collaborators WHERE board_id = %s AND user_email = %s",
        (board_id, session["email"]),
    )
    fila = cur.fetchone()
    if not fila:
        raise Fallo("No tienes acceso a este tablero.", 403)
    if editar and fila["permission_level"] != "editor":
        raise Fallo("Permiso de editor requerido.", 403)


def url_web(valor, obligatoria=False):
    valor = str(valor or "").strip()
    if not valor and not obligatoria:
        return ""
    if not re.match(r"https?://[^\s\"'<>]+$", valor, re.IGNORECASE):
        raise Fallo("Escribe una dirección web válida, que empiece por http:// o https://")
    return valor


# --- Sesión y cuenta --------------------------------------------------------

@extra.post("/logout")
def cerrar_sesion():
    session.clear()
    return jsonify(success=True)


@extra.post("/admin/login")
def ingresar_admin():
    if excede_limite(f"admin:{request.remote_addr}", 8, 300):
        raise Fallo("Demasiados intentos. Espera unos minutos.", 429)
    if not password_admin_correcta(cuerpo().get("password")):
        raise Fallo("Contraseña incorrecta.", 401)
    session["admin"] = True
    session.permanent = True
    return jsonify(success=True)


@extra.post("/user/change-password")
def cambiar_password():
    datos = cuerpo()
    nueva = str(datos.get("new_password") or "")
    if len(nueva) < 8:
        raise Fallo("La nueva contraseña debe tener al menos 8 caracteres.")
    if excede_limite(f"clave:{session['email']}", 8, 300):
        raise Fallo("Demasiados intentos. Espera unos minutos.", 429)
    with cursor_db() as cur:
        cur.execute("SELECT password FROM users WHERE email = %s", (session["email"],))
        fila = cur.fetchone()
        if not fila or not password_correcta(fila["password"], datos.get("current_password")):
            raise Fallo("La contraseña actual no es correcta.", 403)
        cur.execute("UPDATE users SET password = %s WHERE email = %s", (cifrar(nueva), session["email"]))
    gevent.spawn(avisar_cambio_de_clave, session["email"])
    return jsonify(success=True, message="Contraseña actualizada.")


@extra.get("/ia/estado")
def estado_ia():
    return jsonify(success=True, **ia.estado())


@extra.get("/admin/ia/estado")
def estado_ia_admin():
    import reuniones  # reuniones usa este módulo
    return jsonify(
        success=True, ia=ia.estado(), base=mantenimiento.estado_de_la_base(),
        password_admin_propia=bool(os.getenv("ADMIN_PASSWORD")),
        telegram=bool(os.getenv("TELEGRAM_BOT_TOKEN")), correo=correo_activo(), llamadas=reuniones.estado(),
    )


# --- Tableros ---------------------------------------------------------------

@extra.patch("/boards/<int:board_id>/category")
def cambiar_categoria(board_id):
    categoria = cuerpo().get("category")
    if categoria not in CATEGORIAS:
        raise Fallo("Categoría no válida.")
    with cursor_db() as cur:
        exigir_acceso(cur, board_id, editar=True)
        cur.execute("UPDATE boards SET category = %s, updated_date = %s WHERE id = %s", (categoria, ahora(), board_id))
    return jsonify(success=True, message="Categoría actualizada.")


@extra.post("/boards/<int:board_id>/save-beacon")
def guardar_al_salir(board_id):
    datos = cuerpo().get("boardData")
    if not isinstance(datos, dict) or not isinstance(datos.get("columns"), list):
        raise Fallo("Tablero no válido.")
    with cursor_db() as cur:
        exigir_acceso(cur, board_id, editar=True)
        resultado = cambios.guardar_tablero(cur, board_id, session["email"], datos)
    enviar_consecuencias(board_id, resultado)
    return jsonify(success=True)


def _celdas_excel(contenido):
    """Lee los textos de un .xlsx sin dependencias externas."""
    ns = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
    with zipfile.ZipFile(io.BytesIO(contenido)) as z:
        if sum(i.file_size for i in z.infolist()) > 50 * 1024 * 1024:
            raise Fallo("El archivo es demasiado grande.")
        for nombre in z.namelist():
            if nombre == "xl/sharedStrings.xml" or re.match(r"xl/worksheets/sheet\d+\.xml$", nombre):
                xml = z.read(nombre)
                if b"<!DOCTYPE" in xml or b"<!ENTITY" in xml:
                    raise Fallo("El archivo no es válido.")
                for nodo in ElementTree.fromstring(xml).iter():
                    if nodo.tag == f"{ns}si" or nodo.tag == f"{ns}is":
                        yield "".join(t.text or "" for t in nodo.iter(f"{ns}t"))


@extra.post("/boards/<int:board_id>/share_bulk")
def compartir_desde_excel(board_id):
    archivo = request.files.get("excel_file")
    if not archivo:
        raise Fallo("Selecciona un archivo.")
    contenido = archivo.read()
    if archivo.filename.lower().endswith((".csv", ".txt")):
        filas = csv.reader(io.StringIO(contenido.decode("utf-8-sig", errors="replace")))
        celdas = [c for fila in filas for c in fila]
    else:
        try:
            celdas = list(_celdas_excel(contenido))
        except (zipfile.BadZipFile, ElementTree.ParseError):
            raise Fallo("No se pudo leer el archivo. Usa Excel (.xlsx) o CSV.")
    emails = {e.lower() for c in celdas for e in re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", c)} - {session["email"]}
    if not emails:
        raise Fallo("No se encontraron correos en el archivo.")
    with cursor_db() as cur:
        cur.execute("SELECT owner_email FROM boards WHERE id = %s AND borrado_en IS NULL", (board_id,))
        fila = cur.fetchone()
        if not fila or fila["owner_email"] != session["email"]:
            raise Fallo("Solo el propietario puede compartir.", 403)
        cur.execute("SELECT email FROM users WHERE email = ANY(%s)", (list(emails),))
        validos = [r["email"] for r in cur.fetchall()]
        for email in validos:
            cur.execute(
                """INSERT INTO collaborators (board_id, user_email, permission_level) VALUES (%s, %s, 'viewer')
                   ON CONFLICT (board_id, user_email) DO NOTHING""", (board_id, email),
            )
        cur.execute(
            """SELECT c.user_email, c.permission_level, u.first_name, u.last_name FROM collaborators c
               JOIN users u ON u.email = c.user_email WHERE c.board_id = %s""", (board_id,),
        )
        compartido = [dict(r) for r in cur.fetchall()]
    mensaje = f"{len(validos)} persona(s) invitada(s) como lectoras."
    if len(emails) > len(validos):
        mensaje += f" {len(emails) - len(validos)} correo(s) sin cuenta en FOCUX."
    _socketio.emit("permissions_updated", {"board_id": board_id}, room=str(board_id))
    return jsonify(success=True, message=mensaje, shared_with=compartido)


# --- Documentos y referencias -----------------------------------------------

COLUMNAS_DOCUMENTO = (
    "id, board_id, user_email, title, version, thumbnail_url, thumbnail_color, google_drive_file_id, "
    "(password IS NOT NULL AND password <> '') AS password, created_date"
)


def _documento(fila):
    doc = dict(fila)
    if not doc.get("google_drive_file_id"):
        doc["google_drive_file_id"] = f"/documents/{doc['id']}/file"
    return doc


@extra.get("/documents")
def listar_documentos():
    board_id = request.args.get("board_id")
    with cursor_db() as cur:
        exigir_acceso(cur, board_id)
        cur.execute(f"SELECT {COLUMNAS_DOCUMENTO} FROM documents WHERE board_id = %s ORDER BY id DESC", (board_id,))
        return jsonify(success=True, documents=[_documento(r) for r in cur.fetchall()])


@extra.post("/documents")
def crear_documento():
    archivo = request.files.get("pdf_file")
    titulo = request.form.get("title", "").strip()
    if not archivo or not titulo:
        raise Fallo("El título y el PDF son obligatorios.")
    contenido = archivo.read(MAX_PDF + 1)
    if len(contenido) > MAX_PDF:
        raise Fallo("El PDF supera el límite de 10 MB.")
    if not contenido.startswith(b"%PDF"):
        raise Fallo("El archivo no es un PDF válido.")
    board_id = request.form.get("board_id")
    password = request.form.get("password")
    with cursor_db() as cur:
        exigir_acceso(cur, board_id, editar=True)
        cur.execute(
            f"""INSERT INTO documents (board_id, user_email, title, version, thumbnail_url, thumbnail_color,
                                       password, created_date)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING {COLUMNAS_DOCUMENTO}""",
            (board_id, session["email"], titulo, request.form.get("version", "").strip(),
             url_web(request.form.get("thumbnail_url")), request.form.get("thumbnail_color", ""),
             cifrar(password) if password else None, ahora()),
        )
        doc = _documento(cur.fetchone())
        cur.execute("INSERT INTO document_files (document_id, content) VALUES (%s, %s)", (doc["id"], contenido))
    return jsonify(success=True, document=doc), 201


def _buscar_documento(cur, doc_id, editar=False):
    cur.execute("SELECT * FROM documents WHERE id = %s", (doc_id,))
    doc = cur.fetchone()
    if not doc:
        raise Fallo("Documento no encontrado.", 404)
    exigir_acceso(cur, doc["board_id"], editar)
    return doc


PAGINA_CLAVE = """<!DOCTYPE html><html lang="es"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Documento protegido · Focux</title>
<link rel="icon" href="/favicon.ico">
<link rel="stylesheet" href="/static/focux.css"><body class="fx-centrado"><form method="post" class="fx-tarjeta">
<span class="fx-marca"><img src="/static/logo-texto.svg" alt="FOCUX"></span><h1>Documento protegido</h1><p>Escribe la contraseña para abrirlo.</p>
<input type="password" name="clave" aria-label="Contraseña" autofocus required>
<p class="fx-error" role="alert">@@ERROR@@</p><button class="fx-boton">Abrir documento</button></form></body></html>"""


@extra.route("/documents/<int:doc_id>/file", methods=["GET", "POST"])
def abrir_documento(doc_id):
    with cursor_db() as cur:
        doc = _buscar_documento(cur, doc_id)
        if doc["password"]:
            if request.method == "GET":
                return PAGINA_CLAVE.replace("@@ERROR@@", "")
            if excede_limite(f"doc:{doc_id}:{session['email']}", 10, 300):
                return PAGINA_CLAVE.replace("@@ERROR@@", "Demasiados intentos. Espera unos minutos."), 429
            if not password_correcta(doc["password"], request.form.get("clave")):
                return PAGINA_CLAVE.replace("@@ERROR@@", "Contraseña incorrecta."), 403
        cur.execute("SELECT content FROM document_files WHERE document_id = %s", (doc_id,))
        fila = cur.fetchone()
        if not fila:
            raise Fallo("El archivo no está disponible.", 404)
        return Response(bytes(fila["content"]), mimetype="application/pdf", headers={
            "Content-Disposition": "inline", "X-Content-Type-Options": "nosniff", "Cache-Control": "private, no-store",
        })


@extra.patch("/documents/<int:doc_id>/cover")
def cambiar_portada(doc_id):
    datos = cuerpo()
    with cursor_db() as cur:
        doc = _buscar_documento(cur, doc_id, editar=True)
        clave = datos.get("password")
        guardada = cifrar(clave) if clave else doc["password"]
        if guardada and not esta_cifrada(guardada):
            guardada = cifrar(guardada)
        cur.execute(
            f"UPDATE documents SET thumbnail_url = %s, password = %s WHERE id = %s RETURNING {COLUMNAS_DOCUMENTO}",
            (url_web(datos.get("url")), guardada, doc_id),
        )
        return jsonify(success=True, document=_documento(cur.fetchone()))


@extra.delete("/documents/<int:doc_id>")
def eliminar_documento(doc_id):
    with cursor_db() as cur:
        _buscar_documento(cur, doc_id, editar=True)
        cur.execute("DELETE FROM document_files WHERE document_id = %s", (doc_id,))
        cur.execute("DELETE FROM documents WHERE id = %s", (doc_id,))
    return jsonify(success=True, message="Documento eliminado.")


@extra.get("/references")
def listar_referencias():
    board_id = request.args.get("board_id")
    with cursor_db() as cur:
        exigir_acceso(cur, board_id)
        cur.execute("SELECT * FROM board_references WHERE board_id = %s ORDER BY id DESC", (board_id,))
        return jsonify(success=True, references=[dict(r) for r in cur.fetchall()])


@extra.post("/references")
def crear_referencia():
    datos = cuerpo()
    titulo, url = str(datos.get("title") or "").strip(), url_web(datos.get("url"), obligatoria=True)
    if not titulo:
        raise Fallo("Escribe un título.")
    with cursor_db() as cur:
        exigir_acceso(cur, datos.get("board_id"), editar=True)
        cur.execute(
            """INSERT INTO board_references (board_id, user_email, title, url, created_date)
               VALUES (%s, %s, %s, %s, %s) RETURNING *""",
            (datos["board_id"], session["email"], titulo, url, ahora()),
        )
        return jsonify(success=True, reference=dict(cur.fetchone())), 201


@extra.route("/references/<int:ref_id>", methods=["PUT", "DELETE"])
def modificar_referencia(ref_id):
    datos = cuerpo()
    with cursor_db() as cur:
        cur.execute("SELECT board_id FROM board_references WHERE id = %s", (ref_id,))
        fila = cur.fetchone()
        if not fila:
            raise Fallo("Referencia no encontrada.", 404)
        exigir_acceso(cur, fila["board_id"], editar=True)
        if request.method == "DELETE":
            cur.execute("DELETE FROM board_references WHERE id = %s", (ref_id,))
            return jsonify(success=True)
        titulo = str(datos.get("title") or "").strip()
        if not titulo:
            raise Fallo("Escribe un título.")
        cur.execute(
            "UPDATE board_references SET title = %s, url = %s WHERE id = %s RETURNING *",
            (titulo, url_web(datos.get("url"), obligatoria=True), ref_id),
        )
        return jsonify(success=True, reference=dict(cur.fetchone()))


# --- Notificaciones ---------------------------------------------------------

@extra.get("/notifications/pending")
def notificaciones_pendientes():
    with cursor_db() as cur:
        cur.execute(
            """SELECT id, title, message, type, created_at FROM user_notifications
               WHERE user_email = %s AND viewed_at IS NULL ORDER BY id LIMIT 50""", (session["email"],),
        )
        pendientes = [
            {**{k: r[k] for k in ("id", "title", "message", "type")}, "timestamp": r["created_at"].isoformat()}
            for r in cur.fetchall()
        ]
    return jsonify(success=True, notifications=pendientes)


@extra.post("/notifications/viewed")
def notificaciones_vistas():
    with cursor_db() as cur:
        cur.execute(
            "UPDATE user_notifications SET viewed_at = now() WHERE user_email = %s AND viewed_at IS NULL",
            (session["email"],),
        )
    return jsonify(success=True)


@extra.delete("/admin/notifications/<int:notif_id>")
def eliminar_notificacion(notif_id):
    with cursor_db() as cur:
        cur.execute(
            "DELETE FROM user_notifications WHERE admin_notification_id = %s RETURNING id, user_email", (notif_id,),
        )
        borradas = cur.fetchall()
        cur.execute("DELETE FROM admin_notifications WHERE id = %s", (notif_id,))
    for fila in borradas:
        _socketio.emit("notification_deleted", {"id": fila["id"]}, room=fila["user_email"])
    return jsonify(success=True)


# --- Telegram ---------------------------------------------------------------

@extra.post("/telegram/connect")
def conectar_telegram():
    chat_id = str(cuerpo().get("chat_id") or "").strip()
    if not re.fullmatch(r"-?\d{4,20}", chat_id):
        raise Fallo("El Chat ID debe ser un número.")
    if not enviar_telegram(chat_id, "✅ Tu cuenta de Focux quedó conectada."):
        raise Fallo("No se pudo escribir a ese Chat ID. Abre primero el bot en Telegram y pulsa Iniciar.")
    with cursor_db() as cur:
        cur.execute("UPDATE users SET telegram_chat_id = %s WHERE email = %s", (chat_id, session["email"]))
    return jsonify(success=True, message="Telegram conectado.")


def _destinatarios_telegram(cur, datos):
    sql, valores = "SELECT telegram_chat_id FROM users WHERE COALESCE(telegram_chat_id, '') <> ''", ()
    modo = datos.get("target_mode")
    if modo == "database":
        sql, valores = sql + " AND manager_id = %s", (datos.get("target_value"),)
    elif modo == "specific":
        sql, valores = sql + " AND email = ANY(%s)", ([normalizar(e) for e in datos.get("target_emails") or []],)
    elif modo != "all":
        raise Fallo("Elige a quién enviar el mensaje.")
    cur.execute(sql, valores)
    return [r["telegram_chat_id"] for r in cur.fetchall()]


@extra.post("/telegram/notify-advanced")
def enviar_telegram_masivo():
    datos = cuerpo()
    mensaje = str(datos.get("message") or "").strip()
    if not mensaje:
        raise Fallo("El mensaje está vacío.")
    if not os.getenv("TELEGRAM_BOT_TOKEN"):
        raise Fallo("Falta configurar TELEGRAM_BOT_TOKEN en el servidor.", 503)
    imagen = url_web(datos.get("image_url"))
    with cursor_db() as cur:
        chats = _destinatarios_telegram(cur, datos)
    enviados = sum(enviar_telegram(c, mensaje, imagen) for c in chats)
    return jsonify(success=True, sent_count=enviados, message=f"Enviado a {enviados} de {len(chats)} usuarios.")


@extra.post("/telegram/test-message")
def probar_telegram():
    datos = cuerpo()
    chat = os.getenv("TELEGRAM_TEST_CHAT_ID")
    if not chat:
        raise Fallo("Para enviar pruebas, define TELEGRAM_TEST_CHAT_ID en el servidor con tu Chat ID.")
    if not enviar_telegram(chat, str(datos.get("message") or "Prueba de Focux"), url_web(datos.get("image_url"))):
        raise Fallo("Telegram no aceptó el mensaje de prueba.", 502)
    return jsonify(success=True)


@extra.get("/admin/telegram/diagnose")
def diagnosticar_telegram():
    with cursor_db() as cur:
        cur.execute("""SELECT COUNT(*) AS total, COUNT(NULLIF(telegram_chat_id, '')) AS conectados FROM users""")
        fila = cur.fetchone()
    return jsonify(success=True, diagnosis={
        "table_exists": True, "bot_configured": bool(os.getenv("TELEGRAM_BOT_TOKEN")),
        "active_connections": fila["conectados"], "total_connections": fila["total"],
    })


# --- Administración ---------------------------------------------------------

@extra.post("/admin/assistants/generate-with-ai")
@limitar_ia
def crear_asistente_con_ia():
    peticion = str(cuerpo().get("prompt") or "").strip()
    if not peticion:
        raise Fallo("Describe el asistente que necesitas.")
    opciones = [{"name": a["profile"], "prompt": a["prompt"]} for a in ia.sugerir_asistentes(peticion)]
    return jsonify(success=True, options=opciones)


@extra.post("/admin/user/set-expiry")
def cambiar_expiracion():
    datos = cuerpo()
    fecha = str(datos.get("expiry_date") or "").strip()
    if fecha:
        try:
            datetime.strptime(fecha, "%Y-%m-%d")
        except ValueError:
            raise Fallo("Fecha no válida.")
    with cursor_db() as cur:
        cur.execute(
            "UPDATE users SET access_expires_on = %s WHERE email = %s", (fecha or None, normalizar(datos.get("email"))),
        )
        if cur.rowcount == 0:
            raise Fallo("Usuario no encontrado.", 404)
    return jsonify(success=True, message="Expiración actualizada.")


@extra.delete("/admin/user/delete")
def eliminar_usuario():
    import chat  # chat usa este módulo

    email = normalizar(cuerpo().get("email"))
    with cursor_db() as cur:
        cur.execute("DELETE FROM users WHERE email = %s", (email,))
        if cur.rowcount == 0:
            raise Fallo("Usuario no encontrado.", 404)
        cur.execute("DELETE FROM boards WHERE owner_email = %s", (email,))
        cur.execute("DELETE FROM collaborators WHERE user_email = %s", (email,))
        cur.execute("DELETE FROM assistant_sharing WHERE user_email = %s", (email,))
        cur.execute("DELETE FROM assistants WHERE owner_email = %s", (email,))
        cur.execute("DELETE FROM user_notifications WHERE user_email = %s", (email,))
        chat.olvidar(cur, email)
    return jsonify(success=True, message="Usuario eliminado.")


def _nombre_base(datos):
    nombre = str(datos.get("db_name") or "").strip()
    if not re.fullmatch(r"[\w .-]{1,60}", nombre):
        raise Fallo("Nombre de base no válido.")
    return nombre


@extra.route("/admin/databases", methods=["GET"])
def listar_bases():
    with cursor_db() as cur:
        cur.execute("""SELECT manager_id AS name FROM users WHERE COALESCE(manager_id, '') <> ''
                       UNION SELECT manager_id FROM manager_settings ORDER BY 1""")
        return jsonify(success=True, databases=[dict(r) for r in cur.fetchall()])


@extra.post("/admin/database/create")
def crear_base():
    datos = cuerpo()
    nombre = _nombre_base(datos)
    if not password_admin_correcta(datos.get("password")):
        raise Fallo("La contraseña de administrador no es correcta.", 403)
    with cursor_db() as cur:
        cur.execute("INSERT INTO manager_settings (manager_id) VALUES (%s) ON CONFLICT DO NOTHING", (nombre,))
        if cur.rowcount == 0:
            raise Fallo("Ya existe una base con ese nombre.", 409)
    return jsonify(success=True, message=f"Base «{nombre}» creada."), 201


@extra.delete("/admin/database/delete")
def eliminar_base():
    nombre = _nombre_base(cuerpo())
    with cursor_db() as cur:
        cur.execute("SELECT COUNT(*) AS n FROM users WHERE manager_id = %s", (nombre,))
        usuarios = cur.fetchone()["n"]
        if usuarios:
            raise Fallo(f"Tiene {usuarios} usuario(s). Elimínalos primero desde Usuarios.", 409)
        cur.execute("DELETE FROM manager_settings WHERE manager_id = %s", (nombre,))
    return jsonify(success=True, message="Base eliminada.")


@extra.post("/admin/database/background")
def fondo_base():
    datos = cuerpo()
    with cursor_db() as cur:
        cur.execute(
            """INSERT INTO manager_settings (manager_id, background_url) VALUES (%s, %s)
               ON CONFLICT (manager_id) DO UPDATE SET background_url = EXCLUDED.background_url""",
            (_nombre_base(datos), url_web(datos.get("background_url"))),
        )
    return jsonify(success=True, message="Fondo guardado.")


@extra.post("/admin/database/backup")
def respaldar_base():
    """Copia descargable de usuarios, tableros y notas, sin contraseñas."""
    nombre = _nombre_base(cuerpo())
    with cursor_db() as cur:
        cur.execute(
            """SELECT email, first_name, last_name, registration_date, last_login, access_expires_on
               FROM users WHERE manager_id = %s ORDER BY id""", (nombre,),
        )
        usuarios = [dict(r) for r in cur.fetchall()]
        emails = [u["email"] for u in usuarios]
        cur.execute("SELECT * FROM boards WHERE owner_email = ANY(%s) ORDER BY id", (emails,))
        tableros = [dict(r) for r in cur.fetchall()]
        cur.execute("SELECT * FROM notes WHERE board_id = ANY(%s) ORDER BY id", ([t["id"] for t in tableros],))
        notas = [dict(r) for r in cur.fetchall()]
    contenido = json.dumps(
        {"base": nombre, "fecha": ahora(), "usuarios": usuarios, "tableros": tableros, "notas": notas},
        ensure_ascii=False, indent=2, default=str,
    )
    return Response(contenido, mimetype="application/json")


@extra.get("/admin/cuentas/respaldo")
def respaldar_cuentas():
    with cursor_db() as cur:
        return Response(mantenimiento.respaldar_cuentas(cur), mimetype="application/json")


@extra.post("/admin/cuentas/borrar-todas")
def borrar_todas_las_cuentas():
    """No se puede deshacer: pide la contraseña de administrador y escribir la confirmación."""
    datos = cuerpo()
    if excede_limite(f"borrar-cuentas:{request.remote_addr}", 5, 300):
        raise Fallo("Demasiados intentos. Espera unos minutos.", 429)
    if str(datos.get("confirmacion") or "").strip().upper() != "BORRAR TODO":
        raise Fallo("Escribe BORRAR TODO para confirmar.")
    if not password_admin_correcta(datos.get("password")):
        raise Fallo("La contraseña de administrador no es correcta.", 403)
    with cursor_db() as cur:
        cuentas = mantenimiento.borrar_todas_las_cuentas(cur)
    return jsonify(success=True, message=f"Se borraron {cuentas} cuentas con sus tableros y chats.")


@extra.delete("/admin/focux-view/delete-<tipo>")
def eliminar_desde_admin(tipo):
    datos = cuerpo()
    with cursor_db() as cur:
        if tipo == "board":
            cur.execute("DELETE FROM boards WHERE id = %s", (datos.get("boardId"),))
        elif tipo == "note":
            cur.execute("DELETE FROM notes WHERE id = %s", (datos.get("noteId"),))
        elif tipo == "card":
            cur.execute("SELECT board_data FROM boards WHERE id = %s FOR UPDATE", (datos.get("boardId"),))
            fila = cur.fetchone()
            if not fila:
                raise Fallo("Tablero no encontrado.", 404)
            tablero = fila["board_data"] or {}
            restantes = [c for c in tablero.get("cards", []) if str(c.get("id")) != str(datos.get("cardId"))]
            if len(restantes) == len(tablero.get("cards", [])):
                raise Fallo("Tarjeta no encontrada.", 404)
            tablero["cards"] = restantes
            cur.execute(
                "UPDATE boards SET board_data = %s, updated_date = %s WHERE id = %s",
                (json.dumps(tablero), ahora(), datos["boardId"]),
            )
        else:
            raise Fallo("Elemento no válido.", 404)
        if cur.rowcount == 0:
            raise Fallo("Ya no existe.", 404)
    if tipo == "card":
        _socketio.emit(
            "card_deleted", {"board_id": datos["boardId"], "card_id": datos["cardId"]}, room=str(datos["boardId"]),
        )
    return jsonify(success=True, message="Eliminado correctamente.")


@extra.get("/admin/ai/get-saved-board/<int:board_id>")
def cargar_tablero_guardado(board_id):
    with cursor_db() as cur:
        cur.execute("SELECT board_data FROM ia_boards WHERE id = %s", (board_id,))
        fila = cur.fetchone()
    if not fila:
        raise Fallo("Tablero no encontrado.", 404)
    return jsonify(success=True, board={**(fila["board_data"] or {}), "id": board_id})


@extra.delete("/admin/ai/delete-saved-board/<int:board_id>")
def eliminar_tablero_guardado(board_id):
    with cursor_db() as cur:
        cur.execute("DELETE FROM ia_boards WHERE id = %s", (board_id,))
    return jsonify(success=True)


@extra.post("/admin/send-notification")
def enviar_notificacion():
    datos = cuerpo()
    titulo, mensaje = str(datos.get("title") or "").strip(), str(datos.get("message") or "").strip()
    destino = datos.get("target") or {}
    if not titulo or not mensaje:
        raise Fallo("El título y el mensaje son obligatorios.")
    sql, valores = "SELECT email, telegram_chat_id FROM users", ()
    if destino.get("mode") == "database":
        sql, valores = sql + " WHERE manager_id = %s", (destino.get("value"),)
    elif destino.get("mode") == "users":
        sql, valores = sql + " WHERE email = ANY(%s)", ([normalizar(e) for e in destino.get("value") or []],)
    elif destino.get("mode") != "all":
        raise Fallo("Elige a quién enviar la notificación.")
    with cursor_db() as cur:
        cur.execute(sql, valores)
        usuarios = cur.fetchall()
        if not usuarios:
            raise Fallo("No hay usuarios en ese grupo.", 404)
        cur.execute(
            """INSERT INTO admin_notifications (title, message, target_info, sent_by)
               VALUES (%s, %s, %s, 'admin') RETURNING id""", (titulo, mensaje, json.dumps(destino)),
        )
        avisos = crear_notificaciones(cur, [u["email"] for u in usuarios], titulo, mensaje, "admin", cur.fetchone()["id"])
    for email, aviso in avisos:
        _socketio.emit("new_notification", aviso, room=email)
    enviados = 0
    if os.getenv("TELEGRAM_BOT_TOKEN"):
        enviados = sum(
            enviar_telegram(u["telegram_chat_id"], f"<b>{titulo}</b>\n\n{mensaje}")
            for u in usuarios if u["telegram_chat_id"]
        )
    return jsonify(
        success=True, sent_count=enviados,
        message=f"Enviada a {len(usuarios)} usuario(s), {enviados} también por Telegram.",
    )
