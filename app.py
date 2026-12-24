# ############################################################################
# # FOCUX APP - VERSIÓN FINAL Y COMPLETA PARA RENDER Y POSTGRESQL            #
# ############################################################################

from gevent import monkey
monkey.patch_all()

import os
import html
import json
import re
import sys
import time
import traceback
from datetime import datetime, timezone, timedelta
from flask import Flask, jsonify, render_template, request, session
from flask_socketio import SocketIO, join_room, leave_room, emit
import psycopg2
import psycopg2.extras
from dotenv import load_dotenv
from werkzeug.middleware.proxy_fix import ProxyFix

# Cargar variables de entorno
load_dotenv()

# Sin esto, los avisos y errores tardan en aparecer en los Logs de Render.
sys.stdout.reconfigure(line_buffering=True)

import ia
import cambios
import cuenta
import herramientas  # noqa: F401  (agrega sus rutas a rutas_extra)
import mantenimiento
import planes
import programadas
import rutas_extra
import seguridad
import tablero_ia
import avisos
from avisos import crear_notificaciones, enviar_telegram
from db import get_db_connection

# ############################################################################
# # SECCIÓN 1: CONFIGURACIÓN DE LA APLICACIÓN Y VARIABLES GLOBALES           #
# ############################################################################

app = Flask(__name__, template_folder='templates')
app.json.ensure_ascii = False
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
seguridad.configurar(app)
socketio = SocketIO(app, async_mode='gevent')
rutas_extra.registrar(app, socketio)

ZONA_COLOMBIA = timezone(timedelta(hours=-5))
active_users = {}


@app.after_request
def ajustar_cabeceras(respuesta):
    """Caché larga para los archivos estáticos y cabeceras básicas de seguridad."""
    if request.path.startswith('/static/vendor/'):
        respuesta.headers['Cache-Control'] = 'public, max-age=2592000'
    respuesta.headers.setdefault('X-Content-Type-Options', 'nosniff')
    respuesta.headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
    respuesta.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    return respuesta

# ############################################################################
# # SECCIÓN 2: MANEJO DE LA BASE DE DATOS                                    #
# ############################################################################


def init_db():
    """Inicializa el esquema completo de la base de datos PostgreSQL."""
    commands = [
        """
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY, first_name TEXT, last_name TEXT, email TEXT UNIQUE NOT NULL,
            password TEXT, registration_date TEXT, last_login TEXT, manager_id TEXT, access_expires_on TEXT,
            telegram_chat_id TEXT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS boards (
            id SERIAL PRIMARY KEY, owner_email TEXT, name TEXT, board_data JSONB,
            created_date TEXT, updated_date TEXT, category TEXT
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS collaborators (
            board_id INTEGER NOT NULL REFERENCES boards(id) ON DELETE CASCADE,
            user_email TEXT NOT NULL, permission_level TEXT NOT NULL DEFAULT 'editor',
            PRIMARY KEY (board_id, user_email)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS conversations (
            id TEXT PRIMARY KEY, participants_json TEXT, last_ts TEXT
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS assistants (
            id TEXT PRIMARY KEY,
            name TEXT,
            avatar_url TEXT,
            description TEXT,
            prompt TEXT,
            knowledge_base TEXT,
            is_public INTEGER DEFAULT 0
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS assistant_sharing (
            assistant_id TEXT NOT NULL REFERENCES assistants(id) ON DELETE CASCADE,
            user_email TEXT NOT NULL,
            PRIMARY KEY (assistant_id, user_email)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS direct_messages (
            id SERIAL PRIMARY KEY, conv_id TEXT REFERENCES conversations(id) ON DELETE CASCADE,
            ts TEXT, sender_email TEXT, receiver_email TEXT, text TEXT, is_read INTEGER DEFAULT 0
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS board_chats (
            id SERIAL PRIMARY KEY,
            board_id INTEGER REFERENCES boards(id) ON DELETE CASCADE,
            user_email TEXT,
            user_name TEXT,
            message TEXT,
            timestamp TEXT
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS focux_messages (
            id TEXT PRIMARY KEY, title TEXT, content TEXT, color TEXT, image_url TEXT,
            button_text TEXT, button_url TEXT, is_active INTEGER DEFAULT 0,
            start_date TEXT, end_date TEXT, target_info TEXT
        )
        """,
        # --- INICIO: NUEVAS TABLAS PARA EL PANEL DE ADMIN ---
        """
        CREATE TABLE IF NOT EXISTS admin_notifications (
            id SERIAL PRIMARY KEY,
            title TEXT NOT NULL,
            message TEXT NOT NULL,
            target_info JSONB,
            timestamp TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
            sent_by TEXT,
            viewed_count INTEGER DEFAULT 0
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS ia_boards (
            id SERIAL PRIMARY KEY,
            name TEXT NOT NULL,
            board_data JSONB,
            created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS manager_settings (
            manager_id TEXT PRIMARY KEY,
            logo_url TEXT,
            background_url TEXT
        )
        """,
        # --- FIN: NUEVAS TABLAS PARA EL PANEL DE ADMIN ---
        """
        CREATE TABLE IF NOT EXISTS notes (
            id SERIAL PRIMARY KEY, board_id INTEGER REFERENCES boards(id) ON DELETE CASCADE,
            user_email TEXT, content TEXT, color TEXT, created_date TEXT, updated_date TEXT
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS documents (
            id SERIAL PRIMARY KEY, board_id INTEGER REFERENCES boards(id) ON DELETE CASCADE,
            user_email TEXT, title TEXT, version TEXT, thumbnail_url TEXT, thumbnail_color TEXT,
            google_drive_file_id TEXT, password TEXT, created_date TEXT
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS document_files (
            document_id INTEGER PRIMARY KEY REFERENCES documents(id) ON DELETE CASCADE, content BYTEA NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS board_references (
            id SERIAL PRIMARY KEY, board_id INTEGER REFERENCES boards(id) ON DELETE CASCADE,
            user_email TEXT, title TEXT, url TEXT, created_date TEXT
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS user_notifications (
            id SERIAL PRIMARY KEY, user_email TEXT NOT NULL, title TEXT, message TEXT, type TEXT,
            admin_notification_id INTEGER, created_at TIMESTAMPTZ DEFAULT now(), viewed_at TIMESTAMPTZ
        )
        """
    ]
    
    conn = None
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        for command in commands:
            # Cada tabla se guarda por separado: si una falla, las demás sí quedan creadas.
            try:
                cur.execute(command)
                conn.commit()
            except psycopg2.Error as e:
                conn.rollback()
                print(f"🚨 No se pudo crear una tabla: {e}\n{command}")
        cur.close()
        print("✅ Esquema de PostgreSQL (con tablas de admin) verificado/creado exitosamente.")
    except Exception as error:
        print(f"🚨 Error al inicializar la base de datos: {error}")
        if conn: conn.rollback()
    finally:
        if conn: conn.close()


def migrate_database():
    """Añade columnas faltantes a tablas existentes para asegurar compatibilidad."""
    migrations = [
        # Una base creada con una versión anterior puede no tener todas las columnas del registro.
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS first_name TEXT;",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS last_name TEXT;",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS registration_date TEXT;",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login TEXT;",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS manager_id TEXT;",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS access_expires_on TEXT;",
        "ALTER TABLE users ALTER COLUMN password TYPE TEXT;",
        "ALTER TABLE boards ADD COLUMN IF NOT EXISTS created_date TEXT;",
        "ALTER TABLE boards ADD COLUMN IF NOT EXISTS updated_date TEXT;",
        "ALTER TABLE boards ADD COLUMN IF NOT EXISTS category TEXT;",
        "ALTER TABLE collaborators ADD COLUMN IF NOT EXISTS permission_level TEXT NOT NULL DEFAULT 'editor';",
        # Falla mientras existan correos repetidos; se crea al limpiar las cuentas.
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_correo_unico ON users (LOWER(TRIM(email)));",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS telegram_chat_id TEXT NULL;",
        "ALTER TABLE documents ADD COLUMN IF NOT EXISTS user_email TEXT;",
        "ALTER TABLE documents ADD COLUMN IF NOT EXISTS version TEXT;",
        "ALTER TABLE documents ADD COLUMN IF NOT EXISTS thumbnail_url TEXT;",
        "ALTER TABLE documents ADD COLUMN IF NOT EXISTS thumbnail_color TEXT;",
        "ALTER TABLE documents ADD COLUMN IF NOT EXISTS google_drive_file_id TEXT;",
        "ALTER TABLE documents ADD COLUMN IF NOT EXISTS password TEXT;",
        "ALTER TABLE documents ADD COLUMN IF NOT EXISTS created_date TEXT;",
        "CREATE INDEX IF NOT EXISTS idx_collaborators_email ON collaborators (user_email);",
        "CREATE INDEX IF NOT EXISTS idx_boards_owner ON boards (owner_email);",
        "CREATE INDEX IF NOT EXISTS idx_dm_conv ON direct_messages (conv_id, ts);",
        "CREATE INDEX IF NOT EXISTS idx_dm_receiver ON direct_messages (receiver_email, is_read);",
        "CREATE INDEX IF NOT EXISTS idx_board_chats ON board_chats (board_id, timestamp);",
        "CREATE INDEX IF NOT EXISTS idx_notes_board ON notes (board_id);",
        "CREATE INDEX IF NOT EXISTS idx_user_notif ON user_notifications (user_email, viewed_at);",
        *planes.MIGRACIONES,
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS avisos JSONB;",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS correo_pendiente BOOLEAN NOT NULL DEFAULT FALSE;",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS calendario_clave TEXT;",
        "ALTER TABLE boards ADD COLUMN IF NOT EXISTS enlace_publico TEXT;",
        "ALTER TABLE boards ADD COLUMN IF NOT EXISTS borrado_en TIMESTAMPTZ;",
        "ALTER TABLE boards ADD COLUMN IF NOT EXISTS colaboradores_previos JSONB;",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_boards_enlace ON boards (enlace_publico);",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_calendario ON users (calendario_clave);",
        """CREATE TABLE IF NOT EXISTS papelera (
            id SERIAL PRIMARY KEY, board_id INTEGER NOT NULL REFERENCES boards(id) ON DELETE CASCADE,
            card JSONB NOT NULL, titulo TEXT, borrado_por TEXT, borrado_en TIMESTAMPTZ NOT NULL DEFAULT now()
        );""",
        "CREATE INDEX IF NOT EXISTS idx_papelera_board ON papelera (board_id);",
        """CREATE TABLE IF NOT EXISTS actividad (
            id SERIAL PRIMARY KEY, board_id INTEGER NOT NULL REFERENCES boards(id) ON DELETE CASCADE,
            card_id TEXT, titulo TEXT, tipo TEXT, autor TEXT, fecha TIMESTAMPTZ NOT NULL DEFAULT now()
        );""",
        "CREATE INDEX IF NOT EXISTS idx_actividad_board ON actividad (board_id, fecha);",
        """CREATE TABLE IF NOT EXISTS enlaces_correo (
            huella TEXT PRIMARY KEY, email TEXT NOT NULL, tipo TEXT NOT NULL, vence TIMESTAMPTZ NOT NULL
        );""",
        "CREATE TABLE IF NOT EXISTS envios (clave TEXT PRIMARY KEY, fecha TIMESTAMPTZ NOT NULL DEFAULT now());",
    ]
    conn = None
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        for command in migrations:
            try:
                cur.execute(command)
                conn.commit()
            except psycopg2.Error as e:
                print(f"⚠️  Advertencia al ejecutar migración '{command}': {e}")
                conn.rollback() # Revierte la transacción fallida
        conn.commit()
        cur.close()
    except Exception as error:
        print(f"🚨 Error durante la migración de la base de datos: {error}")
        if conn: conn.rollback()
    finally:
        if conn: conn.close()


def check_editor_permission(conn, board_id, email):
    """Función auxiliar para verificar si un usuario es editor de un tablero."""
    with conn.cursor() as cursor:
        cursor.execute(
            "SELECT 1 FROM collaborators WHERE board_id = %s AND user_email = %s AND permission_level = 'editor'",
            (board_id, email)
        )
        return cursor.fetchone() is not None


def tiene_acceso(board_id, email):
    """True si el usuario colabora en el tablero, con cualquier permiso."""
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("SELECT 1 FROM collaborators WHERE board_id = %s AND user_email = %s", (board_id, email))
            return cursor.fetchone() is not None
    finally:
        conn.close()


def en_sala(board_id):
    """True si esta conexión entró al tablero, algo que solo se permite con acceso."""
    actual = active_users.get(request.sid)
    return bool(board_id and actual and str(actual.get('board_id')) == str(board_id))


SOLO_EDITORES = {'card_moved', 'card_created', 'board_changes', 'columns_reordered', 'column_created', 'column_deleted', 'column_updated'}


def retransmitir(evento, data, desde=None):
    """Reenvía un evento al resto de personas que están en el mismo tablero."""
    board_id = data.get('board_id')
    if not en_sala(board_id):
        return
    if (desde or evento) in SOLO_EDITORES:
        conn = get_db_connection()
        try:
            if not check_editor_permission(conn, board_id, session.get('email')):
                return
        finally:
            conn.close()
    emit(evento, {**data, 'email': session.get('email')}, room=str(board_id), include_self=False)


# ############################################################################
# # SECCIÓN 3: ENDPOINTS DE LA APLICACIÓN                                    #
# ############################################################################

@app.route('/', methods=['GET'])
@app.route('/index.html', methods=['GET'])
@app.route('/Index.html', methods=['GET'])
def serve_index():
    return render_template('Index.html')

@app.route('/Tablero.html', methods=['GET'])
def serve_tablero():
    return render_template('Tablero.html')

@app.route('/health', methods=['GET'])
def health_check():
    return jsonify(success=True, message="Servidor Focux funcionando")

@app.route('/admin/available-databases', methods=['GET'])
def get_available_databases():
    nombres = {"Principal"}
    if session.get('admin'):
        conn = get_db_connection()
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT manager_id FROM users UNION SELECT manager_id FROM manager_settings")
                nombres.update(row['manager_id'] for row in cur.fetchall() if row['manager_id'])
        finally:
            conn.close()
    return jsonify(success=True, databases=[{"filename": n, "display_name": n} for n in sorted(nombres)])

def correo_repetido():
    return jsonify(success=False, duplicate=True, message="Ya existe una cuenta con este correo. Inicia sesión."), 409


@app.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    email = seguridad.normalizar(data.get('email'))
    first_name = str(data.get('firstName') or '').strip()[:80]
    last_name = str(data.get('lastName') or '').strip()[:80]
    password = str(data.get('password') or '')
    if not re.fullmatch(r'[\w.+-]+@[\w-]+(\.[\w-]+)+', email):
        return jsonify(success=False, message="Escribe un correo válido."), 400
    if not first_name or re.search(r'[<>"]', first_name + last_name):
        return jsonify(success=False, message="Escribe un nombre válido."), 400
    if len(password) < 8:
        return jsonify(success=False, message="La contraseña debe tener al menos 8 caracteres."), 400
    if password != data.get('confirmPassword'):
        return jsonify(success=False, message="Las contraseñas no coinciden."), 400
    if seguridad.excede_limite(f"registro:{request.remote_addr}", 20, 3600):
        return jsonify(success=False, message="Demasiados registros. Inténtalo más tarde."), 429

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM users WHERE LOWER(TRIM(email)) = %s", (email,))
        if cursor.fetchone():
            return correo_repetido()

        now = datetime.now(timezone.utc).isoformat()
        cursor.execute(
            "INSERT INTO users (first_name, last_name, email, password, registration_date, manager_id) VALUES (%s, %s, %s, %s, %s, %s)",
            (first_name, last_name, email, seguridad.cifrar(password), now, "Principal")
        )
        
        # --- LÍNEA MODIFICADA ---
        default_board_data = {
            "columns": [
                {"id": "col-1", "title": "Por hacer (To Do)", "color": "bg-red-200"},
                {"id": "col-2", "title": "En proceso (In Progress)", "color": "bg-yellow-200"},
                {"id": "col-3", "title": "En revisión (In Review)", "color": "bg-indigo-200"},
                {"id": "col-4", "title": "Hecho (Done)", "color": "bg-green-200"}
            ], "cards": [], "boardOptions": {}
        }
        # ------------------------

        cursor.execute(
            "INSERT INTO boards (owner_email, name, board_data, created_date, updated_date, category) VALUES (%s, %s, %s, %s, %s, %s) RETURNING id",
            (email, "Mi Primer Tablero", json.dumps(default_board_data), now, now, "Personal")
        )
        board_id = cursor.fetchone()['id']
        
        cursor.execute("INSERT INTO collaborators (board_id, user_email, permission_level) VALUES (%s, %s, %s)", (board_id, email, 'editor'))
        
        conn.commit()
        confirmar = cuenta.pedir_confirmacion(email, first_name)
        return jsonify(success=True, message="Registro exitoso", confirmar=confirmar), 201
    except psycopg2.errors.UniqueViolation as e:
        conn.rollback()
        if 'email' in str(e) or 'correo' in str(e):
            # Dos registros con el mismo correo al mismo tiempo.
            return correo_repetido()
        mensaje, codigo = mantenimiento.explicar_error_de_base(e)
        return jsonify(success=False, message=mensaje), codigo
    except Exception as e:
        if conn and not conn.closed: conn.rollback()
        print(f"🚨 ERROR en /register: {e}")
        mensaje, codigo = mantenimiento.explicar_error_de_base(e)
        return jsonify(success=False, message=mensaje), codigo
    finally:
        if conn: conn.close()


@app.route('/assistants', methods=['GET'])
def get_assistants():
    """Obtiene la lista de asistentes disponibles para un usuario."""
    email = request.args.get('email', '').lower().strip()
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Los públicos, los compartidos con el usuario y los que él creó (estos van primero)
        cursor.execute(f"""
            SELECT a.*, a.owner_email IS NOT NULL AS propio FROM assistants a
            WHERE {planes.ACCESO_ASISTENTE} ORDER BY propio DESC, LOWER(a.name)
        """, {'email': email})

        assistants = []
        for row in cursor.fetchall():
            assistant = dict(row)
            if not assistant['propio']:
                # Las instrucciones de los asistentes del administrador no salen del servidor.
                assistant.pop('prompt')
                assistant.pop('knowledge_base')
            assistants.append(assistant)
        return jsonify(success=True, assistants=assistants)
        
    except Exception as e:
        print(f"🚨 ERROR en GET /assistants: {e}")
        traceback.print_exc()
        return jsonify(success=False, message="Error interno del servidor al cargar asistentes."), 500
    finally:
        if conn: conn.close()


@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    email = seguridad.normalizar(data.get('email'))
    password = str(data.get('password') or '')
    if seguridad.excede_limite(f"login:{request.remote_addr}:{email}", 10, 300):
        return jsonify(success=False, message="Demasiados intentos. Espera unos minutos."), 429

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT u.*, m.logo_url, m.background_url FROM users u
            LEFT JOIN manager_settings m ON m.manager_id = u.manager_id
            WHERE u.email = %s
        """, (email,))
        user = cursor.fetchone()
        if not user or not seguridad.password_correcta(user['password'], password):
            return jsonify(success=False, message="Correo o contraseña incorrectos."), 401

        hoy = datetime.now(ZONA_COLOMBIA).strftime('%Y-%m-%d')
        if user['access_expires_on'] and user['access_expires_on'][:10] < hoy:
            return jsonify(success=False, message="Tu acceso venció. Contacta al administrador para renovarlo."), 403

        if user['correo_pendiente'] and avisos.correo_activo():
            return jsonify(success=False, confirmar=True, message="Confirma tu correo para entrar. Te enviamos un enlace."), 403

        cursor.execute("UPDATE users SET last_login = %s WHERE id = %s", (datetime.now(timezone.utc).isoformat(), user['id']))
        if not seguridad.esta_cifrada(user['password']):
            # Las contraseñas antiguas se cifran la primera vez que su dueño ingresa.
            cursor.execute("UPDATE users SET password = %s WHERE id = %s", (seguridad.cifrar(password), user['id']))
        conn.commit()

        session['email'] = email
        session.permanent = True
        first_login = not user['last_login']
        safe_user = {k: v for k, v in dict(user).items() if k not in ('password', 'calendario_clave')}
        return jsonify(success=True, message="Login exitoso", user=safe_user, first_login=first_login)
    except Exception as e:
        print(f"🚨 ERROR en /login: {e}")
        mensaje, codigo = mantenimiento.explicar_error_de_base(e)
        return jsonify(success=False, message=mensaje), codigo
    finally:
        if conn: conn.close()


# ============================================================================
# # SECCIÓN DE SOCKET.IO PARA TIEMPO REAL
# ============================================================================

@app.route('/boards/<int:board_id>/share', methods=['POST'])
def share_board(board_id):
    """Invita a un nuevo usuario a colaborar, aplicando el permiso correcto."""
    data = request.get_json()
    sharer_email = data.get('sharer_email')
    recipient_email = data.get('recipient_email', '').lower().strip()
    permission_level = data.get('permission_level', 'viewer')

    if permission_level not in ('viewer', 'editor'):
        return jsonify(success=False, message="Permiso no válido."), 400

    if not all([sharer_email, recipient_email]):
        return jsonify(success=False, message="Faltan datos para compartir."), 400

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT owner_email FROM boards WHERE id = %s AND borrado_en IS NULL", (board_id,))
        board = cursor.fetchone()
        if not board or board['owner_email'] != sharer_email:
            return jsonify(success=False, message="Solo el propietario puede compartir."), 403

        cursor.execute("SELECT id FROM users WHERE email = %s", (recipient_email,))
        if not cursor.fetchone():
            return jsonify(success=False, message=f"El usuario '{recipient_email}' no existe."), 404

        cursor.execute("""
            INSERT INTO collaborators (board_id, user_email, permission_level)
            VALUES (%s, %s, %s)
            ON CONFLICT (board_id, user_email) DO UPDATE SET
                permission_level = EXCLUDED.permission_level
        """, (board_id, recipient_email, permission_level))
        
        cursor.execute("SELECT user_email, permission_level FROM collaborators WHERE board_id = %s", (board_id,))
        updated_collaborators = [dict(row) for row in cursor.fetchall()]
        
        conn.commit()
        return jsonify(success=True, message="Tablero compartido.", shared_with=updated_collaborators)
    except Exception as e:
        if conn: conn.rollback()
        print(f"🚨 ERROR en POST /boards/{board_id}/share: {e}")
        return jsonify(success=False, message="Error interno del servidor."), 500
    finally:
        if conn: conn.close()


@app.route('/boards/<int:board_id>/collaborators/update', methods=['PUT'])
def update_collaborator_permission(board_id):
    """Actualiza el permiso de un colaborador y le notifica directamente su nuevo rol."""
    data = request.get_json()
    owner_email = data.get('owner_email')
    collaborator_email = data.get('collaborator_email').lower().strip()
    permission_level = data.get('permission_level')
    if permission_level not in ('viewer', 'editor'):
        return jsonify(success=False, message="Permiso no válido."), 400

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT owner_email FROM boards WHERE id = %s AND borrado_en IS NULL", (board_id,))
        board = cursor.fetchone()
        if not board or board['owner_email'] != owner_email:
            return jsonify(success=False, message="Solo el propietario puede cambiar permisos."), 403

        cursor.execute(
            "UPDATE collaborators SET permission_level = %s WHERE board_id = %s AND user_email = %s",
            (permission_level, board_id, collaborator_email)
        )
        conn.commit()
        
        # --- INICIO DE LA CORRECCIÓN CLAVE (NUEVO MÉTODO) ---
        # 1. Notifica al usuario afectado su nuevo nivel de permiso de forma DIRECTA.
        #    Se envía a su "sala" personal, que es su propio email.
        socketio.emit('my_permission_updated', {
            'board_id': board_id,
            'new_permission_level': permission_level
        }, room=collaborator_email)

        # 2. Notifica a TODOS los demás para que actualicen la lista de colaboradores.
        socketio.emit('permissions_updated', {'board_id': board_id}, room=str(board_id))
        # --- FIN DE LA CORRECCIÓN CLAVE ---
        
        return jsonify(success=True, message="Permiso actualizado.")

    except Exception:
        if conn: conn.rollback()
        traceback.print_exc()
        return jsonify(success=False, message="Error interno del servidor."), 500
    finally:
        if conn: conn.close()


@app.route('/boards/<int:board_id>/share', methods=['DELETE'])
def remove_collaborator(board_id):
    """Elimina a un colaborador y notifica a los clientes."""
    data = request.get_json()
    remover_by_email = data.get('remover_by_email')
    email_to_remove = data.get('email_to_remove')

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT owner_email FROM boards WHERE id = %s AND borrado_en IS NULL", (board_id,))
        board = cursor.fetchone()
        if not board or board['owner_email'] != remover_by_email:
            return jsonify(success=False, message="Solo el propietario puede quitar acceso."), 403

        if board['owner_email'] == email_to_remove:
            return jsonify(success=False, message="No puedes eliminar al propietario."), 400

        cursor.execute("DELETE FROM collaborators WHERE board_id = %s AND user_email = %s", (board_id, email_to_remove))
        conn.commit()

        # --- INICIO DE LA CORRECCIÓN CLAVE (MÉTODO ROBUSTO) ---
        # Se emite el mismo evento de invalidación.
        socketio.emit('permissions_updated', {'board_id': board_id}, room=str(board_id))
        # --- FIN DE LA CORRECCIÓN CLAVE ---

        return jsonify(success=True, message="Colaborador eliminado.")

    except Exception:
        if conn: conn.rollback()
        traceback.print_exc()
        return jsonify(success=False, message="Error interno del servidor."), 500
    finally:
        if conn: conn.close()

# ############################################################################
# # SECCIÓN 3.5: NUEVAS RUTAS Y FUNCIONES AUXILIARES PARA CHATS PERSONALES   #
# ############################################################################

def get_conversation_id(email1, email2):
    """Crea un ID de conversación consistente y ordenado para dos emails."""
    return "__".join(sorted([email1.lower().strip(), email2.lower().strip()]))

@app.route('/users/directory', methods=['GET'])
def get_user_directory():
    """Devuelve una lista de todos los usuarios para iniciar nuevos chats."""
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT id, first_name, last_name, email FROM users")
        users = [dict(row) for row in cursor.fetchall()]
        return jsonify(success=True, users=users)
    except Exception as e:
        print(f"🚨 ERROR en /users/directory: {e}")
        return jsonify(success=False, message="Error interno del servidor."), 500
    finally:
        if conn: conn.close()

# ############################################################################
# # SECCIÓN 4: SOCKET.IO PARA COMUNICACIÓN EN TIEMPO REAL
# ############################################################################


# EN: app.py (Reemplazar/Añadir este bloque completo de funciones de socket)

# --- INICIO DEL BLOQUE CORREGIDO ---
@socketio.on('join_board')
def handle_join_board(data):
    """Un usuario se une a la 'sala' de un tablero y se registra como activo."""
    board_id = data.get('board_id')
    email = session.get('email')
    if board_id and email and tiene_acceso(board_id, email):
        join_room(str(board_id))
        active_users[request.sid] = {'email': email, 'board_id': board_id}
        socketio.emit('collaborator_status_change', room=str(board_id))

@socketio.on('leave_board')
def handle_leave_board(data):
    """Un usuario deja la 'sala' de un tablero."""
    board_id = data.get('board_id')
    if board_id:
        leave_room(str(board_id))
        if request.sid in active_users:
            active_users[request.sid]['board_id'] = None
        socketio.emit('collaborator_status_change', room=str(board_id))

@socketio.on('disconnect')
def handle_disconnect():
    """Maneja la desconexión de un usuario de la aplicación."""
    if request.sid in active_users:
        user_info = active_users.pop(request.sid)
        board_id = user_info.get('board_id')
        if board_id:
            socketio.emit('collaborator_status_change', room=str(board_id))

@socketio.on('get_collaborator_status')
def get_collaborator_status(data):
    """Obtiene la lista de colaboradores de un tablero y su estado de conexión."""
    board_id = data.get('board_id')
    if not en_sala(board_id): return

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Obtiene todos los colaboradores del tablero desde la DB (incluyendo nombres)
        cursor.execute("""
            SELECT u.first_name, u.last_name, u.email
            FROM collaborators c
            JOIN users u ON c.user_email = u.email
            WHERE c.board_id = %s
        """, (board_id,))
        collaborators = [dict(row) for row in cursor.fetchall()]

        # Obtiene los emails de los usuarios actualmente activos
        active_emails = {user['email'] for user in active_users.values()}

        # Combina la información: añade el estado 'online' u 'offline'
        for collab in collaborators:
            collab['status'] = 'online' if collab['email'] in active_emails else 'offline'
            collab['name'] = f"{collab.get('first_name', '')} {collab.get('last_name', '')}".strip()

        # Enviar la lista de vuelta al usuario que la solicitó
        emit('collaborator_status_updated', {'collaborators': collaborators})
        
    except Exception as e:
        print(f"🚨 ERROR en 'get_collaborator_status': {e}")
        traceback.print_exc()
    finally:
        if conn: conn.close()
# --- FIN DEL BLOQUE CORREGIDO ---


@socketio.on('new_chat_message')
def handle_new_chat_message(data):
    """Recibe, guarda y retransmite un mensaje de chat de un tablero."""
    board_id = data.get('board_id')
    if en_sala(board_id) and str(data.get('message') or '').strip():
        data['user_email'] = session['email']
        # Añade la hora del servidor para consistencia
        data['timestamp'] = datetime.now(timezone.utc).isoformat()
        
        # Guardar el mensaje en la base de datos (¡muy importante!)
        conn = None
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO board_chats (board_id, user_email, user_name, message, timestamp) VALUES (%s, %s, %s, %s, %s)",
                (board_id, data.get('user_email'), data.get('user_name'), data.get('message'), data['timestamp'])
            )
            conn.commit()
        except Exception as e:
            print(f"🚨 ERROR guardando mensaje de chat: {e}")
        finally:
            if conn: conn.close()
            
        # Emite el mensaje a todos en la sala del tablero
        emit('chat_message_received', data, room=str(board_id))


# ############################################################################
# # SECCIÓN 4.5: NUEVOS HANDLERS DE SOCKET.IO PARA CHATS PERSONALES          #
# ############################################################################

@socketio.on('subscribe_to_personal_channel')
def handle_subscribe(data):
    """Suscribe a un usuario a su propia sala para recibir mensajes privados."""
    email = session.get('email')
    if email:
        join_room(email)
        active_users.setdefault(request.sid, {'email': email, 'board_id': None})

@socketio.on('global_chat_list_conversations')
def handle_list_conversations(data):
    """Obtiene y envía la lista de conversaciones personales para un usuario."""
    user_email = session.get('email')
    if not user_email:
        return
    
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        # Esta consulta es más compleja para ser eficiente:
        # 1. Encuentra todas las conversaciones del usuario.
        # 2. Para cada una, obtiene el último mensaje.
        # 3. Cuenta los mensajes no leídos.
        # 4. Obtiene el nombre del otro participante.
        query = """
            WITH UserConversations AS (
                SELECT DISTINCT conv_id,
                       CASE WHEN sender_email = %s THEN receiver_email ELSE sender_email END AS peer_email
                FROM direct_messages
                WHERE sender_email = %s OR receiver_email = %s
            ),
            LastMessage AS (
                SELECT conv_id, text, ts,
                       ROW_NUMBER() OVER(PARTITION BY conv_id ORDER BY ts DESC) as rn
                FROM direct_messages
            ),
            UnreadCounts AS (
                SELECT conv_id, COUNT(*) as unread_count
                FROM direct_messages
                WHERE receiver_email = %s AND is_read = 0
                GROUP BY conv_id
            )
            SELECT
                uc.conv_id,
                uc.peer_email,
                u.first_name || ' ' || u.last_name AS peer_name,
                lm.text AS last_message,
                lm.ts AS last_ts,
                COALESCE(ucnt.unread_count, 0) AS unread_count
            FROM UserConversations uc
            LEFT JOIN LastMessage lm ON uc.conv_id = lm.conv_id AND lm.rn = 1
            LEFT JOIN UnreadCounts ucnt ON uc.conv_id = ucnt.conv_id
            LEFT JOIN users u ON uc.peer_email = u.email
            ORDER BY lm.ts DESC;
        """
        cursor.execute(query, (user_email, user_email, user_email, user_email))
        conversations = [dict(row) for row in cursor.fetchall()]
        
        emit('global_chat_conversations', {'conversations': conversations})
    except Exception as e:
        print(f"🚨 ERROR en 'global_chat_list_conversations': {e}")
        traceback.print_exc()
    finally:
        if conn: conn.close()

@socketio.on('global_chat_start')
def handle_start_conversation(data):
    """Carga el historial de una conversación específica."""
    user_email = session.get('email')
    partner_email = data.get('partner_email')
    if not user_email or not partner_email:
        return

    conv_id = get_conversation_id(user_email, partner_email)
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute(
            "SELECT dm.*, u.first_name || ' ' || u.last_name as sender_name FROM direct_messages dm "
            "JOIN users u ON dm.sender_email = u.email WHERE conv_id = %s ORDER BY ts ASC", (conv_id,)
        )
        messages = [dict(row) for row in cursor.fetchall()]

        cursor.execute("SELECT first_name, last_name, email FROM users WHERE email = %s", (partner_email,))
        partner = cursor.fetchone()
        if not partner:
            return
        partner_info = dict(partner)

        emit('global_chat_history', {
            'conv_id': conv_id,
            'peer_name': f"{partner_info['first_name']} {partner_info['last_name']}",
            'peer_email': partner_info['email'],
            'messages': messages
        })
        
        # Marcar mensajes como leídos
        cursor.execute(
            "UPDATE direct_messages SET is_read = 1 WHERE conv_id = %s AND receiver_email = %s",
            (conv_id, user_email)
        )
        conn.commit()

    except Exception as e:
        print(f"🚨 ERROR en 'global_chat_start': {e}")
    finally:
        if conn: conn.close()
        

@socketio.on('global_chat_send')
def handle_global_chat_send(data):
    """Guarda un nuevo mensaje y lo retransmite a ambos participantes."""
    sender_email = session.get('email')
    receiver_email = seguridad.normalizar(data.get('receiver_email'))
    text = data.get('text')
    if not all([sender_email, receiver_email, text]): return
    
    conv_id = get_conversation_id(sender_email, receiver_email)
    now = datetime.now(timezone.utc).isoformat()
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute(
            "INSERT INTO conversations (id, participants_json, last_ts) VALUES (%s, %s, %s) ON CONFLICT (id) DO UPDATE SET last_ts = EXCLUDED.last_ts",
            (conv_id, json.dumps(sorted([sender_email, receiver_email])), now)
        )

        cursor.execute(
            "INSERT INTO direct_messages (conv_id, sender_email, receiver_email, text, ts, is_read) VALUES (%s, %s, %s, %s, %s, 0) RETURNING *",
            (conv_id, sender_email, receiver_email, text, now)
        )
        new_message = dict(cursor.fetchone())
        conn.commit()
        
        message_payload = {**new_message, 'sender_name': data.get('sender_name', sender_email)}
        
        # Emite a ambos participantes, lo cual es correcto.
        emit('global_chat_new_message', message_payload, room=sender_email)
        emit('global_chat_new_message', message_payload, room=receiver_email)
    except Exception as e:
        if conn: conn.rollback()
        print(f"🚨 ERROR en 'global_chat_send': {e}")
        traceback.print_exc()
    finally:
        if conn: conn.close()


@socketio.on('mark_general_chat_read')
def handle_mark_as_read(data):
    """Marca mensajes de una conversación como leídos para un usuario."""
    conv_id = data.get('conv_id')
    user_email = session.get('email')
    if not conv_id or not user_email: return
    
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE direct_messages SET is_read = 1 WHERE conv_id = %s AND receiver_email = %s AND is_read = 0",
            (conv_id, user_email)
        )
        conn.commit()
    except Exception as e:
        if conn: conn.rollback()
        print(f"🚨 ERROR en 'mark_general_chat_read': {e}")
    finally:
        if conn: conn.close()

@app.route('/boards/<int:board_id>/chat', methods=['GET'])
def get_board_chat_history(board_id):
    """Obtiene el historial de chat para un tablero específico."""
    email = session['email']
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM collaborators WHERE board_id = %s AND user_email = %s", (board_id, email))
        if not cursor.fetchone():
            return jsonify(success=False, message="Acceso denegado a este chat."), 403

        cursor.execute("SELECT * FROM board_chats WHERE board_id = %s ORDER BY timestamp ASC", (board_id,))
        messages = [dict(row) for row in cursor.fetchall()]
        return jsonify(success=True, messages=messages)
    except psycopg2.errors.UndefinedTable:
        return jsonify(success=True, messages=[]) # Devuelve vacío si la tabla aún no existe
    except Exception as e:
        print(f"🚨 ERROR en GET /boards/{board_id}/chat: {e}")
        return jsonify(success=False, message="Error interno del servidor."), 500
    finally:
        if conn: conn.close()


@app.route('/boards', methods=['GET'])
def get_boards():
    """
    [MÉTODO CORREGIDO] Obtiene todos los tableros y sus colaboradores 
    asegurando que board_data sea un JSON válido.
    """
    email = request.args.get('email', '').lower().strip()
    if not email:
        return jsonify(success=False, message="Email es requerido"), 400
    
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT
                b.*,
                (
                    SELECT JSON_AGG(json_build_object(
                        'user_email', c.user_email, 
                        'permission_level', c.permission_level,
                        'first_name', u.first_name,
                        'last_name', u.last_name
                    ))
                    FROM collaborators c
                    JOIN users u ON c.user_email = u.email
                    WHERE c.board_id = b.id
                ) as shared_with
            FROM
                boards b
            WHERE
                b.id IN (SELECT board_id FROM collaborators WHERE user_email = %s)
        """, (email,))
        
        user_boards = [dict(row) for row in cursor.fetchall()]

        for board in user_boards:
            if board['shared_with'] is None:
                board['shared_with'] = []
            
            # --- CORRECCIÓN CRÍTICA DE PARSEO JSON ---
            raw_data = board.get('board_data')
            if isinstance(raw_data, str):
                try:
                    board['data'] = json.loads(raw_data)
                except json.JSONDecodeError:
                    print(f"⚠️ Error decodificando board_data para tablero {board.get('id')}")
                    board['data'] = {"columns": [], "cards": []} # Fallback seguro
            elif isinstance(raw_data, dict):
                board['data'] = raw_data
            else:
                board['data'] = {"columns": [], "cards": []} # Fallback si es None

            for campo in ('board_data', 'enlace_publico', 'colaboradores_previos', 'borrado_en'):
                board.pop(campo, None)

        return jsonify(success=True, boards=user_boards)
        
    except Exception as e:
        print(f"🚨 ERROR en GET /boards: {e}")
        traceback.print_exc()
        return jsonify(success=False, message="Error interno del servidor."), 500
    finally:
        if conn: conn.close()
        
@app.route('/boards', methods=['POST'])
def create_board():
    """Crea un nuevo tablero verificando que el nombre no exista previamente."""
    data = request.get_json()
    email = data.get('email', '').lower().strip()
    board_name = data.get('name', 'Nuevo Tablero').strip()
    template_columns = data.get('columns')

    if not email:
        return jsonify(success=False, message="Email es requerido"), 400

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # --- VERIFICACIÓN DE NOMBRE DUPLICADO ---
        cursor.execute("SELECT 1 FROM boards WHERE owner_email = %s AND borrado_en IS NULL AND LOWER(name) = LOWER(%s)", (email, board_name))
        if cursor.fetchone():
            return jsonify(success=False, message="DUPLICATE_NAME"), 409
        # ----------------------------------------

        now = datetime.now(timezone.utc).isoformat()
        
        # Si el frontend envía una plantilla de columnas, la usamos. Si no, la por defecto.
        board_columns = template_columns if template_columns and isinstance(template_columns, list) else [
            {"id": "col-1", "title": "Por hacer", "color": "bg-red-200"},
            {"id": "col-2", "title": "En proceso", "color": "bg-yellow-200"},
            {"id": "col-3", "title": "Hecho", "color": "bg-green-200"}
        ]
        
        for i, col in enumerate(board_columns):
            if 'id' not in col:
                col['id'] = f'col-{int(time.time() * 1000)}-{i}'

        default_board_data = {"columns": board_columns, "cards": [], "boardOptions": {}}

        cursor.execute(
            "INSERT INTO boards (owner_email, name, board_data, created_date, updated_date, category) VALUES (%s, %s, %s, %s, %s, %s) RETURNING id",
            (email, board_name, json.dumps(default_board_data), now, now, "Personal")
        )
        board_id = cursor.fetchone()['id']
        
        cursor.execute("INSERT INTO collaborators (board_id, user_email, permission_level) VALUES (%s, %s, %s)", (board_id, email, 'editor'))
        
        conn.commit()
        return jsonify(success=True, message="Tablero creado", board_id=board_id), 201
    except Exception as e:
        if conn: conn.rollback()
        print(f"🚨 ERROR en POST /boards: {e}")
        return jsonify(success=False, message="Error interno del servidor al crear el tablero."), 500
    finally:
        if conn: conn.close()

@app.route('/boards/<int:board_id>/name', methods=['PATCH'])
def update_board_name(board_id):
    """Actualiza solo el nombre de un tablero."""
    data = request.get_json()
    email = data.get('email', '').lower().strip()
    new_name = data.get('boardName', '').strip()

    if not email or not new_name:
        return jsonify(success=False, message="Email y nuevo nombre son requeridos"), 400

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        # Verifica que el usuario tenga permisos de editor
        cursor.execute("SELECT permission_level FROM collaborators WHERE board_id = %s AND user_email = %s", (board_id, email))
        permission = cursor.fetchone()
        if not permission or permission['permission_level'] != 'editor':
            return jsonify(success=False, message="Permiso de editor requerido."), 403

        now = datetime.now(timezone.utc).isoformat()
        cursor.execute(
            "UPDATE boards SET name = %s, updated_date = %s WHERE id = %s",
            (new_name, now, board_id)
        )
        conn.commit()
        return jsonify(success=True, message="Nombre del tablero actualizado.")
    except Exception as e:
        if conn: conn.rollback()
        print(f"🚨 ERROR en PATCH /boards/{board_id}/name: {e}")
        return jsonify(success=False, message="Error interno del servidor al actualizar el nombre."), 500
    finally:
        if conn: conn.close()

@app.route('/notes', methods=['GET', 'POST'])
def handle_notes():
    """Maneja la obtención de todas las notas de un tablero y la creación de una nueva."""
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        if request.method == 'GET':
            board_id = request.args.get('board_id')
            email = session['email']
            
            # Verificación de que el usuario tiene acceso (al menos como lector)
            cursor.execute("SELECT 1 FROM collaborators WHERE board_id = %s AND user_email = %s", (board_id, email))
            if not cursor.fetchone():
                return jsonify(success=False, message="Acceso denegado a las notas de este tablero."), 403

            cursor.execute("SELECT * FROM notes WHERE board_id = %s ORDER BY updated_date DESC", (board_id,))
            notes = [dict(row) for row in cursor.fetchall()]
            return jsonify(success=True, notes=notes)

        if request.method == 'POST':
            data = request.get_json()
            
            # ----- INICIO DE LA CORRECCIÓN CLAVE -----
            # Se verifica que el usuario tenga permiso de 'editor' antes de crear la nota.
            if not check_editor_permission(conn, data['board_id'], session['email']):
                return jsonify(success=False, message="Permiso de editor requerido para crear notas."), 403
            # ----- FIN DE LA CORRECCIÓN CLAVE -----
            
            now = datetime.now(timezone.utc).isoformat()
            cursor.execute(
                "INSERT INTO notes (board_id, user_email, content, color, created_date, updated_date) VALUES (%s, %s, %s, %s, %s, %s) RETURNING *",
                (data['board_id'], session['email'], data['content'], data['color'], now, now)
            )
            new_note = dict(cursor.fetchone())
            conn.commit()
            socketio.emit('note_created', {'board_id': data['board_id'], 'note': new_note}, room=str(data['board_id']))
            return jsonify(success=True, note=new_note), 201

    except Exception as e:
        if conn: conn.rollback()
        print(f"🚨 ERROR en /notes: {e}")
        return jsonify(success=False, message="Error interno del servidor"), 500
    finally:
        if conn: conn.close()


@app.route('/admin/index.html')
def serve_admin_index():
    return render_template('index2.html')

@app.route('/admin/dashboard.html')
def serve_admin_dashboard():
    return render_template('dashboard.html')

@app.route('/admin/users.html')
def serve_admin_users():
    # Asumiendo que tienes un archivo users.html o lo crearás
    return render_template('users.html')

@app.route('/admin/assistants.html')
def serve_admin_assistants():
    return render_template('assistants.html')

@app.route('/admin/notifications.html')
def serve_admin_notifications():
    return render_template('notifications.html')

@app.route('/admin/database.html')
def serve_admin_database():
    return render_template('database.html')

@app.route('/admin/focux-view.html')
def serve_admin_focux_view():
    return render_template('focux-view.html')

@app.route('/admin/focux_message.html')
def serve_admin_focux_message():
    return render_template('focux_message.html')

@app.route('/admin/telegram_sender.html')
def serve_admin_telegram_sender():
    return render_template('telegram_sender.html')

@app.route('/admin/ia_boards.html')
def serve_admin_ia_boards():
    return render_template('ia_boards.html')

@app.route('/admin/planes.html')
def serve_admin_planes():
    return render_template('planes.html')

@app.route('/admin/settings.html')
def serve_admin_settings():
    return render_template('settings.html')


def get_user_details_from_db():
    """Obtiene detalles de todos los usuarios para el dashboard."""
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT 
                    u.email, 
                    u.first_name, 
                    u.last_name, 
                    u.last_login,
                    u.registration_date,
                    u.access_expires_on,
                    u.manager_id as source_db,
                    COUNT(b.id) as boards_count
                FROM users u
                LEFT JOIN boards b ON u.email = b.owner_email AND b.borrado_en IS NULL
                GROUP BY u.id
                ORDER BY u.registration_date DESC
            """)
            users = [dict(row) for row in cur.fetchall()]
            
            # Determinar estado
            now = datetime.now(timezone.utc)
            for user in users:
                user['name'] = f"{user.get('first_name', '')} {user.get('last_name', '')}".strip()
                if not user['last_login']:
                    user['status'] = 'inactive'
                    user['days_since_login'] = -1
                else:
                    last_login_date = datetime.fromisoformat(user['last_login'])
                    days_inactive = (now - last_login_date).days
                    user['days_since_login'] = days_inactive
                    if days_inactive <= 7:
                        user['status'] = 'active'
                    else:
                        user['status'] = 'inactive'

            return users
    finally:
        conn.close()

# --- Rutas de API para el Dashboard ---

@app.route('/admin/dashboard', methods=['GET'])
def get_dashboard_data():
    """Endpoint principal para los datos del dashboard de admin."""
    try:
        all_users = get_user_details_from_db()
        conn = get_db_connection()
        try:
            with conn.cursor() as cur:
                cur.execute("""
                    SELECT b.id, b.name, b.owner_email, b.created_date, b.updated_date,
                           CASE WHEN jsonb_typeof(b.board_data->'cards') = 'array'
                                THEN jsonb_array_length(b.board_data->'cards') ELSE 0 END AS cards_count,
                           (SELECT COUNT(*) FROM collaborators c
                            WHERE c.board_id = b.id AND c.user_email <> b.owner_email) AS shared_count
                    FROM boards b WHERE b.borrado_en IS NULL
                    ORDER BY b.created_date DESC
                """)
                boards = [dict(row) for row in cur.fetchall()]
        finally:
            conn.close()

        names = {u['email']: u['name'] for u in all_users}
        for board in boards:
            board['owner'] = names.get(board['owner_email']) or board['owner_email'] or 'Sin propietario'

        return jsonify(success=True, stats={
            "summary": {
                "total_users": len(all_users),
                "active_users": sum(u['status'] == 'active' for u in all_users),
                "total_boards": len(boards)
            },
            "quick_stats": {"active_sessions": len({u['email'] for u in active_users.values()})},
            "user_activity": sorted(all_users, key=lambda u: u.get('last_login') or '', reverse=True)[:15],
            "recent_boards": boards[:10],
            "detailed_users": all_users,
            "detailed_boards": boards
        })
    except Exception:
        traceback.print_exc()
        return jsonify(success=False, message="No se pudieron cargar los datos."), 500


# --- Rutas para Focux View ---

@app.route('/admin/focux-view-data', methods=['GET'])
def get_focux_view_data():
    email = request.args.get('email')
    if not email:
        return jsonify(success=False, message="Email es requerido"), 400
    
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            # Obtener tableros
            cur.execute("""
                SELECT b.*, u.first_name, u.last_name 
                FROM boards b 
                JOIN users u ON b.owner_email = u.email
                WHERE b.id IN (SELECT board_id FROM collaborators WHERE user_email = %s)
            """, (email,))
            boards = [dict(row) for row in cur.fetchall()]
            
            processed_boards = []
            for board in boards:
                board['data'] = board.get('board_data', {})
                # Simplificar para no enviar datos muy pesados
                if 'cards' in board['data']:
                    board['data']['cards'] = board['data']['cards'][:50] # Limitar a 50 tarjetas
                processed_boards.append(board)

            # Obtener notas (si la tabla existe)
            try:
                cur.execute("SELECT * FROM notes WHERE board_id IN (SELECT id FROM boards WHERE owner_email = %s)", (email,))
                notes_raw = [dict(row) for row in cur.fetchall()]
                
                # Agrupar notas por tablero
                for board in processed_boards:
                    board['notes'] = [n for n in notes_raw if n['board_id'] == board['id']]

            except psycopg2.errors.UndefinedTable:
                print("Tabla 'notes' no encontrada, se omite.")


        return jsonify(success=True, boards=processed_boards)
    finally:
        conn.close()

# --- Rutas para Gestión de Asistentes ---


@app.route('/admin/assistants', methods=['GET'])
def admin_get_assistants():
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            # Los que crean los usuarios con su plus son suyos: no se mezclan con los del panel.
            cur.execute("SELECT * FROM assistants WHERE owner_email IS NULL ORDER BY name")
            assistants_raw = [dict(row) for row in cur.fetchall()]
            
            # Obtener a quién está compartido cada asistente
            for assistant in assistants_raw:
                cur.execute("SELECT user_email FROM assistant_sharing WHERE assistant_id = %s", (assistant['id'],))
                assistant['shared_with'] = [row['user_email'] for row in cur.fetchall()]
        return jsonify(success=True, assistants=assistants_raw)
    finally:
        conn.close()


@app.route('/admin/assistants', methods=['POST'])
def admin_save_assistants():
    assistants_data = request.get_json()
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            for assistant in assistants_data:
                assistant_id = assistant.get('id')
                # Si es un asistente nuevo, genera un ID
                if not assistant_id or str(assistant_id).startswith('new-'):
                    assistant_id = f"asst_{os.urandom(8).hex()}"
                
                cur.execute("""
                    INSERT INTO assistants (id, name, description, avatar_url, prompt, knowledge_base, is_public)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (id) DO UPDATE SET
                        name = EXCLUDED.name,
                        description = EXCLUDED.description,
                        avatar_url = EXCLUDED.avatar_url,
                        prompt = EXCLUDED.prompt,
                        knowledge_base = EXCLUDED.knowledge_base,
                        is_public = EXCLUDED.is_public
                """, (
                    assistant_id,
                    assistant.get('name'),
                    assistant.get('description'),
                    assistant.get('avatar_url'),
                    assistant.get('prompt'),
                    assistant.get('knowledge_base'),
                    1 if assistant.get('is_public') else 0
                ))
                
                # Actualizar sharing
                cur.execute("DELETE FROM assistant_sharing WHERE assistant_id = %s", (assistant_id,))
                if not assistant.get('is_public') and assistant.get('shared_with'):
                    sharing_data = [(assistant_id, email) for email in assistant['shared_with']]
                    psycopg2.extras.execute_values(
                        cur,
                        "INSERT INTO assistant_sharing (assistant_id, user_email) VALUES %s",
                        sharing_data
                    )
            
            conn.commit()
            # Notificar a los clientes conectados de los cambios
            socketio.emit('assistants_updated')
        return jsonify(success=True, message="Asistentes guardados.")
    except Exception:
        conn.rollback()
        traceback.print_exc()
        return jsonify(success=False, message="Error interno del servidor."), 500
    finally:
        conn.close()


@app.route('/admin/assistants/<assistant_id>', methods=['DELETE'])
def delete_assistant_admin(assistant_id):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM assistants WHERE id = %s", (assistant_id,))
            conn.commit()
            socketio.emit('assistants_updated') # Notificar a los clientes
        return jsonify(success=True, message="Asistente eliminado.")
    except Exception:
        traceback.print_exc()
        conn.rollback()
        return jsonify(success=False, message="Error interno del servidor."), 500
    finally:
        conn.close()


@app.route('/admin/focux_messages', methods=['GET'])
def get_focux_messages_admin():
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM focux_messages ORDER BY id DESC")
            messages = [dict(row) for row in cur.fetchall()]
        return jsonify(success=True, messages=messages)
    finally:
        conn.close()

@app.route('/admin/focux_messages', methods=['POST'])
def save_focux_messages_admin():
    messages = request.get_json()
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            if messages:
                for msg in messages:
                    cur.execute("""
                        INSERT INTO focux_messages (id, title, content, color, image_url, button_text, button_url, is_active, start_date, end_date, target_info)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (id) DO UPDATE SET
                            title = EXCLUDED.title, content = EXCLUDED.content, color = EXCLUDED.color,
                            image_url = EXCLUDED.image_url, button_text = EXCLUDED.button_text,
                            button_url = EXCLUDED.button_url, is_active = EXCLUDED.is_active,
                            start_date = EXCLUDED.start_date, end_date = EXCLUDED.end_date,
                            target_info = EXCLUDED.target_info
                    """, (
                        msg.get('id') or f"msg_{os.urandom(8).hex()}",
                        msg.get('title'), msg.get('content'), msg.get('color'),
                        msg.get('image_url'), msg.get('button_text'), msg.get('button_url'),
                        1 if msg.get('is_active') else 0,
                        msg.get('start_date') or None, msg.get('end_date') or None,
                        msg.get('target_info')
                    ))
            conn.commit()
        return jsonify(success=True, message="Mensajes guardados.")
    except Exception:
        conn.rollback()
        traceback.print_exc()
        return jsonify(success=False, message="Error interno del servidor."), 500
    finally:
        conn.close()


@app.route('/admin/focux_messages/<message_id>', methods=['DELETE'])
def delete_focux_message_admin(message_id):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            # Ejecuta el comando para borrar el mensaje con el ID específico
            cur.execute("DELETE FROM focux_messages WHERE id = %s", (message_id,))
            conn.commit()
            # cur.rowcount nos dice si se eliminó alguna fila. Si es 0, el mensaje no se encontró.
            if cur.rowcount == 0:
                return jsonify(success=False, message="Mensaje no encontrado."), 404
        return jsonify(success=True, message="Mensaje eliminado.")
    except Exception:
        conn.rollback()
        traceback.print_exc()
        return jsonify(success=False, message="Error interno del servidor."), 500
    finally:
        if conn: conn.close()

# --- Rutas para Generación con IA ---


@app.route('/chat/ask', methods=['POST'])
@seguridad.limitar_ia
def ask_chat():
    """Procesa un mensaje de un usuario para un asistente de IA específico."""
    data = request.get_json()
    assistant_id = data.get('assistant_id')
    message = data.get('message')
    if not all([assistant_id, message]):
        return jsonify(success=False, message="Faltan datos para la consulta."), 400

    try:
        conn = get_db_connection()
        try:
            with conn.cursor() as cursor:
                cursor.execute(
                    f"SELECT * FROM assistants a WHERE a.id = %(id)s AND {planes.ACCESO_ASISTENTE}",
                    {'id': assistant_id, 'email': session['email']},
                )
                assistant = cursor.fetchone()
                tablero = None
                if str(data.get('board_id') or '').isdigit():
                    cursor.execute("""
                        SELECT b.name, b.board_data, c.permission_level FROM boards b
                        JOIN collaborators c ON c.board_id = b.id AND c.user_email = %s
                        WHERE b.id = %s
                    """, (session['email'], int(data['board_id'])))
                    tablero = cursor.fetchone()
                    if not tablero:
                        return jsonify(success=False, message="No tienes acceso a ese tablero."), 403
        finally:
            # Se libera antes de llamar a la IA, que puede tardar varios segundos.
            conn.close()
        if not assistant:
            return jsonify(success=False, message="Asistente no encontrado."), 404
        if not tablero:
            return jsonify(success=True, reply=ia.conversar(assistant, data.get('history'), message), acciones=[])
        datos = tablero['board_data']
        reply, acciones = tablero_ia.conversar(
            assistant, data.get('history'), message,
            {
                'nombre': tablero['name'],
                'datos': (json.loads(datos) if isinstance(datos, str) else datos) or {},
                'editable': tablero['permission_level'] == 'editor',
            },
            data.get('hoy'),
        )
        return jsonify(success=True, reply=reply, acciones=acciones)
    except ia.ErrorIA as e:
        return jsonify(success=False, message=str(e)), 503
    except Exception:
        traceback.print_exc()
        return jsonify(success=False, message="Error interno al usar la IA."), 500


@app.route('/admin/ai/generate-board', methods=['POST'])
@seguridad.limitar_ia
def generate_ai_board():
    """Genera un tablero completo con tarjetas, fechas y notas."""
    data = request.get_json()
    if not str(data.get('prompt') or '').strip():
        return jsonify(success=False, message="La descripción del tablero es requerida."), 400
    try:
        return jsonify(success=True, board=ia.generar_tablero(data['prompt'], data.get('start_date'), data.get('end_date')))
    except ia.ErrorIA as e:
        return jsonify(success=False, message=str(e)), 503
    except Exception:
        traceback.print_exc()
        return jsonify(success=False, message="Error interno al usar la IA."), 500


@app.route('/admin/ai/assign-board', methods=['POST'])
def assign_ai_board():
    data = request.get_json()
    board_data = data.get('board_data')
    target_users = data.get('target_users', [])
    target_databases = data.get('target_databases', [])
    suggested_assistants = data.get('suggested_assistants', [])

    if not all([board_data, (target_users or target_databases)]):
        return jsonify(success=False, message="Faltan datos para asignar."), 400

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            now = datetime.now(timezone.utc).isoformat()
            
            # 1. Determinar todos los emails destinatarios
            all_target_emails = set(target_users)
            if target_databases:
                cur.execute("SELECT email FROM users WHERE manager_id IN %s", (tuple(target_databases),))
                db_users = {row['email'] for row in cur.fetchall()}
                all_target_emails.update(db_users)
            
            final_emails = list(all_target_emails)
            if not final_emails:
                 return jsonify(success=False, message="No se encontraron usuarios válidos."), 404

            # 2. Guardar asistentes sugeridos y compartirlos con los usuarios finales
            if suggested_assistants:
                for assistant_data in suggested_assistants:
                    assistant_id = f"asst_{os.urandom(8).hex()}"
                    cur.execute("""
                        INSERT INTO assistants (id, name, description, avatar_url, prompt, knowledge_base, is_public)
                        VALUES (%s, %s, %s, %s, %s, %s, 0)
                    """, (
                        assistant_id, assistant_data.get('name'), assistant_data.get('name'),
                        assistant_data.get('avatar_url'), assistant_data.get('prompt'),
                        assistant_data.get('knowledge_base')
                    ))
                    # Compartir el nuevo asistente con todos los usuarios destinatarios
                    sharing_data = [(assistant_id, email) for email in final_emails]
                    if sharing_data:
                        psycopg2.extras.execute_values(
                            cur, "INSERT INTO assistant_sharing (assistant_id, user_email) VALUES %s", sharing_data
                        )

            cur.execute(
                "INSERT INTO ia_boards (name, board_data) VALUES (%s, %s)",
                (board_data['board_name'], json.dumps(board_data))
            )

            # 3. Crear tablero y notas para cada usuario
            for email in final_emails:
                # Crear el tablero principal
                cur.execute(
                    "INSERT INTO boards (owner_email, name, board_data, created_date, updated_date, category) VALUES (%s, %s, %s, %s, %s, %s) RETURNING id",
                    (email, board_data['board_name'], json.dumps(board_data), now, now, "Laboral")
                )
                board_id = cur.fetchone()['id']
                
                # Asignarse a sí mismo como colaborador
                cur.execute("INSERT INTO collaborators (board_id, user_email, permission_level) VALUES (%s, %s, %s)", (board_id, email, 'editor'))

                # Crear las notas de apoyo para este tablero específico
                notes_to_add = board_data.get('notes', [])
                if notes_to_add and isinstance(notes_to_add, list):
                    for note in notes_to_add:
                        contenido = html.escape(str(note.get('content', ''))).replace('\n', '<br>')
                        note_content = f"<h1>{html.escape(str(note.get('title', 'Nota')))}</h1><p>{contenido}</p>"
                        cur.execute("""
                            INSERT INTO notes (board_id, user_email, content, color, created_date, updated_date)
                            VALUES (%s, %s, %s, %s, %s, %s)
                        """, (board_id, email, note_content, 'note-yellow', now, now))

            conn.commit()
            
            socketio.emit('assistants_updated')
            
        return jsonify(success=True, message=f"Tablero, notas y asistentes asignados a {len(final_emails)} usuarios.")
    except Exception:
        conn.rollback()
        traceback.print_exc()
        return jsonify(success=False, message="Error interno del servidor."), 500
    finally:
        conn.close()


@app.route('/telegram/stats', methods=['GET'])
def get_telegram_stats():
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM users")
            total_users = cur.fetchone()[0]
            cur.execute("SELECT COUNT(*) FROM users WHERE COALESCE(telegram_chat_id, '') <> ''")
            connected_users = cur.fetchone()[0]
        return jsonify(success=True, stats={'total_users': total_users, 'connected_users': connected_users})
    finally:
        conn.close()
        
@app.route('/admin/telegram/connected-users-details', methods=['GET'])
def get_connected_users_details():
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT email, first_name, last_name, manager_id FROM users WHERE COALESCE(telegram_chat_id, '') <> ''")
            users = [dict(row) for row in cur.fetchall()]
        return jsonify(success=True, users=users)
    finally:
        conn.close()

@socketio.on('card_moved')
def handle_card_moved(data):
    """Retransmite el movimiento de una tarjeta."""
    retransmitir('card_moved', data)


@socketio.on('board_changes')
def handle_board_changes(data):
    """Retransmite juntos los cambios que alguien aplicó con un asistente."""
    retransmitir('board_changes', data)


@socketio.on('card_created')
def handle_card_created(data):
    """Retransmite una tarjeta nueva o duplicada."""
    retransmitir('card_created', data)


# --- Rutas para el Historial de Notificaciones (notifications.html) ---


# --- Rutas para IA Boards (ia_boards.html) ---


@app.route('/admin/databases/details', methods=['GET'])
def get_database_details():
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            # Obtiene el conteo de usuarios por manager_id
            cur.execute("SELECT manager_id, COUNT(*) as user_count FROM users WHERE manager_id IS NOT NULL GROUP BY manager_id")
            db_stats = {row['manager_id']: row['user_count'] for row in cur.fetchall()}
            
            # Obtiene las configuraciones de logo y fondo
            cur.execute("SELECT manager_id, logo_url, background_url FROM manager_settings")
            settings = {row['manager_id']: {'logo_url': row['logo_url'], 'background_url': row['background_url']} for row in cur.fetchall()}

        databases = []
        for db_name, user_count in db_stats.items():
             databases.append({
                "filename": db_name,
                "display_name": db_name,
                "size": f"{user_count} usuario(s)",
                "last_modified": None, # Puedes añadir esta lógica si necesitas registrar últimas modificaciones
                "logo_url": settings.get(db_name, {}).get('logo_url', ''),
                "background_url": settings.get(db_name, {}).get('background_url', '')
             })
        return jsonify(success=True, databases=databases)
    finally:
        conn.close()

@app.route('/admin/database/logo', methods=['POST'])
def set_db_logo():
    data = request.get_json()
    db_name = data.get('db_name')
    logo_url = data.get('logo_url')
    
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO manager_settings (manager_id, logo_url) VALUES (%s, %s)
                ON CONFLICT (manager_id) DO UPDATE SET logo_url = EXCLUDED.logo_url
            """, (db_name, logo_url))
            conn.commit()
        return jsonify(success=True, message="Logo guardado.")
    except Exception:
        conn.rollback(); traceback.print_exc()
        return jsonify(success=False, message="Error interno del servidor."), 500
    finally:
        conn.close()

# --- Rutas para el Historial y Envío de Notificaciones (notifications.html) ---

@app.route('/admin/notifications', methods=['GET'])
def get_notifications_history():
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("""SELECT a.*, COUNT(n.viewed_at) AS viewed_count FROM (
                    SELECT id, title, message, target_info, timestamp, sent_by FROM admin_notifications
                    ORDER BY timestamp DESC LIMIT 100
                ) a LEFT JOIN user_notifications n ON n.admin_notification_id = a.id
                GROUP BY a.id, a.title, a.message, a.target_info, a.timestamp, a.sent_by
                ORDER BY a.timestamp DESC""")
            notifications = [dict(row) for row in cur.fetchall()]
        return jsonify(success=True, notifications=notifications)
    finally:
        conn.close()


# --- Rutas para IA Boards (ia_boards.html) ---

@app.route('/admin/ai/assignment-data', methods=['GET'])
def get_assignment_data():
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT DISTINCT manager_id FROM users WHERE manager_id IS NOT NULL")
            databases = [{"name": row['manager_id'], "filename": row['manager_id']} for row in cur.fetchall()]
            
            cur.execute("SELECT email, first_name, last_name FROM users")
            users = [dict(row) for row in cur.fetchall()]
            
        return jsonify(success=True, databases=databases, users=users)
    finally:
        conn.close()

@app.route('/admin/ai/list-saved-boards', methods=['GET'])
def list_saved_boards():
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT id, name, created_at FROM ia_boards ORDER BY created_at DESC")
            boards = [dict(row) for row in cur.fetchall()]
        return jsonify(success=True, boards=boards)
    finally:
        conn.close()


@app.route('/admin/ai/generate-board-content', methods=['POST'])
@seguridad.limitar_ia
def generate_board_content():
    """Regenera solo las columnas y tarjetas, conservando las notas."""
    data = request.get_json()
    if not str(data.get('prompt') or '').strip():
        return jsonify(success=False, message="La descripción del tablero es requerida."), 400
    try:
        return jsonify(success=True, board={k: v for k, v in ia.generar_tablero(data['prompt']).items() if k != 'notes'})
    except ia.ErrorIA as e:
        return jsonify(success=False, message=str(e)), 503
    except Exception:
        traceback.print_exc()
        return jsonify(success=False, message="Error interno al usar la IA."), 500


@app.route('/admin/ai/regenerate-notes', methods=['POST'])
@seguridad.limitar_ia
def regenerate_notes_ai():
    """Genera solo notas de apoyo."""
    data = request.get_json()
    if not str(data.get('prompt') or '').strip():
        return jsonify(success=False, message="La descripción del proyecto es requerida."), 400
    try:
        return jsonify(success=True, notes=ia.generar_notas(data['prompt']))
    except ia.ErrorIA as e:
        return jsonify(success=False, message=str(e)), 503
    except Exception:
        traceback.print_exc()
        return jsonify(success=False, message="Error interno al usar la IA."), 500


# La ruta /admin/ai/suggest-assistants que ya tienes es correcta, no necesitas cambiarla.
# Asegúrate de que exista y sea similar a esta:
@app.route('/admin/ai/suggest-assistants', methods=['POST'])
@seguridad.limitar_ia
def suggest_assistants_ai():
    """Sugiere asistentes de IA para un proyecto."""
    data = request.get_json()
    if not str(data.get('prompt') or '').strip():
        return jsonify(success=False, message="La descripción del proyecto es requerida."), 400
    try:
        return jsonify(success=True, assistants=ia.sugerir_asistentes(data['prompt']))
    except ia.ErrorIA as e:
        return jsonify(success=False, message=str(e)), 503
    except Exception:
        traceback.print_exc()
        return jsonify(success=False, message="Error interno al usar la IA."), 500


@app.route('/admin/ai/save-suggested-assistants', methods=['POST'])
def save_suggested_assistants():
    data = request.get_json()
    assistants = data.get('assistants', [])
    saved_count = 0
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            for assistant in assistants:
                assistant_id = f"asst_{os.urandom(8).hex()}"
                cur.execute("""
                    INSERT INTO assistants (id, name, description, avatar_url, prompt, knowledge_base, is_public)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,(
                    assistant_id, assistant.get('name'), assistant.get('description'),
                    assistant.get('avatar_url'), assistant.get('prompt'),
                    assistant.get('knowledge_base'), 0 # Por defecto no son públicos
                ))
                saved_count += 1
            conn.commit()
        socketio.emit('assistants_updated')
        return jsonify(success=True, message=f"{saved_count} asistentes guardados.", saved_count=saved_count)
    except Exception:
        conn.rollback()
        traceback.print_exc()
        return jsonify(success=False, message="Error interno del servidor."), 500
    finally:
        conn.close()


@app.route('/ai/writing-suggestions', methods=['POST'])
@seguridad.limitar_ia
def get_ai_suggestions():
    """Propone tres versiones alternativas de un texto."""
    data = request.get_json()
    if not str(data.get('text') or '').strip():
        return jsonify(success=False, message="No se proporcionó texto."), 400
    try:
        return jsonify(success=True, suggestions=ia.sugerencias_de_escritura(data['text']))
    except ia.ErrorIA as e:
        return jsonify(success=False, message=str(e)), 503
    except Exception:
        traceback.print_exc()
        return jsonify(success=False, message="Error interno al usar la IA."), 500


@app.route('/ai/enhance-text', methods=['POST'])
@seguridad.limitar_ia
def enhance_text_with_ai():
    """Mejora un texto o corrige solo su ortografía."""
    data = request.get_json()
    if not str(data.get('text') or '').strip():
        return jsonify(success=False, message="No se proporcionó texto."), 400
    try:
        return jsonify(success=True, enhancedText=ia.mejorar_texto(data['text'], data.get('mode', 'improve')))
    except ia.ErrorIA as e:
        return jsonify(success=False, message=str(e)), 503
    except Exception:
        traceback.print_exc()
        return jsonify(success=False, message="Error interno al usar la IA."), 500


@app.route('/notes/<int:note_id>', methods=['PUT', 'DELETE'])
def handle_single_note(note_id):
    """Maneja la actualización y eliminación de una nota específica."""
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        # Primero, obtener el board_id de la nota para la validación
        cursor.execute("SELECT board_id FROM notes WHERE id = %s", (note_id,))
        note = cursor.fetchone()
        if not note:
            return jsonify(success=False, message="Nota no encontrada"), 404
        board_id = note['board_id']

        if request.method == 'PUT':
            data = request.get_json()
            # AÑADIR ESTA VERIFICACIÓN
            if not check_editor_permission(conn, board_id, session['email']):
                return jsonify(success=False, message="Permiso de editor requerido."), 403
            
            now = datetime.now(timezone.utc).isoformat()
            cursor.execute(
                "UPDATE notes SET content = %s, color = %s, updated_date = %s WHERE id = %s RETURNING *",
                (data['content'], data['color'], now, note_id)
            )
            updated_note = dict(cursor.fetchone())
            conn.commit()
            socketio.emit('note_updated', {'board_id': updated_note['board_id'], 'note': updated_note}, room=str(updated_note['board_id']))
            return jsonify(success=True, note=updated_note)

        if request.method == 'DELETE':
            email = session['email']
            # AÑADIR ESTA VERIFICACIÓN
            if not check_editor_permission(conn, board_id, email):
                return jsonify(success=False, message="Permiso de editor requerido."), 403

            cursor.execute("DELETE FROM notes WHERE id = %s", (note_id,))
            conn.commit()
            socketio.emit('note_deleted', {'board_id': board_id, 'note_id': note_id}, room=str(board_id))
            return jsonify(success=True, message="Nota eliminada")
            
    except Exception as e:
        if conn: conn.rollback()
        print(f"🚨 ERROR en /notes/{note_id}: {e}")
        return jsonify(success=False, message="Error interno del servidor"), 500
    finally:
        if conn: conn.close()


@app.route('/boards/<int:board_id>/cards/<card_id>', methods=['DELETE'])
def delete_card(board_id, card_id):
    """
    Elimina una tarjeta específica de un tablero y notifica a todos los colaboradores.
    """
    email = session['email']
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        # 1. Verificar que el usuario tenga permisos para editar
        if not check_editor_permission(conn, board_id, email):
            return jsonify(success=False, message="Permiso de editor requerido."), 403

        # 2. Obtener los datos actuales del tablero
        cursor.execute("SELECT board_data FROM boards WHERE id = %s FOR UPDATE", (board_id,))
        board = cursor.fetchone()
        if not board or not board['board_data']:
            return jsonify(success=False, message="Tablero no encontrado."), 404

        board_data = board['board_data']
        
        for card in board_data.get('cards', []):
            if card.get('id') == card_id:
                cambios.a_la_papelera(cursor, board_id, card, email)

        # 3. Filtrar la tarjeta para eliminarla de la lista
        initial_card_count = len(board_data.get('cards', []))
        board_data['cards'] = [card for card in board_data.get('cards', []) if card.get('id') != card_id]
        
        # Si no se encontró la tarjeta, no es un error crítico, pero lo registramos
        if len(board_data.get('cards', [])) == initial_card_count:
             print(f"ADVERTENCIA: No se encontró la tarjeta {card_id} para eliminar en el tablero {board_id}.")

        # 4. Actualizar la base de datos con el nuevo estado del tablero
        now = datetime.now(timezone.utc).isoformat()
        cursor.execute(
            "UPDATE boards SET board_data = %s, updated_date = %s WHERE id = %s",
            (json.dumps(board_data), now, board_id)
        )
        conn.commit()
        
        # 5. [LA CORRECCIÓN CLAVE] Notificar a todos los clientes en la sala del tablero
        #    que esta tarjeta específica debe ser eliminada.
        socketio.emit('card_deleted', {'board_id': board_id, 'card_id': card_id}, room=str(board_id))
        
        return jsonify(success=True, message="Tarjeta eliminada")
        
    except Exception as e:
        if conn: conn.rollback()
        print(f"🚨 ERROR en DELETE /boards/{board_id}/cards/{card_id}: {e}")
        return jsonify(success=False, message="Error interno del servidor"), 500
    finally:
        if conn: conn.close()

@app.route('/boards/<int:board_id>', methods=['DELETE'])
def delete_board(board_id):
    """Elimina un tablero. Solo el propietario puede hacerlo."""
    email = request.args.get('email', '').lower().strip()
    if not email:
        return jsonify(success=False, message="Email es requerido"), 400

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT owner_email FROM boards WHERE id = %s AND borrado_en IS NULL", (board_id,))
        board = cursor.fetchone()

        if not board:
            return jsonify(success=False, message="Tablero no encontrado."), 404
        
        if board['owner_email'] != email:
            return jsonify(success=False, message="Solo el propietario puede eliminar el tablero."), 403

        # Va a la papelera: sin colaboradores nadie lo ve, y se guardan para poder recuperarlo.
        cursor.execute("""
            UPDATE boards SET borrado_en = now(), enlace_publico = NULL, colaboradores_previos = (
                SELECT json_agg(json_build_object('email', user_email, 'permiso', permission_level))
                FROM collaborators WHERE board_id = %s
            ) WHERE id = %s
        """, (board_id, board_id))
        cursor.execute("DELETE FROM collaborators WHERE board_id = %s", (board_id,))
        conn.commit()
        socketio.emit('board_deleted', {'board_id': board_id}, room=str(board_id))

        return jsonify(success=True, message="Tablero eliminado")
    except Exception as e:
        if conn: conn.rollback()
        print(f"🚨 ERROR en DELETE /boards/{board_id}: {e}")
        return jsonify(success=False, message="Error interno del servidor"), 500
    finally:
        if conn: conn.close()


@socketio.on('columns_reordered')
def handle_columns_reordered(data):
    """Retransmite el nuevo orden de las columnas."""
    retransmitir('columns_reordered', data)

@socketio.on('column_created')
def handle_column_created(data):
    """Retransmite una columna nueva."""
    retransmitir('column_created', data)

@socketio.on('column_deleted')
def handle_column_deleted(data):
    """Retransmite la eliminación de una columna."""
    retransmitir('column_deleted', data)


@socketio.on('column_updated')
def handle_column_updated(data):
    """Retransmite los cambios de una columna."""
    retransmitir('column_updated', data)


@socketio.on('user_typing_start')
def handle_typing_start(data):
    """Avisa que alguien está escribiendo en el chat del tablero."""
    retransmitir('user_is_typing', data, desde='user_typing_start')


@socketio.on('user_typing_stop')
def handle_typing_stop(data):
    """Avisa que alguien dejó de escribir."""
    retransmitir('user_stopped_typing', data, desde='user_typing_stop')


@socketio.on('card_assigned')
def handle_card_assigned(data):
    """Notifica a cada persona a la que se le asigna una tarjeta."""
    board_id, email = data.get('board_id'), session.get('email')
    if not en_sala(board_id):
        return
    conn = None
    try:
        conn = get_db_connection()
        if not check_editor_permission(conn, board_id, email):
            return
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT u.email, u.telegram_chat_id FROM collaborators c JOIN users u ON u.email = c.user_email
                WHERE c.board_id = %s AND u.email = ANY(%s) AND u.email <> %s
            """, (board_id, [str(e) for e in data.get('assignees') or []], email))
            personas = cursor.fetchall()
            quien = str(data.get('assigner_name') or email)[:100]
            mensaje = f"{quien} te asignó la tarjeta «{str(data.get('card_title') or 'Sin título')[:150]}»."
            creadas = crear_notificaciones(cursor, [p['email'] for p in personas], "Nueva tarjeta asignada", mensaje, "assignment")
        conn.commit()
    except Exception:
        traceback.print_exc()
        return
    finally:
        if conn: conn.close()
    for destinatario, aviso in creadas:
        socketio.emit('assignment_notification', {**aviso, 'assignee_email': destinatario}, room=destinatario)
    for persona in personas:
        if persona['telegram_chat_id']:
            enviar_telegram(persona['telegram_chat_id'], mensaje)


@app.route('/boards/<int:board_id>', methods=['GET'])
def get_single_board(board_id):
    """Obtiene los datos de un tablero específico, incluyendo nombres de colaboradores."""
    email = request.args.get('email', '').lower().strip()
    if not email:
        return jsonify(success=False, message="Email es requerido"), 400

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        # 1. Verificar si el usuario tiene acceso al tablero
        cursor.execute("SELECT 1 FROM collaborators WHERE board_id = %s AND user_email = %s", (board_id, email))
        if not cursor.fetchone():
            return jsonify(success=False, message="Acceso denegado a este tablero."), 403

        # --- INICIO DE LA CORRECCIÓN CLAVE ---
        # Se reemplaza la consulta simple con una que une las tablas para obtener
        # la información completa y consistente de los colaboradores.
        query = """
            SELECT
                b.*,
                (
                    SELECT JSON_AGG(json_build_object(
                        'user_email', c.user_email, 
                        'permission_level', c.permission_level,
                        'first_name', u.first_name,
                        'last_name', u.last_name
                    ))
                    FROM collaborators c
                    JOIN users u ON c.user_email = u.email
                    WHERE c.board_id = b.id
                ) as shared_with
            FROM boards b WHERE b.id = %s
        """
        cursor.execute(query, (board_id,))
        board_info = cursor.fetchone()
        # --- FIN DE LA CORRECCIÓN CLAVE ---

        if not board_info:
            return jsonify(success=False, message="Tablero no encontrado."), 404
        
        board_to_send = dict(board_info)
        
        # Formateo final para el frontend
        board_to_send['shared_with'] = board_to_send.get('shared_with') or []
        board_to_send['data'] = board_to_send.get('board_data') or {}
        for campo in ('board_data', 'enlace_publico', 'colaboradores_previos', 'borrado_en'):
            board_to_send.pop(campo, None)
        
        return jsonify(success=True, board=board_to_send)
        
    except Exception:
        traceback.print_exc()
        return jsonify(success=False, message="Error interno del servidor."), 500
    finally:
        if conn: conn.close()


@app.route('/boards/<int:board_id>', methods=['PUT'])
def update_board(board_id):
    """Actualiza los datos de un tablero y notifica en tiempo real a los colaboradores."""
    data = request.get_json()
    email = data.get('email', '').lower().strip()
    board_data = data.get('boardData')
    
    if not email or not isinstance(board_data, dict):
        return jsonify(success=False, message="Email y boardData son requeridos"), 400

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT permission_level FROM collaborators WHERE board_id = %s AND user_email = %s", (board_id, email))
        permission = cursor.fetchone()
        if not permission or permission['permission_level'] != 'editor':
            return jsonify(success=False, message="Permiso de editor requerido."), 403

        resultado = cambios.guardar_tablero(cursor, board_id, email, board_data)
        conn.commit()
        rutas_extra.enviar_consecuencias(board_id, resultado)
        
        # --- INICIO DE LA CORRECCIÓN CLAVE ---
        # Después de guardar, enviamos una notificación a todos en la "sala" del tablero.
        # Incluimos el email de quien hizo el cambio para que el frontend pueda
        # ignorar la actualización si la hizo el mismo usuario, evitando parpadeos.
        socketio.emit('board_was_updated', {
            'board_id': board_id, 
            'email': email
        }, room=str(board_id))
        # --- FIN DE LA CORRECCIÓN CLAVE ---
        
        return jsonify(success=True, message="Tablero actualizado", cambios=resultado.eventos)

    except Exception as e:
        if conn: conn.rollback()
        print(f"🚨 ERROR en PUT /boards/{board_id}: {e}")
        traceback.print_exc()
        return jsonify(success=False, message="Error al guardar el tablero."), 500
    finally:
        if conn: conn.close()


@socketio.on('global_chat_delete_conversation')
def handle_delete_conversation(data):
    """Elimina permanentemente una conversación y todos sus mensajes."""
    conv_id = data.get('conv_id')
    user_email = session.get('email')
    if not all([conv_id, user_email]): return

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Verificamos que el usuario sea participante para seguridad
        cursor.execute(
            "SELECT 1 FROM conversations WHERE id = %s AND participants_json::jsonb ? %s",
            (conv_id, user_email)
        )
        if cursor.fetchone():
            # ON DELETE CASCADE se encargará de los mensajes en direct_messages
            cursor.execute("DELETE FROM conversations WHERE id = %s", (conv_id,))
            conn.commit()
            
            # Notifica al cliente que la eliminación fue exitosa para que refresque su lista
            emit('conversation_deleted', {'conv_id': conv_id})
            
    except Exception as e:
        if conn: conn.rollback()
        print(f"🚨 ERROR en 'global_chat_delete_conversation': {e}")
    finally:
        if conn: conn.close()


@socketio.on('global_chat_clear_conversation')
def handle_clear_conversation(data):
    """Elimina todos los mensajes de una conversación, pero la mantiene en la lista."""
    conv_id = data.get('conv_id')
    user_email = session.get('email')
    if not all([conv_id, user_email]): return

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        # Verificamos que el usuario sea participante
        cursor.execute(
            "SELECT 1 FROM conversations WHERE id = %s AND participants_json::jsonb ? %s",
            (conv_id, user_email)
        )
        if cursor.fetchone():
            cursor.execute("DELETE FROM direct_messages WHERE conv_id = %s", (conv_id,))
            
            # Actualizamos el timestamp para que no aparezca con mensaje antiguo
            cursor.execute("UPDATE conversations SET last_ts = %s WHERE id = %s", (datetime.now(timezone.utc).isoformat(), conv_id))
            
            conn.commit()

            # Notifica al cliente para que actualice la vista
            emit('conversation_cleared', {'conv_id': conv_id})

    except Exception as e:
        if conn: conn.rollback()
        print(f"🚨 ERROR en 'global_chat_clear_conversation': {e}")
    finally:
        if conn: conn.close()


@app.route('/direct-chats/partners', methods=['GET'])
def get_chat_partners():
    email = request.args.get('me', '').lower().strip()
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT DISTINCT
                CASE WHEN sender_email = %s THEN receiver_email ELSE sender_email END as partner_email
            FROM direct_messages
            WHERE sender_email = %s OR receiver_email = %s
        """, (email, email, email))
        partners = [row['partner_email'] for row in cursor.fetchall()]
        return jsonify(success=True, partners=partners)
    except Exception as e:
        print(f"🚨 ERROR en GET /direct-chats/partners: {e}")
        return jsonify(success=False, message="Error interno del servidor"), 500
    finally:
        if conn: conn.close()

@app.route('/focux_messages', methods=['GET'])
def get_active_focux_messages():
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        now_date = datetime.now(timezone.utc).strftime('%Y-%m-%d')
        cursor.execute("""
            SELECT * FROM focux_messages WHERE is_active = 1 
            AND (start_date IS NULL OR start_date <= %s)
            AND (end_date IS NULL OR end_date >= %s)
        """, (now_date, now_date))
        messages = [dict(row) for row in cursor.fetchall()]
        return jsonify(success=True, messages=messages)
    except Exception as e:
        print(f"🚨 ERROR en GET /focux_messages: {e}")
        return jsonify(success=False, messages=[])
    finally:
        if conn: conn.close()
        
# ############################################################################
# # SECCIÓN 4: INICIALIZACIÓN Y EJECUCIÓN DEL SERVIDOR                      #
# ############################################################################

try:
    print("🚀 Inicializando esquema de la base de datos PostgreSQL...")
    init_db()
    print("✅ Esquema de base de datos verificado.")
    
    # --- LÍNEA AÑADIDA ---
    print("🔄 Ejecutando migraciones de base de datos...")
    migrate_database()
    mantenimiento.mantener_despierto()
    programadas.iniciar(socketio)
    # ---------------------

except Exception as e:
    print(f"🚨 ERROR CRÍTICO DURANTE LA INICIALIZACIÓN: {e}")

if __name__ == '__main__':
    print("🚀 Iniciando servidor de desarrollo local...")
    socketio.run(app, host='0.0.0.0', port=int(os.getenv('PORT', '8080')))