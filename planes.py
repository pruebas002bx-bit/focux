"""Plus de IA: versiones con cupos de tableros automáticos y asistentes propios para cada cuenta.

Una cuenta sigue una versión (ia_plan_id) o tiene cantidades a su medida (ia_tableros, ia_asistentes).
Con las dos cantidades en 0 no tiene plus.
"""
import html
import json
import os

import psycopg2
from flask import jsonify, session

import ia
from rutas_extra import Fallo, ahora, avisar_cuentas, cuerpo, cursor_db, extra, normalizar
from seguridad import limitar_ia

MAX_CUPO = 9999
LARGOS = {"name": 80, "description": 160, "prompt": 6000, "knowledge_base": 12000}

MIGRACIONES = [
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS ia_plan_id INTEGER;",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS ia_tableros INTEGER NOT NULL DEFAULT 0;",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS ia_asistentes INTEGER NOT NULL DEFAULT 0;",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS ia_tableros_usados INTEGER NOT NULL DEFAULT 0;",
    "ALTER TABLE assistants ADD COLUMN IF NOT EXISTS owner_email TEXT;",
    "CREATE INDEX IF NOT EXISTS idx_assistants_owner ON assistants (owner_email);",
    # Las versiones de ejemplo se crean una sola vez: si se borran, no vuelven a aparecer.
    """DO $$ BEGIN
        IF to_regclass('planes_ia') IS NULL THEN
            CREATE TABLE planes_ia (
                id SERIAL PRIMARY KEY, nombre TEXT NOT NULL, tableros INTEGER NOT NULL, asistentes INTEGER NOT NULL
            );
            CREATE UNIQUE INDEX idx_planes_ia_nombre ON planes_ia (LOWER(nombre));
            INSERT INTO planes_ia (nombre, tableros, asistentes)
            VALUES ('Básico', 3, 1), ('Plus', 10, 3), ('Pro', 30, 10);
        END IF;
    END $$;""",
]

# Los asistentes propios se pausan si a la cuenta se le quita el plus, y vuelven al activarlo de nuevo.
ACCESO_ASISTENTE = """(
    a.is_public = 1
    OR EXISTS (SELECT 1 FROM assistant_sharing s WHERE s.assistant_id = a.id AND s.user_email = %(email)s)
    OR (a.owner_email = %(email)s AND EXISTS (
        SELECT 1 FROM users u LEFT JOIN planes_ia p ON p.id = u.ia_plan_id
        WHERE u.email = a.owner_email AND COALESCE(p.asistentes, u.ia_asistentes) > 0
    ))
)"""

CUENTAS = """
    SELECT u.email, TRIM(CONCAT(u.first_name, ' ', u.last_name)) AS nombre, p.id AS plan_id, p.nombre AS plan,
           COALESCE(p.tableros, u.ia_tableros) AS tableros, u.ia_tableros_usados AS usados,
           COALESCE(p.asistentes, u.ia_asistentes) AS asistentes,
           (SELECT COUNT(*) FROM assistants a WHERE a.owner_email = u.email) AS creados
    FROM users u LEFT JOIN planes_ia p ON p.id = u.ia_plan_id
"""


def _cantidad(valor, nombre):
    try:
        numero = int(str(valor).strip() or 0)
    except ValueError:
        raise Fallo(f"Escribe un número en {nombre}.")
    if not 0 <= numero <= MAX_CUPO:
        raise Fallo(f"La cantidad de {nombre} debe estar entre 0 y {MAX_CUPO}.")
    return numero


def _cupos(datos):
    return _cantidad(datos.get("tableros"), "tableros"), _cantidad(datos.get("asistentes"), "asistentes")


# --- Administración ---------------------------------------------------------

@extra.get("/admin/planes")
def listar_planes():
    with cursor_db() as cur:
        cur.execute("""
            SELECT p.*, COUNT(u.id) AS cuentas FROM planes_ia p LEFT JOIN users u ON u.ia_plan_id = p.id
            GROUP BY p.id ORDER BY p.tableros, p.asistentes, p.id
        """)
        planes = [dict(f) for f in cur.fetchall()]
        cur.execute(CUENTAS + " ORDER BY LOWER(CONCAT(u.first_name, ' ', u.last_name)), u.email")
        cuentas = [dict(f) for f in cur.fetchall()]
    return jsonify(success=True, planes=planes, cuentas=cuentas)


@extra.post("/admin/planes")
def guardar_plan():
    datos = cuerpo()
    nombre = " ".join(str(datos.get("nombre") or "").split())[:40]
    if not nombre:
        raise Fallo("Escribe el nombre de la versión.")
    tableros, asistentes = _cupos(datos)
    if not tableros and not asistentes:
        raise Fallo("Incluye al menos un tablero o un asistente.")
    plan_id = datos.get("id")
    emails = []
    try:
        with cursor_db() as cur:
            if plan_id:
                cur.execute(
                    "UPDATE planes_ia SET nombre = %s, tableros = %s, asistentes = %s WHERE id = %s",
                    (nombre, tableros, asistentes, _cantidad(plan_id, "la versión")),
                )
                if cur.rowcount == 0:
                    raise Fallo("Esa versión ya no existe.", 404)
                cur.execute("SELECT email FROM users WHERE ia_plan_id = %s", (plan_id,))
                emails = [f["email"] for f in cur.fetchall()]
            else:
                cur.execute(
                    "INSERT INTO planes_ia (nombre, tableros, asistentes) VALUES (%s, %s, %s)",
                    (nombre, tableros, asistentes),
                )
    except psycopg2.errors.UniqueViolation:
        raise Fallo("Ya tienes una versión con ese nombre.", 409)
    avisar_cuentas(emails, "plus_actualizado")
    return jsonify(success=True, message="Versión guardada.")


@extra.delete("/admin/planes/<int:plan_id>")
def borrar_plan(plan_id):
    with cursor_db() as cur:
        # Quien la tenía conserva sus cantidades, ahora como cuenta a la medida.
        cur.execute("""
            UPDATE users u SET ia_tableros = p.tableros, ia_asistentes = p.asistentes, ia_plan_id = NULL
            FROM planes_ia p WHERE p.id = u.ia_plan_id AND p.id = %s
        """, (plan_id,))
        cur.execute("DELETE FROM planes_ia WHERE id = %s", (plan_id,))
        if cur.rowcount == 0:
            raise Fallo("Esa versión ya no existe.", 404)
    return jsonify(success=True, message="Versión eliminada.")


@extra.post("/admin/planes/asignar")
def asignar_plan():
    datos = cuerpo()
    emails = datos.get("emails")
    emails = sorted({normalizar(e) for e in emails} - {""}) if isinstance(emails, list) else []
    if not emails:
        raise Fallo("Selecciona al menos una cuenta.")
    plan_id, tableros, asistentes = None, 0, 0
    if datos.get("plan_id"):
        plan_id = _cantidad(datos["plan_id"], "la versión")
    else:
        tableros, asistentes = _cupos(datos)
    with cursor_db() as cur:
        if plan_id:
            # Bloqueada para que no la borren mientras se asigna.
            cur.execute("SELECT 1 FROM planes_ia WHERE id = %s FOR SHARE", (plan_id,))
            if not cur.fetchone():
                raise Fallo("Esa versión ya no existe.", 404)
        cur.execute("""
            UPDATE users SET ia_plan_id = %s, ia_tableros = %s, ia_asistentes = %s,
                             ia_tableros_usados = CASE WHEN %s THEN 0 ELSE ia_tableros_usados END
            WHERE email = ANY(%s) RETURNING email
        """, (plan_id, tableros, asistentes, bool(datos.get("reiniciar")), emails))
        cambiadas = [f["email"] for f in cur.fetchall()]
    if not cambiadas:
        raise Fallo("No se encontraron esas cuentas.", 404)
    avisar_cuentas(cambiadas, "plus_actualizado")
    n = len(cambiadas)
    return jsonify(success=True, message=f"{n} cuenta{'s' if n > 1 else ''} actualizada{'s' if n > 1 else ''}.")


# --- Cuenta del usuario -----------------------------------------------------

def _cuenta(cur):
    cur.execute(CUENTAS + " WHERE u.email = %s", (session["email"],))
    fila = cur.fetchone()
    if not fila:
        raise Fallo("Tu cuenta ya no existe.", 404)
    return fila


def _plus(cur):
    f = _cuenta(cur)
    return {
        "plan": f["plan"],
        "tableros": {"limite": f["tableros"], "usados": f["usados"], "quedan": max(f["tableros"] - f["usados"], 0)},
        "asistentes": {
            "limite": f["asistentes"], "usados": f["creados"], "quedan": max(f["asistentes"] - f["creados"], 0),
        },
    }


@extra.get("/mi-plus")
def mi_plus():
    with cursor_db() as cur:
        return jsonify(success=True, plus=_plus(cur))


def _nombre_libre(cur, nombre):
    cur.execute("SELECT LOWER(name) AS n FROM boards WHERE owner_email = %s AND borrado_en IS NULL", (session["email"],))
    usados = {f["n"] for f in cur.fetchall()}
    libre, numero = nombre, 2
    while libre.lower() in usados:
        libre, numero = f"{nombre} ({numero})", numero + 1
    return libre


def _crear_tablero(cur, generado):
    email, fecha = session["email"], ahora()
    datos = {"columns": generado["columns"], "cards": generado["cards"], "boardOptions": {}}
    cur.execute(
        "INSERT INTO boards (owner_email, name, board_data, created_date, updated_date, category) "
        "VALUES (%s, %s, %s, %s, %s, 'Personal') RETURNING id",
        (email, _nombre_libre(cur, generado["board_name"]), json.dumps(datos), fecha, fecha),
    )
    board_id = cur.fetchone()["id"]
    cur.execute(
        "INSERT INTO collaborators (board_id, user_email, permission_level) VALUES (%s, %s, 'editor')", (board_id, email),
    )
    for nota in generado["notes"]:
        contenido = html.escape(nota["content"]).replace("\n", "<br>")
        cur.execute(
            "INSERT INTO notes (board_id, user_email, content, color, created_date, updated_date) "
            "VALUES (%s, %s, %s, 'note-yellow', %s, %s)",
            (board_id, email, f"<h1>{html.escape(nota['title'])}</h1><p>{contenido}</p>", fecha, fecha),
        )
    return board_id


@extra.post("/ia/tablero")
@limitar_ia
def generar_mi_tablero():
    datos = cuerpo()
    descripcion = str(datos.get("descripcion") or "").strip()
    if len(descripcion) < 10:
        raise Fallo("Cuéntale a la IA un poco más sobre lo que quieres organizar.")
    inicio, fin = str(datos.get("inicio") or ""), str(datos.get("fin") or "")
    if bool(inicio) != bool(fin):
        raise Fallo("Escribe las dos fechas o deja las dos vacías.")
    if inicio and fin < inicio:
        raise Fallo("La fecha de fin es anterior a la de inicio.")
    with cursor_db() as cur:
        # Se descuenta antes de generar: dos solicitudes a la vez no pueden pasar del cupo.
        cur.execute("""
            UPDATE users u SET ia_tableros_usados = ia_tableros_usados + 1
            WHERE u.email = %s AND u.ia_tableros_usados < COALESCE(
                (SELECT p.tableros FROM planes_ia p WHERE p.id = u.ia_plan_id), u.ia_tableros)
        """, (session["email"],))
        if cur.rowcount == 0:
            raise Fallo("Ya no te quedan tableros con IA. Pídele más al administrador.", 403)
    try:
        # Sin conexión abierta: la IA puede tardar varios segundos.
        generado = ia.generar_tablero(descripcion, inicio, fin)
        with cursor_db() as cur:
            board_id = _crear_tablero(cur, generado)
            plus = _plus(cur)
    except BaseException:
        with cursor_db() as cur:
            cur.execute(
                "UPDATE users SET ia_tableros_usados = GREATEST(ia_tableros_usados - 1, 0) WHERE email = %s",
                (session["email"],),
            )
        raise
    return jsonify(success=True, board_id=board_id, plus=plus), 201


def _datos_asistente():
    datos = cuerpo()
    limpio = {campo: str(datos.get(campo) or "").strip() for campo in LARGOS}
    if not limpio["name"] or not limpio["prompt"]:
        raise Fallo("El asistente necesita un nombre y sus instrucciones.")
    nombres = {"name": "El nombre", "description": "La descripción", "prompt": "Las instrucciones",
               "knowledge_base": "La información de referencia"}
    for campo, largo in LARGOS.items():
        if len(limpio[campo]) > largo:
            raise Fallo(f"{nombres[campo]} no puede pasar de {largo} caracteres.")
    return limpio


def _exigir_asistentes(cuenta):
    if not cuenta["asistentes"]:
        raise Fallo("Tu cuenta no tiene activada la creación de asistentes.", 403)


def _responder_asistente(cur, asistente_id, codigo=200):
    cur.execute("SELECT * FROM assistants WHERE id = %s", (asistente_id,))
    return jsonify(success=True, assistant=dict(cur.fetchone()), plus=_plus(cur)), codigo


@extra.post("/mis-asistentes")
def crear_mi_asistente():
    datos = _datos_asistente()
    with cursor_db() as cur:
        # Bloquea la cuenta para que dos solicitudes a la vez no pasen del cupo.
        cur.execute("SELECT 1 FROM users WHERE email = %s FOR UPDATE", (session["email"],))
        cuenta = _cuenta(cur)
        _exigir_asistentes(cuenta)
        if cuenta["creados"] >= cuenta["asistentes"]:
            raise Fallo("Ya creaste todos tus asistentes. Borra uno o pídele más al administrador.", 403)
        asistente_id = f"asst_{os.urandom(8).hex()}"
        cur.execute(
            "INSERT INTO assistants (id, owner_email, name, description, avatar_url, prompt, knowledge_base, is_public) "
            "VALUES (%s, %s, %s, %s, '', %s, %s, 0)",
            (asistente_id, session["email"], *(datos[c] for c in LARGOS)),
        )
        return _responder_asistente(cur, asistente_id, 201)


@extra.put("/mis-asistentes/<asistente_id>")
def editar_mi_asistente(asistente_id):
    datos = _datos_asistente()
    with cursor_db() as cur:
        _exigir_asistentes(_cuenta(cur))
        cur.execute(
            "UPDATE assistants SET name = %s, description = %s, prompt = %s, knowledge_base = %s "
            "WHERE id = %s AND owner_email = %s",
            (*(datos[c] for c in LARGOS), asistente_id, session["email"]),
        )
        if cur.rowcount == 0:
            raise Fallo("Ese asistente no es tuyo o ya no existe.", 404)
        return _responder_asistente(cur, asistente_id)


@extra.delete("/mis-asistentes/<asistente_id>")
def borrar_mi_asistente(asistente_id):
    with cursor_db() as cur:
        cur.execute("DELETE FROM assistants WHERE id = %s AND owner_email = %s", (asistente_id, session["email"]))
        if cur.rowcount == 0:
            raise Fallo("Ese asistente no es tuyo o ya no existe.", 404)
        return jsonify(success=True, plus=_plus(cur))


@extra.post("/mis-asistentes/redactar")
@limitar_ia
def redactar_mi_asistente():
    descripcion = str(cuerpo().get("descripcion") or "").strip()
    if len(descripcion) < 5:
        raise Fallo("Escribe en qué quieres que te ayude.")
    with cursor_db() as cur:
        _exigir_asistentes(_cuenta(cur))
    return jsonify(success=True, assistant=ia.redactar_asistente(descripcion))
