"""Chat entre personas: búsqueda, solicitudes para conectarse, conversaciones individuales y grupos.

Quien no comparte un tablero con otra persona solo puede escribirle después de que acepte su solicitud.
Los tres tipos de chat (persona, grupo y tablero) comparten mensajes, tablas, archivos y fijados.
"""
import io
import json
import os
import secrets
import zipfile
from dataclasses import dataclass

from flask import Response, jsonify, request, session

import rutas_extra
from avisos import preparar_avisos
from rutas_extra import Fallo, ahora, avisar_cuentas, cuerpo, cursor_db, en_segundo_plano, exigir_acceso, extra
from seguridad import excede_limite, normalizar

MAX_TEXTO = 4000
MAX_PERSONAS = 100
POR_PAGINA = 100
MAX_FIJADOS = 20
MAX_COLUMNAS, MAX_FILAS, MAX_CELDA = 12, 100, 300
VISTAS = ("tabla", "barras", "lineas", "torta")

# La base gratuita tiene 1 GB para todo FOCUX.
MB = 1024 * 1024
MAX_ARCHIVO = 5 * MB
MAX_POR_CUENTA = int(os.getenv("CHAT_MB_POR_CUENTA", "50")) * MB
MAX_TOTAL = int(os.getenv("CHAT_MB_TOTAL", "500")) * MB

NOMBRE = "COALESCE(NULLIF(TRIM(CONCAT_WS(' ', u.first_name, u.last_name)), ''), 'Usuario')"
SIN_TILDES = "translate(lower({}), 'áàäâéèëêíìïîóòöôúùüûñ', 'aaaaeeeeiiiioooouuuun')"

MIGRACIONES = [
    """CREATE TABLE IF NOT EXISTS chat_contactos (
        par TEXT PRIMARY KEY, de TEXT NOT NULL, para TEXT NOT NULL,
        estado TEXT NOT NULL DEFAULT 'pendiente', fecha TIMESTAMPTZ NOT NULL DEFAULT now()
    );""",
    "CREATE INDEX IF NOT EXISTS idx_chat_contactos_de ON chat_contactos (de);",
    "CREATE INDEX IF NOT EXISTS idx_chat_contactos_para ON chat_contactos (para);",
    """CREATE TABLE IF NOT EXISTS chat_bloqueos (
        quien TEXT NOT NULL, a_quien TEXT NOT NULL, PRIMARY KEY (quien, a_quien)
    );""",
    """CREATE TABLE IF NOT EXISTS chat_grupos (
        id SERIAL PRIMARY KEY, nombre TEXT NOT NULL, creado TIMESTAMPTZ NOT NULL DEFAULT now()
    );""",
    """CREATE TABLE IF NOT EXISTS chat_grupo_mensajes (
        id SERIAL PRIMARY KEY, grupo_id INTEGER NOT NULL REFERENCES chat_grupos(id) ON DELETE CASCADE,
        email TEXT, texto TEXT NOT NULL, ts TEXT NOT NULL
    );""",
    "CREATE INDEX IF NOT EXISTS idx_chat_grupo_mensajes ON chat_grupo_mensajes (grupo_id, id);",
    # `desde`: último mensaje antes de que la persona entrara. `leido`: último mensaje que vio.
    """CREATE TABLE IF NOT EXISTS chat_miembros (
        grupo_id INTEGER NOT NULL REFERENCES chat_grupos(id) ON DELETE CASCADE, email TEXT NOT NULL,
        administra BOOLEAN NOT NULL DEFAULT FALSE, desde INTEGER NOT NULL DEFAULT 0,
        leido INTEGER NOT NULL DEFAULT 0, entro TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
        PRIMARY KEY (grupo_id, email)
    );""",
    "CREATE INDEX IF NOT EXISTS idx_chat_miembros_email ON chat_miembros (email);",
    *(f"ALTER TABLE {tabla} ADD COLUMN IF NOT EXISTS {columna};"
      for tabla in ("direct_messages", "chat_grupo_mensajes", "board_chats")
      for columna in ("adjunto JSONB", "fijado_por TEXT", "fijado_en TIMESTAMPTZ")),
    # El archivo se borra con su conversación, grupo o tablero.
    """CREATE TABLE IF NOT EXISTS chat_archivos (
        id TEXT PRIMARY KEY, email TEXT NOT NULL, nombre TEXT NOT NULL, mime TEXT NOT NULL, peso INTEGER NOT NULL,
        contenido BYTEA NOT NULL, creado TIMESTAMPTZ NOT NULL DEFAULT now(),
        conv_id TEXT REFERENCES conversations(id) ON DELETE CASCADE,
        grupo_id INTEGER REFERENCES chat_grupos(id) ON DELETE CASCADE,
        board_id INTEGER REFERENCES boards(id) ON DELETE CASCADE
    );""",
    "CREATE INDEX IF NOT EXISTS idx_chat_archivos_email ON chat_archivos (email);",
    "CREATE INDEX IF NOT EXISTS idx_chat_archivos_conv ON chat_archivos (conv_id);",
    "CREATE INDEX IF NOT EXISTS idx_chat_archivos_grupo ON chat_archivos (grupo_id);",
    "CREATE INDEX IF NOT EXISTS idx_chat_archivos_board ON chat_archivos (board_id);",
    # Una sola vez: quienes ya conversaban antes de existir las solicitudes quedan conectados.
    """WITH primera AS (
        INSERT INTO envios (clave) VALUES ('chat-contactos-iniciales') ON CONFLICT DO NOTHING RETURNING clave
    )
    INSERT INTO chat_contactos (par, de, para, estado)
    SELECT DISTINCT ON (conv_id) conv_id, sender_email, receiver_email, 'aceptado' FROM direct_messages
    WHERE sender_email <> receiver_email AND EXISTS (SELECT 1 FROM primera)
    ON CONFLICT DO NOTHING;""",
]


# --- Personas y permisos ----------------------------------------------------

def _par(a, b):
    return "__".join(sorted([a, b]))


def _oculto(correo):
    """`da•••@gmail.com`: permite reconocer a la persona sin entregar su correo."""
    usuario, _, dominio = correo.partition("@")
    return f"{usuario[:2] if len(usuario) > 3 else usuario[:1]}•••@{dominio}"


def _persona(cur, persona_id):
    cur.execute(f"SELECT u.id, u.email, {NOMBRE} AS nombre FROM users u WHERE u.id = %s AND u.email <> %s", (persona_id, session["email"]))
    fila = cur.fetchone()
    if not fila:
        raise Fallo("Esa persona ya no está en Focux.", 404)
    return dict(fila)


def _mi_nombre(cur):
    cur.execute(f"SELECT u.id, {NOMBRE} AS nombre FROM users u WHERE u.email = %s", (session["email"],))
    fila = cur.fetchone()
    if not fila:
        raise Fallo("Tu cuenta ya no existe.", 404)
    return fila


# Correos de las personas conectadas con %(yo)s: solicitud aceptada o un tablero en común.
CONECTADOS = """
    SELECT CASE WHEN de = %(yo)s THEN para ELSE de END AS email FROM chat_contactos
    WHERE estado = 'aceptado' AND %(yo)s IN (de, para)
    UNION
    SELECT otros.user_email FROM collaborators mios JOIN collaborators otros USING (board_id)
    WHERE mios.user_email = %(yo)s AND otros.user_email <> %(yo)s
"""


def _relacion(cur, otro):
    """conectado, enviada, recibida, bloqueado (por mí), oculto (me bloqueó) o ninguna."""
    yo = session["email"]
    cur.execute("SELECT quien FROM chat_bloqueos WHERE (quien, a_quien) IN ((%s, %s), (%s, %s))", (yo, otro, otro, yo))
    bloqueos = {f["quien"] for f in cur.fetchall()}
    if yo in bloqueos:
        return "bloqueado"
    if bloqueos:
        return "oculto"
    cur.execute(f"SELECT 1 FROM ({CONECTADOS}) c WHERE email = %(otro)s", {"yo": yo, "otro": otro})
    if cur.fetchone():
        return "conectado"
    cur.execute("SELECT de, estado FROM chat_contactos WHERE par = %s", (_par(yo, otro),))
    fila = cur.fetchone()
    # A quien la envió no se le cuenta que la rechazaron.
    if fila and fila["de"] == yo and fila["estado"] in ("pendiente", "rechazado"):
        return "enviada"
    if fila and fila["de"] == otro and fila["estado"] == "pendiente":
        return "recibida"
    return "ninguna"


@extra.get("/chats/personas")
def buscar_personas():
    buscado = " ".join(str(request.args.get("q") or "").split())[:80]
    if len(buscado) < 2:
        return jsonify(success=True, personas=[])
    if excede_limite(f"chat-buscar:{session['email']}", 60, 60):
        raise Fallo("Vas muy rápido. Espera un momento y busca otra vez.", 429)
    valores = {"yo": session["email"]}
    if "@" in buscado:
        # El correo tiene que ser exacto: así la búsqueda no sirve para averiguar correos.
        filtro = "LOWER(u.email) = %(correo)s"
        valores["correo"] = normalizar(buscado)
    else:
        nombre = SIN_TILDES.format(NOMBRE)
        partes = []
        for i, palabra in enumerate(buscado.split()[:5]):
            valores[f"p{i}"] = "%" + palabra.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            partes.append(f"{nombre} LIKE {SIN_TILDES.format(f'%(p{i})s')}")
        filtro = " AND ".join(partes)
    with cursor_db() as cur:
        cur.execute(
            f"""SELECT u.id, u.email, {NOMBRE} AS nombre, CASE
                    WHEN EXISTS (SELECT 1 FROM chat_bloqueos b WHERE b.quien = %(yo)s AND b.a_quien = u.email) THEN 'bloqueado'
                    WHEN u.email IN ({CONECTADOS}) THEN 'conectado'
                    WHEN c.de = %(yo)s AND c.estado IN ('pendiente', 'rechazado') THEN 'enviada'
                    WHEN c.de = u.email AND c.estado = 'pendiente' THEN 'recibida'
                    ELSE 'ninguna' END AS relacion
                FROM users u LEFT JOIN chat_contactos c ON %(yo)s IN (c.de, c.para) AND u.email IN (c.de, c.para)
                WHERE u.email <> %(yo)s AND {filtro}
                  AND NOT EXISTS (SELECT 1 FROM chat_bloqueos b WHERE b.quien = u.email AND b.a_quien = %(yo)s)
                ORDER BY nombre, u.id LIMIT 20""", valores)
        personas = [{
            "id": f["id"], "nombre": f["nombre"], "relacion": f["relacion"],
            "correo": f["email"] if f["relacion"] == "conectado" else _oculto(f["email"]),
        } for f in cur.fetchall()]
    return jsonify(success=True, personas=personas)


@extra.post("/chats/personas/<int:persona_id>/<accion>")
def cambiar_relacion(persona_id, accion):
    acciones = {"conectar": _conectar, "aceptar": _aceptar, "rechazar": _rechazar, "quitar": _quitar, "bloquear": _bloquear, "desbloquear": _desbloquear}
    if accion not in acciones:
        raise Fallo("Acción no válida.", 404)
    yo = session["email"]
    with cursor_db() as cur:
        otro = _persona(cur, persona_id)
        # Dos solicitudes cruzadas al mismo tiempo se atienden una después de la otra.
        cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (_par(yo, otro["email"]),))
        relacion = _relacion(cur, otro["email"])
        avisos = acciones[accion](cur, otro, relacion) or []
        final = _relacion(cur, otro["email"])
    # Un rechazo o un bloqueo no se le anuncian a la otra persona.
    avisar_cuentas([yo] if accion in ("rechazar", "bloquear", "desbloquear") else [yo, otro["email"]], "chats_cambio")
    en_segundo_plano(avisos)
    return jsonify(success=True, relacion=final)


def _conectar(cur, otro, relacion):
    if relacion == "oculto":
        raise Fallo("Esa persona ya no está en Focux.", 404)
    if relacion == "bloqueado":
        raise Fallo("Primero desbloquea a esta persona.", 409)
    if relacion in ("conectado", "enviada"):
        return None
    if relacion == "recibida":
        return _aceptar(cur, otro, relacion)
    yo = session["email"]
    if excede_limite(f"chat-solicitud:{yo}", 20, 86400):
        raise Fallo("Ya enviaste muchas solicitudes hoy. Continúa mañana.", 429)
    cur.execute(
        """INSERT INTO chat_contactos (par, de, para) VALUES (%s, %s, %s)
           ON CONFLICT (par) DO UPDATE SET de = EXCLUDED.de, para = EXCLUDED.para, estado = 'pendiente', fecha = now()""",
        (_par(yo, otro["email"]), yo, otro["email"]))
    return preparar_avisos(
        cur, [otro["email"]], "Quieren conectarse contigo",
        f"{_mi_nombre(cur)['nombre']} quiere escribirte en Focux. Abre el chat y entra a «Personales» para aceptar o rechazar.", "chat")


def _aceptar(cur, otro, relacion):
    if relacion != "recibida":
        if relacion == "conectado":
            return None
        raise Fallo("Esa solicitud ya no está disponible.", 409)
    cur.execute("UPDATE chat_contactos SET estado = 'aceptado' WHERE par = %s", (_par(session["email"], otro["email"]),))
    return preparar_avisos(cur, [otro["email"]], "Aceptaron tu solicitud", f"Ya puedes escribirle a {_mi_nombre(cur)['nombre']} en el chat de Focux.", "chat")


def _rechazar(cur, otro, relacion):
    if relacion == "recibida":
        cur.execute("UPDATE chat_contactos SET estado = 'rechazado' WHERE par = %s", (_par(session["email"], otro["email"]),))


def _quitar(cur, otro, _):
    cur.execute("UPDATE chat_contactos SET estado = 'retirado' WHERE par = %s AND estado = 'aceptado'", (_par(session["email"], otro["email"]),))


def _bloquear(cur, otro, relacion):
    _rechazar(cur, otro, relacion)
    cur.execute("INSERT INTO chat_bloqueos (quien, a_quien) VALUES (%s, %s) ON CONFLICT DO NOTHING", (session["email"], otro["email"]))


def _desbloquear(cur, otro, _):
    cur.execute("DELETE FROM chat_bloqueos WHERE quien = %s AND a_quien = %s", (session["email"], otro["email"]))


# --- Lista de conversaciones ------------------------------------------------

# Solo lo necesario para la lista: una tabla o un archivo pueden pesar mucho.
RESUMEN = "jsonb_build_object('tipo', adjunto->'tipo', 'vista', adjunto->'vista', 'nombre', adjunto->'nombre', 'titulo', adjunto->'titulo')"


def _resumido(fila):
    """La línea que se ve en la lista de chats: el texto o, si no hay, qué se envió."""
    fila = dict(fila)
    a = fila.pop("adjunto") or {}
    if not fila["ultimo"] and a.get("tipo"):
        clase = {"imagen": "Imagen", "archivo": "Archivo", "reunion": "Videollamada"}.get(a["tipo"]) or ("Tabla" if a["vista"] == "tabla" else "Gráfico")
        detalle = a.get("titulo") or (a.get("nombre") if a["tipo"] == "archivo" else "")
        fila["ultimo"] = f"{clase}: {detalle}" if detalle else clase
    return fila


@extra.get("/chats")
def listar_chats():
    valores = {"yo": session["email"]}
    with cursor_db() as cur:
        cur.execute(
            f"""WITH conectados AS ({CONECTADOS}),
                ultimos AS (
                    SELECT DISTINCT ON (conv_id) text, ts, {RESUMEN} AS adjunto, sender_email = %(yo)s AS mio,
                           CASE WHEN sender_email = %(yo)s THEN receiver_email ELSE sender_email END AS email
                    FROM direct_messages WHERE %(yo)s IN (sender_email, receiver_email) ORDER BY conv_id, id DESC),
                nuevos AS (
                    SELECT sender_email AS email, COUNT(*) AS n FROM direct_messages
                    WHERE receiver_email = %(yo)s AND is_read = 0 GROUP BY sender_email)
                SELECT u.id, u.email, {NOMBRE} AS nombre, ultimos.text AS ultimo, ultimos.adjunto, ultimos.ts AS fecha, ultimos.mio,
                       COALESCE(nuevos.n, 0) AS sin_leer, conexion.lista AS conectado
                FROM users u CROSS JOIN LATERAL (
                    SELECT u.email IN (SELECT email FROM conectados)
                       AND NOT EXISTS (SELECT 1 FROM chat_bloqueos b WHERE b.quien = u.email AND b.a_quien = %(yo)s) AS lista) conexion
                LEFT JOIN ultimos ON ultimos.email = u.email LEFT JOIN nuevos ON nuevos.email = u.email
                WHERE u.email <> %(yo)s AND (ultimos.email IS NOT NULL OR conexion.lista)
                  AND NOT EXISTS (SELECT 1 FROM chat_bloqueos b WHERE b.quien = %(yo)s AND b.a_quien = u.email)
                ORDER BY nombre""", valores)
        personas = [{**_resumido(f), "tipo": "persona", "correo": f["email"] if f["conectado"] else _oculto(f["email"])} for f in map(dict, cur.fetchall())]
        cur.execute(
            f"""SELECT g.id, g.nombre, m.administra, ultimo.texto AS ultimo, ultimo.adjunto, COALESCE(ultimo.ts, '') AS fecha,
                       COALESCE(ultimo.email = %(yo)s, FALSE) AS mio, ultimo.autor,
                       (SELECT COUNT(*) FROM chat_miembros x JOIN users ON users.email = x.email WHERE x.grupo_id = g.id) AS miembros,
                       (SELECT COUNT(*) FROM chat_grupo_mensajes x WHERE x.grupo_id = g.id AND x.id > m.leido
                          AND x.email IS NOT NULL AND x.email <> %(yo)s) AS sin_leer
                FROM chat_miembros m JOIN chat_grupos g ON g.id = m.grupo_id
                LEFT JOIN LATERAL (
                    SELECT x.texto, x.ts, x.email, {RESUMEN} AS adjunto, CASE WHEN x.email IS NOT NULL THEN COALESCE({NOMBRE}, '') END AS autor
                    FROM chat_grupo_mensajes x LEFT JOIN users u ON u.email = x.email
                    WHERE x.grupo_id = g.id AND x.id > m.desde ORDER BY x.id DESC LIMIT 1) ultimo ON TRUE
                WHERE m.email = %(yo)s ORDER BY g.nombre""", valores)
        grupos = [{**_resumido(f), "tipo": "grupo"} for f in cur.fetchall()]
        cur.execute(
            f"""SELECT u.id, u.email, {NOMBRE} AS nombre FROM chat_contactos c JOIN users u ON u.email = c.de
                WHERE c.para = %(yo)s AND c.estado = 'pendiente' AND u.email NOT IN ({CONECTADOS})
                  AND NOT EXISTS (SELECT 1 FROM chat_bloqueos b WHERE b.quien = %(yo)s AND b.a_quien = u.email)
                ORDER BY c.fecha DESC""", valores)
        solicitudes = [{"id": f["id"], "nombre": f["nombre"], "correo": _oculto(f["email"])} for f in cur.fetchall()]
    for p in personas:
        del p["email"]
    return jsonify(success=True, chats=personas + grupos, solicitudes=solicitudes)


# --- Mensajes de cualquier chat ---------------------------------------------

@dataclass
class Canal:
    """Un chat visto por quien hace la solicitud. Los nombres de columnas son fijos, nunca vienen de afuera."""
    tipo: str
    id: int
    tabla: str
    llave: str          # columna que identifica la conversación
    valor: object
    autor: str
    texto: str
    fecha: str
    destinos: list      # (correo, id del chat para esa persona)
    datos: dict         # lo que necesita la pantalla
    puede_escribir: bool = True
    administra: bool = False
    desde: int = 0
    nombre_guardado: str = "NULL"


def _canal(cur, tipo, chat_id, escribir=False):
    """Comprueba que la persona haga parte del chat y devuelve cómo leerlo."""
    canal = {"persona": _canal_persona, "grupo": _canal_grupo, "tablero": _canal_tablero}[tipo](cur, chat_id)
    if escribir and not canal.puede_escribir:
        raise Fallo("No puedes escribirle a esta persona. Envíale una solicitud y espera a que la acepte.", 403)
    return canal


def _canal_persona(cur, persona_id):
    yo, otro, mia = session["email"], _persona(cur, persona_id), _mi_nombre(cur)
    relacion = _relacion(cur, otro["email"])
    conectado = relacion == "conectado"
    if not conectado:
        cur.execute("SELECT 1 FROM direct_messages WHERE conv_id = %s LIMIT 1", (_par(yo, otro["email"]),))
        if not cur.fetchone():
            raise Fallo("Para escribirle a esta persona, primero envíale una solicitud.", 403)
    return Canal(
        "persona", otro["id"], "direct_messages", "conv_id", _par(yo, otro["email"]), "sender_email", "text", "ts",
        destinos=[(yo, otro["id"]), (otro["email"], mia["id"])], puede_escribir=conectado,
        datos={
            "nombre": otro["nombre"], "conectado": conectado, "relacion": "ninguna" if relacion == "oculto" else relacion,
            "correo": otro["email"] if conectado else _oculto(otro["email"]),
        })


def _canal_grupo(cur, grupo_id):
    miembro = _membresia(cur, grupo_id)
    cur.execute(
        f"""SELECT u.id, u.email, {NOMBRE} AS nombre, m.administra FROM chat_miembros m JOIN users u ON u.email = m.email
            WHERE m.grupo_id = %s ORDER BY m.administra DESC, nombre""", (grupo_id,))
    personas = cur.fetchall()
    return Canal(
        "grupo", grupo_id, "chat_grupo_mensajes", "grupo_id", grupo_id, "email", "texto", "ts",
        destinos=[(p["email"], grupo_id) for p in personas], desde=miembro["desde"], administra=miembro["administra"],
        datos={
            "nombre": miembro["nombre"], "conectado": True, "administra": miembro["administra"],
            "personas": [{"id": p["id"], "nombre": p["nombre"], "administra": p["administra"], "yo": p["email"] == session["email"]} for p in personas],
        })


def _canal_tablero(cur, board_id):
    exigir_acceso(cur, board_id)
    cur.execute("SELECT name, owner_email FROM boards WHERE id = %s", (board_id,))
    tablero = cur.fetchone()
    cur.execute("SELECT user_email FROM collaborators WHERE board_id = %s", (board_id,))
    return Canal(
        "tablero", board_id, "board_chats", "board_id", board_id, "user_email", "message", "timestamp",
        destinos=[(f["user_email"], board_id) for f in cur.fetchall()], administra=tablero["owner_email"] == session["email"],
        datos={"nombre": tablero["name"], "conectado": True, "administra": tablero["owner_email"] == session["email"]}, nombre_guardado="m.user_name")


def _leer(cur, canal, condicion="", valores=(), orden="m.id DESC", limite=1):
    """Mensajes del chat, listos para `_para`. `condicion` y `orden` son textos fijos de este módulo."""
    cur.execute(
        f"""SELECT m.id, m.{canal.texto} AS texto, m.{canal.fecha} AS fecha, m.{canal.autor} AS email, m.adjunto,
                   m.fijado_en IS NOT NULL AS fijado, u.id AS autor_id,
                   CASE WHEN u.id IS NULL THEN COALESCE({canal.nombre_guardado}, 'Cuenta eliminada') ELSE {NOMBRE} END AS nombre
            FROM {canal.tabla} m LEFT JOIN users u ON u.email = m.{canal.autor}
            WHERE m.{canal.llave} = %s AND m.id > %s {condicion} ORDER BY {orden} LIMIT %s""",
        (canal.valor, canal.desde, *valores, limite))
    return cur.fetchall()


def _para(fila, email):
    """El mensaje como lo ve `email`. Los correos de las demás personas no salen de aquí."""
    return {
        "id": fila["id"], "texto": fila["texto"] or "", "fecha": fila["fecha"], "adjunto": fila["adjunto"], "fijado": fila["fijado"],
        "mio": fila["email"] == email, "nota": fila["email"] is None,
        "autor": {"id": fila["autor_id"], "nombre": fila["nombre"]} if fila["email"] is not None else None,
    }


def _mensaje(cur, canal, mensaje_id):
    filas = _leer(cur, canal, "AND m.id = %s", (mensaje_id,))
    if not filas:
        raise Fallo("Ese mensaje ya no existe.", 404)
    return filas[0]


def _difundir(canal, evento, fila):
    for email, chat_id in canal.destinos:
        _emitir(email, evento, canal.tipo, chat_id, mensaje=_para(fila, email))


def _emitir(email, evento, tipo, chat_id, **datos):
    rutas_extra._socketio.emit(evento, {"tipo": tipo, "id": chat_id, **datos}, room=email)


CHAT = "/chats/<any(persona, grupo, tablero):tipo>/<int:chat_id>"


@extra.get(CHAT)
def ver_chat(tipo, chat_id):
    antes = request.args.get("antes", "")
    antes = int(antes) if antes.isdigit() and len(antes) < 10 else None
    with cursor_db() as cur:
        canal = _canal(cur, tipo, chat_id)
        # Uno de más para saber si quedan mensajes anteriores.
        filas = _leer(cur, canal, "AND m.id < %s", (antes or 2 ** 31 - 1,), limite=POR_PAGINA + 1)
        respuesta = {"mensajes": [_para(f, session["email"]) for f in filas[:POR_PAGINA][::-1]], "hay_mas": len(filas) > POR_PAGINA}
        if antes is None:
            respuesta["fijados"] = _fijados(cur, canal)
            _marcar(cur, canal)
    if antes is None and tipo != "tablero":
        avisar_cuentas([session["email"]], "chats_cambio")
    return jsonify(success=True, chat={"tipo": tipo, "id": chat_id, **canal.datos}, **respuesta)


def _marcar(cur, canal):
    if canal.tipo == "persona":
        cur.execute("UPDATE direct_messages SET is_read = 1 WHERE conv_id = %s AND receiver_email = %s AND is_read = 0", (canal.valor, session["email"]))
    elif canal.tipo == "grupo":
        cur.execute("UPDATE chat_miembros SET leido = GREATEST(leido, %s) WHERE grupo_id = %s AND email = %s", (_ultimo(cur, canal.id), canal.id, session["email"]))


@extra.post(f"{CHAT}/leido")
def marcar_leido(tipo, chat_id):
    with cursor_db() as cur:
        _marcar(cur, _canal(cur, tipo, chat_id))
    avisar_cuentas([session["email"]], "chats_cambio")
    return jsonify(success=True)


@extra.post(CHAT)
def escribir(tipo, chat_id):
    """Texto con o sin una tabla (JSON), o un archivo con su descripción (formulario)."""
    yo, subido = session["email"], request.files.get("archivo")
    datos = request.form if subido else cuerpo()
    texto = str(datos.get("texto") or "").strip()
    if len(texto) > MAX_TEXTO:
        raise Fallo(f"El mensaje es muy largo. El máximo es de {MAX_TEXTO} caracteres.")
    adjunto = _tabla_valida(datos["tabla"]) if not subido and datos.get("tabla") else None
    if not (texto or adjunto or subido):
        raise Fallo("Escribe un mensaje.")
    if excede_limite(f"chat-enviar:{yo}", 60, 60):
        raise Fallo("Estás enviando mensajes muy rápido. Espera un momento.", 429)
    with cursor_db() as cur:
        canal = _canal(cur, tipo, chat_id, escribir=True)
        abrir_conversacion(cur, canal)
        if subido:
            adjunto = _guardar_archivo(cur, canal, subido, datos)
        fila = publicar(cur, canal, texto, adjunto)
    _difundir(canal, "chat_mensaje", fila)
    return jsonify(success=True, mensaje=_para(fila, yo)), 201


def abrir_conversacion(cur, canal):
    """La conversación entre dos personas se crea con lo primero que se envía."""
    if canal.tipo == "persona":
        cur.execute(
            "INSERT INTO conversations (id, participants_json, last_ts) VALUES (%s, %s, %s) ON CONFLICT (id) DO UPDATE SET last_ts = EXCLUDED.last_ts",
            (canal.valor, json.dumps(sorted(e for e, _ in canal.destinos)), ahora()))


def publicar(cur, canal, texto, adjunto=None):
    """Guarda un mensaje de quien hace la solicitud. Después de confirmar los cambios hay que difundirlo."""
    columnas = {canal.llave: canal.valor, canal.autor: session["email"], canal.texto: texto, canal.fecha: ahora(), "adjunto": json.dumps(adjunto) if adjunto else None}
    if canal.tipo == "persona":
        columnas.update(receiver_email=canal.destinos[1][0], is_read=0)
    elif canal.tipo == "tablero":
        columnas["user_name"] = _mi_nombre(cur)["nombre"]
    cur.execute(
        f"INSERT INTO {canal.tabla} ({', '.join(columnas)}) VALUES ({', '.join(['%s'] * len(columnas))}) RETURNING id", tuple(columnas.values()))
    return _mensaje(cur, canal, cur.fetchone()["id"])


@extra.patch(f"{CHAT}/mensajes/<int:mensaje_id>")
def editar_tabla(tipo, chat_id, mensaje_id):
    tabla = _tabla_valida(cuerpo().get("tabla"))
    with cursor_db() as cur:
        canal = _canal(cur, tipo, chat_id, escribir=True)
        fila = _mensaje(cur, canal, mensaje_id)
        if fila["email"] != session["email"]:
            raise Fallo("Solo quien envió la tabla puede editarla.", 403)
        if (fila["adjunto"] or {}).get("tipo") != "tabla":
            raise Fallo("Ese mensaje no tiene una tabla.")
        cur.execute(f"UPDATE {canal.tabla} SET adjunto = %s WHERE id = %s", (json.dumps(tabla), mensaje_id))
        fila = _mensaje(cur, canal, mensaje_id)
    _difundir(canal, "chat_editado", fila)
    return jsonify(success=True)


@extra.delete(f"{CHAT}/mensajes/<int:mensaje_id>")
def borrar_mensaje(tipo, chat_id, mensaje_id):
    """Cada quien borra lo suyo. En un grupo o tablero, quien lo administra también puede borrar lo de otras personas."""
    with cursor_db() as cur:
        canal = _canal(cur, tipo, chat_id)
        fila = _mensaje(cur, canal, mensaje_id)
        if fila["email"] is None or fila["email"] != session["email"] and not canal.administra:
            raise Fallo("Solo puedes borrar tus mensajes.", 403)
        cur.execute(f"DELETE FROM {canal.tabla} WHERE id = %s", (mensaje_id,))
        if (fila["adjunto"] or {}).get("archivo"):
            cur.execute(f"DELETE FROM chat_archivos WHERE id = %s AND {canal.llave} = %s", (fila["adjunto"]["archivo"], canal.valor))
        if (fila["adjunto"] or {}).get("reunion"):
            if fila["adjunto"]["activa"]:
                raise Fallo("La videollamada sigue en curso. Termínala antes de borrar el mensaje.", 409)
            cur.execute("DELETE FROM reuniones WHERE id = %s", (fila["adjunto"]["reunion"],))
    for email, su_id in canal.destinos:
        _emitir(email, "chat_borrado", tipo, su_id, mensaje_id=mensaje_id)
    return jsonify(success=True)


# --- Fijados ----------------------------------------------------------------

def _fijados(cur, canal):
    return [_para(f, session["email"]) for f in _leer(cur, canal, "AND m.fijado_en IS NOT NULL", orden="m.fijado_en DESC", limite=MAX_FIJADOS)]


@extra.get(f"{CHAT}/fijados")
def ver_fijados(tipo, chat_id):
    with cursor_db() as cur:
        return jsonify(success=True, fijados=_fijados(cur, _canal(cur, tipo, chat_id)))


@extra.post(f"{CHAT}/mensajes/<int:mensaje_id>/fijar")
def fijar_mensaje(tipo, chat_id, mensaje_id):
    """Cualquiera del chat puede fijar o quitar: `fijar` es verdadero o falso."""
    fijar = bool(cuerpo().get("fijar"))
    with cursor_db() as cur:
        canal = _canal(cur, tipo, chat_id, escribir=True)
        fila = _mensaje(cur, canal, mensaje_id)
        if fila["email"] is None:
            raise Fallo("Ese mensaje no se puede fijar.")
        if fijar and not fila["fijado"]:
            cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"fijar:{canal.tabla}:{canal.valor}",))
            cur.execute(f"SELECT COUNT(*) AS n FROM {canal.tabla} WHERE {canal.llave} = %s AND fijado_en IS NOT NULL", (canal.valor,))
            if cur.fetchone()["n"] >= MAX_FIJADOS:
                raise Fallo(f"Puedes fijar hasta {MAX_FIJADOS} mensajes en cada chat. Quita uno antes de fijar otro.", 409)
        cur.execute(
            f"UPDATE {canal.tabla} SET fijado_por = %s, fijado_en = CASE WHEN %s THEN COALESCE(fijado_en, now()) END WHERE id = %s",
            (session["email"] if fijar else None, fijar, mensaje_id))
    for email, su_id in canal.destinos:
        _emitir(email, "chat_fijado", tipo, su_id, mensaje_id=mensaje_id, fijado=fijar)
    return jsonify(success=True)


# --- Tablas y gráficos ------------------------------------------------------

def _tabla_valida(tabla):
    """Una tabla es {titulo, vista, columnas, filas}. Un gráfico es la misma tabla con otra vista."""
    if not isinstance(tabla, dict) or not isinstance(tabla.get("columnas"), list) or not isinstance(tabla.get("filas"), list):
        raise Fallo("La tabla no es válida.")
    columnas, filas = tabla["columnas"], tabla["filas"]
    if not 1 <= len(columnas) <= MAX_COLUMNAS or not 1 <= len(filas) <= MAX_FILAS:
        raise Fallo(f"Una tabla puede tener hasta {MAX_COLUMNAS} columnas y {MAX_FILAS} filas.")
    if any(not isinstance(f, list) or len(f) != len(columnas) for f in filas):
        raise Fallo("Todas las filas deben tener las mismas columnas.")
    if tabla.get("vista") not in VISTAS:
        raise Fallo("Elige cómo mostrar los datos.")

    def celda(valor):
        return str(valor if isinstance(valor, (str, int, float)) else "").replace("\x00", "").strip()[:MAX_CELDA]
    limpia = {
        "tipo": "tabla", "vista": tabla["vista"], "titulo": celda(tabla.get("titulo"))[:100],
        "columnas": [celda(c) for c in columnas], "filas": [[celda(c) for c in f] for f in filas],
    }
    if not any(c for f in limpia["filas"] for c in f):
        raise Fallo("Escribe al menos un dato en la tabla.")
    return limpia


# --- Imágenes y archivos ----------------------------------------------------

IMAGENES = {b"\x89PNG\r\n\x1a\n": ("image/png", "png"), b"\xff\xd8\xff": ("image/jpeg", "jpg"), b"GIF87a": ("image/gif", "gif"), b"GIF89a": ("image/gif", "gif")}
OFFICE = {
    "word/document.xml": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "docx"),
    "xl/workbook.xml": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx"),
    "ppt/presentation.xml": ("application/vnd.openxmlformats-officedocument.presentationml.presentation", "pptx"),
}


def _reconocer(contenido, nombre):
    """(tipo, extensión) según el contenido. La extensión y el tipo que declara el navegador no son de fiar."""
    for firma, tipo in IMAGENES.items():
        if contenido.startswith(firma):
            return tipo
    if contenido[:4] == b"RIFF" and contenido[8:12] == b"WEBP":
        return "image/webp", "webp"
    if contenido.startswith(b"%PDF-"):
        return "application/pdf", "pdf"
    if contenido.startswith(b"PK\x03\x04"):
        try:
            nombres = set(zipfile.ZipFile(io.BytesIO(contenido)).namelist())
        except (zipfile.BadZipFile, ValueError, NotImplementedError):
            nombres = set()
        for parte, tipo in OFFICE.items():
            if parte in nombres and not any(n.endswith("vbaProject.bin") for n in nombres):
                return tipo
    extension = os.path.splitext(nombre)[1].lower()
    if extension in (".txt", ".csv") and b"\x00" not in contenido:
        return ("text/csv", "csv") if extension == ".csv" else ("text/plain", "txt")
    raise Fallo("Ese tipo de archivo no se puede enviar. Usa una imagen, un PDF, un archivo de Word, Excel o PowerPoint, o un texto.")


def _guardar_archivo(cur, canal, subido, datos):
    yo = session["email"]
    contenido = subido.read(MAX_ARCHIVO + 1)
    if not contenido:
        raise Fallo("El archivo está vacío.")
    if len(contenido) > MAX_ARCHIVO:
        raise Fallo(f"El archivo supera el límite de {MAX_ARCHIVO // MB} MB.")
    original = " ".join("".join(c for c in os.path.basename((subido.filename or "").replace("\\", "/")) if c.isprintable()).split())
    mime, extension = _reconocer(contenido, original)
    nombre = f"{(os.path.splitext(original)[0] or 'archivo')[:100]}.{extension}"
    # Dos subidas al mismo tiempo no se saltan los cupos.
    cur.execute("SELECT pg_advisory_xact_lock(hashtext('chat-archivos'))")
    cur.execute("SELECT COALESCE(SUM(peso), 0) AS total, COALESCE(SUM(peso) FILTER (WHERE email = %s), 0) AS mio FROM chat_archivos", (yo,))
    usado = cur.fetchone()
    if usado["mio"] + len(contenido) > MAX_POR_CUENTA:
        raise Fallo(f"Ya usaste tus {MAX_POR_CUENTA // MB} MB para archivos del chat. Borra mensajes con archivos que ya no necesites.", 409)
    if usado["total"] + len(contenido) > MAX_TOTAL:
        raise Fallo("El espacio para archivos de Focux está lleno. Avísale al administrador.", 409)
    archivo = secrets.token_urlsafe(18)
    cur.execute(
        f"INSERT INTO chat_archivos (id, email, nombre, mime, peso, contenido, {canal.llave}) VALUES (%s, %s, %s, %s, %s, %s, %s)",
        (archivo, yo, nombre, mime, len(contenido), contenido, canal.valor))
    adjunto = {"tipo": "imagen" if mime.startswith("image/") else "archivo", "archivo": archivo, "nombre": nombre, "peso": len(contenido)}
    if adjunto["tipo"] == "imagen":
        # Solo para reservar el espacio mientras carga.
        for lado in ("ancho", "alto"):
            valor = str(datos.get(lado) or "")
            adjunto[lado] = min(int(valor), 10000) if valor.isdigit() and len(valor) < 7 else 0
    return adjunto


@extra.get("/chats/archivos/<archivo_id>")
def ver_archivo(archivo_id):
    """Solo para quienes hacen parte de la conversación donde se envió."""
    yo = session["email"]
    with cursor_db() as cur:
        cur.execute(
            """SELECT a.nombre, a.mime, a.contenido FROM chat_archivos a WHERE a.id = %(id)s AND (
                   EXISTS (SELECT 1 FROM direct_messages m WHERE m.conv_id = a.conv_id AND %(yo)s IN (m.sender_email, m.receiver_email))
                OR EXISTS (SELECT 1 FROM chat_grupo_mensajes m JOIN chat_miembros p ON p.grupo_id = m.grupo_id AND p.email = %(yo)s
                           WHERE m.grupo_id = a.grupo_id AND m.adjunto->>'archivo' = a.id AND m.id > p.desde)
                OR EXISTS (SELECT 1 FROM collaborators c WHERE c.board_id = a.board_id AND c.user_email = %(yo)s))""",
            {"id": archivo_id, "yo": yo})
        archivo = cur.fetchone()
    if not archivo:
        raise Fallo("Ese archivo ya no existe o no tienes acceso.", 404)
    respuesta = Response(bytes(archivo["contenido"]), mimetype=archivo["mime"])
    respuesta.headers.set("Content-Disposition", "inline" if archivo["mime"].startswith("image/") else "attachment", filename=archivo["nombre"])
    respuesta.headers["X-Content-Type-Options"] = "nosniff"
    respuesta.headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
    respuesta.headers["Cache-Control"] = "private, max-age=3600"
    return respuesta


@extra.delete("/chats/persona/<int:persona_id>")
def borrar_conversacion(persona_id):
    with cursor_db() as cur:
        canal = _canal(cur, "persona", persona_id)
        cur.execute("DELETE FROM conversations WHERE id = %s", (canal.valor,))
    for email, su_id in canal.destinos:
        _emitir(email, "chat_vacio", "persona", su_id)
    return jsonify(success=True)


# --- Grupos -----------------------------------------------------------------

def _membresia(cur, grupo_id, administrar=False):
    """Bloquea el grupo mientras se usa, para que dos cambios simultáneos no lo dejen sin administrador."""
    cur.execute("SELECT id, nombre FROM chat_grupos WHERE id = %s FOR UPDATE", (grupo_id,))
    grupo = cur.fetchone()
    cur.execute("SELECT * FROM chat_miembros WHERE grupo_id = %s AND email = %s", (grupo_id, session["email"]))
    fila = cur.fetchone()
    if not grupo or not fila:
        raise Fallo("No haces parte de este grupo.", 403)
    if administrar and not fila["administra"]:
        raise Fallo("Solo quien administra el grupo puede hacer esto.", 403)
    return {**fila, "nombre": grupo["nombre"]}


def _correos_del_grupo(cur, grupo_id):
    cur.execute("SELECT email FROM chat_miembros WHERE grupo_id = %s", (grupo_id,))
    return [f["email"] for f in cur.fetchall()]


def _nombre_grupo():
    nombre = " ".join(str(cuerpo().get("nombre") or "").split())
    if not nombre:
        raise Fallo("Escribe el nombre del grupo.")
    return nombre[:60]


def _elegidos(cur):
    """Las personas elegidas, siempre que estén conectadas conmigo."""
    ids = cuerpo().get("personas")
    ids = {i for i in ids if type(i) is int} if isinstance(ids, list) else set()
    if not ids:
        raise Fallo("Elige al menos una persona.")
    cur.execute(
        f"""SELECT u.email, {NOMBRE} AS nombre FROM users u
            WHERE u.id = ANY(%(ids)s) AND u.email IN ({CONECTADOS}) AND NOT EXISTS (
                SELECT 1 FROM chat_bloqueos b WHERE (b.quien, b.a_quien) IN ((%(yo)s, u.email), (u.email, %(yo)s)))
            ORDER BY nombre""", {"ids": list(ids), "yo": session["email"]})
    personas = cur.fetchall()
    if len(personas) != len(ids):
        raise Fallo("Solo puedes agregar a personas que estén conectadas contigo.", 403)
    return personas


def _ultimo(cur, grupo_id):
    cur.execute("SELECT COALESCE(MAX(id), 0) AS n FROM chat_grupo_mensajes WHERE grupo_id = %s", (grupo_id,))
    return cur.fetchone()["n"]


def _anotar(cur, grupo_id, texto):
    """Línea del grupo sin autor, como «Laura agregó a Carlos»."""
    fecha = ahora()
    cur.execute("INSERT INTO chat_grupo_mensajes (grupo_id, texto, ts) VALUES (%s, %s, %s) RETURNING id", (grupo_id, texto, fecha))
    return {"id": cur.fetchone()["id"], "texto": texto, "fecha": fecha, "adjunto": None, "fijado": False, "mio": False, "autor": None, "nota": True}


def _agregar(cur, grupo_id, personas, desde):
    for p in personas:
        cur.execute(
            "INSERT INTO chat_miembros (grupo_id, email, desde, leido) VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING",
            (grupo_id, p["email"], desde, desde))


def _lista(nombres):
    return nombres[0] if len(nombres) == 1 else f"{', '.join(nombres[:-1])} y {nombres[-1]}"


@extra.post("/chats/grupos")
def crear_grupo():
    yo, nombre = session["email"], _nombre_grupo()
    with cursor_db() as cur:
        personas = _elegidos(cur)
        if len(personas) >= MAX_PERSONAS:
            raise Fallo(f"Un grupo puede tener hasta {MAX_PERSONAS} personas.")
        if excede_limite(f"chat-grupo:{yo}", 20, 86400):
            raise Fallo("Ya creaste muchos grupos hoy. Continúa mañana.", 429)
        autor = _mi_nombre(cur)["nombre"]
        cur.execute("INSERT INTO chat_grupos (nombre) VALUES (%s) RETURNING id", (nombre,))
        grupo_id = cur.fetchone()["id"]
        cur.execute("INSERT INTO chat_miembros (grupo_id, email, administra) VALUES (%s, %s, TRUE)", (grupo_id, yo))
        _agregar(cur, grupo_id, personas, 0)
        _anotar(cur, grupo_id, f"{autor} creó el grupo")
        avisos = preparar_avisos(cur, [p["email"] for p in personas], "Te agregaron a un grupo", f"{autor} te agregó al grupo «{nombre}» en el chat de Focux.", "chat")
    avisar_cuentas([yo, *(p["email"] for p in personas)], "chats_cambio")
    en_segundo_plano(avisos)
    return jsonify(success=True, id=grupo_id), 201


def _anunciar(grupo_id, correos, nota):
    for email in correos:
        _emitir(email, "chat_mensaje", "grupo", grupo_id, mensaje=nota)
    avisar_cuentas(correos, "chats_cambio")


@extra.patch("/chats/grupo/<int:grupo_id>")
def renombrar_grupo(grupo_id):
    nombre = _nombre_grupo()
    with cursor_db() as cur:
        _membresia(cur, grupo_id, administrar=True)
        cur.execute("UPDATE chat_grupos SET nombre = %s WHERE id = %s", (nombre, grupo_id))
        nota = _anotar(cur, grupo_id, f"{_mi_nombre(cur)['nombre']} cambió el nombre del grupo a «{nombre}»")
        correos = _correos_del_grupo(cur, grupo_id)
    _anunciar(grupo_id, correos, nota)
    return jsonify(success=True)


@extra.post("/chats/grupo/<int:grupo_id>/personas")
def agregar_al_grupo(grupo_id):
    with cursor_db() as cur:
        grupo = _membresia(cur, grupo_id, administrar=True)
        actuales = set(_correos_del_grupo(cur, grupo_id))
        personas = [p for p in _elegidos(cur) if p["email"] not in actuales]
        if not personas:
            raise Fallo("Esas personas ya están en el grupo.", 409)
        if len(actuales) + len(personas) > MAX_PERSONAS:
            raise Fallo(f"Un grupo puede tener hasta {MAX_PERSONAS} personas.")
        autor = _mi_nombre(cur)["nombre"]
        # Quien entra ve los mensajes desde ese momento, no los anteriores.
        _agregar(cur, grupo_id, personas, _ultimo(cur, grupo_id))
        nota = _anotar(cur, grupo_id, f"{autor} agregó a {_lista([p['nombre'] for p in personas])}")
        correos = _correos_del_grupo(cur, grupo_id)
        avisos = preparar_avisos(cur, [p["email"] for p in personas], "Te agregaron a un grupo", f"{autor} te agregó al grupo «{grupo['nombre']}» en el chat de Focux.", "chat")
    _anunciar(grupo_id, correos, nota)
    en_segundo_plano(avisos)
    return jsonify(success=True)


def sacar_de_grupo(cur, grupo_id, email):
    """Quita a la persona. Si nadie administra, pasa a hacerlo la más antigua; si no queda nadie, se borra el grupo."""
    cur.execute("DELETE FROM chat_miembros WHERE grupo_id = %s AND email = %s", (grupo_id, email))
    cur.execute("SELECT email, administra FROM chat_miembros WHERE grupo_id = %s ORDER BY administra DESC, entro, email LIMIT 1", (grupo_id,))
    primero = cur.fetchone()
    if not primero:
        cur.execute("DELETE FROM chat_grupos WHERE id = %s", (grupo_id,))
    elif not primero["administra"]:
        cur.execute("UPDATE chat_miembros SET administra = TRUE WHERE grupo_id = %s AND email = %s", (grupo_id, primero["email"]))
    return bool(primero)


@extra.delete("/chats/grupo/<int:grupo_id>/personas/<int:persona_id>")
def quitar_del_grupo(grupo_id, persona_id):
    """Salir del grupo o, si lo administro, sacar a otra persona."""
    import reuniones  # reuniones usa este módulo
    yo = session["email"]
    with cursor_db() as cur:
        mia = _mi_nombre(cur)
        salgo = persona_id == mia["id"]
        _membresia(cur, grupo_id, administrar=not salgo)
        otro = {"email": yo, "nombre": mia["nombre"]} if salgo else _persona(cur, persona_id)
        if otro["email"] not in _correos_del_grupo(cur, grupo_id):
            raise Fallo("Esa persona ya no está en el grupo.", 404)
        nota = None
        if sacar_de_grupo(cur, grupo_id, otro["email"]):
            nota = _anotar(cur, grupo_id, f"{mia['nombre']} salió del grupo" if salgo else f"{mia['nombre']} sacó a {otro['nombre']}")
        correos = _correos_del_grupo(cur, grupo_id)
        reuniones.expulsar(cur, grupo_id, [otro["email"]])
    if nota:
        _anunciar(grupo_id, correos, nota)
    _cerrar_grupo(grupo_id, [otro["email"]])
    return jsonify(success=True)


@extra.delete("/chats/grupo/<int:grupo_id>")
def borrar_grupo(grupo_id):
    import reuniones  # reuniones usa este módulo
    with cursor_db() as cur:
        _membresia(cur, grupo_id, administrar=True)
        correos = _correos_del_grupo(cur, grupo_id)
        reuniones.expulsar(cur, grupo_id, correos)
        cur.execute("DELETE FROM chat_grupos WHERE id = %s", (grupo_id,))
    _cerrar_grupo(grupo_id, correos)
    return jsonify(success=True)


def _cerrar_grupo(grupo_id, correos):
    for email in correos:
        rutas_extra._socketio.emit("chat_cerrado", {"tipo": "grupo", "id": grupo_id}, room=email)


# --- Al eliminar una cuenta -------------------------------------------------

def olvidar(cur, email):
    """Borra contactos, bloqueos y conversaciones de una cuenta. Lo que escribió en grupos queda sin su nombre."""
    cur.execute("DELETE FROM conversations WHERE participants_json::jsonb ? %s", (email,))
    cur.execute("DELETE FROM chat_contactos WHERE %s IN (de, para)", (email,))
    cur.execute("DELETE FROM chat_bloqueos WHERE %s IN (quien, a_quien)", (email,))
    cur.execute("SELECT grupo_id FROM chat_miembros WHERE email = %s", (email,))
    for fila in cur.fetchall():
        sacar_de_grupo(cur, fila["grupo_id"], email)
    # Si alguien vuelve a registrarse con el mismo correo, esos mensajes no son suyos.
    cur.execute("UPDATE chat_grupo_mensajes SET email = '' WHERE email = %s", (email,))
    cur.execute("UPDATE chat_archivos SET email = '' WHERE email = %s", (email,))
    cur.execute("DELETE FROM reunion_personas WHERE email = %s", (email,))
    cur.execute("UPDATE reunion_frases SET email = '', nombre = 'Cuenta eliminada' WHERE email = %s", (email,))
