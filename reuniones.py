"""Videollamadas de los chats y notas de la IA.

El video y la voz pasan por LiveKit, que tiene un plan gratuito. FOCUX decide quién puede entrar, publica la
llamada en su chat y, si todas las personas aceptan, guarda lo que se dice y escribe el resumen al terminar.

Variables de entorno (las tres salen de https://cloud.livekit.io):
  LIVEKIT_URL, LIVEKIT_API_KEY, LIVEKIT_API_SECRET
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
import traceback

import gevent
import requests
from flask import jsonify, request, session

import cambios
import chat
import ia
import rutas_extra
from avisos import preparar_avisos
from chat import CHAT, NOMBRE
from rutas_extra import Fallo, cuerpo, cursor_db, en_segundo_plano, extra
from seguridad import excede_limite, limitar_ia

SIN_LLAMADAS = "Las videollamadas todavía no están activadas. El administrador debe agregar las claves de LiveKit en el servidor."
MINUTOS_GRATIS = 5000           # de participante al mes, en el plan gratuito de LiveKit
SIN_SENAL = "150 seconds"       # quien no da señales en este tiempo ya no está en la llamada
MARGEN = "40 seconds"           # al terminar, todavía llegan las últimas frases
ESPERA_ULTIMAS_FRASES = 15
MAX_FRASE, MAX_FRASES = 1500, 6000
MAX_AUDIO = 4 * 1024 * 1024
MAX_AUDIOS_AL_DIA = 95          # el plan gratuito de Groq permite 100 al día entre todas las cuentas

MIGRACIONES = [
    """CREATE TABLE IF NOT EXISTS reuniones (
        id TEXT PRIMARY KEY, tipo TEXT NOT NULL,
        conv_id TEXT REFERENCES conversations(id) ON DELETE CASCADE,
        grupo_id INTEGER REFERENCES chat_grupos(id) ON DELETE CASCADE,
        board_id INTEGER REFERENCES boards(id) ON DELETE CASCADE,
        mensaje_id INTEGER NOT NULL, organiza TEXT NOT NULL, nombre TEXT NOT NULL,
        inicio TIMESTAMPTZ NOT NULL DEFAULT now(), fin TIMESTAMPTZ,
        notas TEXT NOT NULL DEFAULT 'no', resumen_estado TEXT NOT NULL DEFAULT '', resumen_desde TIMESTAMPTZ, resumen JSONB
    );""",
    # En cada chat hay una sola llamada a la vez.
    *(f"CREATE UNIQUE INDEX IF NOT EXISTS idx_reuniones_activa_{llave} ON reuniones ({llave}) WHERE fin IS NULL;"
      for llave in ("conv_id", "grupo_id", "board_id")),
    # `acepta`: respuesta al aviso de las notas. `salio`: nulo mientras está en la llamada.
    """CREATE TABLE IF NOT EXISTS reunion_personas (
        reunion_id TEXT NOT NULL REFERENCES reuniones(id) ON DELETE CASCADE, email TEXT NOT NULL,
        entro TIMESTAMPTZ NOT NULL DEFAULT now(), visto TIMESTAMPTZ NOT NULL DEFAULT now(), salio TIMESTAMPTZ,
        segundos REAL NOT NULL DEFAULT 0, acepta BOOLEAN, PRIMARY KEY (reunion_id, email)
    );""",
    """CREATE TABLE IF NOT EXISTS reunion_frases (
        id SERIAL PRIMARY KEY, reunion_id TEXT NOT NULL REFERENCES reuniones(id) ON DELETE CASCADE,
        email TEXT NOT NULL, nombre TEXT NOT NULL, texto TEXT NOT NULL, momento TIMESTAMPTZ NOT NULL
    );""",
    "CREATE INDEX IF NOT EXISTS idx_reunion_frases ON reunion_frases (reunion_id, momento);",
]


# --- LiveKit ----------------------------------------------------------------

def _servicio():
    """(dirección, clave, secreto), o nada si falta alguna variable."""
    url, clave, secreto = (os.getenv(f"LIVEKIT_{n}", "").strip() for n in ("URL", "API_KEY", "API_SECRET"))
    if not (url and clave and secreto):
        return None
    url = re.sub(r"^http", "ws", url if "://" in url else f"wss://{url}")
    return url.rstrip("/"), clave, secreto


def _pase(permisos, segundos, **datos):
    """Token firmado (JWT) con lo que se puede hacer en LiveKit."""
    _, clave, secreto = _servicio()
    ahora = int(time.time())

    def parte(contenido):
        return base64.urlsafe_b64encode(contenido).rstrip(b"=")
    cabeza = parte(b'{"alg":"HS256","typ":"JWT"}')
    contenido = parte(json.dumps({"iss": clave, "nbf": ahora - 30, "exp": ahora + segundos, "video": permisos, **datos}).encode())
    firma = parte(hmac.new(secreto.encode(), cabeza + b"." + contenido, hashlib.sha256).digest())
    return b".".join((cabeza, contenido, firma)).decode()


def _ordenar(metodo, reunion_id, **datos):
    """Le pide algo a LiveKit en segundo plano. Si falla, la llamada termina sola cuando todos salen."""
    servicio = _servicio()
    if not servicio:
        return

    def enviar():
        try:
            requests.post(
                f"{re.sub('^ws', 'http', servicio[0])}/twirp/livekit.RoomService/{metodo}", timeout=10, json={"room": reunion_id, **datos},
                headers={"Authorization": f"Bearer {_pase({'room': reunion_id, 'roomAdmin': True, 'roomCreate': True}, 60)}"})
        except requests.RequestException as error:
            print(f"⚠️ LiveKit no respondió: {type(error).__name__}")
    gevent.spawn(enviar)


def _identidad(persona_id):
    return f"p{persona_id}"


def estado():
    """Para el panel de administración."""
    with cursor_db() as cur:
        cur.execute(
            """SELECT COALESCE(SUM(p.segundos), 0) / 60 AS minutos FROM reunion_personas p JOIN reuniones r ON r.id = p.reunion_id
               WHERE r.inicio >= date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'""")
        return {"activas": bool(_servicio()), "minutos": round(cur.fetchone()["minutos"]), "gratis": MINUTOS_GRATIS}


# --- Consultas comunes ------------------------------------------------------

PRESENTE = f"p.salio IS NULL AND p.visto > now() - interval '{SIN_SENAL}'"


def _presentes(cur, reunion_id):
    cur.execute(
        f"""SELECT u.id, u.email, {NOMBRE} AS nombre, p.acepta FROM reunion_personas p JOIN users u ON u.email = p.email
            WHERE p.reunion_id = %s AND {PRESENTE} ORDER BY p.entro""", (reunion_id,))
    return cur.fetchall()


def _abrir(cur, reunion_id):
    """La reunión y su chat, si la persona hace parte de él. Bloquea primero el chat y luego la reunión, igual que `entrar`."""
    cur.execute("SELECT * FROM reuniones WHERE id = %s", (reunion_id,))
    reunion = cur.fetchone()
    if not reunion:
        raise Fallo("Esa videollamada ya no existe.", 404)
    canal = chat._canal(cur, reunion["tipo"], _id_del_chat(cur, reunion))
    cur.execute(
        f"""SELECT *, fin > now() - interval '{MARGEN}' AS recien_terminada,
                   EXTRACT(EPOCH FROM COALESCE(fin, now()) - inicio)::int AS segundos
            FROM reuniones WHERE id = %s FOR UPDATE""", (reunion_id,))
    reunion = cur.fetchone()
    if not reunion:
        raise Fallo("Esa videollamada ya no existe.", 404)
    # Quien entró después a un grupo no ve lo que pasó antes.
    if reunion["mensaje_id"] <= canal.desde:
        raise Fallo("Esa videollamada ya no existe.", 404)
    return reunion, canal


def _id_del_chat(cur, reunion):
    if reunion["tipo"] != "persona":
        return reunion["grupo_id"] or reunion["board_id"]
    if session["email"] not in reunion["conv_id"].split("__"):
        raise Fallo("Esa videollamada ya no existe.", 404)
    cur.execute("SELECT id FROM users WHERE email = ANY(%s) AND email <> %s", (reunion["conv_id"].split("__"), session["email"]))
    otro = cur.fetchone()
    if not otro:
        raise Fallo("Esa videollamada ya no existe.", 404)
    return otro["id"]


def _en_llamada(cur, reunion_id):
    """La fila de quien hace la solicitud, que debe haber entrado a la llamada."""
    cur.execute(f"SELECT p.*, {PRESENTE} AS presente FROM reunion_personas p WHERE reunion_id = %s AND email = %s", (reunion_id, session["email"]))
    fila = cur.fetchone()
    if not fila:
        raise Fallo("No estás en esta videollamada.", 403)
    return fila


def _organiza(reunion, canal):
    return reunion["organiza"] == session["email"] or canal.administra


def _situacion(reunion, presentes, email):
    """El estado de las notas como lo ve cada persona."""
    return {
        "reunion": reunion["id"], "notas": reunion["notas"],
        "faltan": [p["nombre"] for p in presentes if p["acepta"] is None] if reunion["notas"] == "pidiendo" else [],
        "mi_respuesta": next((p["acepta"] for p in presentes if p["email"] == email), None),
    }


def _avisar(evento, personas, datos):
    """`datos` puede ser una función que recibe el correo de cada persona."""
    for p in personas:
        rutas_extra._socketio.emit(evento, datos(p["email"]) if callable(datos) else datos, room=p["email"])


def _avisar_notas(reunion, presentes, motivo=""):
    _avisar("reunion_notas", presentes, lambda email: {**_situacion(reunion, presentes, email), "motivo": motivo})


def _revisar_acuerdo(cur, reunion, presentes):
    """Las notas empiezan cuando todas las personas presentes aceptaron. Devuelve si acaban de empezar."""
    if reunion["notas"] == "pidiendo" and presentes and all(p["acepta"] for p in presentes):
        cur.execute("UPDATE reuniones SET notas = 'si' WHERE id = %s", (reunion["id"],))
        reunion["notas"] = "si"
        return True
    return False


def _detener_notas(cur, reunion):
    cur.execute("UPDATE reuniones SET notas = 'no' WHERE id = %s", (reunion["id"],))
    cur.execute("UPDATE reunion_personas SET acepta = NULL WHERE reunion_id = %s", (reunion["id"],))
    reunion["notas"] = "no"


# --- Entrar y salir ---------------------------------------------------------

@extra.post(f"{CHAT}/reunion")
def entrar(tipo, chat_id):
    """Entra a la llamada del chat o la empieza. Con `reunion` solo entra a esa, sin crear otra.

    Con `consultar` responde cómo está la llamada, para la pantalla previa.
    """
    yo, datos = session["email"], cuerpo()
    if not _servicio():
        raise Fallo(SIN_LLAMADAS, 503)
    if excede_limite(f"reunion-entrar:{yo}", 40, 300):
        raise Fallo("Vas muy rápido. Espera un momento.", 429)
    nueva, avisos = None, []
    with cursor_db() as cur:
        canal = chat._canal(cur, tipo, chat_id, escribir=True)
        # Si dos personas llaman al mismo tiempo, quedan en la misma llamada.
        cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"reunion:{tipo}:{canal.valor}",))
        cur.execute(f"SELECT * FROM reuniones WHERE {canal.llave} = %s AND tipo = %s AND fin IS NULL FOR UPDATE", (canal.valor, tipo))
        reunion = cur.fetchone()
        if datos.get("reunion") and (not reunion or reunion["id"] != datos["reunion"]):
            raise Fallo("Esa videollamada ya terminó.", 409)
        presentes = _presentes(cur, reunion["id"]) if reunion else []
        if datos.get("consultar"):
            return jsonify(success=True, nombre=canal.datos["nombre"], notas=reunion["notas"] if reunion else "no",
                           reunion=reunion["id"] if reunion else None, personas=[p["nombre"] for p in presentes if p["email"] != yo])
        mia = chat._mi_nombre(cur)
        if not reunion:
            chat.abrir_conversacion(cur, canal)
            reunion_id = f"focux-{secrets.token_urlsafe(16)}"
            nueva = chat.publicar(cur, canal, "", {"tipo": "reunion", "reunion": reunion_id, "activa": True})
            cur.execute(
                f"INSERT INTO reuniones (id, tipo, {canal.llave}, mensaje_id, organiza, nombre) VALUES (%s, %s, %s, %s, %s, %s) RETURNING *",
                (reunion_id, tipo, canal.valor, nueva["id"], yo, canal.datos["nombre"]))
            reunion = cur.fetchone()
            otros = [e for e, _ in canal.destinos if e != yo]
            donde = {"persona": "", "grupo": f" en el grupo «{canal.datos['nombre']}»", "tablero": f" en el tablero «{canal.datos['nombre']}»"}[tipo]
            avisos = preparar_avisos(cur, otros, "Te invitan a una videollamada", f"{mia['nombre']} empezó una videollamada{donde}. Abre el chat de Focux para unirte.", "chat")
        elif reunion["notas"] == "si" and not datos.get("acepta_notas"):
            return jsonify(success=True, pide_notas=True)
        # Entrar con el aviso a la vista cuenta como aceptarlo.
        acepta = True if reunion["notas"] == "si" else None
        cur.execute(
            """INSERT INTO reunion_personas (reunion_id, email, acepta) VALUES (%s, %s, %s)
               ON CONFLICT (reunion_id, email) DO UPDATE SET visto = now(), salio = NULL, acepta = EXCLUDED.acepta""", (reunion["id"], yo, acepta))
        presentes = _presentes(cur, reunion["id"])
        respuesta = {
            "reunion": reunion["id"], "nombre": canal.datos["nombre"], "organiza": _organiza(reunion, canal), "url": _servicio()[0],
            "inicio": reunion["inicio"].isoformat(), "yo": _identidad(mia["id"]), "notas": _situacion(reunion, presentes, yo),
            "pase": _pase(
                {"room": reunion["id"], "roomJoin": True, "canPublish": True, "canSubscribe": True, "canPublishData": True}, 600,
                sub=_identidad(mia["id"]), name=mia["nombre"]),
        }
    if nueva:
        chat._difundir(canal, "chat_mensaje", nueva)
        for email, su_id in canal.destinos:
            if email != yo:
                rutas_extra._socketio.emit("reunion_entrante", {
                    "tipo": tipo, "id": su_id, "reunion": reunion["id"], "quien": mia["nombre"],
                    "nombre": "" if tipo == "persona" else canal.datos["nombre"]}, room=email)
        en_segundo_plano(avisos)
    elif reunion["notas"] == "pidiendo":
        _avisar_notas(reunion, presentes)
    return jsonify(success=True, **respuesta)


@extra.post("/reuniones/<reunion_id>/latido")
def latido(reunion_id):
    """Cada persona avisa que sigue en la llamada. Si ya no hace parte del chat, tiene que salir."""
    with cursor_db() as cur:
        reunion, _ = _abrir(cur, reunion_id)
        _en_llamada(cur, reunion_id)
        if reunion["fin"]:
            return jsonify(success=True, activa=False)
        cur.execute(
            """UPDATE reunion_personas SET segundos = segundos + LEAST(EXTRACT(EPOCH FROM now() - visto), 150), visto = now(), salio = NULL
               WHERE reunion_id = %s AND email = %s""", (reunion_id, session["email"]))
        return jsonify(success=True, activa=True, notas=_situacion(reunion, _presentes(cur, reunion_id), session["email"]))


@extra.post("/reuniones/<reunion_id>/salir")
def salir(reunion_id):
    with cursor_db() as cur:
        cur.execute("SELECT * FROM reuniones WHERE id = %s FOR UPDATE", (reunion_id,))
        reunion = cur.fetchone()
        if not reunion or reunion["fin"]:
            return jsonify(success=True)
        _en_llamada(cur, reunion_id)
        cur.execute(
            """UPDATE reunion_personas SET segundos = segundos + LEAST(EXTRACT(EPOCH FROM now() - visto), 150), visto = now(), salio = now()
               WHERE reunion_id = %s AND email = %s AND salio IS NULL""", (reunion_id, session["email"]))
        presentes = _presentes(cur, reunion_id)
        empiezan = _revisar_acuerdo(cur, reunion, presentes)
        final = None if presentes else _terminar(cur, reunion)
    if final:
        _anunciar_final(*final)
    elif empiezan or reunion["notas"] == "pidiendo":
        _avisar_notas(reunion, presentes)
    return jsonify(success=True)


@extra.post("/reuniones/<reunion_id>/terminar")
def terminar(reunion_id):
    """Termina la llamada para todas las personas."""
    with cursor_db() as cur:
        reunion, canal = _abrir(cur, reunion_id)
        if not _organiza(reunion, canal):
            raise Fallo("Solo quien organiza la llamada puede terminarla para todos.", 403)
        final = None if reunion["fin"] else _terminar(cur, reunion)
    if final:
        _anunciar_final(*final)
    return jsonify(success=True)


def _terminar(cur, reunion):
    """Cierra la llamada y actualiza su mensaje en el chat. Devuelve lo que se anuncia después de confirmar."""
    cur.execute("SELECT EXISTS (SELECT 1 FROM reunion_frases WHERE reunion_id = %s) AS hay", (reunion["id"],))
    # Las últimas frases pueden venir en camino, aunque todavía no haya ninguna.
    con_notas = cur.fetchone()["hay"] or reunion["notas"] == "si"
    cur.execute(
        """UPDATE reuniones SET fin = now(), notas = CASE WHEN notas = 'pidiendo' THEN 'no' ELSE notas END,
                  resumen_estado = %s, resumen_desde = now() WHERE id = %s RETURNING *""",
        ("preparando" if con_notas else "", reunion["id"]))
    reunion = cur.fetchone()
    cur.execute("SELECT u.email FROM reunion_personas p JOIN users u ON u.email = p.email WHERE p.reunion_id = %s", (reunion["id"],))
    personas = cur.fetchall()
    return reunion, personas, _actualizar_mensaje(cur, reunion)


def _anunciar_final(reunion, personas, cambio):
    _avisar("reunion_fin", personas, {"reunion": reunion["id"]})
    _difundir_cambio(cambio)
    _ordenar("DeleteRoom", reunion["id"])
    if reunion["resumen_estado"] == "preparando":
        gevent.spawn_later(ESPERA_ULTIMAS_FRASES, preparar_resumen, reunion["id"])


def _actualizar_mensaje(cur, reunion):
    """Pone en el mensaje del chat cuánto duró la llamada y si ya están las notas."""
    cur.execute("SELECT COUNT(*) AS n FROM reunion_personas WHERE reunion_id = %s", (reunion["id"],))
    adjunto = {
        "tipo": "reunion", "reunion": reunion["id"], "activa": False, "personas": cur.fetchone()["n"],
        "segundos": int((reunion["fin"] - reunion["inicio"]).total_seconds()), "notas": reunion["resumen_estado"],
        "titulo": (reunion["resumen"] or {}).get("titulo", ""),
    }
    canal = _canal_sin_sesion(cur, reunion)
    cur.execute(f"UPDATE {canal.tabla} SET adjunto = %s WHERE id = %s", (json.dumps(adjunto), reunion["mensaje_id"]))
    filas = chat._leer(cur, canal, "AND m.id = %s", (reunion["mensaje_id"],))
    return canal, filas[0] if filas else None


def _canal_sin_sesion(cur, reunion):
    """El chat de la reunión para trabajos en segundo plano, donde no hay una persona con sesión."""
    if reunion["tipo"] == "persona":
        cur.execute("SELECT id, email FROM users WHERE email = ANY(%s)", (reunion["conv_id"].split("__"),))
        dos = cur.fetchall()
        destinos = [(p["email"], next((x["id"] for x in dos if x is not p), p["id"])) for p in dos]
        return chat.Canal("persona", 0, "direct_messages", "conv_id", reunion["conv_id"], "sender_email", "text", "ts", destinos, {})
    if reunion["tipo"] == "grupo":
        cur.execute("SELECT email FROM chat_miembros WHERE grupo_id = %s AND desde < %s", (reunion["grupo_id"], reunion["mensaje_id"]))
        destinos = [(f["email"], reunion["grupo_id"]) for f in cur.fetchall()]
        return chat.Canal("grupo", reunion["grupo_id"], "chat_grupo_mensajes", "grupo_id", reunion["grupo_id"], "email", "texto", "ts", destinos, {})
    cur.execute("SELECT user_email FROM collaborators WHERE board_id = %s", (reunion["board_id"],))
    destinos = [(f["user_email"], reunion["board_id"]) for f in cur.fetchall()]
    return chat.Canal(
        "tablero", reunion["board_id"], "board_chats", "board_id", reunion["board_id"], "user_email", "message", "timestamp", destinos, {}, nombre_guardado="m.user_name")


def _difundir_cambio(cambio):
    canal, fila = cambio
    if fila:
        chat._difundir(canal, "chat_editado", fila)


def expulsar(cur, grupo_id, correos):
    """Saca de la llamada a quienes dejan de hacer parte del grupo."""
    cur.execute(
        """SELECT r.id, u.id AS persona FROM reuniones r JOIN reunion_personas p ON p.reunion_id = r.id JOIN users u ON u.email = p.email
           WHERE r.grupo_id = %s AND r.fin IS NULL AND p.salio IS NULL AND p.email = ANY(%s)""", (grupo_id, list(correos)))
    for fila in cur.fetchall():
        _ordenar("RemoveParticipant", fila["id"], identity=_identidad(fila["persona"]))
    cur.execute(
        """UPDATE reunion_personas SET salio = now() WHERE salio IS NULL AND email = ANY(%s)
           AND reunion_id IN (SELECT id FROM reuniones WHERE grupo_id = %s AND fin IS NULL)""", (list(correos), grupo_id))


@extra.post("/reuniones/<reunion_id>/silenciar")
def silenciar(reunion_id):
    """Quien organiza apaga el micrófono de una persona o, sin `persona`, el de todas. Cada quien puede volver a prenderlo."""
    elegida = cuerpo().get("persona")
    with cursor_db() as cur:
        reunion, canal = _abrir(cur, reunion_id)
        _en_llamada(cur, reunion_id)
        if not _organiza(reunion, canal):
            raise Fallo("Solo quien organiza la llamada puede silenciar a otras personas.", 403)
        quien = chat._mi_nombre(cur)["nombre"]
        personas = [p for p in _presentes(cur, reunion_id) if p["email"] != session["email"] and elegida in (None, _identidad(p["id"]))]
    _avisar("reunion_silencio", personas, {"reunion": reunion_id, "quien": quien})
    return jsonify(success=True)


# --- Notas: aviso, respuesta y lo que se dice -------------------------------

@extra.post("/reuniones/<reunion_id>/notas")
def cambiar_notas(reunion_id):
    """`accion`: pedir, aceptar, rechazar o detener. Empiezan solo si aceptan todas las personas presentes."""
    accion, yo = cuerpo().get("accion"), session["email"]
    if accion not in ("pedir", "aceptar", "rechazar", "detener"):
        raise Fallo("Acción no válida.")
    if excede_limite(f"reunion-notas:{yo}", 20, 60):
        raise Fallo("Vas muy rápido. Espera un momento.", 429)
    motivo = ""
    with cursor_db() as cur:
        reunion, _ = _abrir(cur, reunion_id)
        if reunion["fin"] or not _en_llamada(cur, reunion_id)["presente"]:
            raise Fallo("Ya no estás en esta videollamada.", 409)
        quien = chat._mi_nombre(cur)["nombre"]
        if accion == "pedir" and reunion["notas"] == "no":
            if not ia.estado()["activa"]:
                raise Fallo(ia.SIN_IA, 503)
            cur.execute("UPDATE reuniones SET notas = 'pidiendo' WHERE id = %s", (reunion_id,))
            cur.execute("UPDATE reunion_personas SET acepta = CASE WHEN email = %s THEN TRUE END WHERE reunion_id = %s", (yo, reunion_id))
            reunion["notas"] = "pidiendo"
        elif accion == "aceptar" and reunion["notas"] == "pidiendo":
            cur.execute("UPDATE reunion_personas SET acepta = TRUE WHERE reunion_id = %s AND email = %s", (reunion_id, yo))
        elif accion == "rechazar" and reunion["notas"] == "pidiendo":
            _detener_notas(cur, reunion)
            motivo = f"{quien} prefirió que la IA no tome notas."
        elif accion == "detener" and reunion["notas"] != "no":
            _detener_notas(cur, reunion)
            motivo = f"{quien} detuvo las notas de la IA."
        presentes = _presentes(cur, reunion_id)
        if _revisar_acuerdo(cur, reunion, presentes):
            motivo = "La IA empezó a tomar notas."
    _avisar_notas(reunion, presentes, motivo)
    return jsonify(success=True, notas=_situacion(reunion, presentes, yo))


def _puede_hablar(cur, reunion_id):
    """Solo se guarda lo que dice quien aceptó, mientras las notas están activas."""
    reunion, _ = _abrir(cur, reunion_id)
    fila = _en_llamada(cur, reunion_id)
    if reunion["notas"] != "si" or not fila["acepta"] or reunion["fin"] and not reunion["recien_terminada"]:
        raise Fallo("Las notas no están activas.", 409)


def _guardar_frase(cur, reunion_id, texto, hace):
    """`hace`: segundos desde que se dijo. Así las frases quedan en orden aunque lleguen tarde."""
    try:
        hace = min(max(float(hace or 0), 0), 300)
    except (TypeError, ValueError):
        hace = 0
    cur.execute("SELECT COUNT(*) AS n FROM reunion_frases WHERE reunion_id = %s", (reunion_id,))
    if cur.fetchone()["n"] >= MAX_FRASES:
        raise Fallo("Esta reunión ya tiene el máximo de notas.", 409)
    nombre = chat._mi_nombre(cur)["nombre"]
    cur.execute(
        "INSERT INTO reunion_frases (reunion_id, email, nombre, texto, momento) VALUES (%s, %s, %s, %s, now() - make_interval(secs => %s)) RETURNING id, momento",
        (reunion_id, session["email"], nombre, texto, hace))
    fila = cur.fetchone()
    return {"id": fila["id"], "nombre": nombre, "texto": texto, "momento": fila["momento"].isoformat()}


def _limpia(texto):
    return " ".join(str(texto or "").replace("\x00", "").split())[:MAX_FRASE]


@extra.post("/reuniones/<reunion_id>/frases")
def agregar_frase(reunion_id):
    """Lo que el navegador de cada persona reconoció de su propia voz."""
    datos = cuerpo()
    texto = _limpia(datos.get("texto"))
    if not texto:
        raise Fallo("La frase está vacía.")
    if excede_limite(f"reunion-frases:{session['email']}", 90, 60):
        raise Fallo("Son demasiadas frases seguidas.", 429)
    with cursor_db() as cur:
        _puede_hablar(cur, reunion_id)
        frase = _guardar_frase(cur, reunion_id, texto, datos.get("hace"))
        presentes = _presentes(cur, reunion_id)
    _avisar("reunion_frase", presentes, {"reunion": reunion_id, "frase": frase})
    return jsonify(success=True), 201


def _audio_recibido():
    """(contenido, extensión) según el contenido del archivo."""
    subido = request.files.get("audio")
    contenido = subido.read(MAX_AUDIO + 1) if subido else b""
    extension = {b"\x1aE\xdf\xa3": "webm", b"OggS": "ogg"}.get(contenido[:4]) or ("mp4" if contenido[4:8] == b"ftyp" else None)
    if not extension or len(contenido) > MAX_AUDIO:
        raise Fallo("El audio no es válido.")
    return contenido, extension


@extra.post("/chat/voz")
def voz_a_texto():
    """En una llamada con un asistente, para los navegadores que no reconocen la voz. El audio no se guarda."""
    contenido, extension = _audio_recibido()
    if excede_limite(f"asistente-voz:{session['email']}", 10, 60) or excede_limite("reunion-audio-dia", MAX_AUDIOS_AL_DIA, 86400):
        raise Fallo("El reconocimiento de voz gratuito llegó a su límite por ahora. Puedes escribirle al asistente.", 429)
    return jsonify(success=True, texto=_limpia(ia.transcribir(contenido, f"audio.{extension}")))


@extra.post("/reuniones/<reunion_id>/audio")
def agregar_audio(reunion_id):
    """Para navegadores que no reconocen la voz, como los de celular: un trozo de audio que se transcribe y se descarta."""
    contenido, extension = _audio_recibido()
    with cursor_db() as cur:
        _puede_hablar(cur, reunion_id)
    if excede_limite(f"reunion-audio:{session['email']}", 4, 60) or excede_limite("reunion-audio-dia", MAX_AUDIOS_AL_DIA, 86400):
        raise Fallo("La IA llegó al límite gratuito de voz por ahora. Lo que digas desde este dispositivo no quedará en las notas.", 429)
    texto = _limpia(ia.transcribir(contenido, f"audio.{extension}"))
    if not texto:
        return jsonify(success=True)
    with cursor_db() as cur:
        _puede_hablar(cur, reunion_id)
        frase = _guardar_frase(cur, reunion_id, texto, request.form.get("hace"))
        presentes = _presentes(cur, reunion_id)
    _avisar("reunion_frase", presentes, {"reunion": reunion_id, "frase": frase})
    return jsonify(success=True), 201


# --- Resumen ----------------------------------------------------------------

def _preguntar_con_paciencia(tarea, intentos=3):
    """El plan gratuito limita los usos por minuto: si la IA está ocupada, espera y prueba otra vez."""
    for intento in range(1, intentos + 1):
        try:
            return tarea()
        except ia.ErrorIA:
            if intento == intentos:
                raise
            gevent.sleep(45 * intento)


def preparar_resumen(reunion_id):
    """Escribe las notas de la reunión y las deja en el chat. Se ejecuta en segundo plano."""
    resumen, estado_final = None, "fallo"
    try:
        with cursor_db() as cur:
            cur.execute("SELECT nombre, texto FROM reunion_frases WHERE reunion_id = %s ORDER BY momento, id", (reunion_id,))
            lineas = _unir(cur.fetchall())
        if lineas:
            resumen = _preguntar_con_paciencia(lambda: ia.resumir_reunion(lineas, cambios.hoy().isoformat(), esperar=lambda: gevent.sleep(20)))
            estado_final = "listo"
        else:
            estado_final = "vacio"
    except ia.ErrorIA as error:
        print(f"⚠️ No se pudo resumir una reunión: {error}")
    except Exception:
        traceback.print_exc()
    with cursor_db() as cur:
        cur.execute("UPDATE reuniones SET resumen = %s, resumen_estado = %s WHERE id = %s RETURNING *", (json.dumps(resumen) if resumen else None, estado_final, reunion_id))
        reunion = cur.fetchone()
        if not reunion:
            return  # borraron el mensaje mientras se escribía
        cambio = _actualizar_mensaje(cur, reunion)
        avisos = []
        if resumen:
            cur.execute("SELECT u.email FROM reunion_personas p JOIN users u ON u.email = p.email WHERE p.reunion_id = %s", (reunion_id,))
            avisos = preparar_avisos(
                cur, [f["email"] for f in cur.fetchall()], "Notas de la videollamada",
                f"Ya están las notas de «{resumen['titulo'] or reunion['nombre']}». Ábrelas en el chat de Focux.", "chat")
    _difundir_cambio(cambio)
    en_segundo_plano(avisos)


def _unir(frases):
    """Junta las frases seguidas de la misma persona en una sola línea."""
    lineas = []
    for f in frases:
        if lineas and lineas[-1][0] == f["nombre"] and len(lineas[-1][1]) < 1200:
            lineas[-1][1] += f" {f['texto']}"
        else:
            lineas.append([f["nombre"], f["texto"]])
    return [f"{nombre}: {texto}" for nombre, texto in lineas]


@extra.get("/reuniones/<reunion_id>")
def ver_reunion(reunion_id):
    with cursor_db() as cur:
        reunion, _ = _abrir(cur, reunion_id)
        cur.execute(
            f"""SELECT {NOMBRE} AS nombre FROM reunion_personas p JOIN users u ON u.email = p.email WHERE p.reunion_id = %s ORDER BY p.entro""", (reunion_id,))
        personas = [f["nombre"] for f in cur.fetchall()]
        cur.execute("SELECT id, nombre, texto, momento FROM reunion_frases WHERE reunion_id = %s ORDER BY momento, id", (reunion_id,))
        frases = [{**f, "momento": f["momento"].isoformat()} for f in cur.fetchall()]
    return jsonify(
        success=True, nombre=reunion["nombre"], inicio=reunion["inicio"].isoformat(), activa=reunion["fin"] is None, segundos=reunion["segundos"],
        estado=reunion["resumen_estado"], resumen=reunion["resumen"], personas=personas, frases=frases)


@extra.post("/reuniones/<reunion_id>/resumen")
@limitar_ia
def repetir_resumen(reunion_id):
    """Vuelve a intentarlo si la IA no pudo o si el servidor se reinició a la mitad."""
    with cursor_db() as cur:
        reunion, _ = _abrir(cur, reunion_id)
        cur.execute(
            """UPDATE reuniones SET resumen_estado = 'preparando', resumen_desde = now() WHERE id = %s AND fin IS NOT NULL AND
               (resumen_estado = 'fallo' OR resumen_estado = 'preparando' AND resumen_desde < now() - interval '15 minutes') RETURNING *""", (reunion_id,))
        reunion = cur.fetchone()
        if not reunion:
            raise Fallo("Las notas ya se están preparando. Vuelve en un momento.", 409)
        cambio = _actualizar_mensaje(cur, reunion)
    _difundir_cambio(cambio)
    gevent.spawn(preparar_resumen, reunion_id)
    return jsonify(success=True)


# --- Llamadas que quedaron abiertas -----------------------------------------

def cerrar_abandonadas():
    """Termina las llamadas donde ya no hay nadie, por ejemplo si todos cerraron el navegador."""
    with cursor_db() as cur:
        cur.execute(
            f"""SELECT * FROM reuniones r WHERE fin IS NULL AND inicio < now() - interval '{SIN_SENAL}' AND NOT EXISTS (
                    SELECT 1 FROM reunion_personas p WHERE p.reunion_id = r.id AND {PRESENTE}) FOR UPDATE SKIP LOCKED""")
        finales = [_terminar(cur, r) for r in cur.fetchall()]
    for final in finales:
        _anunciar_final(*final)


def vigilar():
    def repetir():
        while True:
            gevent.sleep(120)
            try:
                cerrar_abandonadas()
            except Exception:
                traceback.print_exc()  # se intenta otra vez en la siguiente vuelta
    gevent.spawn(repetir)
