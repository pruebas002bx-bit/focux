"""Mi trabajo, papelera, calendario, importación, enlace de solo lectura y ayudas de IA del tablero."""
import json
import re
import secrets
from datetime import date, datetime, timedelta, timezone
from urllib.parse import quote

from flask import Response, jsonify, render_template, request, session

import avisos
import cambios
import ia
import importar
import programadas
import resumen
from cambios import columnas_finales, lista, terminada, titulo_de, vence
from rutas_extra import (
    Fallo, ahora, cuerpo, cursor_db, exigir_acceso, extra,
)
from seguridad import limitar_ia


def _datos(fila):
    return (json.loads(fila["board_data"]) if isinstance(fila["board_data"], str) else fila["board_data"]) or {}


def nombre_libre(cur, email, nombre):
    cur.execute("SELECT LOWER(name) AS n FROM boards WHERE owner_email = %s AND borrado_en IS NULL", (email,))
    usados = {f["n"] for f in cur.fetchall()}
    libre, numero = nombre, 2
    while libre.lower() in usados:
        libre, numero = f"{nombre} ({numero})", numero + 1
    return libre


# --- Mi trabajo -------------------------------------------------------------

def _tareas_de(cur, email):
    cur.execute(
        programadas.TARJETAS + """ AND b.id IN (SELECT board_id FROM collaborators WHERE user_email = %s)
            AND (c->'assignedTo' @> to_jsonb(%s::text) OR (b.owner_email = %s
                 AND COALESCE(jsonb_array_length(CASE WHEN jsonb_typeof(c->'assignedTo') = 'array' THEN c->'assignedTo' END), 0) = 0))
            ORDER BY vence NULLS LAST, b.name LIMIT 1000""", (email, email, email),
    )
    return [dict(f) for f in cur.fetchall() if programadas.pendiente(f)]


@extra.get("/mi-trabajo")
def mi_trabajo():
    with cursor_db() as cur:
        tareas = _tareas_de(cur, session["email"])
    campos = ("board_id", "tablero", "id", "titulo", "etapa", "prioridad", "vence")
    return jsonify(success=True, hoy=cambios.hoy().isoformat(), tareas=[{k: t[k] for k in campos} for t in tareas])


# --- Google Calendar --------------------------------------------------------

def _linea(nombre, valor):
    texto = str(valor).replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,").replace("\r", "").replace("\n", "\\n")
    return _doblar(f"{nombre}:{texto}")


def _doblar(linea):
    """El formato iCalendar admite 75 bytes por línea."""
    partes, actual = [], ""
    for letra in linea:
        if len((actual + letra).encode()) > 73:
            partes.append(actual)
            actual = ""
        actual += letra
    return "\r\n ".join([*partes, actual])


def _momento(dia, hora):
    m = re.fullmatch(r"(\d{1,2}):(\d{2})", str(hora or ""))
    if not m or int(m[1]) > 23 or int(m[2]) > 59:
        return None
    local = datetime(dia.year, dia.month, dia.day, int(m[1]), int(m[2]), tzinfo=cambios.ZONA_COLOMBIA)
    return local.astimezone(timezone.utc)


def _evento(t, sello):
    fin = cambios.fecha(t["vence"])
    inicio = cambios.fecha(t["inicio"]) or fin
    if not fin:
        return []
    inicio = min(inicio, fin)
    lineas = ["BEGIN:VEVENT", f"UID:{t['board_id']}-{re.sub(r'[^A-Za-z0-9-]', '', t['id'] or '')}@focux", f"DTSTAMP:{sello}"]
    desde, hasta = _momento(inicio, t["hora_inicio"]), _momento(fin, t["hora_fin"])
    if t["todo_el_dia"] == "false" and desde and hasta and hasta > desde:
        lineas += [f"DTSTART:{desde:%Y%m%dT%H%M%SZ}", f"DTEND:{hasta:%Y%m%dT%H%M%SZ}"]
    else:
        lineas += [f"DTSTART;VALUE=DATE:{inicio:%Y%m%d}", f"DTEND;VALUE=DATE:{fin + timedelta(days=1):%Y%m%d}", "TRANSP:TRANSPARENT"]
    return [*lineas, _linea("SUMMARY", t["titulo"]), _linea("DESCRIPTION", f"{t['tablero']} · {t['etapa'] or ''}"), "END:VEVENT"]


@extra.get("/calendario/<clave>.ics")
def calendario(clave):
    with cursor_db() as cur:
        cur.execute("SELECT email FROM users WHERE calendario_clave = %s", (clave,))
        fila = cur.fetchone()
        if not fila:
            raise Fallo("Este calendario ya no existe.", 404)
        tareas = _tareas_de(cur, fila["email"])
    sello = f"{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}"
    lineas = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Focux//Tareas//ES", "X-WR-CALNAME:Focux", "REFRESH-INTERVAL;VALUE=DURATION:PT1H"]
    for t in tareas:
        lineas += _evento(t, sello)
    return Response("\r\n".join([*lineas, "END:VCALENDAR", ""]), mimetype="text/calendar", headers={"Cache-Control": "private, max-age=600"})


@extra.route("/cuenta/calendario", methods=["GET", "POST"])
def mi_calendario():
    """POST cambia la dirección: la anterior deja de funcionar."""
    with cursor_db() as cur:
        cur.execute("SELECT calendario_clave FROM users WHERE email = %s FOR UPDATE", (session["email"],))
        fila = cur.fetchone()
        if not fila:
            raise Fallo("Tu cuenta ya no existe.", 404)
        clave = fila["calendario_clave"]
        if request.method == "POST" or not clave:
            clave = secrets.token_urlsafe(24)
            cur.execute("UPDATE users SET calendario_clave = %s WHERE email = %s", (clave, session["email"]))
    url = f"{avisos.url_publica()}/calendario/{clave}.ics"
    webcal = re.sub(r"^https?", "webcal", url)
    return jsonify(success=True, url=url, google=f"https://calendar.google.com/calendar/r?cid={quote(webcal, safe='')}")


# --- Papelera ---------------------------------------------------------------

@extra.get("/papelera")
def ver_papelera():
    with cursor_db() as cur:
        cur.execute(
            """SELECT p.id, p.titulo, b.name AS tablero, p.borrado_por, p.borrado_en FROM papelera p JOIN boards b ON b.id = p.board_id
               JOIN collaborators c ON c.board_id = b.id AND c.user_email = %s AND c.permission_level = 'editor'
               WHERE b.borrado_en IS NULL ORDER BY p.borrado_en DESC LIMIT 200""", (session["email"],),
        )
        tarjetas = [{**dict(f), "borrado_en": f["borrado_en"].isoformat()} for f in cur.fetchall()]
        cur.execute(
            """SELECT id, name AS titulo, borrado_en FROM boards WHERE owner_email = %s AND borrado_en IS NOT NULL
               ORDER BY borrado_en DESC""", (session["email"],),
        )
        tableros = [{**dict(f), "borrado_en": f["borrado_en"].isoformat()} for f in cur.fetchall()]
    return jsonify(success=True, tarjetas=tarjetas, tableros=tableros, dias=programadas.DIAS_EN_PAPELERA)


def _tarjeta_borrada(cur, papelera_id):
    cur.execute(
        """SELECT p.* FROM papelera p JOIN collaborators c ON c.board_id = p.board_id AND c.user_email = %s
           AND c.permission_level = 'editor' WHERE p.id = %s FOR UPDATE OF p""", (session["email"], papelera_id),
    )
    fila = cur.fetchone()
    if not fila:
        raise Fallo("Esa tarjeta ya no está en la papelera.", 404)
    return fila


def _sumar_tarjeta(cur, board_id, tarjeta, columna=None):
    """Agrega una tarjeta a un tablero ya bloqueado con FOR UPDATE por esta función."""
    cur.execute("SELECT board_data FROM boards WHERE id = %s AND borrado_en IS NULL FOR UPDATE", (board_id,))
    fila = cur.fetchone()
    if not fila:
        raise Fallo("Ese tablero ya no existe.", 404)
    datos = _datos(fila)
    columnas = [c.get("id") for c in lista(datos, "columns")]
    tarjetas = lista(datos, "cards")
    if not columnas:
        raise Fallo("El tablero no tiene columnas. Crea una primero.")
    if len(tarjetas) >= cambios.MAX_TARJETAS:
        raise Fallo(f"El tablero ya tiene {cambios.MAX_TARJETAS} tarjetas.")
    destino = columna or tarjeta.get("columnId")
    tarjeta = {**tarjeta, "columnId": destino if destino in columnas else columnas[0]}
    datos["cards"] = [t for t in tarjetas if t.get("id") != tarjeta.get("id")] + [tarjeta]
    cur.execute("UPDATE boards SET board_data = %s, updated_date = %s WHERE id = %s", (json.dumps(datos), ahora(), board_id))
    return tarjeta


def _emitir(board_id, *eventos):
    from rutas_extra import _socketio
    _socketio.emit("board_changes", {"board_id": board_id, "cambios": list(eventos)}, room=str(board_id))


@extra.post("/papelera/tarjeta/<int:papelera_id>")
def recuperar_tarjeta(papelera_id):
    with cursor_db() as cur:
        fila = _tarjeta_borrada(cur, papelera_id)
        tarjeta = _sumar_tarjeta(cur, fila["board_id"], fila["card"])
        cur.execute("DELETE FROM papelera WHERE id = %s", (papelera_id,))
    _emitir(fila["board_id"], ["card_created", {"card": tarjeta}])
    return jsonify(success=True, message="Tarjeta recuperada.")


@extra.delete("/papelera/tarjeta/<int:papelera_id>")
def borrar_tarjeta_del_todo(papelera_id):
    with cursor_db() as cur:
        _tarjeta_borrada(cur, papelera_id)
        cur.execute("DELETE FROM papelera WHERE id = %s", (papelera_id,))
    return jsonify(success=True)


def _tablero_borrado(cur, board_id):
    cur.execute(
        "SELECT * FROM boards WHERE id = %s AND owner_email = %s AND borrado_en IS NOT NULL FOR UPDATE", (board_id, session["email"]),
    )
    fila = cur.fetchone()
    if not fila:
        raise Fallo("Ese tablero ya no está en la papelera.", 404)
    return fila


@extra.post("/papelera/tablero/<int:board_id>")
def recuperar_tablero(board_id):
    with cursor_db() as cur:
        fila = _tablero_borrado(cur, board_id)
        nombre = nombre_libre(cur, session["email"], fila["name"])
        cur.execute("UPDATE boards SET borrado_en = NULL, colaboradores_previos = NULL, name = %s WHERE id = %s", (nombre, board_id))
        equipo = {p["email"]: p["permiso"] for p in fila["colaboradores_previos"] or []}
        equipo[session["email"]] = "editor"
        for email, permiso in equipo.items():
            cur.execute(
                """INSERT INTO collaborators (board_id, user_email, permission_level)
                   SELECT %s, email, %s FROM users WHERE email = %s ON CONFLICT DO NOTHING""", (board_id, permiso, email),
            )
    return jsonify(success=True, message="Tablero recuperado.")


@extra.delete("/papelera/tablero/<int:board_id>")
def borrar_tablero_del_todo(board_id):
    with cursor_db() as cur:
        _tablero_borrado(cur, board_id)
        cur.execute("DELETE FROM boards WHERE id = %s", (board_id,))
    return jsonify(success=True)


# --- Mover a otro tablero ---------------------------------------------------

@extra.post("/boards/<int:board_id>/move-card")
def mover_a_otro_tablero(board_id):
    datos = cuerpo()
    destino = datos.get("targetBoardId")
    if destino == board_id:
        raise Fallo("Elige otro tablero.")
    with cursor_db() as cur:
        exigir_acceso(cur, board_id, editar=True)
        exigir_acceso(cur, destino, editar=True)
        # Siempre en el mismo orden, para que dos personas moviendo tarjetas cruzadas no se bloqueen.
        cur.execute("SELECT id, board_data FROM boards WHERE id = ANY(%s) ORDER BY id FOR UPDATE", ([board_id, int(destino)],))
        origen = next(_datos(f) for f in cur.fetchall() if f["id"] == board_id)
        tarjeta = next((t for t in lista(origen, "cards") if t.get("id") == datos.get("cardId")), None)
        if not tarjeta:
            raise Fallo("La tarjeta ya no está en este tablero.", 404)
        cur.execute("SELECT user_email FROM collaborators WHERE board_id = %s", (destino,))
        equipo = {f["user_email"] for f in cur.fetchall()}
        movida = {**tarjeta, "bloqueadaPor": [], "assignedTo": [e for e in tarjeta.get("assignedTo") or [] if e in equipo]}
        movida = _sumar_tarjeta(cur, destino, movida, datos.get("targetColumnId"))
        origen["cards"] = [t for t in lista(origen, "cards") if t is not tarjeta]
        cur.execute("UPDATE boards SET board_data = %s, updated_date = %s WHERE id = %s", (json.dumps(origen), ahora(), board_id))
    _emitir(board_id, ["card_deleted", {"card_id": tarjeta["id"]}])
    _emitir(int(destino), ["card_created", {"card": movida}])
    return jsonify(success=True, message="Tarjeta movida.")


# --- Importar ---------------------------------------------------------------

@extra.post("/importar")
def importar_tablero():
    archivo = request.files.get("archivo")
    if not archivo or not archivo.filename:
        raise Fallo("Selecciona un archivo.")
    try:
        nuevo = importar.leer(archivo.read(), archivo.filename)
    except importar.ArchivoNoValido as error:
        raise Fallo(str(error))
    email, fecha = session["email"], ahora()
    for tarjeta in nuevo["datos"]["cards"]:
        # Solo quien importa está en el tablero nuevo; los demás se asignan después de compartirlo.
        tarjeta["assignedTo"] = [e for e in tarjeta["assignedTo"] if e == email]
    with cursor_db() as cur:
        nombre = nombre_libre(cur, email, nuevo["nombre"])
        cur.execute(
            """INSERT INTO boards (owner_email, name, board_data, created_date, updated_date, category)
               VALUES (%s, %s, %s, %s, %s, 'Laboral') RETURNING id""", (email, nombre, json.dumps(nuevo["datos"]), fecha, fecha),
        )
        board_id = cur.fetchone()["id"]
        cur.execute("INSERT INTO collaborators (board_id, user_email, permission_level) VALUES (%s, %s, 'editor')", (board_id, email))
    return jsonify(
        success=True, board_id=board_id, nombre=nombre, tarjetas=len(nuevo["datos"]["cards"]),
        columnas=len(nuevo["datos"]["columns"]), omitidas=nuevo["omitidas"],
    ), 201


# --- Enlace de solo lectura -------------------------------------------------

@extra.route("/boards/<int:board_id>/enlace", methods=["GET", "POST", "DELETE"])
def enlace_publico(board_id):
    with cursor_db() as cur:
        cur.execute("SELECT owner_email, enlace_publico FROM boards WHERE id = %s AND borrado_en IS NULL FOR UPDATE", (board_id,))
        fila = cur.fetchone()
        if not fila or fila["owner_email"] != session["email"]:
            raise Fallo("Solo quien creó el tablero puede compartir este enlace.", 403)
        clave = fila["enlace_publico"]
        if request.method != "GET":
            clave = secrets.token_urlsafe(18) if request.method == "POST" else None
            cur.execute("UPDATE boards SET enlace_publico = %s WHERE id = %s", (clave, board_id))
    return jsonify(success=True, url=f"{avisos.url_publica()}/ver/{clave}" if clave else None)


def _sin_html(texto):
    texto = re.sub(r"<(br|/p|/div|/li|/h\d)[^>]*>", "\n", str(texto or ""), flags=re.I)
    texto = re.sub(r"<[^>]+>", "", texto).replace("&nbsp;", " ").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&amp;", "&")
    return re.sub(r"\n{3,}", "\n\n", texto).strip()


MESES = ["ene", "feb", "mar", "abr", "may", "jun", "jul", "ago", "sep", "oct", "nov", "dic"]


def _corta(dia):
    return f"{dia.day} {MESES[dia.month - 1]}" + (f" {dia.year}" if dia.year != date.today().year else "")


@extra.get("/ver/<clave>")
def ver_tablero_publico(clave):
    with cursor_db() as cur:
        cur.execute("SELECT name, board_data, updated_date FROM boards WHERE enlace_publico = %s AND borrado_en IS NULL", (clave,))
        fila = cur.fetchone()
    if not fila:
        return _privado(Response(render_template("publico.html", tablero=None), 404))
    datos, dia = _datos(fila), cambios.hoy()
    finales = columnas_finales(datos)
    tarjetas = sorted((t for t in lista(datos, "cards") if titulo_de(t)), key=lambda t: t.get("order") or 0)
    columnas = []
    for columna in lista(datos, "columns"):
        propias = []
        for t in tarjetas:
            if t.get("columnId") != columna.get("id"):
                continue
            puntos, fin, hecha = lista(t, "checklist"), vence(t), terminada(t, finales)
            # Sin comentarios, correos ni responsables: esto lo ve gente de fuera.
            propias.append({
                "titulo": titulo_de(t), "texto": _sin_html(t.get("description"))[:600], "hecha": hecha,
                "vence": _corta(fin) if fin else None, "atrasada": bool(fin and fin < dia and not hecha),
                "puntos": len(puntos), "listos": sum(bool(p.get("completed")) for p in puntos),
                "etiquetas": [str(e.get("text") if isinstance(e, dict) else e) for e in t.get("tags") or []][:4],
            })
        columnas.append({"titulo": columna.get("title"), "tarjetas": propias})
    total = sum(len(c["tarjetas"]) for c in columnas)
    hechas = sum(t["hecha"] for c in columnas for t in c["tarjetas"])
    actualizado = cambios.fecha(fila["updated_date"])
    return _privado(Response(render_template(
        "publico.html", tablero=fila["name"], columnas=columnas, total=total, hechas=hechas,
        avance=round(hechas / total * 100) if total else 0, actualizado=_corta(actualizado) if actualizado else None,
    )))


def _privado(respuesta):
    respuesta.headers.update({"X-Robots-Tag": "noindex, nofollow", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})
    return respuesta


# --- IA del tablero ---------------------------------------------------------

@extra.post("/boards/<int:board_id>/tareas-de-notas")
@limitar_ia
def tareas_de_notas(board_id):
    notas = str(cuerpo().get("notas") or "").strip()
    if len(notas) < 20:
        raise Fallo("Pega las notas de la reunión.")
    with cursor_db() as cur:
        exigir_acceso(cur, board_id, editar=True)
        cur.execute("SELECT board_data FROM boards WHERE id = %s", (board_id,))
        columnas = [(c["id"], str(c.get("title") or "")) for c in lista(_datos(cur.fetchone()), "columns") if c.get("id")]
        cur.execute(
            """SELECT u.email, TRIM(CONCAT(u.first_name, ' ', u.last_name)) AS nombre FROM collaborators c
               JOIN users u ON u.email = c.user_email WHERE c.board_id = %s ORDER BY u.id LIMIT 40""", (board_id,),
        )
        personas = [(f["email"], f["nombre"] or "Sin nombre") for f in cur.fetchall()]
    if not columnas:
        raise Fallo("El tablero no tiene columnas. Crea una primero.")
    tareas = ia.tareas_de_notas(notas, [t for _, t in columnas], [n for _, n in personas], cambios.hoy().isoformat())
    for t in tareas:
        t["columna"] = columnas[t["columna"]][0]
        t["persona"] = personas[t["persona"]][0] if t["persona"] is not None else None
    return jsonify(success=True, tareas=tareas)


@extra.post("/boards/<int:board_id>/resumen")
@limitar_ia
def resumen_del_tablero(board_id):
    with cursor_db() as cur:
        exigir_acceso(cur, board_id)
        datos = resumen.datos_del_tablero(cur, board_id)
    return jsonify(success=True, datos=datos, texto=resumen.redactar([datos]) if resumen.tiene_algo(datos) else None)
