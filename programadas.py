"""Trabajo que se hace solo: recordatorios de la mañana, resumen de los lunes y limpieza."""
import traceback
from datetime import datetime, timedelta

import gevent

import resumen
from avisos import entregar_avisos, preferencias, preparar_avisos
from cambios import COLUMNA_FINAL, ZONA_COLOMBIA
from rutas_extra import cursor_db

MINUTOS_ENTRE_REVISIONES = 10
HORA_RECORDATORIOS, HORA_RESUMEN = 7, 8
DIAS_EN_PAPELERA = 30

# Tarjetas pendientes de todos los tableros, sin traer imágenes ni textos largos.
TARJETAS = """
    SELECT b.id AS board_id, b.name AS tablero, b.owner_email, c->>'id' AS id, c->>'title' AS titulo,
           c->>'columnId' AS columna, c->'assignedTo' AS asignados, c->>'prioridad' AS prioridad,
           c->>'startDate' AS inicio, COALESCE(NULLIF(c->>'endDate', ''), NULLIF(c->>'startDate', '')) AS vence,
           c->>'startTime' AS hora_inicio, c->>'endTime' AS hora_fin, COALESCE(c->>'allDay', 'true') AS todo_el_dia,
           c->'bloqueadaPor' AS bloqueada_por,
           (SELECT col->>'title' FROM jsonb_array_elements(b.board_data->'columns') col WHERE col->>'id' = c->>'columnId' LIMIT 1) AS etapa
    FROM boards b CROSS JOIN LATERAL jsonb_array_elements(
        CASE WHEN jsonb_typeof(b.board_data->'cards') = 'array' THEN b.board_data->'cards' ELSE '[]'::jsonb END) c
    WHERE b.borrado_en IS NULL AND jsonb_typeof(b.board_data->'columns') = 'array'
      AND COALESCE(c->>'isCompleted', 'false') <> 'true' AND COALESCE(c->>'title', '') <> ''
"""


def pendiente(fila):
    return not COLUMNA_FINAL.search(fila["etapa"] or "")


def encargados(fila):
    """Quienes la tienen asignada; si nadie, quien creó el tablero."""
    asignados = fila["asignados"] if isinstance(fila["asignados"], list) else []
    return [str(e).lower() for e in asignados if e] or [fila["owner_email"]]


def _apartar(cur, clave):
    """True solo la primera vez: así ningún envío se repite, ni con dos servidores a la vez."""
    cur.execute("INSERT INTO envios (clave) VALUES (%s) ON CONFLICT DO NOTHING RETURNING clave", (clave,))
    return cur.fetchone() is not None


def enviar_recordatorios(socketio, ahora):
    dia, manana = ahora.date().isoformat(), (ahora.date() + timedelta(days=1)).isoformat()
    por_persona = {}
    with cursor_db() as cur:
        cur.execute(TARJETAS + " AND LEFT(COALESCE(NULLIF(c->>'endDate', ''), c->>'startDate'), 10) IN (%s, %s)", (dia, manana))
        for f in cur.fetchall():
            if pendiente(f):
                for email in encargados(f):
                    por_persona.setdefault(email, {dia: [], manana: []})[f["vence"][:10]].append(f"{f['titulo'][:120]} ({f['tablero']})")
        cur.execute("SELECT email, avisos FROM users WHERE email = ANY(%s)", (list(por_persona),))
        activos = [f["email"] for f in cur.fetchall() if preferencias(f["avisos"])["recordatorios"]]
    for email in activos:
        partes = []
        for nombre, fecha in (("Vencen hoy", dia), ("Vencen mañana", manana)):
            tareas = por_persona[email][fecha]
            if tareas:
                partes.append(f"{nombre}:\n" + "\n".join(f"• {t}" for t in tareas[:15]) + (f"\n• y {len(tareas) - 15} más" if len(tareas) > 15 else ""))
        total = sum(map(len, por_persona[email].values()))
        with cursor_db() as cur:
            if not _apartar(cur, f"recordatorio:{dia}:{email}"):
                continue
            avisos = preparar_avisos(cur, [email], f"Tienes {total} {'tarea' if total == 1 else 'tareas'} por vencer", "\n\n".join(partes), "recordatorio")
        entregar_avisos(socketio, avisos)


def enviar_resumenes(socketio, ahora):
    semana = "{}-{}".format(*ahora.isocalendar()[:2])
    with cursor_db() as cur:
        cur.execute(
            """SELECT email, avisos FROM users WHERE last_login > %s
               AND NOT EXISTS (SELECT 1 FROM envios WHERE clave = 'resumen:' || %s || ':' || email)""",
            ((ahora - timedelta(days=30)).isoformat(), semana),
        )
        personas = [f["email"] for f in cur.fetchall() if preferencias(f["avisos"])["resumen"]]
    for email in personas:
        with cursor_db() as cur:
            if not _apartar(cur, f"resumen:{semana}:{email}"):
                continue
            cur.execute("SELECT board_id FROM collaborators WHERE user_email = %s", (email,))
            tableros = [resumen.datos_del_tablero(cur, f["board_id"], email) for f in cur.fetchall()]
        tableros = [d for d in tableros if resumen.tiene_algo(d)]
        if not tableros:
            continue
        texto = resumen.redactar(tableros)
        texto = texto.replace("**", "") if texto else resumen.en_texto(tableros)
        with cursor_db() as cur:
            avisos = preparar_avisos(cur, [email], "Tu resumen de la semana", texto, "resumen")
        entregar_avisos(socketio, avisos)
        gevent.sleep(20)  # reparte el uso de la IA gratuita


def limpiar():
    with cursor_db() as cur:
        limite = f"now() - interval '{DIAS_EN_PAPELERA} days'"
        cur.execute(f"DELETE FROM papelera WHERE borrado_en < {limite}")
        cur.execute(f"DELETE FROM boards WHERE borrado_en < {limite}")
        cur.execute("DELETE FROM actividad WHERE fecha < now() - interval '60 days'")
        cur.execute("DELETE FROM envios WHERE fecha < now() - interval '60 days'")
        cur.execute("DELETE FROM enlaces_correo WHERE vence < now()")


def revisar(socketio, ahora=None):
    ahora = ahora or datetime.now(ZONA_COLOMBIA)
    tareas = [limpiar]
    if HORA_RECORDATORIOS <= ahora.hour < 21:
        tareas.append(lambda: enviar_recordatorios(socketio, ahora))
    if ahora.weekday() == 0 and HORA_RESUMEN <= ahora.hour < 21:
        tareas.append(lambda: enviar_resumenes(socketio, ahora))
    for tarea in tareas:
        try:
            tarea()
        except Exception:
            traceback.print_exc()  # un fallo no detiene lo demás


def iniciar(socketio):
    def repetir():
        gevent.sleep(60)
        while True:
            revisar(socketio)
            gevent.sleep(MINUTOS_ENTRE_REVISIONES * 60)
    gevent.spawn(repetir)
