"""Datos y texto del resumen semanal: qué avanzó, qué está atrasado y qué sigue."""
import json
from datetime import timedelta

import ia
from cambios import columnas_finales, hoy, lista, terminada, titulo_de, vence


def datos_del_tablero(cur, board_id, persona=None):
    """Hechos de los últimos 7 días. Con `persona`, solo lo que le toca a ella."""
    cur.execute("SELECT name, owner_email, board_data FROM boards WHERE id = %s", (board_id,))
    fila = cur.fetchone()
    datos = json.loads(fila["board_data"]) if isinstance(fila["board_data"], str) else fila["board_data"] or {}
    finales, dia = columnas_finales(datos), hoy()
    tarjetas = {c.get("id"): c for c in lista(datos, "cards") if titulo_de(c)}

    def es_suya(tarjeta):
        asignados = tarjeta.get("assignedTo") or []
        return persona is None or persona in asignados or (not asignados and fila["owner_email"] == persona)

    cur.execute(
        """SELECT card_id, MAX(titulo) AS titulo, tipo FROM actividad
           WHERE board_id = %s AND fecha > now() - interval '7 days' AND tipo IN ('terminada', 'creada')
           GROUP BY card_id, tipo""", (board_id,),
    )
    hechos = {"terminada": [], "creada": []}
    for f in cur.fetchall():
        tarjeta = tarjetas.get(f["card_id"])
        if tarjeta and not es_suya(tarjeta) or persona and not tarjeta:
            continue
        # Si se volvió a abrir, ya no cuenta como terminada.
        if f["tipo"] == "creada" or not tarjeta or terminada(tarjeta, finales):
            hechos[f["tipo"]].append(titulo_de(tarjeta) if tarjeta else f["titulo"])

    atrasadas, siguen = [], []
    for tarjeta in tarjetas.values():
        fin = vence(tarjeta)
        if terminada(tarjeta, finales) or not fin or not es_suya(tarjeta):
            continue
        if fin < dia:
            atrasadas.append((fin, titulo_de(tarjeta)))
        elif fin <= dia + timedelta(days=7):
            siguen.append((fin, titulo_de(tarjeta)))
    return {
        "tablero": fila["name"], "terminadas": hechos["terminada"], "nuevas": len(hechos["creada"]),
        "atrasadas": [{"titulo": t, "fecha": f.isoformat()} for f, t in sorted(atrasadas)],
        "siguen": [{"titulo": t, "fecha": f.isoformat()} for f, t in sorted(siguen)],
    }


def tiene_algo(datos):
    return bool(datos["terminadas"] or datos["atrasadas"] or datos["siguen"])


def _hechos(d):
    def con_fecha(tareas):
        return "; ".join(f"{t['titulo']} ({t['fecha']})" for t in tareas[:12]) or "ninguna"
    return (
        f"Tablero: {d['tablero']}\nTerminadas en la semana ({len(d['terminadas'])}): {'; '.join(d['terminadas'][:12]) or 'ninguna'}\n"
        f"Nuevas en la semana: {d['nuevas']}\nAtrasadas ({len(d['atrasadas'])}): {con_fecha(d['atrasadas'])}\n"
        f"Vencen en los próximos 7 días ({len(d['siguen'])}): {con_fecha(d['siguen'])}"
    )


def redactar(tableros):
    """Texto con IA. Devuelve None si la IA no está disponible: los datos se muestran igual."""
    try:
        return ia.resumir_semana(f"Hoy es {hoy().isoformat()}.\n\n" + "\n\n".join(_hechos(d) for d in tableros[:6]))
    except ia.ErrorIA as error:
        print(f"⚠️ Resumen semanal sin texto de IA: {error}")
        return None


def en_texto(tableros):
    """Versión sin IA, para el correo."""
    partes = []
    for d in tableros[:6]:
        lineas = [d["tablero"], f"Avanzó: {len(d['terminadas'])} terminadas" + (f" ({', '.join(d['terminadas'][:5])})" if d["terminadas"] else "") + "."]
        for nombre, clave in (("Atrasado", "atrasadas"), ("Sigue", "siguen")):
            if d[clave]:
                lineas.append(f"{nombre}: {', '.join(t['titulo'] for t in d[clave][:5])}" + (f" y {len(d[clave]) - 5} más" if len(d[clave]) > 5 else "") + ".")
        partes.append("\n".join(lineas))
    return "\n\n".join(partes)
