"""Lo que ocurre cuando cambia un tablero.

La página guarda el tablero completo. Aquí se compara con lo que había y, a partir de las diferencias,
se llena la papelera, se avisa a las personas mencionadas, se aplican las automatizaciones, se crean las
tareas que se repiten y se anota la actividad que usa el resumen semanal.
"""
import calendar
import copy
import json
import re
import time
import uuid
from datetime import date, datetime, timedelta, timezone

from avisos import preparar_avisos

ZONA_COLOMBIA = timezone(timedelta(hours=-5))
MAX_COLUMNAS = 20
MAX_TARJETAS = 500
COLUMNA_FINAL = re.compile(r"\b(hech[oa]s?|done|listos?|(complet|finaliz|termin|entreg)ad[oa]s?|cerrad[oa]s?)\b", re.I)
REPETICIONES = {"diaria", "semanal", "quincenal", "mensual"}
PRIORIDADES = {"alta": "Alta", "media": "Media", "baja": "Baja"}
CORREO = re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+")
# Los pone el servidor: si la página no los envía, se conservan.
CAMPOS_DEL_SERVIDOR = ("completedAt", "repetirDia")
MAX_CORREOS_POR_TABLERO = 30  # al día, para que nadie use las automatizaciones para enviar publicidad

# Tarjetas que el servidor acaba de crear: si llega un guardado que salió antes de conocerlas, no se pierden.
_recientes = {}


def hoy():
    return datetime.now(ZONA_COLOMBIA).date()


def fecha(texto):
    try:
        return date.fromisoformat(str(texto or "")[:10])
    except ValueError:
        return None


def vence(tarjeta):
    return fecha(tarjeta.get("endDate")) or fecha(tarjeta.get("startDate"))


def lista(datos, clave):
    valor = (datos or {}).get(clave)
    return [x for x in valor if isinstance(x, dict)] if isinstance(valor, list) else []


def columnas_finales(datos):
    return {c.get("id") for c in lista(datos, "columns") if COLUMNA_FINAL.search(str(c.get("title") or ""))}


def terminada(tarjeta, finales):
    return bool(tarjeta.get("isCompleted")) or tarjeta.get("columnId") in finales


def titulo_de(tarjeta):
    return str(tarjeta.get("title") or "").strip()[:200]


def _siguiente(dia, repetir, ancla):
    if repetir != "mensual":
        return dia + timedelta(days={"diaria": 1, "semanal": 7, "quincenal": 14}[repetir])
    anio, mes = (dia.year + 1, 1) if dia.month == 12 else (dia.year, dia.month + 1)
    # El ancla evita que una tarea del 31 se quede para siempre en el 28 después de febrero.
    return date(anio, mes, min(ancla, calendar.monthrange(anio, mes)[1]))


def proxima_tarjeta(tarjeta, columna_inicial, dia_actual):
    """La siguiente vez de una tarea que se repite, con las fechas corridas hasta hoy o después."""
    repetir = tarjeta["repetir"]
    inicio, fin = fecha(tarjeta.get("startDate")), fecha(tarjeta.get("endDate"))
    duracion = (fin - inicio) if inicio and fin and fin >= inicio else timedelta(0)
    base = fin or inicio or dia_actual
    ancla = tarjeta.get("repetirDia") if isinstance(tarjeta.get("repetirDia"), int) else base.day
    nueva_fin = _siguiente(base, repetir, ancla)
    while nueva_fin < dia_actual:
        nueva_fin = _siguiente(nueva_fin, repetir, ancla)
    nueva = copy.deepcopy(tarjeta)
    for campo in ("completedAt", "TimeBoxing"):
        nueva.pop(campo, None)
    nueva.update({
        "id": f"card-{uuid.uuid4().hex[:16]}", "columnId": columna_inicial, "isCompleted": False, "comments": [],
        "order": int(time.time() * 1000), "bloqueadaPor": [], "repetirDia": ancla,
        "startDate": (nueva_fin - duracion).isoformat() if inicio or not fin else None,
        "endDate": nueva_fin.isoformat() if fin else None,
        "checklist": [{**i, "completed": False} for i in lista(tarjeta, "checklist")],
    })
    return nueva


class Cambios:
    """Compara dos versiones de un tablero y reúne lo que hay que hacer. No guarda el tablero."""

    def __init__(self, cur, board_id, autor, antes, despues):
        self.cur, self.board_id, self.autor = cur, board_id, autor
        self.antes = {c.get("id"): c for c in lista(antes, "cards")}
        self.datos = {**despues, "columns": lista(despues, "columns")[:MAX_COLUMNAS], "cards": lista(despues, "cards")}
        self.finales_antes, self.finales = columnas_finales(antes), columnas_finales(self.datos)
        self.eventos, self.avisos, self.correos, self.actividad = [], [], [], []
        self.para_otros = []  # lo que cambió, para quienes tienen abierto el mismo tablero
        self.reglas_antes = (antes or {}).get("boardOptions") or {}

    # -- Entrada --

    def procesar(self):
        ids = {c.get("id") for c in self.datos["cards"]}
        ahora = time.monotonic()
        recientes = _recientes.get(self.board_id, {})
        for tarjeta_id, tarjeta in self.antes.items():
            if tarjeta_id in ids:
                continue
            if ahora - recientes.get(tarjeta_id, -99) < 15:
                self.datos["cards"].append(tarjeta)
            else:
                a_la_papelera(self.cur, self.board_id, tarjeta, self.autor)
                self.para_otros.append(["card_deleted", {"card_id": tarjeta_id}])

        self.cur.execute(
            """SELECT b.name, b.owner_email, c.user_email, TRIM(CONCAT(u.first_name, ' ', u.last_name)) AS nombre
               FROM boards b JOIN collaborators c ON c.board_id = b.id JOIN users u ON u.email = c.user_email
               WHERE b.id = %s""", (self.board_id,),
        )
        filas = self.cur.fetchall()
        self.personas = {f["user_email"]: f["nombre"] or f["user_email"] for f in filas}
        self.tablero = filas[0]["name"] if filas else "tu tablero"
        self.dueno = filas[0]["owner_email"] if filas else None
        self.quien = self.personas.get(self.autor, self.autor)

        for tarjeta in list(self.datos["cards"]):
            self._revisar(tarjeta)
        self._guardar_actividad()
        self._comparar()
        return self

    def _comparar(self):
        for tarjeta in self.datos["cards"]:
            previa = self.antes.get(tarjeta.get("id"))
            if not previa:
                self.para_otros.append(["card_created", {"card": tarjeta}])
                continue
            distintos = {k: v for k, v in tarjeta.items() if v != previa.get(k)}
            if distintos:
                self.para_otros.append(["card_updated", {"card": {"id": tarjeta["id"], **distintos}}])
        reglas = (self.datos.get("boardOptions") or {}).get("automatizaciones") or []
        if reglas != (self.reglas_antes.get("automatizaciones") or []):
            self.para_otros.append(["rules_updated", {"automatizaciones": reglas}])

    def _revisar(self, tarjeta):
        previa = self.antes.get(tarjeta.get("id"))
        for campo in CAMPOS_DEL_SERVIDOR:
            if previa and campo in previa and campo not in tarjeta:
                tarjeta[campo] = previa[campo]
        self._menciones(tarjeta, previa)
        if not previa:
            if titulo_de(tarjeta):
                self.actividad.append(("creada", tarjeta))
            if terminada(tarjeta, self.finales):
                tarjeta.setdefault("completedAt", datetime.now(timezone.utc).isoformat())
            return
        if not titulo_de(previa) and titulo_de(tarjeta):
            self.actividad.append(("creada", tarjeta))
        antes_lista = terminada(previa, self.finales_antes)
        if previa.get("columnId") != tarjeta.get("columnId"):
            self.actividad.append(("movida", tarjeta))
            self._automatizar(tarjeta, "columna")
        if terminada(tarjeta, self.finales) and not antes_lista:
            self._terminar(tarjeta)
        elif antes_lista and not terminada(tarjeta, self.finales):
            tarjeta.pop("completedAt", None)

    # -- Consecuencias --

    def _terminar(self, tarjeta):
        tarjeta["completedAt"] = datetime.now(timezone.utc).isoformat()
        self.actividad.append(("terminada", tarjeta))
        self._automatizar(tarjeta, "completar")
        if tarjeta.get("repetir") in REPETICIONES:
            inicial = next((c["id"] for c in self.datos["columns"] if c.get("id") not in self.finales), tarjeta["columnId"])
            nueva = proxima_tarjeta(tarjeta, inicial, hoy())
            tarjeta["repetir"] = None  # la repetición sigue en la tarjeta nueva
            self.datos["cards"].append(nueva)
            guardadas = _recientes.setdefault(self.board_id, {})
            guardadas[nueva["id"]] = time.monotonic()
            for viejo in [k for k, v in guardadas.items() if time.monotonic() - v > 60]:
                del guardadas[viejo]
            self.actividad.append(("creada", nueva))
            self._cambio(tarjeta, "repetir")
            self.eventos.append(["card_created", {"card": nueva}])
        self._desbloquear(tarjeta)

    def _desbloquear(self, tarjeta):
        por_id = {c.get("id"): c for c in self.datos["cards"]}
        for otra in self.datos["cards"]:
            esperas = otra.get("bloqueadaPor") or []
            if tarjeta["id"] not in esperas or terminada(otra, self.finales):
                continue
            if all(terminada(por_id[e], self.finales) for e in esperas if e in por_id):
                self._avisar(
                    otra.get("assignedTo") or [], "Ya puedes empezar una tarea",
                    f"«{titulo_de(otra)}» ya no está bloqueada en {self.tablero}: se terminó «{titulo_de(tarjeta)}».",
                )

    def _menciones(self, tarjeta, previa):
        vistos = {c.get("id") for c in lista(previa, "comments")}
        for comentario in lista(tarjeta, "comments"):
            if comentario.get("id") in vistos or comentario.get("isSystem") or comentario.get("user_email") != self.autor:
                continue
            escrito = comentario.get("timestamp")
            if not isinstance(escrito, (int, float)) or abs(time.time() - escrito / 1000) > 900:
                continue  # comentario viejo de una tarjeta copiada o traída de otro tablero
            menciones = {str(e).lower() for e in comentario.get("menciones") or []}
            texto = " ".join(re.sub(r"<[^>]+>", " ", str(comentario.get("text") or "")).split())[:300]
            self._avisar(
                menciones, f"{self.quien} te mencionó",
                f"En la tarjeta «{titulo_de(tarjeta)}» de {self.tablero}: {texto}",
            )

    def _automatizar(self, tarjeta, cuando):
        reglas = lista((self.datos.get("boardOptions") or {}), "automatizaciones")[:20]
        for regla in reglas:
            if regla.get("cuando") != cuando or (cuando == "columna" and regla.get("columna") != tarjeta.get("columnId")):
                continue
            accion, valor, titulo = regla.get("accion"), str(regla.get("valor") or "").strip(), titulo_de(tarjeta)
            if accion == "completar" and not tarjeta.get("isCompleted"):
                tarjeta["isCompleted"] = True
                self._cambio(tarjeta, "isCompleted")
            elif accion == "prioridad" and valor in PRIORIDADES:
                tarjeta["prioridad"] = valor
                self._cambio(tarjeta, "prioridad")
            elif accion == "asignar" and valor.lower() in self.personas:
                asignados = tarjeta.get("assignedTo") or []
                if valor.lower() not in asignados:
                    tarjeta["assignedTo"] = [*asignados, valor.lower()]
                    self._cambio(tarjeta, "assignedTo")
                    self._avisar([valor.lower()], "Nueva tarjeta asignada", f"Ahora te encargas de «{titulo}» en {self.tablero}.")
            elif accion in ("avisar", "correo"):
                columna = next((c.get("title") for c in self.datos["columns"] if c.get("id") == tarjeta.get("columnId")), "")
                paso = "quedó completada" if cuando == "completar" else f"pasó a «{columna}»"
                if accion == "avisar":
                    self._avisar(tarjeta.get("assignedTo") or [self.dueno], "Avance en una tarea", f"«{titulo}» {paso} en {self.tablero}.")
                elif CORREO.fullmatch(valor):
                    self.correos.append((valor, f"Avance de {self.tablero}", f"«{titulo}» {paso}.\n\n{self.quien} te comparte este avance desde Focux."))

    # -- Ayudas --

    def _cambio(self, tarjeta, campo):
        self.eventos.append(["card_updated", {"card": {"id": tarjeta["id"], campo: tarjeta[campo]}}])

    def _avisar(self, emails, titulo, mensaje):
        destino = {e for e in emails if e in self.personas} - {self.autor}
        self.avisos += preparar_avisos(self.cur, destino, titulo, mensaje, "tarjeta")

    def _guardar_actividad(self):
        for tipo, tarjeta in self.actividad:
            self.cur.execute(
                "INSERT INTO actividad (board_id, card_id, titulo, tipo, autor) VALUES (%s, %s, %s, %s, %s)",
                (self.board_id, str(tarjeta.get("id")), titulo_de(tarjeta), tipo, self.autor),
            )


def a_la_papelera(cur, board_id, tarjeta, autor):
    if titulo_de(tarjeta):
        cur.execute(
            "INSERT INTO papelera (board_id, card, titulo, borrado_por) VALUES (%s, %s, %s, %s)",
            (board_id, json.dumps(tarjeta), titulo_de(tarjeta), autor),
        )


def guardar_tablero(cur, board_id, autor, nuevos):
    """Guarda el tablero con todas sus consecuencias. Devuelve los Cambios para enviarlos después del commit."""
    cur.execute("SELECT board_data FROM boards WHERE id = %s FOR UPDATE", (board_id,))
    fila = cur.fetchone()
    antes = fila["board_data"] if fila else None
    cambios = Cambios(cur, board_id, autor, json.loads(antes) if isinstance(antes, str) else antes, nuevos).procesar()
    cur.execute(
        "UPDATE boards SET board_data = %s, updated_date = %s WHERE id = %s",
        (json.dumps(cambios.datos), datetime.now(timezone.utc).isoformat(), board_id),
    )
    return cambios
