"""Convierte exportaciones de Trello (.json) y hojas de Excel o CSV en tableros de FOCUX."""
import csv
import html
import io
import json
import re
import unicodedata
import uuid
import zipfile
from datetime import date, datetime, timedelta
from xml.etree import ElementTree

from cambios import MAX_COLUMNAS, MAX_TARJETAS, ZONA_COLOMBIA

COLORES = ["bg-orange-200", "bg-yellow-200", "bg-blue-200", "bg-indigo-200", "bg-purple-200", "bg-pink-200", "bg-green-200"]
NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
ENCABEZADOS = {
    "titulo": ("titulo", "tarea", "nombre", "actividad", "tarjeta", "title", "task", "name", "asunto"),
    "columna": ("columna", "estado", "lista", "etapa", "fase", "status", "list", "column"),
    "descripcion": ("descripcion", "detalle", "detalles", "notas", "description", "notes", "observaciones"),
    "inicio": ("inicio", "fecha inicio", "fecha de inicio", "start", "start date", "empieza"),
    "fin": ("fin", "fecha fin", "fecha final", "fecha de fin", "fecha", "vence", "vencimiento", "fecha de vencimiento",
            "entrega", "fecha de entrega", "due", "due date", "end", "termina", "limite", "fecha limite"),
    "etiquetas": ("etiquetas", "etiqueta", "labels", "tags", "categoria"),
    "responsable": ("responsable", "asignado", "asignado a", "encargado", "assignee", "correo"),
    "prioridad": ("prioridad", "priority"),
}


class ArchivoNoValido(ValueError):
    """Con una explicación para la persona."""


def _id(prefijo):
    return f"{prefijo}-{uuid.uuid4().hex[:14]}"


def _texto(valor, maximo):
    return " ".join(str(valor or "").split())[:maximo]


def _parrafos(texto):
    texto = str(texto or "").strip()[:8000]
    return f"<div>{html.escape(texto).replace(chr(10), '<br>')}</div>" if texto else ""


def _tarjeta(columna, orden, titulo, **campos):
    inicio, fin = campos.get("inicio"), campos.get("fin")
    if inicio and fin and fin < inicio:
        inicio, fin = fin, inicio
    return {
        "id": _id("card"), "columnId": columna, "order": orden, "title": _texto(titulo, 200),
        "description": _parrafos(campos.get("descripcion")), "color": "bg-white",
        "startDate": inicio or fin, "endDate": fin or inicio, "allDay": True,
        "tags": [{"text": e} for e in dict.fromkeys(_texto(e, 40) for e in campos.get("etiquetas") or []) if e][:10],
        "checklist": campos.get("lista") or [], "comments": [], "assignedTo": campos.get("asignados") or [],
        "prioridad": campos.get("prioridad"), "isCompleted": bool(campos.get("completada")),
    }


def _tablero(nombre, columnas, tarjetas):
    if not tarjetas and not columnas:
        raise ArchivoNoValido("El archivo no tiene tareas.")
    return {
        "nombre": _texto(nombre, 120) or "Tablero importado",
        "datos": {
            "columns": [{"id": i, "title": _texto(t, 80) or "Sin nombre", "color": COLORES[n % len(COLORES)]}
                        for n, (i, t) in enumerate(columnas)],
            "cards": tarjetas[:MAX_TARJETAS], "boardOptions": {},
        },
        "omitidas": max(len(tarjetas) - MAX_TARJETAS, 0),
    }


# --- Trello -----------------------------------------------------------------

def _dia_local(texto):
    """Trello guarda la hora universal: una entrega de la noche no debe pasar al día siguiente."""
    try:
        momento = datetime.fromisoformat(str(texto).replace("Z", "+00:00"))
    except ValueError:
        return None
    return (momento.astimezone(ZONA_COLOMBIA) if momento.tzinfo else momento).date().isoformat()


def desde_trello(contenido):
    try:
        datos = json.loads(contenido.decode("utf-8-sig"))
    except ValueError:
        raise ArchivoNoValido("El archivo no es una exportación de Trello. Descárgalo desde Trello como JSON.")
    if not isinstance(datos, dict) or not isinstance(datos.get("lists"), list) or not isinstance(datos.get("cards"), list):
        raise ArchivoNoValido("El archivo no es una exportación de Trello. Descárgalo desde Trello como JSON.")

    def abiertas(clave):
        return sorted((x for x in datos[clave] if isinstance(x, dict) and not x.get("closed")), key=lambda x: x.get("pos") or 0)

    listas = abiertas("lists")
    destino, columnas = {}, []
    for lista in listas:
        if len(columnas) < MAX_COLUMNAS:
            columnas.append((_id("column"), lista.get("name")))
        destino[lista.get("id")] = columnas[-1][0]  # lo que sobra cae en la última columna
    puntos = {}
    for c in datos.get("checklists") or []:
        for i in sorted(c.get("checkItems") or [], key=lambda i: i.get("pos") or 0):
            puntos.setdefault(c.get("idCard"), []).append(
                {"id": _id("item"), "text": _texto(i.get("name"), 200), "completed": i.get("state") == "complete"})
    tarjetas = []
    for orden, t in enumerate(abiertas("cards")):
        if t.get("idList") not in destino or not _texto(t.get("name"), 200):
            continue
        tarjetas.append(_tarjeta(
            destino[t["idList"]], orden, t["name"], descripcion=t.get("desc"),
            inicio=_dia_local(t.get("start")), fin=_dia_local(t.get("due")), completada=t.get("dueComplete"),
            etiquetas=[e.get("name") or e.get("color") for e in t.get("labels") or [] if isinstance(e, dict)],
            lista=puntos.get(t.get("id"), [])[:20],
        ))
    return _tablero(datos.get("name"), columnas, tarjetas)


# --- Excel y CSV ------------------------------------------------------------

def _xml(z, nombre):
    datos = z.read(nombre)
    if b"<!DOCTYPE" in datos or b"<!ENTITY" in datos:
        raise ArchivoNoValido("El archivo no es válido.")
    return ElementTree.fromstring(datos)


def _columna_de(referencia):
    numero = 0
    for letra in re.match(r"[A-Z]*", referencia or "").group():
        numero = numero * 26 + ord(letra) - 64
    return numero - 1


def _filas_excel(contenido):
    try:
        with zipfile.ZipFile(io.BytesIO(contenido)) as z:
            if sum(i.file_size for i in z.infolist()) > 50 * 1024 * 1024:
                raise ArchivoNoValido("El archivo es demasiado grande.")
            comunes = []
            if "xl/sharedStrings.xml" in z.namelist():
                comunes = ["".join(t.text or "" for t in si.iter(f"{NS}t")) for si in _xml(z, "xl/sharedStrings.xml").iter(f"{NS}si")]
            hojas = [n for n in z.namelist() if re.match(r"xl/worksheets/sheet\d+\.xml$", n)]
            if not hojas:
                raise ArchivoNoValido("El archivo no tiene hojas.")
            hoja = _xml(z, min(hojas, key=lambda n: int(re.search(r"\d+", n).group())))
    except (zipfile.BadZipFile, ElementTree.ParseError, KeyError):
        raise ArchivoNoValido("No se pudo leer el archivo. Guárdalo como Excel (.xlsx) o CSV.")
    filas = []
    for fila in hoja.iter(f"{NS}row"):
        celdas = {}
        for posicion, c in enumerate(fila.iter(f"{NS}c")):
            columna = _columna_de(c.get("r")) if c.get("r") else posicion
            if not 0 <= columna < 100:
                continue
            valor = c.findtext(f"{NS}v") or ""
            if c.get("t") == "s":
                valor = comunes[int(valor)] if valor.isdigit() and int(valor) < len(comunes) else ""
            elif c.get("t") == "inlineStr":
                valor = "".join(t.text or "" for t in c.iter(f"{NS}t"))
            celdas[columna] = valor
        filas.append([celdas.get(i, "") for i in range(max(celdas, default=-1) + 1)])
        if len(filas) > MAX_TARJETAS * 4:
            break
    return filas


def _filas_csv(contenido):
    try:
        texto = contenido.decode("utf-8-sig")
    except UnicodeDecodeError:
        texto = contenido.decode("cp1252", errors="replace")
    primera = texto.split("\n", 1)[0]
    separador = max(";,\t", key=primera.count)
    return list(csv.reader(io.StringIO(texto), delimiter=separador))


def _clave(texto):
    sin_tildes = unicodedata.normalize("NFD", str(texto or "").lower())
    return " ".join(re.sub(r"[^a-z ]", " ", "".join(c for c in sin_tildes if not unicodedata.combining(c))).split())


def fecha_de_celda(valor):
    """Fechas de Excel (número de días), 2027-01-31 y 31/01/2027."""
    valor = str(valor or "").strip()
    if re.fullmatch(r"\d{5}(\.\d+)?", valor):
        return (date(1899, 12, 30) + timedelta(days=int(float(valor)))).isoformat()
    m = re.match(r"(\d{4})-(\d{1,2})-(\d{1,2})", valor)
    partes = m.groups() if m else None
    if not m:
        m = re.match(r"(\d{1,2})[/.-](\d{1,2})[/.-](\d{4}|\d{2})\b", valor)
        if m:
            dia, mes, anio = m.groups()
            partes = (anio if len(anio) == 4 else f"20{anio}", mes, dia)
    try:
        return date(*map(int, partes)).isoformat() if partes else None
    except ValueError:
        return None


def desde_hoja(contenido, archivo):
    filas = _filas_csv(contenido) if archivo.lower().endswith((".csv", ".txt")) else _filas_excel(contenido)
    filas = [f for f in filas if any(str(c).strip() for c in f)]
    if not filas:
        raise ArchivoNoValido("El archivo está vacío.")
    campos = {}
    for posicion, nombre in enumerate(filas[0]):
        for campo, nombres in ENCABEZADOS.items():
            if _clave(nombre) in nombres and campo not in campos:
                campos[campo] = posicion
    if "titulo" not in campos:
        raise ArchivoNoValido("La primera fila debe tener los nombres de las columnas, y una debe llamarse Título o Tarea.")

    columnas, tarjetas = {}, []
    for fila in filas[1:]:
        def leer(campo):
            posicion = campos.get(campo)
            return str(fila[posicion]).strip() if posicion is not None and posicion < len(fila) else ""
        if not leer("titulo"):
            continue
        titulo_columna = _texto(leer("columna"), 80) or "Por hacer"
        clave = titulo_columna.lower()
        if clave not in columnas:
            if len(columnas) >= MAX_COLUMNAS:
                clave = list(columnas)[-1]
            else:
                columnas[clave] = (_id("column"), titulo_columna)
        prioridad = _clave(leer("prioridad"))
        tarjetas.append(_tarjeta(
            columnas[clave][0], len(tarjetas), leer("titulo"), descripcion=leer("descripcion"),
            inicio=fecha_de_celda(leer("inicio")), fin=fecha_de_celda(leer("fin")),
            etiquetas=re.split(r"[,;]", leer("etiquetas")),
            asignados=[e.lower() for e in re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", leer("responsable"))],
            prioridad={"alta": "alta", "high": "alta", "urgente": "alta", "media": "media", "medium": "media",
                       "normal": "media", "baja": "baja", "low": "baja"}.get(prioridad),
        ))
    if not tarjetas:
        raise ArchivoNoValido("El archivo no tiene tareas debajo de los encabezados.")
    return _tablero(re.sub(r"\.\w+$", "", archivo), list(columnas.values()), tarjetas)


def leer(contenido, archivo):
    if archivo.lower().endswith(".json"):
        return desde_trello(contenido)
    if archivo.lower().endswith((".xlsx", ".csv", ".txt")):
        return desde_hoja(contenido, archivo)
    raise ArchivoNoValido("Usa el archivo JSON de Trello, un Excel (.xlsx) o un CSV.")
