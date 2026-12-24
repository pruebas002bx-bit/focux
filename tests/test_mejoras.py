"""Pruebas de correos, papelera, repeticiones, automatizaciones, calendario, importación y resumen."""
import io
import json
import re
import time
from datetime import datetime, timedelta

import pytest

from test_app import admin, focux, nuevo_usuario, primer_tablero, seguridad, sql

import avisos
import cambios
import ia
import importar
import programadas


@pytest.fixture(autouse=True)
def limpiar_limites():
    seguridad._usos.clear()


@pytest.fixture
def correos(monkeypatch):
    """Servicio de correo simulado: guarda lo que se habría enviado."""
    enviados = []

    class Respuesta:
        ok = True

    monkeypatch.setenv("BREVO_API_KEY", "x")
    monkeypatch.setenv("CORREO_REMITENTE", "hola@focux.co")
    monkeypatch.setattr(avisos.requests, "post", lambda url, json=None, **_: enviados.append(json) or Respuesta())
    return enviados


def esperar(condicion):
    for _ in range(100):
        if condicion():
            return
        focux.socketio.sleep(0.03)
    raise AssertionError("no ocurrió a tiempo")


def enlace_de(correo):
    return re.search(r"/cuenta/\w+\?t=[\w-]+", correo["textContent"]).group()


def guardar(c, board, datos, email):
    r = c.put(f"/boards/{board}", json={"boardData": datos, "email": email})
    assert r.status_code == 200, r.json
    return r.json["cambios"]


def leer(board):
    return sql("SELECT board_data FROM boards WHERE id = %s", (board,))[0][0]


def tablero(*tarjetas, **opciones):
    return {"columns": [{"id": "a", "title": "Por hacer"}, {"id": "b", "title": "En curso"}, {"id": "z", "title": "Hecho"}],
            "cards": [{"columnId": "a", "comments": [], "assignedTo": [], **t} for t in tarjetas], "boardOptions": opciones}


def con_equipo():
    c, email = nuevo_usuario()
    c2, otro = nuevo_usuario("Luis")
    board = primer_tablero(c, email)
    sql("INSERT INTO collaborators (board_id, user_email, permission_level) VALUES (%s, %s, 'editor')", (board, otro))
    return c, email, c2, otro, board


# --- Correos y cuenta ---

def test_registro_pide_confirmar_el_correo(correos):
    c = focux.app.test_client()
    datos = {"firstName": "Ana", "lastName": "P", "email": f"r{time.time_ns()}@prueba.co", "password": "secreta123", "confirmPassword": "secreta123"}
    r = c.post("/register", json=datos)
    assert r.status_code == 201 and r.json["confirmar"] is True
    r = c.post("/login", json={"email": datos["email"], "password": "secreta123"})
    assert r.status_code == 403 and r.json["confirmar"] is True
    assert c.get("/boards", query_string={"email": datos["email"]}).status_code == 401
    correo = correos[0]
    assert correo["to"] == [{"email": datos["email"]}] and avisos.LOGO in correo["htmlContent"] and "Confirmar mi correo" in correo["htmlContent"]
    assert b"confirmado" in c.get(enlace_de(correo)).data
    assert c.post("/login", json={"email": datos["email"], "password": "secreta123"}).status_code == 200


def test_si_el_correo_falla_la_persona_puede_entrar(monkeypatch):
    monkeypatch.setenv("BREVO_API_KEY", "x")
    monkeypatch.setenv("CORREO_REMITENTE", "hola@focux.co")

    def caido(*a, **k):
        raise avisos.requests.ConnectionError
    monkeypatch.setattr(avisos.requests, "post", caido)
    nuevo_usuario()


def test_recuperar_la_clave(correos):
    c, email = _confirmado(correos)
    anonimo = focux.app.test_client()
    correos.clear()
    igual = anonimo.post("/cuenta/recuperar", json={"correo": "nadie@prueba.co"}).json
    assert anonimo.post("/cuenta/recuperar", json={"correo": email.upper()}).json == igual
    esperar(lambda: correos)
    assert len(correos) == 1
    enlace = enlace_de(correos[0])
    clave = enlace.split("t=")[1]
    assert not sql("SELECT 1 FROM enlaces_correo WHERE huella = %s", (clave,))
    assert b"Elige una" in anonimo.get(enlace).data
    assert anonimo.post("/cuenta/restablecer", json={"t": clave, "password": "corta"}).status_code == 400
    assert anonimo.post("/cuenta/restablecer", json={"t": clave, "password": "nuevaclave9"}).status_code == 200
    assert anonimo.post("/cuenta/restablecer", json={"t": clave, "password": "otraclave99"}).status_code == 410
    assert anonimo.post("/login", json={"email": email, "password": "nuevaclave9"}).status_code == 200
    esperar(lambda: len(correos) == 2)
    assert correos[1]["subject"] == "Tu contraseña cambió"


def _confirmado(correos):
    c = focux.app.test_client()
    email = f"c{time.time_ns()}@prueba.co"
    c.post("/register", json={"firstName": "Ana", "lastName": "P", "email": email, "password": "secreta123", "confirmPassword": "secreta123"})
    c.get(enlace_de(correos[-1]))
    assert c.post("/login", json={"email": email, "password": "secreta123"}).status_code == 200
    return c, email


def test_enlaces_vencidos_y_sin_correo():
    c, email = nuevo_usuario()
    assert c.post("/cuenta/recuperar", json={"correo": email}).status_code == 503
    enlace = admin().post("/admin/user/enlace-clave", json={"email": email}).json["enlace"]
    assert c.post("/admin/user/enlace-clave", json={"email": email}).status_code == 401
    sql("UPDATE enlaces_correo SET vence = now() - interval '1 minute' WHERE email = %s", (email,))
    assert c.post("/cuenta/restablecer", json={"t": enlace.split("t=")[1], "password": "nuevaclave9"}).status_code == 410


def test_el_correo_no_admite_html_ajeno():
    html = avisos.html_del_correo("<b>x</b>", "Hola <script>alert(1)</script>\nlinea", ("Ir", "https://a.co/?a=1&b=2"))
    assert "<script>" not in html and "<b>x" not in html and "linea" in html


def test_preferencias():
    c, _ = nuevo_usuario()
    assert c.get("/cuenta/avisos").json["avisos"]["recordatorios"] is True
    assert c.post("/cuenta/avisos", json={"recordatorios": False, "otra": 1}).json["avisos"] == {
        "correo": True, "telegram": True, "recordatorios": False, "resumen": True}


# --- Papelera ---

def test_papelera_de_tarjetas():
    c, email, c2, _, board = con_equipo()
    guardar(c, board, tablero({"id": "1", "title": "Una"}, {"id": "2", "title": "Dos"}), email)
    guardar(c, board, tablero({"id": "2", "title": "Dos"}), email)
    fila = c2.get("/papelera").json["tarjetas"][0]
    assert fila["titulo"] == "Una"
    extrano, _ = nuevo_usuario()
    assert extrano.get("/papelera").json["tarjetas"] == []
    assert extrano.post(f"/papelera/tarjeta/{fila['id']}").status_code == 404
    assert c2.post(f"/papelera/tarjeta/{fila['id']}").status_code == 200
    assert {t["id"] for t in leer(board)["cards"]} == {"1", "2"} and c.get("/papelera").json["tarjetas"] == []


def test_papelera_de_tableros():
    c, email, c2, otro, board = con_equipo()
    assert c.delete(f"/boards/{board}", query_string={"email": email}).status_code == 200
    assert board not in [b["id"] for b in c.get("/boards", query_string={"email": email}).json["boards"]]
    assert c2.get(f"/boards/{board}", query_string={"email": otro}).status_code in (403, 404)
    assert c2.post(f"/papelera/tablero/{board}").status_code == 404
    assert c.get("/papelera").json["tableros"][0]["id"] == board
    assert c.post(f"/papelera/tablero/{board}").status_code == 200
    assert board in [b["id"] for b in c2.get("/boards", query_string={"email": otro}).json["boards"]]
    c.delete(f"/boards/{board}", query_string={"email": email})
    sql("UPDATE boards SET borrado_en = now() - interval '31 days' WHERE id = %s", (board,))
    programadas.limpiar()
    assert not sql("SELECT 1 FROM boards WHERE id = %s", (board,))


def test_mover_a_otro_tablero():
    c, email, _, otro, board = con_equipo()
    destino = c.post("/boards", json={"email": email, "name": "Destino"}).json
    destino = destino.get("board_id") or destino.get("board", {}).get("id") or destino["id"]
    guardar(c, destino, tablero(), email)
    guardar(c, board, tablero({"id": "1", "title": "Una", "assignedTo": [email, otro]}), email)
    ajeno, _ = nuevo_usuario()
    cuerpo = {"cardId": "1", "targetBoardId": destino, "targetColumnId": "b"}
    assert ajeno.post(f"/boards/{board}/move-card", json=cuerpo).status_code in (403, 404)
    assert c.post(f"/boards/{board}/move-card", json=cuerpo).status_code == 200
    assert leer(board)["cards"] == [] and leer(destino)["cards"][0]["columnId"] == "b"
    assert leer(destino)["cards"][0]["assignedTo"] == [email]


# --- Lo que pasa al guardar ---

def test_menciones():
    c, email, c2, otro, board = con_equipo()
    comentario = {"id": "c1", "text": "@Luis revisa", "user_email": email, "timestamp": time.time() * 1000, "menciones": [otro, "ajeno@x.co"]}
    guardar(c, board, tablero({"id": "1", "title": "Una"}), email)
    for _ in range(2):  # guardar otra vez no repite el aviso
        guardar(c, board, tablero({"id": "1", "title": "Una", "comments": [comentario]}), email)
    filas = sql("SELECT user_email, title FROM user_notifications WHERE title LIKE '%%te mencionó' AND user_email IN (%s, 'ajeno@x.co')", (otro,))
    assert len(filas) == 1


def test_tarea_que_se_repite():
    c, email, *_ , board = con_equipo()
    dia = cambios.hoy().isoformat()
    tarjeta = {"id": "1", "title": "Informe", "repetir": "semanal", "startDate": dia, "endDate": dia, "checklist": [{"id": "x", "text": "p", "completed": True}]}
    guardar(c, board, tablero(tarjeta), email)
    eventos = guardar(c, board, tablero({**tarjeta, "columnId": "z"}), email)
    nueva = next(e[1]["card"] for e in eventos if e[0] == "card_created")
    assert nueva["endDate"] == (cambios.hoy() + timedelta(days=7)).isoformat() and nueva["columnId"] == "a"
    assert nueva["checklist"][0]["completed"] is False and nueva["repetir"] == "semanal"
    # Un guardado que salió antes de conocer la tarjeta nueva no la borra.
    guardar(c, board, tablero({**tarjeta, "columnId": "z", "repetir": None}), email)
    assert len(leer(board)["cards"]) == 2


def test_repeticion_mensual_conserva_el_dia():
    from datetime import date
    t = cambios.proxima_tarjeta({"id": "1", "title": "x", "repetir": "mensual", "endDate": "2027-01-31"}, "a", date(2027, 1, 31))
    assert t["endDate"] == "2027-02-28"
    assert cambios.proxima_tarjeta(t, "a", date(2027, 2, 28))["endDate"] == "2027-03-31"


def test_dependencias_avisan_al_desbloquear():
    c, email, _, otro, board = con_equipo()
    una, dos = {"id": "1", "title": "Diseño"}, {"id": "2", "title": "Montaje", "bloqueadaPor": ["1"], "assignedTo": [otro]}
    guardar(c, board, tablero(una, dos), email)
    guardar(c, board, tablero({**una, "isCompleted": True}, dos), email)
    assert sql("SELECT 1 FROM user_notifications WHERE user_email = %s AND title = 'Ya puedes empezar una tarea'", (otro,))


def test_automatizaciones(correos):
    c, email = _confirmado(correos)
    board = primer_tablero(c, email)
    correos.clear()
    reglas = [{"id": "r1", "cuando": "columna", "columna": "z", "accion": "correo", "valor": "cliente@empresa.co"},
              {"id": "r2", "cuando": "columna", "columna": "b", "accion": "prioridad", "valor": "alta"}]
    guardar(c, board, tablero({"id": "1", "title": "Logo"}, automatizaciones=reglas), email)
    assert ["card_updated", {"card": {"id": "1", "prioridad": "alta"}}] in guardar(
        c, board, tablero({"id": "1", "title": "Logo", "columnId": "b"}, automatizaciones=reglas), email)
    guardar(c, board, tablero({"id": "1", "title": "Logo", "columnId": "z"}, automatizaciones=reglas), email)
    esperar(lambda: correos)
    assert correos[0]["to"] == [{"email": "cliente@empresa.co"}] and correos[0]["replyTo"] == {"email": email}
    monto = len(correos)
    for i in range(cambios.MAX_CORREOS_POR_TABLERO + 5):
        guardar(c, board, tablero({"id": "1", "title": "Logo", "columnId": "a" if i % 2 == 0 else "z"}, automatizaciones=reglas), email)
    focux.socketio.sleep(0.3)
    assert monto < len(correos) <= cambios.MAX_CORREOS_POR_TABLERO


# --- Recordatorios y resumen ---

def test_recordatorios_una_vez_al_dia(correos):
    c, email = _confirmado(correos)
    board = primer_tablero(c, email)
    dia = cambios.hoy()
    ayer, manana = (dia - timedelta(days=1)).isoformat(), (dia + timedelta(days=1)).isoformat()
    guardar(c, board, tablero(
        {"id": "1", "title": "Para hoy", "endDate": dia.isoformat()}, {"id": "2", "title": "Para mañana", "endDate": manana},
        {"id": "3", "title": "Vieja", "endDate": ayer}, {"id": "4", "title": "Lista", "endDate": dia.isoformat(), "columnId": "z"}), email)
    correos.clear()
    ahora = datetime.now(cambios.ZONA_COLOMBIA)
    programadas.enviar_recordatorios(focux.socketio, ahora)
    programadas.enviar_recordatorios(focux.socketio, ahora)
    mios = [m for m in correos if m["to"] == [{"email": email}]]
    assert len(mios) == 1 and "Para hoy" in mios[0]["textContent"] and "Para mañana" in mios[0]["textContent"]
    assert "Vieja" not in mios[0]["textContent"] and "Lista" not in mios[0]["textContent"]


def test_resumen_semanal(correos, monkeypatch):
    c, email = _confirmado(correos)
    board = primer_tablero(c, email)
    monkeypatch.setattr(programadas.gevent, "sleep", lambda s: None)
    guardar(c, board, tablero({"id": "1", "title": "Contrato"}, {"id": "2", "title": "Factura", "endDate": "2020-01-01"}), email)
    guardar(c, board, tablero({"id": "1", "title": "Contrato", "isCompleted": True}, {"id": "2", "title": "Factura", "endDate": "2020-01-01"}), email)
    sql("UPDATE users SET last_login = NULL WHERE email <> %s", (email,))

    def sin_ia(*a, **k):
        raise ia.ErrorIA("caída")
    monkeypatch.setattr(ia, "preguntar", sin_ia)
    correos.clear()
    programadas.enviar_resumenes(focux.socketio, datetime.now(cambios.ZONA_COLOMBIA))
    texto = correos[0]["textContent"]
    assert "Contrato" in texto and "Factura" in texto
    monkeypatch.setattr(ia, "preguntar", lambda *a, **k: "**Avanzó:** el contrato.")
    r = c.post(f"/boards/{board}/resumen").json
    assert r["texto"].startswith("**Avanzó") and r["datos"]["terminadas"] == ["Contrato"]


def test_tareas_de_notas(monkeypatch):
    c, email, _, otro, board = con_equipo()
    guardar(c, board, tablero(), email)
    enviado = []

    def falsa(mensajes, **k):
        enviado.append(json.dumps(mensajes, ensure_ascii=False))
        return json.dumps({"tareas": [{"titulo": "Enviar propuesta", "persona": "P2", "columna": "C2", "fecha": "2027-01-15", "prioridad": "alta"},
                                      {"titulo": "Llamar", "persona": "P9", "columna": "", "fecha": "pronto"}]})
    monkeypatch.setattr(ia, "preguntar", falsa)
    tareas = c.post(f"/boards/{board}/tareas-de-notas", json={"notas": "Luis envía la propuesta el viernes 15 de enero."}).json["tareas"]
    assert tareas[0]["persona"] == otro and tareas[0]["columna"] == "b" and tareas[0]["fecha"] == "2027-01-15"
    assert tareas[1]["persona"] is None and tareas[1]["columna"] == "a" and tareas[1]["fecha"] is None
    assert "@prueba.co" not in enviado[0]


# --- Mi trabajo, calendario y enlace público ---

def test_mi_trabajo_y_calendario():
    c, email, c2, otro, board = con_equipo()
    guardar(c, board, tablero(
        {"id": "1", "title": "Mía, con coma", "endDate": "2027-01-10"}, {"id": "2", "title": "De Luis", "assignedTo": [otro]},
        {"id": "3", "title": "Lista", "columnId": "z"},
        {"id": "4", "title": "Reunión", "startDate": "2027-01-11", "endDate": "2027-01-11", "allDay": False, "startTime": "20:00", "endTime": "21:00"}), email)
    assert {t["titulo"] for t in c.get("/mi-trabajo").json["tareas"]} == {"Mía, con coma", "Reunión"}
    assert [t["titulo"] for t in c2.get("/mi-trabajo").json["tareas"] if t["board_id"] == board] == ["De Luis"]
    datos = c.get("/cuenta/calendario").json
    ruta = "/calendario/" + datos["url"].split("/calendario/")[1]
    ics = focux.app.test_client().get(ruta).data.decode()
    assert "SUMMARY:Mía\\, con coma" in ics and "DTEND;VALUE=DATE:20270111" in ics and "DTSTART:20270112T010000Z" in ics
    assert all(len(linea.encode()) <= 75 for linea in ics.split("\r\n"))
    c.post("/cuenta/calendario")
    assert focux.app.test_client().get(ruta).status_code == 404


def test_enlace_de_solo_lectura():
    c, email, c2, otro, board = con_equipo()
    guardar(c, board, tablero({"id": "1", "title": "<i>Logo</i>", "description": "<p>Texto</p><script>x</script>", "assignedTo": [otro],
                               "comments": [{"id": "k", "text": "secreto", "user_email": email}]}), email)
    assert c2.post(f"/boards/{board}/enlace").status_code == 403
    ruta = "/ver/" + c.post(f"/boards/{board}/enlace").json["url"].split("/ver/")[1]
    anonimo = focux.app.test_client()
    pagina = anonimo.get(ruta)
    assert pagina.status_code == 200 and "noindex" in pagina.headers["X-Robots-Tag"]
    texto = pagina.data.decode()
    assert "&lt;i&gt;Logo" in texto and "secreto" not in texto and otro not in texto and "<script>" not in texto
    listado = c2.get("/boards", query_string={"email": otro}).data.decode()
    assert ruta.split("/")[-1] not in listado
    c.delete(f"/boards/{board}/enlace")
    assert anonimo.get(ruta).status_code == 404


# --- Importar ---

def test_importar_trello_y_csv():
    c, email = nuevo_usuario()
    trello = {"name": "Obra", "lists": [{"id": "l1", "name": "Por hacer", "pos": 1}, {"id": "l2", "name": "Vieja", "closed": True}],
              "cards": [{"id": "t1", "idList": "l1", "name": "Pintar", "due": "2027-01-11T02:00:00.000Z", "labels": [{"name": "Casa"}], "pos": 1},
                        {"id": "t2", "idList": "l2", "name": "No va"}],
              "checklists": [{"idCard": "t1", "checkItems": [{"name": "Comprar", "state": "complete"}]}]}
    r = c.post("/importar", data={"archivo": (io.BytesIO(json.dumps(trello).encode()), "obra.json")})
    assert r.status_code == 201 and r.json["tarjetas"] == 1
    tarjeta = leer(r.json["board_id"])["cards"][0]
    assert tarjeta["endDate"] == "2027-01-10" and tarjeta["checklist"][0]["completed"] and tarjeta["tags"] == [{"text": "Casa"}]
    csv = f"Tarea;Estado;Vence;Responsable;Prioridad\nLlamar;En curso;31/01/2027;{email};Alta\n".encode("cp1252")
    r = c.post("/importar", data={"archivo": (io.BytesIO(csv), "obra.csv")})
    tarjeta = leer(r.json["board_id"])["cards"][0]
    assert (tarjeta["endDate"], tarjeta["prioridad"], tarjeta["assignedTo"]) == ("2027-01-31", "alta", [email])
    assert c.post("/importar", data={"archivo": (io.BytesIO(b"{}"), "x.json")}).status_code == 400
    assert c.post("/importar", data={"archivo": (io.BytesIO(b"nada"), "x.xlsx")}).status_code == 400


def test_importar_excel():
    openpyxl = pytest.importorskip("openpyxl")
    libro = openpyxl.Workbook()
    libro.active.append(["Título", "Fecha fin", "Etiquetas"])
    libro.active.append(["Comprar", datetime(2027, 3, 5), "casa, mes"])
    libro.active.append([None, None, None])
    salida = io.BytesIO()
    libro.save(salida)
    datos = importar.leer(salida.getvalue(), "Lista.xlsx")
    assert datos["nombre"] == "Lista" and datos["datos"]["cards"][0]["endDate"] == "2027-03-05"
    assert [e["text"] for e in datos["datos"]["cards"][0]["tags"]] == ["casa", "mes"]


def test_los_demas_reciben_lo_que_cambio():
    c, email, *_, board = con_equipo()
    guardar(c, board, tablero({"id": "1", "title": "Una"}, {"id": "2", "title": "Dos"}), email)
    conn = focux.get_db_connection()
    with conn.cursor() as cur:
        cur.execute("SELECT board_data FROM boards WHERE id = %s", (board,))
        antes = cur.fetchone()[0]
        r = cambios.Cambios(conn.cursor(cursor_factory=focux.psycopg2.extras.DictCursor), board, email, antes,
                            tablero({"id": "1", "title": "Una nueva"}, automatizaciones=[{"id": "r"}])).procesar()
    conn.rollback()
    conn.close()
    assert ["card_deleted", {"card_id": "2"}] in r.para_otros
    assert ["card_updated", {"card": {"id": "1", "title": "Una nueva"}}] in r.para_otros
    assert ["rules_updated", {"automatizaciones": [{"id": "r"}]}] in r.para_otros


def test_logo_e_icono_se_ven_sin_ingresar():
    c = focux.app.test_client()
    icono = c.get("/favicon.ico")
    assert icono.status_code == 200 and icono.data[:4] == b"\x00\x00\x01\x00"
    for archivo in ("logo.svg", "favicon.svg", "icono-180.png", "logo-texto.svg", "logo-texto-claro.svg", "logo-texto-correo.png"):
        assert c.get(f"/static/{archivo}").status_code == 200, archivo
    assert avisos.url_publica() + "/static/logo-texto-correo.png" in avisos.html_del_correo("Hola", "Texto")
    assert "/static/logo-texto.svg" in c.get("/").get_data(as_text=True)
    assert "postimg" not in c.get("/").get_data(as_text=True)
