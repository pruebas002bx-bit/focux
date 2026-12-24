"""Pruebas del chat entre personas: búsqueda, solicitudes, conversaciones y grupos."""
import io
import uuid
import zipfile

import pytest

from test_app import admin, focux, nuevo_usuario, seguridad, sql
from test_mejoras import con_equipo

import chat


@pytest.fixture(autouse=True)
def limpiar_limites():
    seguridad._usos.clear()


def id_de(email):
    return sql("SELECT id FROM users WHERE email = %s", (email,))[0][0]


def persona(nombre="Ana"):
    c, email = nuevo_usuario(nombre)
    return c, email, id_de(email)


def accion(c, quien, cual, codigo=200):
    r = c.post(f"/chats/personas/{quien}/{cual}", json={})
    assert r.status_code == codigo, r.json
    return r.json.get("relacion")


def conectar(c1, id1, c2, id2):
    assert accion(c1, id2, "conectar") == "enviada"
    assert accion(c2, id1, "aceptar") == "conectado"


def en_vivo(c):
    s = focux.socketio.test_client(focux.app, flask_test_client=c)
    s.emit("subscribe_to_personal_channel", {})
    s.get_received()
    return s


def mensajes(s):
    return [e["args"][0] for e in s.get_received() if e["name"] == "chat_mensaje"]


def lista(c, tipo="persona"):
    return {x["id"]: x for x in c.get("/chats").json["chats"] if x["tipo"] == tipo}


def test_buscar_personas_protege_los_correos():
    marca = uuid.uuid4().hex[:8]
    c, _, _ = persona()
    _, correo, otro = persona(f"Íñigo{marca}")
    r = c.get(f"/chats/personas?q=inigo{marca.upper()}").json["personas"]
    assert [(p["id"], p["relacion"]) for p in r] == [(otro, "ninguna")]
    assert correo not in str(r) and "•••@prueba.co" in r[0]["correo"]
    assert [p["id"] for p in c.get(f"/chats/personas?q={correo.upper()}").json["personas"]] == [otro]
    # Parte de un correo o un comodín no encuentra a nadie.
    for q in (correo[:6] + "@", "%%", "__", "a"):
        assert c.get("/chats/personas", query_string={"q": q}).json["personas"] == [], q
    assert focux.app.test_client().get(f"/chats/personas?q={marca}").status_code == 401


def test_solicitud_antes_de_escribir():
    c1, e1, id1 = persona()
    c2, e2, id2 = persona("Luis")
    assert c1.post(f"/chats/persona/{id2}", json={"texto": "hola"}).status_code == 403
    assert c1.get(f"/chats/persona/{id2}").status_code == 403
    assert accion(c1, id2, "conectar") == "enviada"
    assert accion(c1, id2, "aceptar", 409) is None  # nadie acepta su propia solicitud
    solicitudes = c2.get("/chats").json["solicitudes"]
    assert [p["id"] for p in solicitudes] == [id1] and e1 not in str(solicitudes)
    assert sql("SELECT COUNT(*) FROM user_notifications WHERE user_email = %s AND type = 'chat'", (e2,))[0][0] == 1
    assert accion(c2, id1, "aceptar") == "conectado"
    assert lista(c1)[id2]["correo"] == e2 and c2.get("/chats").json["solicitudes"] == []

    s1, s2 = en_vivo(c1), en_vivo(c2)
    assert c1.post(f"/chats/persona/{id2}", json={"texto": " hola "}).status_code == 201
    propio, ajeno = mensajes(s1), mensajes(s2)
    assert propio[0]["id"] == id2 and propio[0]["mensaje"]["mio"]
    assert ajeno[0]["id"] == id1 and ajeno[0]["mensaje"]["texto"] == "hola" and ajeno[0]["mensaje"]["autor"]["id"] == id1
    assert lista(c2)[id1]["sin_leer"] == 1 and lista(c1)[id2]["sin_leer"] == 0
    assert [m["texto"] for m in c2.get(f"/chats/persona/{id1}").json["mensajes"]] == ["hola"]
    assert lista(c2)[id1]["sin_leer"] == 0
    for malo in ("", "   ", "x" * 4001):
        assert c1.post(f"/chats/persona/{id2}", json={"texto": malo}).status_code == 400

    assert accion(c2, id1, "quitar") == "ninguna"
    assert c1.post(f"/chats/persona/{id2}", json={"texto": "otra"}).status_code == 403
    assert lista(c1)[id2]["conectado"] is False and e2 not in str(lista(c1))  # la conversación se conserva
    assert c1.delete(f"/chats/persona/{id2}").status_code == 200 and lista(c1) == lista(c2) == {}


def test_rechazo_bloqueo_y_solicitudes_cruzadas():
    c1, _, id1 = persona()
    c2, e2, id2 = persona("Luis")
    accion(c1, id2, "conectar")
    accion(c2, id1, "rechazar")
    # Quien la envió no se entera ni puede insistir; la otra persona sí puede cambiar de idea.
    assert accion(c1, id2, "conectar") == "enviada" and c2.get("/chats").json["solicitudes"] == []
    assert accion(c2, id1, "conectar") == "enviada" and accion(c1, id2, "conectar") == "conectado"

    assert accion(c2, id1, "bloquear") == "bloqueado"
    assert c1.post(f"/chats/persona/{id2}", json={"texto": "x"}).status_code == 403
    assert c2.post(f"/chats/persona/{id1}", json={"texto": "x"}).status_code == 403
    assert c1.get(f"/chats/personas?q={e2}").json["personas"] == [] and lista(c1) == lista(c2) == {}
    assert accion(c1, id2, "conectar", 404) is None and accion(c1, id2, "desbloquear") == "oculto"
    assert accion(c2, id1, "desbloquear") == "conectado"


def test_companeros_de_tablero_ya_estan_conectados():
    c, e1, c2, e2, _ = con_equipo()
    assert lista(c)[id_de(e2)]["conectado"]
    assert c.post(f"/chats/persona/{id_de(e2)}", json={"texto": "hola"}).status_code == 201
    accion(c2, id_de(e1), "bloquear")
    # La lista y la conversación dicen lo mismo; si no, la pantalla se recargaría sin parar.
    assert lista(c)[id_de(e2)]["conectado"] is c.get(f"/chats/persona/{id_de(e2)}").json["chat"]["conectado"] is False


def test_grupos():
    c1, _, id1 = persona()
    c2, e2, id2 = persona("Luis")
    c3, _, id3 = persona("Marta")
    c4, _, id4 = persona("Sara")
    conectar(c1, id1, c2, id2)
    assert c1.post("/chats/grupos", json={"nombre": "Ventas", "personas": [id2, id3]}).status_code == 403
    assert c1.post("/chats/grupos", json={"nombre": " ", "personas": [id2]}).status_code == 400
    g = c1.post("/chats/grupos", json={"nombre": "Ventas", "personas": [id2]}).json["id"]
    ruta = f"/chats/grupo/{g}"
    assert c3.get(ruta).status_code == c3.post(ruta, json={"texto": "x"}).status_code == 403
    s2, s3 = en_vivo(c2), en_vivo(c3)
    c1.post(ruta, json={"texto": "secreto"})
    assert [m["mensaje"]["texto"] for m in mensajes(s2)] == ["secreto"] and mensajes(s3) == []
    assert lista(c2, "grupo")[g]["sin_leer"] == 1
    vista = c2.get(ruta).json
    assert [m["texto"] for m in vista["mensajes"]] == ["Ana Prueba creó el grupo", "secreto"] and e2 not in str(vista)
    assert lista(c2, "grupo")[g]["sin_leer"] == 0

    # Solo administra quien lo creó.
    conectar(c2, id2, c3, id3)
    assert c2.post(f"{ruta}/personas", json={"personas": [id3]}).status_code == 403
    assert c2.patch(ruta, json={"nombre": "Otro"}).status_code == c2.delete(ruta).status_code == 403
    assert c2.delete(f"{ruta}/personas/{id1}").status_code == 403
    conectar(c1, id1, c3, id3)
    assert c1.post(f"{ruta}/personas", json={"personas": [id3, id2]}).status_code == 200
    assert "secreto" not in str(c3.get(ruta).json) and "secreto" not in str(c3.get(f"{ruta}?antes=999999").json)
    assert "secreto" not in str(lista(c3, "grupo"))
    assert c1.patch(ruta, json={"nombre": "Ventas 2"}).status_code == 200 and lista(c3, "grupo")[g]["nombre"] == "Ventas 2"

    # Al salir quien administra, sigue la persona más antigua.
    s1 = en_vivo(c1)
    assert c1.delete(f"{ruta}/personas/{id1}").status_code == 200
    assert "chat_cerrado" in [e["name"] for e in s1.get_received()] and lista(c1, "grupo") == {}
    assert c1.get(ruta).status_code == 403 and lista(c2, "grupo")[g]["administra"]
    assert c2.delete(f"{ruta}/personas/{id3}").status_code == 200 and lista(c3, "grupo") == {}
    assert c2.delete(f"{ruta}/personas/{id2}").status_code == 200
    assert sql("SELECT COUNT(*) FROM chat_grupos WHERE id = %s", (g,))[0][0] == 0
    assert id4 not in lista(c4)


def test_mensajes_por_paginas(monkeypatch):
    monkeypatch.setattr(chat, "POR_PAGINA", 3)
    c1, _, id1 = persona()
    c2, _, id2 = persona("Luis")
    conectar(c1, id1, c2, id2)
    for i in range(5):
        c1.post(f"/chats/persona/{id2}", json={"texto": str(i)})
    r = c2.get(f"/chats/persona/{id1}").json
    assert [m["texto"] for m in r["mensajes"]] == ["2", "3", "4"] and r["hay_mas"]
    r = c2.get(f"/chats/persona/{id1}?antes={r['mensajes'][0]['id']}").json
    assert [m["texto"] for m in r["mensajes"]] == ["0", "1"] and not r["hay_mas"]


def test_eliminar_cuenta_limpia_el_chat():
    c1, e1, id1 = persona()
    c2, _, id2 = persona("Luis")
    conectar(c1, id1, c2, id2)
    g = c1.post("/chats/grupos", json={"nombre": "Equipo", "personas": [id2]}).json["id"]
    c1.post(f"/chats/grupo/{g}", json={"texto": "adiós"})
    c1.post(f"/chats/persona/{id2}", json={"texto": "adiós"})
    assert admin().delete("/admin/user/delete", json={"email": e1}).status_code == 200
    assert lista(c2) == {} and lista(c2, "grupo")[g]["administra"] and lista(c2, "grupo")[g]["miembros"] == 1
    assert c2.get(f"/chats/grupo/{g}").json["mensajes"][-1]["autor"]["nombre"] == "Cuenta eliminada"


def test_quienes_ya_conversaban_quedan_conectados():
    _, e1, _ = persona()
    _, e2, _ = persona("Luis")
    par = chat._par(e1, e2)
    sql("DELETE FROM envios WHERE clave = 'chat-contactos-iniciales'")
    sql("INSERT INTO conversations (id, participants_json, last_ts) VALUES (%s, '[]', '2026-01-01')", (par,))
    sql("INSERT INTO direct_messages (conv_id, sender_email, receiver_email, text, ts) VALUES (%s, %s, %s, 'a', '2026-01-01')", (par, e1, e2))
    sql(chat.MIGRACIONES[-1])
    assert sql("SELECT estado FROM chat_contactos WHERE par = %s", (par,))[0][0] == "aceptado"


# --- Tablas, archivos y fijados ---

PNG = b"\x89PNG\r\n\x1a\n" + b"0" * 50
TABLA = {"titulo": "Ventas", "vista": "barras", "columnas": ["Mes", "Total"], "filas": [["Enero", "1.200"], ["Febrero", 900]]}


def subir(c, ruta, contenido=PNG, nombre="foto.png", **datos):
    return c.post(ruta, data={"archivo": (io.BytesIO(contenido), nombre), **datos}, content_type="multipart/form-data")


def pareja():
    c1, _, id1 = persona()
    c2, _, id2 = persona("Luis")
    conectar(c1, id1, c2, id2)
    return c1, id1, c2, id2


def test_tablas_y_graficos():
    c1, id1, c2, id2 = pareja()
    s2 = en_vivo(c2)
    m = c1.post(f"/chats/persona/{id2}", json={"tabla": TABLA}).json["mensaje"]
    recibido = mensajes(s2)[0]["mensaje"]["adjunto"]
    assert recibido["filas"] == [["Enero", "1.200"], ["Febrero", "900"]] and recibido["vista"] == "barras"
    assert lista(c2)[id1]["ultimo"] == "Gráfico: Ventas"
    ruta = f"/chats/persona/{id1}/mensajes/{m['id']}"
    assert c2.patch(ruta, json={"tabla": TABLA}).status_code == 403
    assert c1.patch(f"/chats/persona/{id2}/mensajes/{m['id']}", json={"tabla": {**TABLA, "vista": "tabla"}}).status_code == 200
    assert [e["args"][0]["mensaje"]["adjunto"]["vista"] for e in s2.get_received() if e["name"] == "chat_editado"] == ["tabla"]
    malas = [{**TABLA, "filas": []}, {**TABLA, "filas": [["solo una"]]}, {**TABLA, "vista": "x"}, {**TABLA, "filas": [["", " "]]},
             {**TABLA, "columnas": ["a"] * 13, "filas": [["1"] * 13]}, {**TABLA, "filas": [["a", "1"]] * 101}, "texto", [1]]
    for mala in malas:
        assert c1.post(f"/chats/persona/{id2}", json={"tabla": mala}).status_code == 400, mala


def test_archivos_solo_para_el_chat(monkeypatch):
    c1, id1, c2, id2 = pareja()
    ajeno, _, _ = persona("Sara")
    m = subir(c1, f"/chats/persona/{id2}", nombre="../../mi foto.exe", texto="mira", ancho="10", alto="x").json["mensaje"]
    a = m["adjunto"]
    assert a["tipo"] == "imagen" and a["nombre"] == "mi foto.png" and (a["ancho"], a["alto"]) == (10, 0) and m["texto"] == "mira"
    r = c2.get(f"/chats/archivos/{a['archivo']}")
    assert r.data == PNG and r.mimetype == "image/png" and r.headers["X-Content-Type-Options"] == "nosniff"
    assert ajeno.get(f"/chats/archivos/{a['archivo']}").status_code == 404
    assert focux.app.test_client().get(f"/chats/archivos/{a['archivo']}").status_code == 401
    assert subir(ajeno, f"/chats/persona/{id2}").status_code == 403

    # Lo que manda es el contenido, no el nombre.
    for contenido, nombre in ((b"<html><script>", "x.html"), (b"<svg onload=alert(1)>", "x.svg"), (b"MZ\x90\x00", "foto.png"), (b"PK\x03\x04roto", "x.docx"), (b"", "x.png"), (b"a\x00b", "x.txt")):
        assert subir(c1, f"/chats/persona/{id2}", contenido, nombre).status_code == 400, nombre
    excel = io.BytesIO()
    with zipfile.ZipFile(excel, "w") as z:
        z.writestr("xl/workbook.xml", "<x/>")
    for contenido, nombre in ((excel.getvalue(), "datos.xlsx"), (b"%PDF-1.4", "acta.pdf"), ("día;1".encode(), "lista.csv")):
        a2 = subir(c1, f"/chats/persona/{id2}", contenido, nombre).json["mensaje"]["adjunto"]
        assert a2["tipo"] == "archivo" and a2["nombre"] == nombre
        assert c2.get(f"/chats/archivos/{a2['archivo']}").headers["Content-Disposition"].startswith("attachment")
    assert lista(c2)[id1]["ultimo"] == "Archivo: lista.csv"
    monkeypatch.setattr(chat, "MAX_ARCHIVO", 20)
    assert subir(c1, f"/chats/persona/{id2}").status_code == 400
    monkeypatch.setattr(chat, "MAX_ARCHIVO", 1000)
    monkeypatch.setattr(chat, "MAX_POR_CUENTA", 100)
    assert subir(c1, f"/chats/persona/{id2}").status_code == 409

    # Al borrar el mensaje o la conversación se libera el espacio.
    def quedan():
        return sql("SELECT COUNT(*) FROM chat_archivos WHERE conv_id IS NOT NULL AND email = (SELECT email FROM users WHERE id = %s)", (id1,))[0][0]
    assert quedan() == 4
    assert c2.delete(f"/chats/persona/{id1}/mensajes/{m['id']}").status_code == 403
    assert c1.delete(f"/chats/persona/{id2}/mensajes/{m['id']}").status_code == 200 and quedan() == 3
    assert c2.get(f"/chats/archivos/{a['archivo']}").status_code == 404
    c1.delete(f"/chats/persona/{id2}")
    assert quedan() == 0


def test_fijar_mensajes(monkeypatch):
    c1, id1, c2, id2 = pareja()
    ajeno, _, _ = persona("Sara")
    ids = [c1.post(f"/chats/persona/{id2}", json={"texto": str(i)}).json["mensaje"]["id"] for i in range(3)]
    s1 = en_vivo(c1)
    for i in ids[:2]:
        assert c2.post(f"/chats/persona/{id1}/mensajes/{i}/fijar", json={"fijar": True}).status_code == 200
    assert [e["args"][0]["mensaje_id"] for e in s1.get_received() if e["name"] == "chat_fijado"] == ids[:2]
    assert [m["texto"] for m in c1.get(f"/chats/persona/{id2}").json["fijados"]] == ["1", "0"]
    monkeypatch.setattr(chat, "MAX_FIJADOS", 2)
    assert c1.post(f"/chats/persona/{id2}/mensajes/{ids[2]}/fijar", json={"fijar": True}).status_code == 409
    c1.post(f"/chats/persona/{id2}/mensajes/{ids[1]}/fijar", json={"fijar": False})
    assert [m["texto"] for m in c2.get(f"/chats/persona/{id1}/fijados").json["fijados"]] == ["0"]
    assert ajeno.post(f"/chats/persona/{id2}/mensajes/{ids[0]}/fijar", json={"fijar": True}).status_code == 403
    # El mensaje de otra conversación no se alcanza desde un chat propio.
    c3, _, id3 = persona("Eva")
    conectar(ajeno, id_de_cliente(ajeno), c3, id3)
    assert ajeno.post(f"/chats/persona/{id3}/mensajes/{ids[0]}/fijar", json={"fijar": True}).status_code == 404
    assert ajeno.delete(f"/chats/persona/{id3}/mensajes/{ids[0]}").status_code == 404


def id_de_cliente(c):
    with c.session_transaction() as s:
        return id_de(s["email"])


def test_archivos_y_fijados_del_grupo_desde_que_se_entra():
    c1, id1, c2, id2 = pareja()
    c3, _, id3 = persona("Marta")
    conectar(c1, id1, c3, id3)
    g = c1.post("/chats/grupos", json={"nombre": "Equipo", "personas": [id2]}).json["id"]
    ruta = f"/chats/grupo/{g}"
    m = subir(c2, ruta).json["mensaje"]
    c2.post(f"{ruta}/mensajes/{m['id']}/fijar", json={"fijar": True})
    c1.post(f"{ruta}/personas", json={"personas": [id3]})
    vista = c3.get(ruta).json
    assert vista["fijados"] == [] and m["id"] not in [x["id"] for x in vista["mensajes"]]
    assert c3.get(f"/chats/archivos/{m['adjunto']['archivo']}").status_code == 404
    assert c1.get(f"/chats/archivos/{m['adjunto']['archivo']}").status_code == 200
    assert c3.delete(f"{ruta}/mensajes/{m['id']}").status_code == 404
    assert c1.delete(f"{ruta}/mensajes/{m['id']}").status_code == 200  # administra el grupo


def test_chat_del_tablero():
    c, e1, c2, e2, board = con_equipo()
    ajeno, _, _ = persona("Sara")
    ruta = f"/chats/tablero/{board}"
    s2 = en_vivo(c2)
    m = c.post(ruta, json={"texto": "hola equipo", "tabla": TABLA}).json["mensaje"]
    r = mensajes(s2)[0]
    assert (r["tipo"], r["id"], r["mensaje"]["texto"], r["mensaje"]["mio"]) == ("tablero", board, "hola equipo", False)
    assert c2.post(f"{ruta}/mensajes/{m['id']}/fijar", json={"fijar": True}).status_code == 200
    assert [x["id"] for x in c.get(ruta).json["fijados"]] == [m["id"]]
    a = subir(c2, ruta).json["mensaje"]
    assert c.get(f"/chats/archivos/{a['adjunto']['archivo']}").status_code == 200
    assert ajeno.get(ruta).status_code == ajeno.post(ruta, json={"texto": "x"}).status_code == 403
    assert ajeno.get(f"/chats/archivos/{a['adjunto']['archivo']}").status_code == 404
    assert c2.delete(f"{ruta}/mensajes/{m['id']}").status_code == 403 and c.delete(f"{ruta}/mensajes/{a['id']}").status_code == 200
