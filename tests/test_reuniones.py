"""Pruebas de las videollamadas de los chats y de las notas de la IA. No se conectan a LiveKit ni a la IA."""
import base64
import json

import pytest

from test_app import admin, focux, nuevo_usuario, seguridad, sql
from test_chat import conectar, en_vivo, persona

import ia
import reuniones


@pytest.fixture(autouse=True)
def servicio(monkeypatch):
    """LiveKit de mentira. Devuelve lo que se le habría pedido."""
    seguridad._usos.clear()
    for nombre, valor in (("URL", "https://demo.livekit.cloud/"), ("API_KEY", "clave"), ("API_SECRET", "secreto")):
        monkeypatch.setenv(f"LIVEKIT_{nombre}", valor)
    ordenes = []
    monkeypatch.setattr(reuniones, "_ordenar", lambda metodo, sala, **datos: ordenes.append((metodo, sala, datos)))
    monkeypatch.setattr(reuniones.gevent, "spawn_later", lambda *a: None)
    monkeypatch.setattr(ia, "estado", lambda: {"activa": True})
    return ordenes


def grupo_de(*otros):
    """(clientes, correos, ids, ruta de la llamada). La primera persona administra el grupo."""
    todos = [persona(n) for n in ("Ana", "Luis", "Marta")[:1 + (otros[0] if otros else 1)]]
    c1, _, id1 = todos[0]
    for c, _, i in todos[1:]:
        conectar(c1, id1, c, i)
    grupo = c1.post("/chats/grupos", json={"nombre": "Ventas", "personas": [t[2] for t in todos[1:]]}).json["id"]
    return [t[0] for t in todos], [t[1] for t in todos], [t[2] for t in todos], f"/chats/grupo/{grupo}/reunion"


def entrar(c, ruta, codigo=200, **datos):
    r = c.post(ruta, json=datos)
    assert r.status_code == codigo, r.json
    return r.json


def notas(c, sala, accion):
    r = c.post(f"/reuniones/{sala}/notas", json={"accion": accion})
    assert r.status_code == 200, r.json
    return r.json["notas"]


def eventos(s, nombre):
    return [e["args"][0] for e in s.get_received() if e["name"] == nombre]


def ficha(c, ruta):
    return c.get(ruta.removesuffix("/reunion")).json["mensajes"][-1]["adjunto"]


def test_llamada_de_un_grupo(servicio):
    (c1, c2), _, (id1, id2), ruta = grupo_de()
    vivo = en_vivo(c2)
    r1 = entrar(c1, ruta)
    sala = r1["reunion"]
    assert r1["organiza"] and r1["url"] == "wss://demo.livekit.cloud"
    pase = json.loads(base64.urlsafe_b64decode(r1["pase"].split(".")[1] + "=="))
    assert pase["video"]["room"] == sala and pase["video"]["roomJoin"] and "roomAdmin" not in pase["video"]
    assert pase["sub"] == f"p{id1}" and "@" not in str(pase)
    recibido = vivo.get_received()
    assert [e["args"][0]["reunion"] for e in recibido if e["name"] == "reunion_entrante"] == [sala]
    # La segunda persona queda en la misma llamada.
    consulta = entrar(c2, ruta, consultar=True)
    assert consulta["reunion"] == sala and consulta["personas"] == [pase["name"]]
    r2 = entrar(c2, ruta)
    assert r2["reunion"] == sala and not r2["organiza"] and ficha(c2, ruta)["activa"]
    # Con la llamada en curso no se puede borrar su mensaje.
    mensaje = c1.get(ruta.removesuffix("/reunion")).json["mensajes"][-1]["id"]
    assert c1.delete(f"{ruta.removesuffix('/reunion')}/mensajes/{mensaje}").status_code == 409
    assert c2.post(f"/reuniones/{sala}/terminar", json={}).status_code == 403
    assert c1.post(f"/reuniones/{sala}/salir").status_code == 200 and ficha(c1, ruta)["activa"]
    assert c2.post(f"/reuniones/{sala}/salir").status_code == 200
    final = ficha(c1, ruta)
    assert not final["activa"] and final["personas"] == 2 and final["notas"] == ""
    assert servicio == [("DeleteRoom", sala, {})]
    assert c1.post(f"/reuniones/{sala}/latido").json["activa"] is False
    assert entrar(c2, ruta, 409, reunion=sala)["message"]
    # Al llamar otra vez empieza una nueva.
    assert entrar(c2, ruta)["reunion"] != sala
    assert c1.delete(f"{ruta.removesuffix('/reunion')}/mensajes/{mensaje}").status_code == 200
    assert not sql("SELECT 1 FROM reuniones WHERE id = %s", (sala,))


def test_solo_entran_quienes_estan_en_el_chat(servicio):
    (c1, c2), (_, e2), (_, id2), ruta = grupo_de()
    ajeno, _ = nuevo_usuario()
    sala = entrar(c1, ruta)["reunion"]
    entrar(ajeno, ruta, 403)
    for camino in ("latido", "terminar", "silenciar", "notas", "frases", "resumen"):
        assert ajeno.post(f"/reuniones/{sala}/{camino}", json={"accion": "pedir", "texto": "hola"}).status_code in (403, 404), camino
    assert ajeno.get(f"/reuniones/{sala}").status_code == 403
    assert focux.app.test_client().post(f"/reuniones/{sala}/latido").status_code == 401
    # A quien sacan del grupo también lo sacan de la llamada.
    entrar(c2, ruta)
    assert c1.delete(f"{ruta.removesuffix('/reunion')}/personas/{id2}").status_code == 200
    assert ("RemoveParticipant", sala, {"identity": f"p{id2}"}) in servicio
    assert c2.post(f"/reuniones/{sala}/latido").status_code == 403
    # Si vuelve después, no ve la llamada que pasó antes.
    c1.post(f"{ruta.removesuffix('/reunion')}/personas", json={"personas": [id2]})
    assert c2.get(f"/reuniones/{sala}").status_code == 404


def test_llamada_entre_dos_personas_y_de_un_tablero(servicio):
    c1, _, id1 = persona()
    c2, _, id2 = persona("Luis")
    entrar(c1, f"/chats/persona/{id2}/reunion", 403)
    conectar(c1, id1, c2, id2)
    sala = entrar(c1, f"/chats/persona/{id2}/reunion")["reunion"]
    assert entrar(c2, f"/chats/persona/{id1}/reunion")["reunion"] == sala
    assert c2.get("/chats").json["chats"][0]["ultimo"] == "Videollamada"
    vivo = en_vivo(c2)
    assert c1.post(f"/reuniones/{sala}/terminar", json={}).status_code == 200
    recibido = vivo.get_received()
    assert [e["args"][0]["id"] for e in recibido if e["name"] == "chat_editado"] == [id1]
    assert any(e["name"] == "reunion_fin" for e in recibido)


def test_las_notas_necesitan_que_todos_acepten(servicio):
    (c1, c2, c3), _, _, ruta = grupo_de(2)
    sala = entrar(c1, ruta)["reunion"]
    entrar(c2, ruta)
    frase = lambda c, texto="Enviemos la propuesta": c.post(f"/reuniones/{sala}/frases", json={"texto": texto}).status_code
    assert frase(c1) == 409
    vivo = en_vivo(c2)
    pedida = notas(c1, sala, "pedir")
    assert pedida["notas"] == "pidiendo" and len(pedida["faltan"]) == 1
    aviso = eventos(vivo, "reunion_notas")[-1]
    assert aviso["mi_respuesta"] is None and frase(c1) == 409
    # Si una persona no acepta, no hay notas.
    assert notas(c2, sala, "rechazar")["notas"] == "no" and frase(c1) == 409
    notas(c1, sala, "pedir")
    # Quien llega mientras se pregunta también tiene que responder.
    entrar(c3, ruta)
    assert notas(c2, sala, "aceptar")["notas"] == "pidiendo"
    assert notas(c3, sala, "aceptar")["notas"] == "si"
    assert frase(c1) == 201 and [e["frase"]["texto"] for e in eventos(vivo, "reunion_frase")] == ["Enviemos la propuesta"]
    # Con las notas activas, para entrar hay que ver el aviso.
    c3.post(f"/reuniones/{sala}/salir")
    assert entrar(c3, ruta) == {"success": True, "pide_notas": True}
    assert entrar(c3, ruta, acepta_notas=True)["pase"]
    # Cualquiera puede detenerlas.
    assert notas(c3, sala, "detener")["notas"] == "no" and frase(c1) == 409


def test_si_sale_quien_faltaba_las_notas_empiezan(servicio):
    (c1, c2), _, _, ruta = grupo_de()
    sala = entrar(c1, ruta)["reunion"]
    entrar(c2, ruta)
    notas(c1, sala, "pedir")
    c2.post(f"/reuniones/{sala}/salir")
    assert c1.post(f"/reuniones/{sala}/latido").json["notas"]["notas"] == "si"


def test_resumen_en_el_chat(servicio, monkeypatch):
    (c1, c2), _, _, ruta = grupo_de()
    sala = entrar(c1, ruta)["reunion"]
    entrar(c2, ruta)
    notas(c1, sala, "pedir")
    notas(c2, sala, "aceptar")
    c2.post(f"/reuniones/{sala}/frases", json={"texto": "Yo la envío el viernes.", "hace": 1})
    c1.post(f"/reuniones/{sala}/frases", json={"texto": "Falta la propuesta.", "hace": 20})
    c1.post(f"/reuniones/{sala}/terminar", json={})
    assert ficha(c1, ruta)["notas"] == "preparando"
    # Lo último que se dijo llega cuando la llamada ya terminó.
    assert c1.post(f"/reuniones/{sala}/frases", json={"texto": "Listo, gracias."}).status_code == 201
    vistas = []

    def preguntar(mensajes, **_):
        vistas.append(mensajes[1]["content"])
        return json.dumps({"titulo": "Propuesta", "resumen": "Hablaron de la propuesta.", "temas": ["Propuesta"], "acuerdos": [],
                           "tareas": [{"tarea": "Enviar la propuesta", "persona": "Luis", "fecha": "viernes"}, {"tarea": ""}], "pendientes": None})
    monkeypatch.setattr(ia, "preguntar", preguntar)
    reuniones.preparar_resumen(sala)
    assert vistas[0].index("Falta la propuesta") < vistas[0].index("Yo la envío") < vistas[0].index("Listo, gracias") and "@" not in vistas[0]
    final = ficha(c2, ruta)
    assert final["notas"] == "listo" and final["titulo"] == "Propuesta"
    r = c2.get(f"/reuniones/{sala}").json
    assert [t["tarea"] for t in r["resumen"]["tareas"]] == ["Enviar la propuesta"] and r["resumen"]["pendientes"] == [] and len(r["frases"]) == 3
    assert c1.post(f"/reuniones/{sala}/resumen", json={}).status_code == 409


def test_resumen_que_falla_se_puede_repetir(servicio, monkeypatch):
    (c1, _), _, _, ruta = grupo_de()
    sala = entrar(c1, ruta)["reunion"]
    assert notas(c1, sala, "pedir")["notas"] == "si"  # no hay nadie más a quien preguntarle
    c1.post(f"/reuniones/{sala}/frases", json={"texto": "Probando."})
    c1.post(f"/reuniones/{sala}/salir")
    monkeypatch.setattr(reuniones.gevent, "sleep", lambda *_: None)
    monkeypatch.setattr(ia, "preguntar", lambda *a, **k: (_ for _ in ()).throw(ia.ErrorIA("ocupada")))
    reuniones.preparar_resumen(sala)
    assert ficha(c1, ruta)["notas"] == "fallo"
    monkeypatch.setattr(reuniones.gevent, "spawn", lambda *a: None)
    assert c1.post(f"/reuniones/{sala}/resumen", json={}).status_code == 200
    assert ficha(c1, ruta)["notas"] == "preparando"


def test_reunion_larga_se_resume_por_partes(monkeypatch):
    pedidos = []

    def preguntar(mensajes, en_json=False, **_):
        pedidos.append(len(mensajes[1]["content"]))
        return '{"titulo": "Larga", "resumen": "Todo."}' if en_json else "apuntes"
    monkeypatch.setattr(ia, "preguntar", preguntar)
    pausas = []
    r = ia.resumir_reunion([f"Ana: {'palabra ' * 100}"] * 60, "2026-12-24", esperar=lambda: pausas.append(1))
    assert r["resumen"] == "Todo." and len(pausas) == len(pedidos) - 1 > 2 and max(pedidos) < 15000


def test_audio_de_un_celular(servicio, monkeypatch):
    import io
    (c1, _), _, _, ruta = grupo_de()
    sala = entrar(c1, ruta)["reunion"]
    subir = lambda contenido: c1.post(f"/reuniones/{sala}/audio", data={"audio": (io.BytesIO(contenido), "audio"), "hace": "30"}).status_code
    webm = b"\x1aE\xdf\xa3" + b"0" * 50
    llamadas = []
    monkeypatch.setattr(ia, "transcribir", lambda contenido, nombre: llamadas.append(nombre) or "Compremos el equipo.")
    assert subir(webm) == 409 and not llamadas  # sin permiso, el audio no sale del servidor
    notas(c1, sala, "pedir")
    assert subir(webm) == 201 and llamadas == ["audio.webm"]
    assert subir(b"MZ" + b"0" * 50) == 400


def test_silenciar_y_llamadas_abandonadas(servicio):
    (c1, c2), _, (id1, id2), ruta = grupo_de()
    sala = entrar(c1, ruta)["reunion"]
    entrar(c2, ruta)
    v1, v2 = en_vivo(c1), en_vivo(c2)
    assert c2.post(f"/reuniones/{sala}/silenciar", json={"persona": f"p{id1}"}).status_code == 403
    assert c1.post(f"/reuniones/{sala}/silenciar", json={"persona": f"p{id2}"}).status_code == 200
    assert c1.post(f"/reuniones/{sala}/silenciar", json={}).status_code == 200
    assert len(eventos(v2, "reunion_silencio")) == 2 and not eventos(v1, "reunion_silencio")
    reuniones.cerrar_abandonadas()
    assert ficha(c1, ruta)["activa"]
    sql_cambiar = "UPDATE {} WHERE {} = %s RETURNING 1"
    sql(sql_cambiar.format("reuniones SET inicio = now() - interval '1 hour'", "id"), (sala,))
    sql(sql_cambiar.format("reunion_personas SET visto = now() - interval '10 minutes'", "reunion_id"), (sala,))
    reuniones.cerrar_abandonadas()
    assert not ficha(c1, ruta)["activa"]


def test_sin_configurar(servicio, monkeypatch):
    (c1, _), _, _, ruta = grupo_de()
    monkeypatch.delenv("LIVEKIT_API_SECRET")
    assert "administrador" in entrar(c1, ruta, 503)["message"]
    assert admin().get("/admin/ia/estado").json["llamadas"]["activas"] is False
