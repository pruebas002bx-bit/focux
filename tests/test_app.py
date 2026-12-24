"""Pruebas del servidor. Necesitan un PostgreSQL de pruebas en DATABASE_URL_PRUEBAS."""
import io
import json
import os
import sys
import uuid
import zipfile

import pytest

if not os.getenv("DATABASE_URL_PRUEBAS"):
    pytest.skip("Falta DATABASE_URL_PRUEBAS", allow_module_level=True)
os.environ["DATABASE_URL"] = os.environ["DATABASE_URL_PRUEBAS"]
os.environ["ADMIN_PASSWORD"] = "admin-de-prueba"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as focux  # noqa: E402
import ia  # noqa: E402
import tablero_ia  # noqa: E402
import seguridad  # noqa: E402


@pytest.fixture(autouse=True)
def limpiar_limites():
    seguridad._usos.clear()


def nuevo_usuario(nombre="Ana"):
    c = focux.app.test_client()
    email = f"{uuid.uuid4().hex[:10]}@prueba.co"
    r = c.post("/register", json={"firstName": nombre, "lastName": "Prueba", "email": email,
                                  "password": "secreta123", "confirmPassword": "secreta123"})
    assert r.status_code == 201, r.json
    r = c.post("/login", json={"email": email, "password": "secreta123"})
    assert r.status_code == 200 and "password" not in r.json["user"]
    return c, email


def admin():
    c = focux.app.test_client()
    assert c.post("/admin/login", json={"password": "admin-de-prueba"}).status_code == 200
    return c


def sql(consulta, valores=()):
    conn = focux.get_db_connection()
    with conn.cursor() as cur:
        cur.execute(consulta, valores)
        filas = cur.fetchall() if cur.description else []
    conn.commit()
    conn.close()
    return filas


def primer_tablero(c, email):
    return c.get("/boards", query_string={"email": email}).json["boards"][0]["id"]


def test_sin_sesion_no_hay_datos():
    c = focux.app.test_client()
    for ruta in ("/boards?email=a@b.co", "/chats", "/admin/dashboard", "/telegram/stats", "/notes"):
        assert c.get(ruta).status_code == 401, ruta
    assert c.get("/admin/dashboard.html").status_code == 302
    assert c.get("/").status_code == c.get("/health").status_code == 200


def test_no_se_puede_suplantar():
    _, victima = nuevo_usuario()
    c, _ = nuevo_usuario()
    assert c.get("/boards", query_string={"email": victima}).status_code == 403
    assert c.post("/boards", json={"email": victima, "name": "X"}).status_code == 403
    assert c.get("/admin/dashboard").status_code == 401


def test_password_antigua_se_cifra_al_ingresar():
    c, email = nuevo_usuario()
    sql("UPDATE users SET password = 'vieja' WHERE email = %s", (email,))
    assert c.post("/login", json={"email": email, "password": "mala"}).status_code == 401
    assert c.post("/login", json={"email": email, "password": "vieja"}).status_code == 200
    assert seguridad.esta_cifrada(sql("SELECT password FROM users WHERE email = %s", (email,))[0][0])
    assert c.post("/login", json={"email": email, "password": "vieja"}).status_code == 200


def test_acceso_vencido():
    c, email = nuevo_usuario()
    a = admin()
    assert a.post("/admin/user/set-expiry", json={"email": email, "expiry_date": "2020-01-01"}).status_code == 200
    assert c.post("/login", json={"email": email, "password": "secreta123"}).status_code == 403
    a.post("/admin/user/set-expiry", json={"email": email, "expiry_date": ""})
    assert c.post("/login", json={"email": email, "password": "secreta123"}).status_code == 200


def test_tableros_notas_y_permisos():
    c, email = nuevo_usuario()
    otro, email2 = nuevo_usuario("Luis")
    r = c.post("/boards", json={"email": email, "name": "Plan", "columns": [{"title": "Uno", "color": "bg-red-200"}]})
    assert r.status_code == 201, r.json
    bid = r.json["board_id"]
    assert otro.get(f"/boards/{bid}", query_string={"email": email2}).status_code == 403
    assert c.post(f"/boards/{bid}/share", json={"sharer_email": email, "recipient_email": email2}).status_code == 200
    assert otro.get(f"/boards/{bid}", query_string={"email": email2}).status_code == 200
    nota = {"board_id": bid, "email": email, "content": "hola", "color": "note-yellow"}
    assert otro.post("/notes", json={**nota, "email": email2}).status_code == 403
    r = c.post("/notes", json=nota)
    assert r.status_code == 201
    nid = r.json["note"]["id"]
    assert c.put(f"/notes/{nid}", json={**nota, "content": "b"}).json["note"]["content"] == "b"
    assert c.delete(f"/notes/{nid}?email={email}").status_code == 200
    datos = {"columns": [{"id": "c1", "title": "Uno"}], "cards": [{"id": "k1", "columnId": "c1", "title": "T"}]}
    assert c.put(f"/boards/{bid}", json={"email": email, "boardData": datos}).status_code == 200
    assert c.post(f"/boards/{bid}/save-beacon", json={"email": email, "boardData": datos}).status_code == 200
    assert otro.post(f"/boards/{bid}/save-beacon", json={"boardData": datos}).status_code == 403
    assert c.patch(f"/boards/{bid}/category", json={"email": email, "category": "Laboral"}).status_code == 200
    assert c.get(f"/chats/tablero/{bid}").status_code == 200
    assert c.delete(f"/boards/{bid}/cards/k1?email={email}").status_code == 200
    assert c.delete(f"/boards/{bid}?email={email}").status_code == 200


def test_documentos():
    c, email = nuevo_usuario()
    otro, _ = nuevo_usuario()
    bid = primer_tablero(c, email)

    def subir(contenido, **extra):
        return c.post("/documents", data={"pdf_file": (io.BytesIO(contenido), "a.pdf"), "title": "Doc",
                                          "board_id": bid, "email": email, **extra})
    assert subir(b"no es pdf").status_code == 400
    doc = subir(b"%PDF-1.4 hola", password="clave").json["document"]
    assert doc["password"] is True
    ruta = doc["google_drive_file_id"]
    assert b"protegido" in c.get(ruta).data
    assert c.post(ruta, data={"clave": "mala"}).status_code == 403
    assert c.post(ruta, data={"clave": "clave"}).data == b"%PDF-1.4 hola"
    assert otro.get(ruta).status_code == 403
    assert c.patch(f"/documents/{doc['id']}/cover", json={"url": "https://a.co/x.png"}).json["document"]["password"]
    assert len(c.get(f"/documents?board_id={bid}").json["documents"]) == 1
    assert c.delete(f"/documents/{doc['id']}").status_code == 200


def test_referencias():
    c, email = nuevo_usuario()
    bid = primer_tablero(c, email)
    base = {"board_id": bid, "email": email, "title": "Web"}
    assert c.post("/references", json={**base, "url": "javascript:alert(1)"}).status_code == 400
    ref = c.post("/references", json={**base, "url": "https://a.co"}).json["reference"]
    assert c.put(f"/references/{ref['id']}", json={**base, "title": "B", "url": "https://b.co"}).json["reference"]["title"] == "B"
    assert c.delete(f"/references/{ref['id']}", json=base).status_code == 200


def test_invitar_desde_excel():
    c, email = nuevo_usuario()
    _, invitado = nuevo_usuario()
    bid = primer_tablero(c, email)
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("xl/sharedStrings.xml",
                   '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                   f"<si><t>{invitado}</t></si><si><t>nadie@x.co</t></si></sst>")
    r = c.post(f"/boards/{bid}/share_bulk", data={"excel_file": (io.BytesIO(b.getvalue()), "a.xlsx"), "sharer_email": email})
    assert r.status_code == 200 and invitado in [x["user_email"] for x in r.json["shared_with"]], r.json


def test_cambiar_password():
    c, email = nuevo_usuario()
    cuerpo = {"email": email, "current_password": "mala", "new_password": "otraclave9"}
    assert c.post("/user/change-password", json=cuerpo).status_code == 403
    assert c.post("/user/change-password", json={**cuerpo, "current_password": "secreta123"}).status_code == 200
    assert c.post("/login", json={"email": email, "password": "otraclave9"}).status_code == 200


def test_notificaciones():
    c, email = nuevo_usuario()
    otro, _ = nuevo_usuario()
    a = admin()
    r = a.post("/admin/send-notification", json={"title": "T", "message": "M", "target": {"mode": "users", "value": [email]}})
    assert r.status_code == 200, r.json
    assert len(c.get("/notifications/pending").json["notifications"]) == 1
    assert otro.get("/notifications/pending").json["notifications"] == []
    c.post("/notifications/viewed", json={"email": email})
    assert c.get("/notifications/pending").json["notifications"] == []
    primera = a.get("/admin/notifications").json["notifications"][0]
    assert primera["viewed_count"] == 1
    assert a.delete(f"/admin/notifications/{primera['id']}").status_code == 200


def test_panel_admin():
    c, email = nuevo_usuario()
    a = admin()
    for ruta in ("dashboard", "assistants", "focux_messages", "databases", "databases/details", "notifications",
                 "telegram/diagnose", "telegram/connected-users-details", "ai/assignment-data", "ai/list-saved-boards",
                 "available-databases", "ia/estado"):
        assert a.get(f"/admin/{ruta}").status_code == 200, ruta
    for pagina in ("index", "dashboard", "users", "assistants", "notifications", "database", "focux-view",
                   "focux_message", "telegram_sender", "ia_boards", "settings"):
        assert a.get(f"/admin/{pagina}.html").status_code == 200, pagina
    assert a.get(f"/admin/focux-view-data?email={email}").json["boards"]
    nombre = f"base-{uuid.uuid4().hex[:6]}"
    assert a.post("/admin/database/create", json={"db_name": nombre, "password": "mala"}).status_code == 403
    assert a.post("/admin/database/create", json={"db_name": nombre, "password": "admin-de-prueba"}).status_code == 201
    assert a.delete("/admin/database/delete", json={"db_name": nombre}).status_code == 200
    assert a.delete("/admin/database/delete", json={"db_name": "Principal"}).status_code == 409
    respaldo = json.loads(a.post("/admin/database/backup", json={"db_name": "Principal"}).data)
    assert respaldo["usuarios"] and "password" not in respaldo["usuarios"][0]
    bid = primer_tablero(c, email)
    assert a.delete("/admin/focux-view/delete-board", json={"boardId": bid}).status_code == 200
    assert a.delete("/admin/user/delete", json={"email": email}).status_code == 200


def test_guardar_asistentes_no_borra_los_demas():
    a = admin()
    a.post("/admin/assistants", json=[{"id": "new-1", "name": "Uno", "is_public": True}])
    antes = len(a.get("/admin/assistants").json["assistants"])
    a.post("/admin/assistants", json=[{"id": "new-2", "name": "Dos", "is_public": True}])
    assert len(a.get("/admin/assistants").json["assistants"]) == antes + 1


RESPUESTA_IA = {
    "nombre": "Tienda", "columnas": ["Planear", "Vacía"],
    "tarjetas": [{"columna": "Planear", "titulo": "Definir <b>alcance</b>", "contexto": "<script>x</script>", "objetivo": "o",
                  "etiquetas": ["Clave"], "acciones": ["a", "b"]}, {"columna": "Nueva", "titulo": "Dos"}, "basura"],
    "notas": [{"titulo": "N", "contenido": "C"}],
}


def test_ia_tablero(monkeypatch):
    monkeypatch.setattr(ia, "preguntar", lambda *a, **k: "```json\n" + json.dumps(RESPUESTA_IA) + "\n```")
    a = admin()
    r = a.post("/admin/ai/generate-board", json={"prompt": "x", "start_date": "2027-01-01", "end_date": "2027-01-10"})
    tablero = r.json["board"]
    assert [c["title"] for c in tablero["columns"]] == ["Planear", "Nueva", "Completado"]
    assert "<script>" not in tablero["cards"][0]["description"]
    assert tablero["cards"][-1]["endDate"] == "2027-01-10"
    assert a.post("/admin/ai/generate-board", json={"prompt": "x", "start_date": "2027-02-01", "end_date": "2027-01-10"}).status_code == 503
    c, email = nuevo_usuario()
    r = a.post("/admin/ai/assign-board", json={"board_data": tablero, "target_users": [email]})
    assert r.status_code == 200, r.json
    guardado = a.get("/admin/ai/list-saved-boards").json["boards"][0]
    assert a.get(f"/admin/ai/get-saved-board/{guardado['id']}").json["board"]["board_name"] == "Tienda"
    assert a.delete(f"/admin/ai/delete-saved-board/{guardado['id']}").status_code == 200


def test_ia_sin_configurar(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    c, _ = nuevo_usuario()
    r = c.post("/ai/enhance-text", json={"text": "hola"})
    assert r.status_code == 503 and "GROQ_API_KEY" in r.json["message"]


def test_ia_usa_el_modelo_de_reserva_si_hay_limite(monkeypatch):
    pedidos = []

    class Respuesta:
        text = ""

        def __init__(self, codigo):
            self.status_code = codigo

        def json(self):
            return {"choices": [{"message": {"content": "Hola, ¿cómo estás?"}}]}

    def post(url, json, **_):
        pedidos.append(json)
        return Respuesta(429 if len(pedidos) == 1 else 200)

    monkeypatch.setenv("GROQ_API_KEY", "x")
    monkeypatch.setattr(ia.requests, "post", post)
    c, _ = nuevo_usuario()
    r = c.post("/ai/enhance-text", json={"text": "hola como estas", "mode": "correct_spelling_only"})
    assert r.json["enhancedText"] == "Hola, ¿cómo estás?"
    assert [p["model"] for p in pedidos] == [modelo for _, modelo in ia.MODELOS[:2]]
    assert "ortografía" in pedidos[0]["messages"][0]["content"]


def test_socket_exige_acceso_y_permiso():
    c, email = nuevo_usuario()
    otro, email2 = nuevo_usuario()
    bid = primer_tablero(c, email)

    def conectar(cliente):
        return focux.socketio.test_client(focux.app, flask_test_client=cliente)

    def eventos(s):
        return [e["name"] for e in s.get_received()]
    s1, s2 = conectar(c), conectar(otro)
    for s in (s1, s2):
        s.emit("subscribe_to_personal_channel", {})
        s.emit("join_board", {"board_id": bid, "email": email})
    s1.get_received(), s2.get_received()
    s1.emit("card_moved", {"board_id": bid})
    assert "card_moved" not in eventos(s2)

    c.post(f"/boards/{bid}/share", json={"sharer_email": email, "recipient_email": email2, "permission_level": "viewer"})
    s2.emit("join_board", {"board_id": bid})
    s1.get_received(), s2.get_received()
    s1.emit("card_moved", {"board_id": bid})
    assert "card_moved" in eventos(s2)
    s2.emit("card_moved", {"board_id": bid})
    recibidos = s1.get_received()
    assert "card_moved" not in [e["name"] for e in recibidos]
    s1.emit("card_assigned", {"board_id": bid, "card_title": "T", "assignees": [email2]})
    assert "assignment_notification" in eventos(s2)


def test_correo_repetido():
    _, email = nuevo_usuario()
    c = focux.app.test_client()
    datos = {"firstName": "Otra", "lastName": "Vez", "password": "secreta123", "confirmPassword": "secreta123"}
    for variante in (email, email.upper(), f"  {email} "):
        r = c.post("/register", json={**datos, "email": variante})
        assert r.status_code == 409 and r.json["duplicate"], variante
    assert sql("SELECT COUNT(*) AS n FROM users WHERE LOWER(email) = %s", (email,))[0]["n"] == 1


def test_registro_simultaneo_no_duplica():
    import gevent
    email = f"{uuid.uuid4().hex[:10]}@prueba.co"
    datos = {"firstName": "A", "lastName": "B", "email": email, "password": "secreta123", "confirmPassword": "secreta123"}
    tareas = [gevent.spawn(lambda: focux.app.test_client().post("/register", json=datos).status_code) for _ in range(5)]
    gevent.joinall(tareas)
    assert sorted(t.value for t in tareas) == [201, 409, 409, 409, 409]


def test_registro_explica_si_no_hay_base(monkeypatch):
    def sin_base():
        raise focux.psycopg2.OperationalError('password authentication failed for user "focux"')
    monkeypatch.setattr(focux, "get_db_connection", sin_base)
    monkeypatch.setattr(focux.mantenimiento, "get_db_connection", sin_base)
    r = focux.app.test_client().post("/register", json={
        "firstName": "A", "lastName": "B", "email": "a@b.co", "password": "secreta123", "confirmPassword": "secreta123"})
    assert r.status_code == 503 and "base de datos" in r.json["message"] and "authentication" not in r.json["message"]
    base = admin().get("/admin/ia/estado").json["base"]
    assert not base["conectada"] and "authentication" in base["detalle"]


def test_borrar_todas_las_cuentas():
    c, email = nuevo_usuario()
    asignar(admin(), email, tableros=0, asistentes=1)
    assert c.post("/mis-asistentes", json=ASISTENTE).status_code == 201
    ruta = "/admin/cuentas/borrar-todas"
    assert c.post(ruta, json={"confirmacion": "BORRAR TODO", "password": "admin-de-prueba"}).status_code == 401
    a = admin()
    assert a.post(ruta, json={"password": "admin-de-prueba"}).status_code == 400
    assert a.post(ruta, json={"confirmacion": "BORRAR TODO", "password": "mala"}).status_code == 403
    copia = a.get("/admin/cuentas/respaldo")
    assert email in copia.get_data(as_text=True)
    assert all("password" not in u for u in json.loads(copia.data)["users"])
    assert ASISTENTE["name"] in copia.get_data(as_text=True)
    del_panel = "SELECT COUNT(*) AS n FROM assistants WHERE owner_email IS NULL"
    asistentes = sql(del_panel)[0]["n"]
    assert a.post(ruta, json={"confirmacion": "borrar todo", "password": "admin-de-prueba"}).json["success"]
    for tabla in ("users", "boards", "collaborators", "conversations", "direct_messages"):
        assert sql(f"SELECT COUNT(*) AS n FROM {tabla}")[0]["n"] == 0, tabla
    # Se conservan los del panel y se van los que crearon los usuarios.
    assert sql(del_panel)[0]["n"] == sql("SELECT COUNT(*) AS n FROM assistants")[0]["n"] == asistentes
    nuevo_usuario()


def test_asistentes_responden_corto_aunque_su_prompt_sea_viejo(monkeypatch):
    enviado = {}
    monkeypatch.setattr(ia, "preguntar", lambda mensajes, **k: enviado.update(mensajes=mensajes) or "ok")
    asistente = {"prompt": "Responde siempre con tablas largas.", "knowledge_base": "Dato clave"}
    historial = [{"sender": "ai", "content": "Hola"}, {"sender": "user", "content": "¿Qué es?"}]
    assert ia.conversar(asistente, historial, "¿Qué es?") == "ok"
    sistema, *resto = enviado["mensajes"]
    assert sistema["content"].startswith("Responde siempre con tablas largas.")
    assert sistema["content"].endswith(ia.ESTILO_CHAT) and "Dato clave" in sistema["content"]
    assert resto == [{"role": "assistant", "content": "Hola"}, {"role": "user", "content": "¿Qué es?"}]


def tablero_de_prueba():
    c, email = nuevo_usuario()
    bid = c.post("/boards", json={"email": email, "name": "Proyectos"}).json["board_id"]
    datos = {
        "columns": [{"id": "a", "title": "Ideas"}, {"id": "b", "title": "Hecho"}],
        "cards": [
            {"id": "t-1", "columnId": "a", "title": "Comprar sensores", "description": "<p>Tres <b>DHT22</b></p>", "order": 0},
            {"id": "t-2", "columnId": "b", "title": "Probar placa", "order": 0, "isCompleted": True},
        ],
    }
    assert c.put(f"/boards/{bid}", json={"email": email, "boardData": datos}).status_code == 200
    a = admin()
    a.post("/admin/assistants", json=[{"id": f"x-{bid}", "name": "Guía", "prompt": "Ayuda", "is_public": True}])
    return c, email, bid


def test_asistente_lee_el_tablero_y_solo_lo_cambia_si_se_lo_piden(monkeypatch):
    c, email, bid = tablero_de_prueba()
    enviado, pidio = {}, [False]
    acciones = [
        {"tipo": "crear_columna", "titulo": "Arduino"},
        {"tipo": "crear_tarjeta", "columna": "Arduino", "titulo": "Riego", "descripcion": "<script>x</script>", "inicio": "2027-01-09", "fin": "mal"},
        {"tipo": "mover_tarjeta", "tarjeta": "T1", "columna": "C2"},
        {"tipo": "mover_tarjeta", "tarjeta": "T1", "columna": "C1"},      # ya está ahí
        {"tipo": "completar_tarjeta", "tarjeta": "T2"},                   # ya está completada
        {"tipo": "borrar_tarjeta", "tarjeta": "T2"},
        {"tipo": "editar_tarjeta", "tarjeta": "T2", "titulo": "Otra"},    # se acaba de borrar
        {"tipo": "borrar_tablero"}, "basura", {"tipo": "mover_tarjeta", "tarjeta": "T99", "columna": "C1"},
    ]

    def preguntar(mensajes, **k):
        enviado["sistema"] = mensajes[0]["content"]
        return json.dumps({"pidio": pidio[0], "respuesta": "Listo.", "acciones": acciones})

    monkeypatch.setattr(ia, "preguntar", preguntar)
    peticion = {"assistant_id": f"x-{bid}", "message": "organiza", "board_id": bid, "hoy": "2027-01-08"}
    assert c.post("/chat/ask", json=peticion).json["acciones"] == []   # la persona no pidió cambios
    pidio[0] = True
    r = c.post("/chat/ask", json=peticion)
    assert r.status_code == 200, r.json
    assert "C1 columna «Ideas» (1 tarjetas)" in enviado["sistema"] and "T1 «Comprar sensores» | Tres DHT22" in enviado["sistema"]
    assert "viernes 2027-01-08" in enviado["sistema"]
    assert [a["tipo"] for a in r.json["acciones"]] == ["crear_columna", "crear_tarjeta", "mover_tarjeta", "borrar_tarjeta"]
    columna, tarjeta, movida, borrada = r.json["acciones"]
    assert tarjeta["columna"] == columna["columna"] and tarjeta["inicio"] == tarjeta["fin"] == "2027-01-09"
    assert "<script>" not in tarjeta["descripcion"]
    assert (movida["tarjeta"], movida["columna"], borrada["tarjeta"]) == ("t-1", "b", "t-2")
    # El servidor no escribe: los cambios los aplica la página.
    tablero = next(b for b in c.get(f"/boards?email={email}").json["boards"] if b["id"] == bid)
    assert len(tablero["data"]["cards"]) == 2 and len(tablero["data"]["columns"]) == 2

    # Quien no es del tablero no lo ve; quien solo puede verlo no recibe cambios.
    otro, correo = nuevo_usuario()
    assert otro.post("/chat/ask", json=peticion).status_code == 403
    conn = focux.get_db_connection()
    with conn.cursor() as cur:
        cur.execute("INSERT INTO collaborators (board_id, user_email, permission_level) VALUES (%s, %s, 'viewer')", (bid, correo))
    conn.commit()
    conn.close()
    r = otro.post("/chat/ask", json=peticion)
    assert r.status_code == 200 and r.json["acciones"] == [] and "solo puede ver" in enviado["sistema"]


def test_tablero_grande_cabe_en_el_limite_de_la_ia():
    datos = {"columns": [{"id": "a", "title": "A"}],
             "cards": [{"id": f"t{i}", "columnId": "a", "title": f"Tarjeta {i} " + "x" * 90, "description": "y" * 500, "order": i} for i in range(100)]}
    assert len(tablero_ia.describir("Grande", datos)) <= tablero_ia.MAX_TABLERO + 100


# --- Plus de IA ---------------------------------------------------------------

def tablero_falso(peticion, inicio=None, fin=None):
    return {
        "board_name": "Mi proyecto", "columns": [{"id": "c1", "title": "Ideas", "color": "bg-blue-200"}],
        "cards": [{"id": "t1", "columnId": "c1", "title": "Empezar"}], "notes": [{"title": "<b>Guía</b>", "content": "Uno"}],
    }


def asignar(a, *emails, **datos):
    r = a.post("/admin/planes/asignar", json={"emails": list(emails), **datos})
    assert r.status_code == 200, r.json
    return r.json


ASISTENTE = {"name": "Mi redactor", "description": "Escribe conmigo", "prompt": "Eres redactor.", "knowledge_base": ""}


def test_sin_plus_no_se_puede_usar_el_generador_ni_crear_asistentes(monkeypatch):
    monkeypatch.setattr(ia, "generar_tablero", tablero_falso)
    monkeypatch.setattr(ia, "redactar_asistente", lambda d: ASISTENTE)
    c, _ = nuevo_usuario()
    plus = c.get("/mi-plus").json["plus"]
    assert plus["tableros"]["limite"] == plus["asistentes"]["limite"] == 0
    assert c.post("/ia/tablero", json={"descripcion": "Abrir una cafetería"}).status_code == 403
    assert c.post("/mis-asistentes", json=ASISTENTE).status_code == 403
    assert c.post("/mis-asistentes/redactar", json={"descripcion": "escribir correos"}).status_code == 403
    assert c.get("/admin/planes").status_code == 401
    assert c.post("/admin/planes/asignar", json={"emails": ["x"], "tableros": 5}).status_code == 401


def test_cupo_de_tableros_con_ia(monkeypatch):
    monkeypatch.setattr(ia, "generar_tablero", tablero_falso)
    a = admin()
    (c, email), (otro, _) = nuevo_usuario(), nuevo_usuario()
    asignar(a, email, tableros=2, asistentes=0)
    pedido = {"descripcion": "Abrir una cafetería"}
    primero = c.post("/ia/tablero", json=pedido)
    assert primero.status_code == 201 and primero.json["plus"]["tableros"]["quedan"] == 1
    assert c.post("/ia/tablero", json=pedido).status_code == 201
    assert c.post("/ia/tablero", json=pedido).status_code == 403
    assert otro.post("/ia/tablero", json=pedido).status_code == 403
    nombres = {f["name"] for f in sql("SELECT name FROM boards WHERE owner_email = %s", (email,))}
    assert {"Mi proyecto", "Mi proyecto (2)"} <= nombres
    tablero = c.get(f"/boards/{primero.json['board_id']}", query_string={"email": email}).json["board"]
    assert tablero["data"]["cards"][0]["title"] == "Empezar"
    nota = sql("SELECT content FROM notes WHERE board_id = %s", (primero.json["board_id"],))[0]["content"]
    assert "&lt;b&gt;" in nota
    # Reiniciar el conteo devuelve el cupo completo.
    asignar(a, email, tableros=2, asistentes=0, reiniciar=True)
    assert c.get("/mi-plus").json["plus"]["tableros"]["quedan"] == 2


def test_si_la_ia_falla_no_se_gasta_el_cupo(monkeypatch):
    def falla(*_):
        raise ia.ErrorIA("La IA está ocupada.")
    monkeypatch.setattr(ia, "generar_tablero", falla)
    c, email = nuevo_usuario()
    asignar(admin(), email, tableros=1, asistentes=0)
    assert c.post("/ia/tablero", json={"descripcion": "Abrir una cafetería"}).status_code == 503
    assert c.post("/ia/tablero", json={"descripcion": "corta"}).status_code == 400
    assert c.post("/ia/tablero", json={"descripcion": "Abrir una cafetería", "inicio": "2027-02-01",
                                       "fin": "2027-01-01"}).status_code == 400
    assert c.get("/mi-plus").json["plus"]["tableros"]["quedan"] == 1


def test_dos_tableros_a_la_vez_no_pasan_del_cupo(monkeypatch):
    import gevent
    monkeypatch.setattr(ia, "generar_tablero", lambda *a: (gevent.sleep(0.1), tablero_falso(*a))[1])
    c, email = nuevo_usuario()
    asignar(admin(), email, tableros=1, asistentes=1)
    clientes = [focux.app.test_client() for _ in range(3)]
    for x in clientes:
        assert x.post("/login", json={"email": email, "password": "secreta123"}).status_code == 200
    tareas = [gevent.spawn(x.post, "/ia/tablero", json={"descripcion": "Abrir una cafetería"}) for x in clientes]
    gevent.joinall(tareas)
    assert sorted(t.value.status_code for t in tareas) == [201, 403, 403]
    tareas = [gevent.spawn(x.post, "/mis-asistentes", json=ASISTENTE) for x in clientes]
    gevent.joinall(tareas)
    assert sorted(t.value.status_code for t in tareas) == [201, 403, 403]


def test_asistentes_propios(monkeypatch):
    monkeypatch.setattr(ia, "conversar", lambda asistente, h, m, **_: asistente["prompt"])
    a = admin()
    (c, email), (otro, otro_email) = nuevo_usuario(), nuevo_usuario()
    asignar(a, email, otro_email, tableros=0, asistentes=1)
    assert c.post("/mis-asistentes", json={**ASISTENTE, "prompt": " "}).status_code == 400
    creado = c.post("/mis-asistentes", json=ASISTENTE)
    assert creado.status_code == 201 and creado.json["plus"]["asistentes"]["quedan"] == 0
    mio = creado.json["assistant"]["id"]
    assert c.post("/mis-asistentes", json=ASISTENTE).status_code == 403

    def visibles(quien, correo):
        return {x["id"]: x for x in quien.get("/assistants", query_string={"email": correo}).json["assistants"]}

    assert visibles(c, email)[mio]["prompt"] == "Eres redactor."
    assert mio not in visibles(otro, otro_email)
    pregunta = {"assistant_id": mio, "message": "hola"}
    assert c.post("/chat/ask", json=pregunta).json["reply"] == "Eres redactor."
    assert otro.post("/chat/ask", json=pregunta).status_code == 404
    assert otro.put(f"/mis-asistentes/{mio}", json=ASISTENTE).status_code == 404
    assert otro.delete(f"/mis-asistentes/{mio}").status_code == 404
    assert c.put(f"/mis-asistentes/{mio}", json={**ASISTENTE, "prompt": "Eres poeta."}).status_code == 200
    # El panel no lo mezcla con los suyos.
    assert mio not in {x["id"] for x in a.get("/admin/assistants").json["assistants"]}
    # Sin plus queda en pausa y vuelve al activarlo.
    asignar(a, email, tableros=0, asistentes=0)
    assert mio not in visibles(c, email) and c.post("/chat/ask", json=pregunta).status_code == 404
    asignar(a, email, tableros=0, asistentes=1)
    assert c.post("/chat/ask", json=pregunta).json["reply"] == "Eres poeta."
    assert c.delete(f"/mis-asistentes/{mio}").json["plus"]["asistentes"]["quedan"] == 1
    # Al eliminar la cuenta se van sus asistentes.
    c.post("/mis-asistentes", json=ASISTENTE)
    a.delete("/admin/user/delete", json={"email": email})
    assert not sql("SELECT 1 FROM assistants WHERE owner_email = %s", (email,))


def test_los_asistentes_del_panel_no_muestran_sus_instrucciones():
    sql("INSERT INTO assistants (id, name, prompt, is_public) VALUES ('pub-1', 'Público', 'secreto', 1) "
        "ON CONFLICT DO NOTHING")
    c, email = nuevo_usuario()
    publico = [x for x in c.get("/assistants", query_string={"email": email}).json["assistants"] if x["id"] == "pub-1"][0]
    assert "prompt" not in publico and "knowledge_base" not in publico
    sql("DELETE FROM assistants WHERE id = 'pub-1'")


def test_versiones_del_plus():
    a = admin()
    c, email = nuevo_usuario()
    nombre = f"Empresa {uuid.uuid4().hex[:6]}"
    assert a.post("/admin/planes", json={"nombre": nombre, "tableros": 0, "asistentes": 0}).status_code == 400
    assert a.post("/admin/planes", json={"nombre": nombre, "tableros": "muchos", "asistentes": 1}).status_code == 400
    assert a.post("/admin/planes", json={"nombre": nombre, "tableros": -1, "asistentes": 1}).status_code == 400
    assert a.post("/admin/planes", json={"nombre": nombre, "tableros": 5, "asistentes": 2}).status_code == 200
    assert a.post("/admin/planes", json={"nombre": nombre.upper(), "tableros": 5, "asistentes": 2}).status_code == 409
    plan = [p for p in a.get("/admin/planes").json["planes"] if p["nombre"] == nombre][0]
    asignar(a, email, plan_id=plan["id"])
    plus = c.get("/mi-plus").json["plus"]
    assert (plus["plan"], plus["tableros"]["limite"], plus["asistentes"]["limite"]) == (nombre, 5, 2)
    # Cambiar la versión cambia el cupo de quienes la tienen; borrarla conserva sus cantidades.
    a.post("/admin/planes", json={"id": plan["id"], "nombre": nombre, "tableros": 8, "asistentes": 3})
    assert c.get("/mi-plus").json["plus"]["tableros"]["limite"] == 8
    assert a.delete(f"/admin/planes/{plan['id']}").status_code == 200
    plus = c.get("/mi-plus").json["plus"]
    assert (plus["plan"], plus["tableros"]["limite"], plus["asistentes"]["limite"]) == (None, 8, 3)
    assert a.post("/admin/planes/asignar", json={"emails": [email], "plan_id": plan["id"]}).status_code == 404
    assert a.post("/admin/planes/asignar", json={"emails": []}).status_code == 400


def test_llamada_con_un_asistente(monkeypatch):
    """La respuesta es para oírla, y la imagen que se muestra solo va a modelos que ven."""
    c, email = nuevo_usuario()
    sql("INSERT INTO assistants (id, name, description, avatar_url, prompt, knowledge_base, is_public) VALUES ('a-voz', 'Voz', '', '', 'Eres experto.', '', 1) ON CONFLICT DO NOTHING RETURNING 1")
    pedidos = []

    class Respuesta:
        status_code = 200

        @staticmethod
        def json():
            return {"choices": [{"message": {"content": "Veo una factura."}}]}
    monkeypatch.setattr(ia.requests, "post", lambda url, json, **_: pedidos.append(json) or Respuesta)
    monkeypatch.setenv("GROQ_API_KEY", "x")
    foto = "data:image/jpeg;base64,/9j/4AAQSkZJRg=="
    base = {"assistant_id": "a-voz", "message": "¿Qué ves?", "voz": True}
    r = c.post("/chat/ask", json={**base, "imagen": foto}).json
    assert r["reply"] == r["vista"] == "Veo una factura."
    ver, responder = pedidos
    assert ver["model"] in ia.VEN_IMAGENES and ver["messages"][-1]["content"][1]["image_url"]["url"] == foto and "response_format" not in ver
    sistema = responder["messages"][0]["content"]
    assert responder["model"] == ia.MODELOS[0][1] and "<pantalla>\nVeo una factura." in sistema and ia.ESTILO_CHAT not in sistema
    # Los demás de la reunión usan esa descripción, sin volver a mirar la imagen.
    assert c.post("/chat/ask", json={**base, "vista": r["vista"]}).status_code == 200 and len(pedidos) == 3
    assert c.post("/chat/ask", json=base).status_code == 200
    assert pedidos[3]["messages"][-1]["content"] == "¿Qué ves?" and ia.SIN_VISTA in pedidos[3]["messages"][0]["content"]
    for mala in ("https://interno/foto.jpg", "data:image/svg+xml;base64,PHN2Zz4=", "data:image/jpeg;base64,PHN2Zz4=", ["x"]):
        assert c.post("/chat/ask", json={**base, "imagen": mala}).status_code == 400
    assert len(pedidos) == 4


def test_error_de_la_ia_dice_la_causa(monkeypatch):
    """Un modelo rechazado no significa que la clave esté mal, y un 400 se reintenta sin opciones adicionales."""
    monkeypatch.setenv("GROQ_API_KEY", "x")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    enviados = []

    def responde(codigo):
        def post(url, json, **_):
            enviados.append(json)
            return type("R", (), {"status_code": codigo, "text": "", "json": staticmethod(dict)})
        monkeypatch.setattr(ia.requests, "post", post)
        with pytest.raises(ia.ErrorIA) as error:
            ia.describir_imagen("data:image/jpeg;base64,x", "¿Qué ves?")
        return str(error.value)
    assert "no tiene permiso para usar el modelo qwen" in responde(403)
    assert "clave" in responde(401) and "límite" in responde(429)
    enviados.clear()
    assert "clave" not in responde(400)
    assert ["reasoning_effort" in e for e in enviados] == [True, False]


def test_voz_a_texto(monkeypatch):
    c, _ = nuevo_usuario()
    monkeypatch.setattr(ia, "transcribir", lambda contenido, nombre: f" Hola  desde {nombre}")
    subir = lambda quien, contenido: quien.post("/chat/voz", data={"audio": (io.BytesIO(contenido), "audio")})
    assert subir(c, b"\x1aE\xdf\xa3" + b"0" * 9).json["texto"] == "Hola desde audio.webm"
    assert subir(c, b"nada").status_code == 400
    assert subir(focux.app.test_client(), b"\x1aE\xdf\xa3").status_code == 401


def test_reunion_cada_asistente_habla_por_si_mismo():
    asistente = {"name": "Estratega", "prompt": "Eres estratega.", "knowledge_base": ""}
    historial = [{"sender": "user", "content": "¿Qué opinan?"}, {"sender": "ai", "nombre": "Comercial", "content": "Bajemos el precio."},
                 {"sender": "ai", "nombre": "Estratega", "content": "Prefiero mantenerlo."}]
    m = ia.mensajes_de_chat(asistente, historial, "¿Y entonces?", reunion=["Comercial", "Estratega"])
    assert "otros asistentes de IA: Comercial. Tú eres Estratega" in m[0]["content"]
    assert m[2] == {"role": "user", "content": "[Comercial]: Bajemos el precio."}
    assert m[3] == {"role": "assistant", "content": "Prefiero mantenerlo."}
    assert "reunión con" not in ia.mensajes_de_chat(asistente, historial, "Hola")[0]["content"]


def test_la_ia_recuerda_la_conversacion_reciente():
    historial = [{"sender": "user" if i % 2 == 0 else "ai", "content": f"mensaje {i} " + "x" * 200} for i in range(60)]
    m = ia.mensajes_de_chat({"prompt": "", "knowledge_base": ""}, historial, "sigue", extra="tablero")[1:-1]
    assert len(m) > 18 and m[-1]["content"].startswith("mensaje 59") and sum(len(x["content"]) for x in m) <= 5000
    numeros = [int(x["content"].split()[1]) for x in m]
    assert numeros == sorted(numeros)
