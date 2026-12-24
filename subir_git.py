"""Asistente para subir FOCUX a GitHub con un botón.

Conecta la carpeta con el repositorio si hace falta, guarda los cambios, trae lo que haya
en GitHub y sube el resultado. Nunca sube el archivo .env y solo dice «Éxito» si GitHub
confirmó la subida.
"""
import os
import re
import shutil
import subprocess
import threading
import webbrowser

CARPETA = os.path.dirname(os.path.abspath(__file__))
ARCHIVO_CONTADOR = "contador.txt"
IGNORAR = [".env", "__pycache__/", "*.pyc", "venv/", ".venv/"]
MAX_MB = 100


class ErrorSubida(Exception):
    """Problema con una explicación que el usuario puede entender."""


# --- Git --------------------------------------------------------------------

def git(*args, revisar=True, tiempo=300):
    entorno = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C", "GIT_EDITOR": "true"}
    opciones = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}
    try:
        r = subprocess.run(
            ["git", "-c", f"safe.directory={CARPETA.replace(os.sep, '/')}", "-c", "core.quotepath=off", *args],
            cwd=CARPETA, env=entorno, stdin=subprocess.DEVNULL, capture_output=True,
            text=True, encoding="utf-8", errors="replace", timeout=tiempo, **opciones,
        )
    except subprocess.TimeoutExpired:
        raise ErrorSubida("GitHub tardó demasiado en responder. Revisa tu conexión e inténtalo de nuevo.")
    if revisar and r.returncode != 0:
        raise ErrorSubida(explicar(r.stderr or r.stdout))
    return r


def explicar(salida):
    """Traduce los errores habituales de Git."""
    texto = salida.lower()
    casos = [
        (("could not resolve host", "failed to connect", "unable to access", "connection"),
         "No hay conexión con GitHub. Revisa tu internet."),
        (("repository not found",),
         "GitHub no encuentra ese repositorio, o tu cuenta no tiene permiso para verlo. Revisa la dirección."),
        (("authentication failed", "could not read username", "permission denied", "403", "invalid username"),
         "GitHub no aceptó tu cuenta. Vuelve a pulsar el botón e inicia sesión en la ventana que se abre."),
        (("push protection", "gh013", "secret"),
         "GitHub bloqueó la subida porque detectó una clave dentro del código."),
        (("large files", "exceeds github's file size limit"),
         "Hay un archivo de más de 100 MB. GitHub no lo acepta."),
        (("protected branch", "gh006"),
         "La rama principal está protegida en GitHub y no admite subidas directas."),
        (("without `workflow` scope", "workflow` scope"),
         "Tu sesión de GitHub no puede cambiar la carpeta .github. Cierra la sesión de GitHub en el "
         "Administrador de credenciales de Windows y vuelve a intentarlo."),
    ]
    # Los casos concretos van antes que «unable to access», que aparece en casi todos.
    for pistas, mensaje in casos[1:] + casos[:1]:
        if any(p in texto for p in pistas):
            return mensaje
    return "Git devolvió un error:\n" + salida.strip()[-500:]


def es_repositorio():
    """True solo si esta carpeta es la raíz de un repositorio, no si está dentro de otro."""
    r = git("rev-parse", "--show-toplevel", revisar=False)
    return r.returncode == 0 and os.path.realpath(r.stdout.strip()) == os.path.realpath(CARPETA)


def direccion_actual():
    if not shutil.which("git") or not es_repositorio():
        return ""
    return git("remote", "get-url", "origin", revisar=False).stdout.strip()


def normalizar_url(url):
    url = url.strip().rstrip("/")
    m = re.fullmatch(r"(?:https?://)?(?:www\.)?github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?(?:/tree/.*)?", url)
    if m:
        return f"https://github.com/{m[1]}/{m[2]}.git"
    if re.fullmatch(r"git@github\.com:[\w.-]+/[\w.-]+", url):
        return url
    raise ErrorSubida("Escribe la dirección del repositorio, por ejemplo:\nhttps://github.com/tu-usuario/focux")


# --- Preparación ------------------------------------------------------------

def leer_contador():
    try:
        with open(os.path.join(CARPETA, ARCHIVO_CONTADOR), encoding="utf-8") as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return 0


def guardar_contador(numero):
    with open(os.path.join(CARPETA, ARCHIVO_CONTADOR), "w", encoding="utf-8") as f:
        f.write(str(numero))


def proteger_secretos():
    """Deja un .gitignore que Git sí entienda (el anterior estaba en UTF-16) con .env incluido."""
    ruta = os.path.join(CARPETA, ".gitignore")
    datos = b""
    if os.path.exists(ruta):
        with open(ruta, "rb") as f:
            datos = f.read()
    if datos.startswith((b"\xff\xfe", b"\xfe\xff")):
        texto = datos.decode("utf-16")
    else:
        texto = datos.decode("utf-8-sig", errors="replace")
    lineas = [linea.rstrip() for linea in texto.splitlines()]
    nuevas = lineas + [regla for regla in IGNORAR if regla not in lineas]
    contenido = ("\n".join(nuevas).strip("\n") + "\n").encode("utf-8")
    if contenido != datos:
        with open(ruta, "wb") as f:
            f.write(contenido)


def buscar_archivos_grandes():
    r = git("ls-files", "-z", "--cached", "--others", "--exclude-standard")
    for nombre in filter(None, r.stdout.split("\0")):
        ruta = os.path.join(CARPETA, nombre)
        if os.path.isfile(ruta) and os.path.getsize(ruta) > MAX_MB * 1024 * 1024:
            raise ErrorSubida(f"«{nombre}» pesa más de {MAX_MB} MB y GitHub no lo acepta. Sácalo de la carpeta.")


def rama_remota():
    """Rama principal en GitHub, o None si el repositorio está vacío."""
    salida = git("ls-remote", "--symref", "origin", "HEAD").stdout
    m = re.search(r"ref: refs/heads/(\S+)\s+HEAD", salida)
    return m[1] if m else None


def identificarse():
    if not git("config", "user.email", revisar=False).stdout.strip():
        git("config", "user.email", "focux@users.noreply.github.com")
    if not git("config", "user.name", revisar=False).stdout.strip():
        git("config", "user.name", "FOCUX")


# --- Subida -----------------------------------------------------------------

def subir(url, mensaje="", avisar=print):
    """Sube los cambios y devuelve un resumen. Lanza ErrorSubida si algo falla."""
    if not shutil.which("git"):
        raise ErrorSubida("Git no está instalado. Descárgalo de https://git-scm.com/download/win y reinicia.")
    url = normalizar_url(url)

    avisar("Revisando la carpeta…")
    if not es_repositorio():
        git("init", "-b", "main")
    if git("remote", "get-url", "origin", revisar=False).returncode != 0:
        git("remote", "add", "origin", url)
    elif git("remote", "get-url", "origin").stdout.strip() != url:
        git("remote", "set-url", "origin", url)
    for estado in ("rebase-merge", "rebase-apply", "MERGE_HEAD"):
        if os.path.exists(os.path.join(CARPETA, ".git", estado)):
            raise ErrorSubida("Quedó una mezcla de Git a medias. Termínala o cancélala antes de subir.")
    identificarse()
    proteger_secretos()

    avisar("Conectando con GitHub…")
    remota = rama_remota()
    rama = remota or "main"
    tiene_historial = git("rev-parse", "--verify", "HEAD", revisar=False).returncode == 0
    if remota:
        git("fetch", "origin", remota)
    if not tiene_historial:
        git("symbolic-ref", "HEAD", f"refs/heads/{rama}")
        if remota:
            # Carpeta descargada como ZIP: se une al historial de GitHub sin tocar tus archivos.
            git("reset", "--mixed", "FETCH_HEAD")
            faltan = [f for f in git("ls-files", "-z", "--deleted").stdout.split("\0") if f and f != ".env"]
            for nombre in faltan:
                git("checkout", "--", nombre)
    else:
        actual = git("rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
        if actual != rama:
            raise ErrorSubida(f"Estás en la rama «{actual}» y GitHub usa «{rama}». Cambia de rama antes de subir.")

    avisar("Guardando tus cambios…")
    buscar_archivos_grandes()
    if git("ls-files", ".env").stdout.strip():
        git("rm", "--cached", "--quiet", "--", ".env")
    git("add", "--all")
    numero = leer_contador()
    hay_cambios = git("diff", "--cached", "--quiet", revisar=False).returncode != 0
    if hay_cambios:
        guardar_contador(numero + 1)
        git("add", ARCHIVO_CONTADOR)
        titulo = f"{numero:02d}" + (f" - {mensaje.strip()}" if mensaje.strip() else "")
        confirmado = git("commit", "-m", titulo, revisar=False)
        if confirmado.returncode != 0:
            guardar_contador(numero)
            raise ErrorSubida(explicar(confirmado.stderr or confirmado.stdout))

    if remota and tiene_historial:
        avisar("Trayendo cambios de GitHub…")
        if git("rebase", "FETCH_HEAD", revisar=False).returncode != 0:
            conflictos = git("diff", "--name-only", "--diff-filter=U").stdout.split("\n")
            git("rebase", "--abort", revisar=False)
            lista = "\n".join(f"• {c}" for c in conflictos if c)
            raise ErrorSubida(
                "Alguien cambió en GitHub las mismas líneas que tú. No se perdió ni se subió nada.\n" + lista
            )

    if remota and git("rev-list", "--count", "FETCH_HEAD..HEAD").stdout.strip() == "0":
        return "No había cambios nuevos: GitHub ya está al día."

    avisar("Subiendo a GitHub…")
    git("push", "--set-upstream", "origin", f"HEAD:refs/heads/{rama}")
    en_github = git("ls-remote", "origin", f"refs/heads/{rama}").stdout.split()
    if not en_github or en_github[0] != git("rev-parse", "HEAD").stdout.strip():
        raise ErrorSubida("GitHub no confirmó la subida. Inténtalo de nuevo.")
    return f"Archivos subidos a la rama «{rama}» (versión {numero:02d})."


# --- Ventana ----------------------------------------------------------------

def abrir_ventana():
    import tkinter as tk
    from tkinter import ttk

    naranja, oscuro, gris, fondo = "#ea580c", "#1f2937", "#64748b", "#ffffff"
    v = tk.Tk()
    v.title("Focux · Subir a GitHub")
    v.configure(bg=fondo, padx=28, pady=24)
    v.resizable(False, False)

    tk.Label(v, text="Subir a GitHub", font=("Segoe UI", 18, "bold"), bg=fondo, fg=oscuro).pack(anchor="w")
    tk.Label(v, text=CARPETA, font=("Segoe UI", 9), bg=fondo, fg=gris, wraplength=420, justify="left").pack(
        anchor="w", pady=(2, 16))

    def campo(etiqueta, valor=""):
        tk.Label(v, text=etiqueta, font=("Segoe UI", 10, "bold"), bg=fondo, fg=oscuro).pack(anchor="w")
        entrada = tk.Entry(v, width=52, font=("Segoe UI", 10), relief="solid", bd=1)
        entrada.insert(0, valor)
        entrada.pack(anchor="w", ipady=6, pady=(4, 14))
        return entrada

    url = campo("Dirección del repositorio", direccion_actual())
    mensaje = campo("¿Qué cambiaste? (opcional)")

    boton = tk.Button(v, text="Subir cambios", font=("Segoe UI", 11, "bold"), bg=naranja, fg="white",
                      activebackground="#c2410c", activeforeground="white", relief="flat", cursor="hand2")
    boton.pack(fill="x", ipady=8)
    barra = ttk.Progressbar(v, mode="indeterminate")
    estado = tk.Label(v, text=f"Próxima versión: {leer_contador():02d}", font=("Segoe UI", 10), bg=fondo, fg=gris,
                      wraplength=420, justify="left")
    estado.pack(anchor="w", pady=(14, 0))
    enlace = tk.Label(v, text="Ver en GitHub", font=("Segoe UI", 10, "underline"), bg=fondo, fg=naranja, cursor="hand2")

    # Tk solo se puede tocar desde su propio hilo: el trabajo deja aquí sus avisos.
    pendientes = []

    def trabajar(direccion, nota):
        try:
            resultado = ("listo", subir(direccion, nota, lambda t: pendientes.append(("paso", t))))
        except ErrorSubida as e:
            resultado = ("error", str(e))
        except Exception as e:
            resultado = ("error", f"Error inesperado: {e}")
        pendientes.append(resultado)

    def revisar():
        while pendientes:
            tipo, texto = pendientes.pop(0)
            estado.config(text=texto, fg={"paso": gris, "listo": "#15803d", "error": "#b91c1c"}[tipo])
            if tipo != "paso":
                barra.stop()
                barra.pack_forget()
                boton.config(state="normal", text="Subir cambios")
                if tipo == "listo":
                    mensaje.delete(0, "end")
                    enlace.pack(anchor="w", pady=(6, 0))
                return
        v.after(100, revisar)

    def pulsar(_evento=None):
        if boton["state"] == "disabled":
            return
        boton.config(state="disabled", text="Subiendo…")
        enlace.pack_forget()
        barra.pack(fill="x", pady=(10, 0), before=estado)
        barra.start(12)
        threading.Thread(target=trabajar, args=(url.get(), mensaje.get()), daemon=True).start()
        revisar()

    def ver_en_github(_evento):
        webbrowser.open(re.sub(r"\.git$", "", normalizar_url(url.get())))

    boton.config(command=pulsar)
    v.bind("<Return>", pulsar)
    enlace.bind("<Button-1>", ver_en_github)
    v.mainloop()


if __name__ == "__main__":
    abrir_ventana()
