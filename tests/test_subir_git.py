"""Pruebas del asistente de subida contra un repositorio local que hace de GitHub."""
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import subir_git as sg  # noqa: E402


def correr(carpeta, *args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=carpeta, check=True,
                          capture_output=True, text=True).stdout


@pytest.fixture
def entorno(tmp_path, monkeypatch):
    """GitHub con .env ya publicado y una carpeta descargada como ZIP, sin .git."""
    remoto, otro, local = tmp_path / "remoto.git", tmp_path / "otro", tmp_path / "focux-main"
    correr(tmp_path, "init", "-q", "--bare", "-b", "main", str(remoto))
    correr(tmp_path, "clone", "-q", str(remoto), str(otro))
    (otro / "app.py").write_text("v1\n")
    (otro / ".env").write_text("CLAVE=1\n")
    (otro / "solo_en_github.txt").write_text("x\n")
    (otro / ".gitignore").write_bytes(".env\r\n".encode("utf-16"))
    correr(otro, "add", "-A", "-f")
    correr(otro, "commit", "-qm", "inicio")
    correr(otro, "push", "-q", "origin", "HEAD:main")
    local.mkdir()
    (local / "app.py").write_text("v2\n")
    (local / ".env").write_text("CLAVE=1\n")
    (local / ".gitignore").write_bytes(".env\r\n".encode("utf-16"))
    (local / "contador.txt").write_text("18")
    monkeypatch.setattr(sg, "CARPETA", str(local))
    monkeypatch.setattr(sg, "normalizar_url", lambda u: u)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "vacio"))
    return str(remoto), otro, local


def test_carpeta_zip_se_conecta_y_sube(entorno):
    remoto, _, local = entorno
    assert "18" in sg.subir(remoto, "mejoras")
    archivos = correr(remoto, "ls-tree", "--name-only", "main").split()
    assert ".env" not in archivos and "solo_en_github.txt" in archivos
    assert (local / ".env").exists()
    assert correr(remoto, "show", "main:app.py") == "v2\n"
    assert correr(remoto, "log", "--format=%s", "main").split("\n")[:2] == ["18 - mejoras", "inicio"]
    assert (local / "contador.txt").read_text() == "19"
    assert "al día" in sg.subir(remoto)


def test_integra_cambios_de_otra_persona(entorno):
    remoto, otro, local = entorno
    sg.subir(remoto)
    correr(otro, "pull", "-q", "origin", "main")
    (otro / "nuevo.txt").write_text("n")
    correr(otro, "add", "-A")
    correr(otro, "commit", "-qm", "ajeno")
    correr(otro, "push", "-q", "origin", "HEAD:main")
    (local / "app.py").write_text("v3\n")
    sg.subir(remoto)
    assert (local / "nuevo.txt").exists() and correr(remoto, "show", "main:app.py") == "v3\n"


def test_conflicto_no_pierde_nada(entorno):
    remoto, otro, local = entorno
    sg.subir(remoto)
    correr(otro, "pull", "-q", "origin", "main")
    (otro / "app.py").write_text("ajeno\n")
    correr(otro, "commit", "-qam", "ajeno")
    correr(otro, "push", "-q", "origin", "HEAD:main")
    (local / "app.py").write_text("mio\n")
    with pytest.raises(sg.ErrorSubida, match="app.py"):
        sg.subir(remoto)
    assert (local / "app.py").read_text() == "mio\n"
    assert not (local / ".git" / "rebase-merge").exists()


def test_error_no_se_anuncia_como_exito(entorno, tmp_path):
    with pytest.raises(sg.ErrorSubida):
        sg.subir(str(tmp_path / "no-existe.git"))


def test_repositorio_vacio(entorno, tmp_path):
    vacio = tmp_path / "vacio.git"
    correr(tmp_path, "init", "-q", "--bare", "-b", "main", str(vacio))
    sg.subir(str(vacio))
    assert ".env" not in correr(vacio, "ls-tree", "--name-only", "main").split()


def test_direccion():
    # Sin el parche del fixture: se prueba la función real.
    for u in ("https://github.com/a/focux", "github.com/a/focux/", "https://github.com/a/focux.git"):
        assert sg.normalizar_url(u) == "https://github.com/a/focux.git"
    with pytest.raises(sg.ErrorSubida):
        sg.normalizar_url("https://otro.com/a/b")
