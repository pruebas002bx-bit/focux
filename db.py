"""Conexión a PostgreSQL con reutilización de conexiones (pool)."""
import os
import threading
import time

import psycopg2
import psycopg2.extensions
import psycopg2.extras

MAX_INACTIVAS = int(os.getenv("DB_POOL_SIZE", "5"))
REVISAR_TRAS_SEGUNDOS = 30

_inactivas = []
_lock = threading.Lock()


def _esperar(conn, timeout=None):
    """Cede el turno a otros usuarios mientras PostgreSQL responde."""
    from gevent.socket import wait_read, wait_write
    while True:
        estado = conn.poll()
        if estado == psycopg2.extensions.POLL_OK:
            return
        if estado == psycopg2.extensions.POLL_READ:
            wait_read(conn.fileno(), timeout=timeout)
        elif estado == psycopg2.extensions.POLL_WRITE:
            wait_write(conn.fileno(), timeout=timeout)
        else:
            raise psycopg2.OperationalError(f"Estado inesperado de la conexión: {estado}")


psycopg2.extensions.set_wait_callback(_esperar)


class ConexionReutilizable(psycopg2.extensions.connection):
    """Al cerrarla vuelve al pool, sin transacciones a medias."""

    ultima_vez = 0.0

    def close(self):
        if self.closed:
            return
        try:
            self.rollback()
        except psycopg2.Error:
            super().close()
            return
        self.ultima_vez = time.monotonic()
        with _lock:
            if self not in _inactivas and len(_inactivas) < MAX_INACTIVAS:
                _inactivas.append(self)
                return
        super().close()

    def cerrar_de_verdad(self):
        super().close()


def _sigue_viva(conn):
    if conn.closed:
        return False
    if time.monotonic() - conn.ultima_vez < REVISAR_TRAS_SEGUNDOS:
        return True
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
        conn.rollback()
        return True
    except psycopg2.Error:
        conn.cerrar_de_verdad()
        return False


def get_db_connection():
    """Devuelve una conexión lista para usar. Hay que cerrarla con .close()."""
    while True:
        with _lock:
            conn = _inactivas.pop() if _inactivas else None
        if conn is None:
            break
        if _sigue_viva(conn):
            return conn

    url = os.getenv("DATABASE_URL")
    if not url:
        raise RuntimeError("Falta la variable DATABASE_URL en el archivo .env")
    conn = psycopg2.connect(
        url,
        connection_factory=ConexionReutilizable,
        cursor_factory=psycopg2.extras.DictCursor,
        connect_timeout=10,
    )
    # Compilar cada consulta (JIT) sirve en las que leen millones de filas. En las de FOCUX solo suma casi un segundo.
    with conn.cursor() as cur:
        cur.execute("SET jit = off")
    conn.commit()
    return conn
