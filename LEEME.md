# FOCUX

## Subir los cambios a GitHub

1. Haz doble clic en `Subir a GitHub.bat`.
2. La primera vez, pega la dirección del repositorio (`https://github.com/usuario/repositorio`).
3. Escribe qué cambiaste y pulsa el botón. Solo dice que terminó cuando comprueba que GitHub recibió los archivos.

Necesitas tener instalados Python y Git en el computador.

## Variables que se configuran en Render (Environment)

| Nombre | Para qué sirve |
| --- | --- |
| `DATABASE_URL` | Base de datos PostgreSQL. Obligatoria. |
| `GROQ_API_KEY` | IA gratuita. Se crea en https://console.groq.com/keys |
| `GEMINI_API_KEY` | Opcional. Respaldo cuando se agota el límite de Groq. |
| `ADMIN_PASSWORD` | Contraseña del panel de administración. |
| `SECRET_KEY` | Recomendada. Un texto largo y aleatorio que firma las sesiones. |
| `TELEGRAM_BOT_TOKEN` | Opcional. Avisos por Telegram. |
| `TELEGRAM_TEST_CHAT_ID` | Opcional. Chat para la prueba de Telegram. |
| `IA_MAX_DIARIO` | Opcional. Usos de IA por usuario al día (40 si no se indica). |

## Archivos

- `app.py`: páginas, tableros, usuarios y chat en tiempo real.
- `rutas_extra.py`: documentos, notificaciones, Telegram y administración.
- `ia.py`: modelos de IA y textos que se les envían.
- `tablero_ia.py`: lo que los asistentes leen del tablero y los cambios que pueden proponer.
- `planes.py`: plus de IA, con las versiones y los cupos de tableros y asistentes de cada cuenta.
- `seguridad.py`: sesiones, contraseñas y límites de uso.
- `db.py`: conexiones a la base de datos.
- `avisos.py`: notificaciones.
- `mantenimiento.py`: estado de la base, limpieza de cuentas y señal de actividad.
- `static/focux.css`: colores de la marca. `portada.css`, `tablero.css`, `admin.css` y `planes.css` ajustan cada zona.

Si agregas clases nuevas de Tailwind en `templates/`, regenera los estilos:

    npx tailwindcss@3.4.17 -i estilos/tailwind.css -o static/tailwind.css --minify

## Pruebas

    pip install pytest
    DATABASE_URL_PRUEBAS=postgresql://... pytest tests

Usa siempre una base de datos de pruebas, nunca la real.
