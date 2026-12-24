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
| `BREVO_API_KEY` | Opcional. Envía los correos: confirmación de cuenta, cambio de contraseña, recordatorios y avisos. |
| `CORREO_REMITENTE` | Opcional. El correo que aparece como remitente. Tiene que estar verificado en Brevo. |
| `URL_PUBLICA` | Opcional. Solo si usas un dominio propio, por ejemplo `https://focux.co`. |
| `LIVEKIT_URL`, `LIVEKIT_API_KEY`, `LIVEKIT_API_SECRET` | Opcionales. Activan las videollamadas. Van las tres. |
| `TELEGRAM_BOT_TOKEN` | Opcional. Avisos por Telegram. |
| `TELEGRAM_TEST_CHAT_ID` | Opcional. Chat para la prueba de Telegram. |
| `IA_MAX_DIARIO` | Opcional. Usos de IA por usuario al día (40 si no se indica). |

## Activar los correos

1. Crea una cuenta gratuita en https://www.brevo.com (300 correos al día).
2. En «Senders» agrega y verifica el correo que será el remitente.
3. En «SMTP & API» crea una clave de API. Es `BREVO_API_KEY`.
4. En «Security», «Authorized IPs», desactiva el bloqueo de direcciones desconocidas para las claves de API: las de Render cambian.
5. Agrega `BREVO_API_KEY` y `CORREO_REMITENTE` en Render y espera a que reinicie.
6. En el panel de administración, entra a Configuración y envía una prueba.

Sin estas variables todo lo demás funciona, y las cuentas nuevas entran sin confirmar el correo.

## Activar las videollamadas

1. Crea una cuenta en https://cloud.livekit.io y un proyecto con el plan gratuito («Build»).
2. En el proyecto, entra a «Settings», «API keys», y crea una clave.
3. Copia en Render, en Environment, estos tres datos: `LIVEKIT_URL` (empieza por `wss://`), `LIVEKIT_API_KEY` y `LIVEKIT_API_SECRET`.
4. Espera a que Render reinicie. En el panel de administración, Configuración debe decir «Videollamadas: Activas».

El plan gratuito da 5.000 minutos al mes y cuenta los de cada persona: una hora entre 5 personas gasta 300. También tiene un límite de 50 GB de datos, por eso el video se envía en calidad media. Al agotarse, las llamadas nuevas fallan hasta el mes siguiente.

Las notas de la IA usan `GROQ_API_KEY`. En Chrome, Edge y Safari de computador, el navegador convierte la voz en texto. En los demás, incluidos los celulares, lo hace Groq, que permite unos 100 envíos de audio al día entre todas las cuentas. Focux no guarda el audio.

## Llamadas con los asistentes

No necesitan LiveKit. La voz la pone el navegador, y la IA es la misma del chat: `GROQ_API_KEY`, con `GEMINI_API_KEY` de respaldo. Cada respuesta cuenta como un uso de IA (`IA_MAX_DIARIO`). Cuando la persona muestra algo, un modelo que ve imágenes (`VEN_IMAGENES` en `ia.py`) la describe una vez por pregunta y con ese texto responden los asistentes; Focux no guarda la imagen. La cuenta de Groq debe tener permitido ese modelo.

## Espacio para archivos del chat

Las imágenes y los archivos se guardan en la base de datos, porque el disco gratuito de Render se borra en cada publicación. Las fotos se reducen antes de enviarlas, cada archivo puede pesar hasta 5 MB y solo los ven las personas de ese chat. Estos límites son opcionales y se cambian en Render, en Environment:

- `CHAT_MB_POR_CUENTA`: espacio de cada cuenta (50).
- `CHAT_MB_TOTAL`: espacio de todas las cuentas juntas (500). La base gratuita tiene 1 GB para todo.

## Archivos

- `app.py`: páginas, tableros, usuarios y chat en tiempo real.
- `rutas_extra.py`: documentos, notificaciones, Telegram y administración.
- `ia.py`: modelos de IA y textos que se les envían.
- `tablero_ia.py`: lo que los asistentes leen del tablero y los cambios que hacen cuando la persona los pide.
- `planes.py`: plus de IA, con las versiones y los cupos de tableros y asistentes de cada cuenta.
- `seguridad.py`: sesiones, contraseñas y límites de uso.
- `db.py`: conexiones a la base de datos.
- `avisos.py`: notificaciones, Telegram y correos. El diseño de los correos está en `templates/correo.html`.
- `cuenta.py`: recuperar la contraseña, confirmar el correo y elegir los avisos.
- `chat.py`: buscar personas, solicitudes para conectarse, chats individuales, grupos y chat del tablero, con archivos, tablas y mensajes fijados. Su pantalla está en `static/chat.js`.
- `reuniones.py`: videollamadas de los chats, permisos para entrar, notas y resumen de la IA. Su pantalla está en `static/llamada.js` y `static/llamada.css`, y `static/voz.js` pasa la voz a texto.
- `static/rostros.js`: personajes ilustrados de los asistentes y el movimiento de la boca.
- `static/reunion.js`: decide qué asistentes responden en una reunión.
- `static/llamada-asistente.js`: llamadas de voz con los asistentes, que también ven la pantalla o la cámara.
- `static/graficos.js`: tablas y gráficos del chat, y la ventana para crearlos.
- `cambios.py`: lo que pasa al guardar un tablero (papelera, menciones, repeticiones, dependencias y automatizaciones).
- `programadas.py`: recordatorios de cada mañana, resumen de los lunes y limpieza de la papelera.
- `herramientas.py`: Mi trabajo, papelera, calendario, importación, enlace de solo lectura y ayudas de IA.
- `importar.py`: lectura de archivos de Trello, Excel y CSV.
- `resumen.py`: datos y texto del resumen semanal.
- `static/herramientas.js`: las ventanas de esas funciones en el tablero.
- `mantenimiento.py`: estado de la base, limpieza de cuentas y señal de actividad.
- `static/focux.css`: colores de la marca. `portada.css`, `tablero.css`, `admin.css` y `planes.css` ajustan cada zona.

Si agregas clases nuevas de Tailwind en `templates/`, regenera los estilos:

    npx tailwindcss@3.4.17 -i estilos/tailwind.css -o static/tailwind.css --minify

## Pruebas

    pip install pytest
    DATABASE_URL_PRUEBAS=postgresql://... pytest tests

Usa siempre una base de datos de pruebas, nunca la real.
