/* Chat entre personas: búsqueda, solicitudes, conversaciones individuales, grupos y el chat del tablero.
   Tablero.html lo inicia y le pasa la conexión y las piezas comunes de herramientas.js.
   Las tablas y los gráficos se dibujan en graficos.js. */
function iniciarChat({ socket, vista, vistaTablero, tablero, abierto, horaCorta, llamadas, pedir, ventana, confirmado, avisar }) {
  const e = escaparHTML;
  const panel = vista.querySelector('#user-directory-container');
  const conversacion = vista.querySelector('#conversation-view-container');
  const trazo = d => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;
  const ICONO_GRUPO = trazo('<circle cx="9" cy="8" r="3.5"/><path d="M2.500 20a6.500 6.500 0 0113 0"/><path d="M16 4.700a3.500 3.500 0 010 6.600M18.500 14.200a6.500 6.500 0 013 5.8"/>');
  const RELACIONES = {
    ninguna: ['Conectar', 'conectar'],
    recibida: ['Aceptar', 'aceptar'],
    bloqueado: ['Desbloquear', 'desbloquear'],
  };

  let chats = [], solicitudes = [];
  let actual = null;         // conversación abierta en «Personales»
  let buscado = '', encontrados = null, errorBusqueda = '';
  let turnoLista = 0, turnoBusqueda = 0;
  let esperaLista, esperaBusqueda, esperaLeido;

  const ruta = c => `/chats/${c.tipo}/${c.id}`;
  const mismo = (a, b) => Boolean(a && b) && a.tipo === b.tipo && a.id === b.id;
  const foto = c => c.tipo === 'grupo' ? `<span class="fx-avatar grupo-chat">${ICONO_GRUPO}</span>` : avatarHTML(c.nombre);
  const llano = t => String(t || '').normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();
  const enMB = n => n < 1024 * 1024 ? `${Math.max(1, Math.round(n / 1024))} KB` : `${(n / 1024 / 1024).toFixed(1).replace('.', ',')} MB`;
  const cuantas = n => n === 1 ? '1 persona' : `${n} personas`;
  const contactos = () => chats.filter(c => c.tipo === 'persona' && c.conectado);

  // --- Lista de la izquierda ---

  panel.innerHTML = `
    <div class="chat-barra chat-buscador">
      <input type="search" class="chat-input-field" placeholder="Buscar personas" aria-label="Buscar por nombre o por correo completo" autocomplete="off" maxlength="80">
      <button type="button" class="chat-nuevo" data-nuevo-grupo>Nuevo grupo</button>
    </div>
    <div class="chat-lista"><p class="chat-cargando">Cargando…</p></div>`;
  const buscador = panel.querySelector('input');
  const lista = panel.querySelector('.chat-lista');

  function filaChat(c) {
    const quien = c.mio ? 'Tú: ' : c.tipo === 'grupo' && c.autor ? `${c.autor.split(' ')[0]}: ` : '';
    const detalle = c.ultimo ? quien + c.ultimo : c.tipo === 'grupo' ? cuantas(c.miembros) : c.correo;
    return `<button type="button" class="conversation-list-item ${mismo(c, actual) ? 'activo' : ''}" data-chat="${c.tipo}:${c.id}" data-clave="${c.tipo}:${c.id}">
      ${foto(c)}<span class="chat-item-texto"><strong>${e(c.nombre)}</strong><span>${e(detalle)}</span></span>
      <span class="chat-item-lado">${c.fecha ? `<time>${e(horaCorta(c.fecha))}</time>` : ''}${c.sin_leer ? `<b aria-label="${c.sin_leer} sin leer">${c.sin_leer}</b>` : ''}</span>
    </button>`;
  }

  function filaPersona(p, relacion) {
    const boton = RELACIONES[relacion];
    return `<div class="persona-fila persona-chat">${avatarHTML(p.nombre)}
      <span class="chat-item-texto"><strong>${e(p.nombre)}</strong><span>${e(p.correo)}</span></span>
      <span class="persona-acciones">
        ${boton ? `<button type="button" class="chat-nuevo" data-accion="${boton[1]}" data-persona="${p.id}" data-clave="${boton[1]}:${p.id}">${boton[0]}</button>` : '<em>Solicitud enviada</em>'}
        ${relacion === 'recibida' ? `<button type="button" class="chat-texto" data-accion="rechazar" data-persona="${p.id}" data-clave="rechazar:${p.id}">Rechazar</button>` : ''}
      </span></div>`;
  }

  const seccion = (titulo, filas) => filas.length ? `<section><h3>${e(titulo)}</h3>${filas.join('')}</section>` : '';
  const vacio = (titulo, texto) => `<div class="chat-vacio"><strong>${e(titulo)}</strong><p>${e(texto)}</p></div>`;

  function pintarLista() {
    const conFoco = lista.contains(document.activeElement) ? document.activeElement.dataset.clave : null;
    const recientes = chats.filter(c => c.fecha).sort((a, b) => b.fecha.localeCompare(a.fecha));
    const quietos = chats.filter(c => !c.fecha);
    let html;
    if (buscado.length < 2) {
      html = seccion('Solicitudes para conectarse', solicitudes.map(p => filaPersona(p, 'recibida')))
        + seccion('Conversaciones', recientes.map(filaChat))
        + seccion('Contactos', quietos.map(filaChat))
        || vacio('Aún no tienes contactos', 'Busca a una persona por su nombre o su correo y envíale una solicitud.');
    } else {
      const propios = [...recientes, ...quietos].filter(c => {
        const texto = llano(`${c.nombre} ${c.correo || ''}`);
        return llano(buscado).split(' ').every(p => texto.includes(p));
      });
      const otras = (encontrados || []).filter(p => p.relacion !== 'conectado');
      html = seccion('Tus chats', propios.map(filaChat)) + seccion('Otras personas en Focux', otras.map(p => filaPersona(p, p.relacion)));
      if (errorBusqueda) html += vacio('No se pudo buscar', errorBusqueda);
      else if (!encontrados) html += '<p class="chat-cargando">Buscando…</p>';
      else if (!html) html = vacio('No encontramos a nadie', 'Revisa el nombre o escribe su correo completo.');
    }
    lista.innerHTML = html;
    if (conFoco) lista.querySelector(`[data-clave="${conFoco}"]`)?.focus();
  }

  function pintarPendientes() {
    const total = chats.reduce((n, c) => n + c.sin_leer, 0) + solicitudes.length;
    const globo = document.getElementById('chat-total-unread-badge');
    globo.textContent = total > 99 ? '99+' : total;
    globo.classList.toggle('hidden', !total);
    document.getElementById('chat-mode-general').classList.toggle('con-novedad', total > 0);
  }

  async function recargar() {
    clearTimeout(esperaLista);
    const turno = ++turnoLista;
    let datos;
    try {
      datos = await pedir('/chats');
    } catch (error) {
      if (turno === turnoLista && !chats.length) lista.innerHTML = vacio('No se pudieron cargar tus chats', error.message);
      return;
    }
    if (turno !== turnoLista) return;
    ({ chats, solicitudes } = datos);
    pintarLista();
    pintarPendientes();
    if (!actual) return;
    const c = chats.find(x => mismo(x, actual));
    if (!c) {
      if (actual.tipo === 'grupo' || actual.relacion !== 'bloqueado') cerrar();
    } else if (c.conectado !== undefined && c.conectado !== actual.conectado
      || c.tipo === 'grupo' && (c.nombre !== actual.nombre || c.miembros !== actual.personas.length || c.administra !== actual.administra)) {
      abrir(actual, { seguir: true });
    }
  }

  function recargarPronto() {
    clearTimeout(esperaLista);
    esperaLista = setTimeout(recargar, 150);
  }

  async function buscar() {
    const turno = ++turnoBusqueda;
    let personas = null, fallo = '';
    try {
      ({ personas } = await pedir(`/chats/personas?q=${encodeURIComponent(buscado)}`));
    } catch (error) {
      fallo = error.message;
    }
    if (turno !== turnoBusqueda) return;
    encontrados = personas;
    errorBusqueda = fallo;
    pintarLista();
  }

  buscador.addEventListener('input', () => {
    buscado = buscador.value.trim();
    encontrados = null;
    errorBusqueda = '';
    turnoBusqueda++;
    clearTimeout(esperaBusqueda);
    if (buscado.length >= 2) esperaBusqueda = setTimeout(buscar, 300);
    pintarLista();
  });
  buscador.addEventListener('keydown', ev => {
    if (ev.key !== 'Escape' || !buscador.value) return;
    ev.stopPropagation(); // el primer Escape limpia la búsqueda; el segundo cierra el chat
    buscador.value = '';
    buscador.dispatchEvent(new Event('input'));
  });

  const CONFIRMACIONES = { conectar: 'Solicitud enviada.', quitar: 'Ya no están conectados.', bloquear: 'Bloqueaste a esta persona.', desbloquear: 'Desbloqueaste a esta persona.' };
  async function cambiarRelacion(personaId, accion) {
    const { relacion } = await pedir(`/chats/personas/${personaId}/${accion}`, { datos: {} });
    const p = encontrados?.find(x => x.id === personaId);
    if (p) p.relacion = relacion;
    await recargar();
    if (relacion === 'conectado' && (accion === 'aceptar' || accion === 'conectar')) await abrir({ tipo: 'persona', id: personaId });
    else if (CONFIRMACIONES[accion]) avisar(CONFIRMACIONES[accion]);
    if (actual?.tipo === 'persona' && actual.id === personaId && actual.relacion !== relacion) await abrir(actual, { seguir: true });
  }

  vista.addEventListener('click', async ev => {
    const chat = ev.target.closest('[data-chat]');
    if (chat) {
      const [tipo, id] = chat.dataset.chat.split(':');
      return abrir({ tipo, id: Number(id) });
    }
    if (ev.target.closest('[data-nuevo-grupo]')) return nuevoGrupo();
    const boton = ev.target.closest('[data-accion]');
    if (!boton) return;
    boton.disabled = true;
    try {
      await cambiarRelacion(Number(boton.dataset.persona), boton.dataset.accion);
    } catch (error) {
      avisar(error.message);
    }
    if (boton.isConnected) boton.disabled = false;
  });

  // --- Mensajes: lo mismo para personas, grupos y tableros ---

  const TIPOS_DE_ARCHIVO = 'image/png,image/jpeg,image/webp,image/gif,.pdf,.docx,.xlsx,.pptx,.txt,.csv';
  const MAX_ARCHIVO = 5 * 1024 * 1024, MAX_JUNTOS = 6;
  const ICONO_FIJAR = trazo('<path d="M12 17v5M8 3h8l-1 7 3 3v2H6v-2l3-3z"/>');
  const ICONO_ARCHIVO = trazo('<path d="M14 3H6a2 2 0 00-2 2v14a2 2 0 002 2h12a2 2 0 002-2V9z"/><path d="M14 3v6h6"/>');
  const PUNTOS = '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><circle cx="5" cy="12" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="19" cy="12" r="1.8"/></svg>';

  const menu = document.createElement('div');
  menu.id = 'menu-chat';
  menu.popover = 'auto';
  document.body.append(menu);
  /* `opciones`: [texto, función, peligrosa]. Las peligrosas piden un segundo clic. */
  function abrirMenu(boton, opciones) {
    menu.replaceChildren(...opciones.map(([texto, alPulsar, peligrosa]) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.textContent = texto;
      if (peligrosa) b.className = 'peligro';
      b.addEventListener('click', () => {
        if (peligrosa && !confirmado(b, peligrosa)) return;
        menu.hidePopover();
        alPulsar();
      });
      return b;
    }));
    menu.showPopover();
    const lugar = boton.getBoundingClientRect();
    const abajo = lugar.bottom + 6 + menu.offsetHeight < innerHeight;
    menu.style.top = `${abajo ? lugar.bottom + 6 : Math.max(8, lugar.top - menu.offsetHeight - 6)}px`;
    menu.style.left = `${Math.max(8, Math.min(lugar.left, innerWidth - menu.offsetWidth - 8))}px`;
  }

  /* Reduce las fotos antes de enviarlas. De paso les quita la ubicación y otros datos ocultos. */
  async function prepararArchivo(archivo) {
    if (!archivo.type.startsWith('image/')) {
      if (archivo.size > MAX_ARCHIVO) throw new Error(`«${archivo.name}» pesa ${enMB(archivo.size)}. El máximo es de 5 MB.`);
      return { archivo, nombre: archivo.name };
    }
    let imagen;
    try {
      imagen = await createImageBitmap(archivo);
    } catch {
      throw new Error(`No se pudo abrir «${archivo.name}». Usa una imagen JPG, PNG, WebP o GIF.`);
    }
    let { width: ancho, height: alto } = imagen, listo = archivo;
    if (archivo.type !== 'image/gif') { // un GIF perdería la animación
      const escala = Math.min(1, 1600 / Math.max(ancho, alto));
      [ancho, alto] = [Math.max(1, Math.round(ancho * escala)), Math.max(1, Math.round(alto * escala))];
      const lienzo = Object.assign(document.createElement('canvas'), { width: ancho, height: alto });
      lienzo.getContext('2d').drawImage(imagen, 0, 0, ancho, alto);
      listo = await new Promise(si => lienzo.toBlob(si, 'image/webp', .82));
      // Safari no crea WebP y entrega un PNG, que en fotos pesa mucho más.
      if (listo?.type !== 'image/webp') {
        const c = lienzo.getContext('2d');
        c.globalCompositeOperation = 'destination-over';
        c.fillStyle = '#fff';
        c.fillRect(0, 0, ancho, alto);
        listo = await new Promise(si => lienzo.toBlob(si, 'image/jpeg', .82));
      }
    }
    imagen.close();
    if (!listo || listo.size > MAX_ARCHIVO) throw new Error(`«${archivo.name}» es muy pesada. El máximo es de 5 MB.`);
    return { archivo: listo, nombre: archivo.name || 'imagen', ancho, alto, url: URL.createObjectURL(listo) };
  }

  const enlazado = texto => e(texto).replace(/https?:\/\/[^\s<]+/g, u => `<a href="${u}" target="_blank" rel="noopener noreferrer">${u}</a>`);
  const rutaArchivo = a => `/chats/archivos/${encodeURIComponent(a.archivo)}`;

  /* Lo que lleva un mensaje dentro de la burbuja: imagen, archivo, tabla y texto. */
  function contenidoDe(m, acciones) {
    const partes = [];
    const a = m.adjunto, texto = String(m.texto || '').trim();
    const poner = html => { const t = document.createElement('template'); t.innerHTML = html; partes.push(...t.content.childNodes); };
    if (a?.tipo === 'imagen') {
      const escala = Math.min(1, 300 / (a.ancho || 300), 300 / (a.alto || 300));
      poner(`<a class="foto" href="${rutaArchivo(a)}" target="_blank" rel="noopener"><img src="${rutaArchivo(a)}" alt="${e(a.nombre)}" loading="lazy"${a.ancho && a.alto ? ` width="${Math.round(a.ancho * escala)}" height="${Math.round(a.alto * escala)}"` : ''}></a>`);
    } else if (a?.tipo === 'archivo') {
      poner(`<a class="archivo" href="${rutaArchivo(a)}" download="${e(a.nombre)}">${ICONO_ARCHIVO}<span><b>${e(a.nombre)}</b><small>${enMB(a.peso)}</small></span></a>`);
    } else if (a?.tipo === 'tabla') {
      partes.push(fichaTabla(a, acciones));
    } else if (a?.tipo === 'reunion') {
      poner(llamadas.ficha(a));
    }
    if (/^https?:\/\/\S+\.(jpe?g|gif|png|webp)$/i.test(texto) && !a) poner(`<a class="foto" href="${e(texto)}" target="_blank" rel="noopener noreferrer"><img src="${e(texto)}" alt="Imagen enviada" loading="lazy" referrerpolicy="no-referrer"></a>`);
    else if (texto) poner(`<span class="texto">${enlazado(texto)}</span>`);
    return partes;
  }

  const enUnaLinea = m => m.texto || ({ imagen: 'Imagen', archivo: m.adjunto?.nombre, reunion: m.adjunto?.titulo || 'Videollamada' }[m.adjunto?.tipo]
    ?? `${m.adjunto?.vista === 'tabla' ? 'Tabla' : 'Gráfico'}${m.adjunto?.titulo ? `: ${m.adjunto.titulo}` : ''}`);
  const comoTexto = m => [m.adjunto?.tipo === 'tabla' ? [m.adjunto.columnas, ...m.adjunto.filas].map(f => f.join('\t')).join('\n') : '', m.texto].filter(Boolean).join('\n');

  /* Una conversación dentro de `raiz`. `cabecera(chat)` devuelve lo que va arriba de los mensajes. */
  function crearHilo({ raiz, cabecera = () => '', alPintar = () => {}, alCambiar = () => {}, alFallar = () => {}, idCampo = '', invitacion, vacioDe }) {
    let chat = null, mensajes = [], fijados = [], hayMas = false;
    let enCamino = null;   // mensajes que llegan mientras se abre la conversación
    let turno = 0, listos = [], enviando = false, ventanaFijados = null;
    const $ = s => raiz.querySelector(s);
    const caja = () => $('.chat-mensajes');
    const campo = () => $('.chat-form input[type=text]');
    const alFinal = () => { caja().scrollTop = caja().scrollHeight; };

    function fila(m, anterior) {
      const f = document.createElement(m.nota ? 'p' : 'div');
      f.dataset.id = m.id;
      if (m.nota) {
        f.className = 'chat-nota';
        f.textContent = m.texto;
        return f;
      }
      const seguido = anterior && !anterior.nota && anterior.mio === m.mio && anterior.autor?.id === m.autor?.id;
      const nombre = m.autor?.nombre || 'Usuario';
      f.className = `burbuja-fila ${m.mio ? 'mia' : ''} ${seguido ? 'seguida' : ''}`;
      f.innerHTML = `${m.mio ? '' : avatarHTML(nombre)}
        <div class="burbuja-grupo">${m.mio || seguido ? '' : `<span class="burbuja-nombre">${e(nombre)}</span>`}<div class="burbuja"></div></div>
        <button type="button" class="burbuja-mas" aria-label="Opciones del mensaje">${PUNTOS}</button>`;
      const burbuja = f.querySelector('.burbuja');
      if (m.adjunto?.tipo === 'tabla') { burbuja.classList.add('con-tabla'); f.classList.add('ancha'); }
      if (m.adjunto?.tipo === 'reunion') burbuja.classList.add('con-tabla');
      if (m.adjunto?.tipo === 'imagen') burbuja.classList.add('imagen');
      burbuja.append(...contenidoDe(m));
      burbuja.insertAdjacentHTML('beforeend', `<time>${m.fijado ? `<span class="marca-fijado" title="Fijado">${ICONO_FIJAR}</span>` : ''}${e(horaCorta(m.fecha))}</time>`);
      return f;
    }

    function pintarMensajes() {
      const nuevos = mensajes.map((m, i) => fila(m, mensajes[i - 1]));
      if (hayMas) {
        const boton = Object.assign(document.createElement('button'), { type: 'button', className: 'chat-texto chat-anteriores', textContent: 'Ver mensajes anteriores' });
        boton.dataset.anteriores = '';
        nuevos.unshift(boton);
      }
      caja().replaceChildren(...nuevos);
      if (!mensajes.length) caja().innerHTML = vacio('Empieza la conversación', vacioDe(chat));
      alCambiar(mensajes);
    }

    function repintarSinMover() {
      const c = caja(), desdeAbajo = c.scrollHeight - c.scrollTop;
      pintarMensajes();
      c.scrollTop = c.scrollHeight - desdeAbajo;
    }

    function pie() {
      if (chat.conectado) {
        return `<form class="chat-form"><div class="adjuntos" hidden></div>
          <button type="button" class="chat-boton" data-adjuntar aria-label="Enviar un archivo, una tabla o un gráfico" title="Archivo, tabla o gráfico">${trazo('<path d="M12 5v14M5 12h14"/>')}</button>
          <input type="file" accept="${TIPOS_DE_ARCHIVO}" multiple hidden>
          <input type="text"${idCampo ? ` id="${idCampo}"` : ''} class="chat-input-field" placeholder="${e(invitacion)}" aria-label="Mensaje" autocomplete="off" maxlength="4000">
          <button type="submit" class="chat-send-btn" aria-label="Enviar">${trazo('<path d="M22 2L11 13M22 2l-7 20-4-9-9-4 20-7z"/>')}</button></form>`;
      }
      const textos = {
        ninguna: 'Para seguir escribiéndose, tienen que conectarse.',
        enviada: 'Enviaste una solicitud. Podrás escribir cuando la acepte.',
        recibida: 'Esta persona quiere conectarse contigo.',
        bloqueado: 'Bloqueaste a esta persona.',
      };
      const boton = RELACIONES[chat.relacion];
      return `<div class="chat-form sin-conexion"><p>${textos[chat.relacion]}</p>${boton ? `<button type="button" class="chat-nuevo" data-accion="${boton[1]}" data-persona="${chat.id}">${boton[0]}</button>` : ''}</div>`;
    }

    /* `seguir` actualiza la conversación que ya está abierta sin perder lo que la persona escribe. */
    async function abrir(destino, { seguir = false } = {}) {
      const mio = ++turno;
      enCamino = [];
      let datos;
      try {
        datos = await pedir(ruta(destino));
      } catch (error) {
        if (mio === turno) { enCamino = null; alFallar(error, destino, seguir); }
        return;
      }
      if (mio !== turno) return;
      seguir &&= mismo(chat, datos.chat);
      const borrador = seguir && campo() ? { texto: campo().value, foco: document.activeElement === campo() } : null;
      const sitio = seguir && caja() ? caja().scrollHeight - caja().scrollTop : null;
      if (!seguir) soltarAdjuntos();
      chat = datos.chat;
      ({ mensajes, fijados, hay_mas: hayMas } = datos);
      raiz.innerHTML = `${cabecera(chat)}<div class="chat-fijados" hidden></div><div class="chat-mensajes"></div>${pie()}`;
      pintarMensajes();
      pintarFijados();
      pintarAdjuntos();
      if (sitio === null) alFinal();
      else caja().scrollTop = caja().scrollHeight - sitio;
      const pendientes = enCamino;
      enCamino = null;
      pendientes.filter(d => mismo(d, chat)).forEach(d => sumar(d.mensaje));
      if (borrador && campo()) campo().value = borrador.texto;
      if (campo() && raiz.offsetParent && (borrador ? borrador.foco : !seguir && window.innerWidth > 760)) campo().focus();
      alPintar(chat, seguir);
    }

    function sumar(m) {
      if (mensajes.some(x => x.id === m.id)) return;
      const c = caja(), cerca = c.scrollHeight - c.scrollTop - c.clientHeight < 160;
      c.querySelector('.chat-vacio')?.remove();
      c.append(fila(m, mensajes.at(-1)));
      mensajes.push(m);
      alCambiar(mensajes);
      if (m.mio || cerca) alFinal();
    }

    const h = {
      get chat() { return chat; },
      es: datos => mismo(datos, chat),
      abrir,
      llega(datos) {
        enCamino?.push(datos);
        if (h.es(datos)) sumar(datos.mensaje);
      },
      editar(m) {
        const cambiar = lista => lista.map(x => x.id === m.id ? m : x);
        mensajes = cambiar(mensajes);
        fijados = cambiar(fijados);
        repintarSinMover();
        pintarFijados();
      },
      borrar(id) {
        mensajes = mensajes.filter(m => m.id !== id);
        fijados = fijados.filter(m => m.id !== id);
        repintarSinMover();
        pintarFijados();
      },
      async fijar(id, fijado) {
        const m = mensajes.find(x => x.id === id);
        if (m) m.fijado = fijado;
        repintarSinMover();
        const de = chat;
        const datos = await pedir(`${ruta(de)}/fijados`).catch(() => null);
        if (!datos || de !== chat) return;
        fijados = datos.fijados;
        pintarFijados();
      },
      vaciar() {
        mensajes = [];
        fijados = [];
        hayMas = false;
        pintarMensajes();
        pintarFijados();
      },
      cerrar() {
        turno++;
        chat = enCamino = null;
        soltarAdjuntos();
      },
    };

    // Mensajes anteriores

    async function verAnteriores(boton) {
      boton.disabled = true;
      const de = chat;
      try {
        const datos = await pedir(`${ruta(de)}?antes=${mensajes[0].id}`);
        if (de !== chat) return;
        mensajes.unshift(...datos.mensajes);
        hayMas = datos.hay_mas;
        repintarSinMover();
      } catch (error) {
        avisar(error.message);
        boton.disabled = false;
      }
    }

    // Fijados

    function pintarFijados() {
      const barra = $('.chat-fijados');
      barra.hidden = !fijados.length;
      if (fijados.length) barra.innerHTML = `<button type="button">${ICONO_FIJAR}<span><b>${fijados.length === 1 ? 'Mensaje fijado' : `${fijados.length} mensajes fijados`}</b> ${e(enUnaLinea(fijados[0]))}</span><em>Ver</em></button>`;
      if (ventanaFijados?.d.isConnected) llenarFijados();
    }

    function verFijados() {
      ventanaFijados = ventana('Mensajes fijados', '', { ancha: true });
      llenarFijados();
    }

    function llenarFijados() {
      const v = ventanaFijados;
      if (!fijados.length) { v.contenido.innerHTML = '<p class="vacio">No hay mensajes fijados en este chat.</p>'; return; }
      v.contenido.replaceChildren(...fijados.map(m => {
        const caso = document.createElement('article');
        caso.className = 'fijado';
        caso.innerHTML = `<header><b>${m.mio ? 'Tú' : e(m.autor?.nombre || 'Usuario')}</b><time>${e(horaCorta(m.fecha))}</time>${chat.conectado ? '<button type="button" class="secundario">Quitar</button>' : ''}</header>`;
        caso.append(...contenidoDe(m));
        caso.querySelector('header button')?.addEventListener('click', ev => v.trabajar(ev.currentTarget, 'Quitando…', () => mandarFijar(m, false)));
        return caso;
      }));
    }

    const mandarFijar = (m, fijar) => pedir(`${ruta(chat)}/mensajes/${m.id}/fijar`, { datos: { fijar } });

    // Opciones de cada mensaje

    function opcionesDe(m) {
      const conAviso = tarea => async () => { try { await tarea(); } catch (error) { avisar(error.message); } };
      const deTabla = m.adjunto?.tipo === 'tabla';
      const lista = [];
      if (chat.conectado) lista.push([m.fijado ? 'Quitar de fijados' : 'Fijar', conAviso(() => mandarFijar(m, !m.fijado))]);
      if (deTabla && m.mio && chat.conectado) lista.push(['Editar', () => editarTabla(m)]);
      if (deTabla) lista.push(['Enviar a otro chat', () => compartir(m.adjunto)]);
      if (m.adjunto?.notas === 'listo') lista.push(['Ver notas', () => llamadas.verNotas(m.adjunto.reunion)]);
      if (deTabla || m.texto) lista.push([deTabla ? 'Copiar datos' : 'Copiar texto', conAviso(async () => { await navigator.clipboard.writeText(comoTexto(m)); avisar(deTabla ? 'Datos copiados. Puedes pegarlos en Excel.' : 'Texto copiado.'); })]);
      if (m.mio || chat.administra) lista.push(['Borrar', conAviso(() => pedir(`${ruta(chat)}/mensajes/${m.id}`, { method: 'DELETE' })), '¿Borrar para todos?']);
      return lista;
    }

    function editarTabla(m) {
      const de = chat;
      editorDeTabla({ ventana, inicial: m.adjunto, titulo: 'Editar', principal: 'Guardar cambios', alGuardar: tabla => pedir(`${ruta(de)}/mensajes/${m.id}`, { method: 'PATCH', datos: { tabla } }) });
    }

    function nuevaTabla(vistaInicial) {
      const de = chat;
      editorDeTabla({ ventana, inicial: { vista: vistaInicial }, titulo: vistaInicial === 'tabla' ? 'Nueva tabla' : 'Nuevo gráfico', principal: 'Enviar', alGuardar: tabla => mandar(de, { datos: { tabla } }) });
    }

    // Envío

    function pintarAdjuntos() {
      const zona = $('.adjuntos');
      if (!zona) return;
      zona.hidden = !listos.length;
      zona.innerHTML = listos.map((a, i) => `<div class="adjunto">${a.url ? `<img src="${a.url}" alt="">` : ICONO_ARCHIVO}<span><b>${e(a.nombre)}</b><small>${enviando ? 'Enviando…' : enMB(a.archivo.size)}</small></span><button type="button" data-soltar="${i}" aria-label="Quitar ${e(a.nombre)}"${enviando ? ' disabled' : ''}>×</button></div>`).join('');
      $('.chat-send-btn').disabled = $('[data-adjuntar]').disabled = enviando;
    }

    function soltarAdjuntos() {
      listos.forEach(a => a.url && URL.revokeObjectURL(a.url));
      listos = [];
      pintarAdjuntos();
    }

    async function adjuntar(archivos) {
      const de = chat;
      for (const archivo of archivos) {
        if (listos.length >= MAX_JUNTOS) { avisar(`Puedes enviar hasta ${MAX_JUNTOS} archivos a la vez.`); break; }
        try {
          const listo = await prepararArchivo(archivo);
          if (de !== chat) return;
          listos.push(listo);
          pintarAdjuntos();
        } catch (error) {
          avisar(error.message);
        }
      }
      if (window.innerWidth > 760) campo()?.focus();
    }

    /* El mensaje se pinta con la respuesta; si también llega por la conexión en vivo, no se repite. */
    async function mandar(destino, opciones) {
      const { mensaje } = await pedir(ruta(destino), opciones);
      if (h.es(destino)) sumar(mensaje);
      if (destino.tipo !== 'tablero') recargarPronto();
    }

    async function enviar() {
      const c = campo(), texto = c.value.trim(), destino = chat;
      if (enviando || !texto && !listos.length) return;
      c.value = '';
      let pendiente = texto;
      try {
        if (!listos.length) { await mandar(destino, { datos: { texto } }); return; }
        enviando = true;
        pintarAdjuntos();
        while (listos.length && h.es(destino)) {
          const a = listos[0], cuerpo = new FormData();
          cuerpo.append('archivo', a.archivo, a.nombre);
          cuerpo.append('texto', pendiente);
          cuerpo.append('ancho', a.ancho || '');
          cuerpo.append('alto', a.alto || '');
          await mandar(destino, { method: 'POST', body: cuerpo });
          pendiente = '';
          if (listos[0] === a) { if (a.url) URL.revokeObjectURL(a.url); listos.shift(); }
          pintarAdjuntos();
        }
      } catch (error) {
        avisar(error.message);
        if (h.es(destino) && campo() && !campo().value) campo().value = pendiente;
        recargarPronto();
      } finally {
        enviando = false;
        if (chat) pintarAdjuntos();
      }
    }

    raiz.addEventListener('submit', ev => { ev.preventDefault(); enviar(); });
    raiz.addEventListener('change', ev => {
      if (ev.target.type !== 'file') return;
      const archivos = [...ev.target.files];
      ev.target.value = '';
      adjuntar(archivos);
    });
    raiz.addEventListener('click', ev => {
      const unirse = ev.target.closest('[data-unirse]'), notas = ev.target.closest('[data-ver-notas]');
      if (unirse) return llamadas.llamar(chat, unirse.dataset.unirse);
      if (notas) return llamadas.verNotas(notas.dataset.verNotas);
      const mas = ev.target.closest('.burbuja-mas'), soltar = ev.target.closest('[data-soltar]'), clip = ev.target.closest('[data-adjuntar]');
      if (mas) {
        const m = mensajes.find(x => String(x.id) === mas.closest('[data-id]').dataset.id);
        if (m) abrirMenu(mas, opcionesDe(m));
      } else if (soltar) {
        const [a] = listos.splice(Number(soltar.dataset.soltar), 1);
        if (a?.url) URL.revokeObjectURL(a.url);
        pintarAdjuntos();
      } else if (clip) {
        abrirMenu(clip, [['Imagen o archivo', () => $('input[type=file]').click()], ['Tabla', () => nuevaTabla('tabla')], ['Gráfico', () => nuevaTabla('barras')]]);
      } else if (ev.target.closest('.chat-fijados')) verFijados();
      else if (ev.target.closest('[data-anteriores]')) verAnteriores(ev.target.closest('[data-anteriores]'));
    });
    const traeArchivos = datos => [...(datos?.types || [])].includes('Files');
    raiz.addEventListener('paste', ev => {
      // Excel copia las celdas también como imagen: si hay texto, se pega el texto.
      if (!chat?.conectado || !ev.clipboardData.files.length || ev.clipboardData.getData('text')) return;
      ev.preventDefault();
      adjuntar([...ev.clipboardData.files]);
    });
    raiz.addEventListener('dragover', ev => {
      if (!chat?.conectado || !traeArchivos(ev.dataTransfer)) return;
      ev.preventDefault();
      raiz.classList.add('soltando');
    });
    raiz.addEventListener('dragleave', ev => { if (!raiz.contains(ev.relatedTarget)) raiz.classList.remove('soltando'); });
    raiz.addEventListener('drop', ev => {
      raiz.classList.remove('soltando');
      if (!chat?.conectado || !traeArchivos(ev.dataTransfer)) return;
      ev.preventDefault();
      adjuntar([...ev.dataTransfer.files]);
    });
    return h;
  }

  // --- Conversación de «Personales» ---

  const botonDeLlamar = `<button type="button" class="chat-llamar" data-llamar aria-label="Videollamada">${llamadas.icono}<span>Videollamada</span></button>`;
  /* Si hay una llamada en curso, el botón invita a entrar. */
  const enElBoton = boton => mensajes => {
    const activa = mensajes.some(m => m.adjunto?.tipo === 'reunion' && m.adjunto.activa), b = boton();
    b?.classList.toggle('en-curso', activa);
    if (b) b.querySelector('span').textContent = activa ? 'Unirme a la llamada' : 'Videollamada';
  };

  const hiloPersonal = crearHilo({
    raiz: conversacion,
    invitacion: 'Escribe un mensaje',
    vacioDe: c => c.tipo === 'grupo' ? 'Los mensajes los ven todas las personas del grupo.' : `Solo tú y ${c.nombre} verán estos mensajes.`,
    cabecera: c => `<div class="chat-cabecera">
        <button type="button" id="back-to-chats" class="chat-boton" aria-label="Volver a los chats">${trazo('<path d="M15 18l-6-6 6-6"/>')}</button>
        ${foto(c)}<div class="chat-item-texto"><strong>${e(c.nombre)}</strong><span>${e(c.tipo === 'grupo' ? c.personas.map(p => p.yo ? 'Tú' : p.nombre).join(', ') : c.correo)}</span></div>
        ${c.conectado ? botonDeLlamar : ''}<button type="button" class="chat-texto" data-opciones>${c.tipo === 'grupo' ? 'Ver grupo' : 'Opciones'}</button>
      </div>`,
    alPintar(c) {
      actual = c;
      vista.classList.add('conversando');
      pintarLista();
    },
    alCambiar: enElBoton(() => conversacion.querySelector('[data-llamar]')),
    alFallar: error => avisar(error.message),
  });
  vistaTablero.parentElement.querySelector('.chat-barra #open-active-users').insertAdjacentHTML('beforebegin', botonDeLlamar);
  const hiloTablero = crearHilo({
    alCambiar: enElBoton(() => vistaTablero.parentElement.querySelector('[data-llamar]')),
    raiz: vistaTablero,
    idCampo: 'board-chat-input',
    invitacion: 'Escribe al equipo del tablero',
    vacioDe: () => 'Los mensajes los ven todas las personas del tablero.',
    alFallar(error, destino, seguir) { if (!seguir) { hiloTablero.cerrar(); vistaTablero.innerHTML = vacio('No se pudo cargar el chat', error.message); } },
  });
  const hilos = [hiloPersonal, hiloTablero];
  const abrir = (chat, opciones) => hiloPersonal.abrir(chat, opciones);

  function sinConversacion() {
    conversacion.innerHTML = vacio('Elige una conversación', 'También puedes buscar a una persona o crear un grupo.');
  }

  function cerrar() {
    actual = null;
    hiloPersonal.cerrar();
    vista.classList.remove('conversando');
    sinConversacion();
    pintarLista();
  }

  conversacion.addEventListener('click', ev => {
    if (ev.target.closest('#back-to-chats')) cerrar();
    else if (ev.target.closest('[data-llamar]')) llamadas.llamar(actual);
    else if (ev.target.closest('[data-opciones]')) (actual.tipo === 'grupo' ? verGrupo : opcionesDePersona)();
  });

  vistaTablero.parentElement.addEventListener('click', ev => {
    if (ev.target.closest('[data-llamar]') && hiloTablero.chat) llamadas.llamar(hiloTablero.chat);
  });

  /* Marca como leída la conversación que la persona está viendo. */
  function marcarLeido() {
    clearTimeout(esperaLeido);
    esperaLeido = setTimeout(() => {
      if (actual && abierto() && document.visibilityState === 'visible') pedir(`${ruta(actual)}/leido`, { datos: {} }).catch(() => {});
    }, 300);
  }
  const pendienteEnActual = () => actual && chats.some(c => mismo(c, actual) && c.sin_leer);
  const alAbrir = () => { if (pendienteEnActual()) marcarLeido(); };
  document.addEventListener('visibilitychange', alAbrir);

  // --- Ventanas ---

  const casillas = personas => personas.map(p => `<li data-nombre="${e(llano(p.nombre))}"><label class="casilla"><input type="checkbox" name="persona" value="${p.id}">${avatarHTML(p.nombre)}<span><b>${e(p.nombre)}</b><small>${e(p.correo)}</small></span></label></li>`).join('');
  const elegidas = v => v.$$('[name=persona]:checked').map(c => Number(c.value));
  const eleccion = personas => `${personas.length > 6 ? '<input type="search" data-filtrar placeholder="Buscar entre tus contactos" aria-label="Buscar entre tus contactos">' : ''}<ul class="filas elegir">${casillas(personas)}</ul>`;
  function conFiltro(v) {
    const filtro = v.$('[data-filtrar]');
    filtro?.addEventListener('input', () => v.$$('.elegir li').forEach(li => { li.hidden = !li.dataset.nombre.includes(llano(filtro.value.trim())); }));
    filtro?.addEventListener('keydown', ev => { if (ev.key === 'Enter') ev.preventDefault(); });
  }

  function nuevoGrupo() {
    const personas = contactos();
    if (!personas.length) {
      ventana('Nuevo grupo', '<p class="vacio">Todavía no tienes contactos. Busca a una persona por su nombre o su correo y envíale una solicitud. Cuando la acepte, podrás agregarla a un grupo.</p>');
      return;
    }
    const v = ventana('Nuevo grupo', `
      <label>Nombre del grupo<input name="nombre" maxlength="60" required autocomplete="off" placeholder="Por ejemplo, Equipo de ventas"></label>
      <div class="grupo"><h4>Personas</h4>${eleccion(personas)}</div>`, {
      principal: 'Crear grupo',
      alEnviar: () => v.trabajar(v.$('.principal'), 'Creando…', async () => {
        const { id } = await pedir('/chats/grupos', { datos: { nombre: v.$('[name=nombre]').value, personas: elegidas(v) } });
        await recargar();
        v.cerrar();
        await abrir({ tipo: 'grupo', id });
      }),
    });
    conFiltro(v);
  }

  /* Botones de una ventana que piden un segundo clic antes de actuar. */
  function alConfirmar(v, selector, pregunta, trabajando, tarea) {
    v.$(selector)?.addEventListener('click', ev => {
      if (confirmado(ev.currentTarget, pregunta)) v.trabajar(ev.currentTarget, trabajando, tarea);
    });
  }

  function opcionesDePersona() {
    const persona = actual;
    const v = ventana(persona.nombre, `
      <div class="grupo"><h4>Borrar la conversación</h4><p class="nota">Los mensajes se borran para las dos personas.</p><div class="botones"><button type="button" class="secundario" data-borrar>Borrar mensajes</button></div></div>
      ${persona.conectado ? '<div class="grupo"><h4>Quitar de mis contactos</h4><p class="nota">Para volver a escribirse, una de las dos personas debe enviar otra solicitud. Si comparten un tablero, seguirán conectadas.</p><div class="botones"><button type="button" class="secundario" data-quitar>Quitar contacto</button></div></div>' : ''}
      ${persona.relacion === 'bloqueado' ? '' : '<div class="grupo"><h4>Bloquear</h4><p class="nota">No podrá escribirte ni encontrarte en el chat. Focux no le avisa.</p><div class="botones"><button type="button" class="peligro" data-bloquear>Bloquear</button></div></div>'}`);
    alConfirmar(v, '[data-borrar]', '¿Borrar para ambos?', 'Borrando…', async () => { await pedir(ruta(persona), { method: 'DELETE' }); v.cerrar(); avisar('Conversación borrada.'); });
    alConfirmar(v, '[data-quitar]', '¿Quitar?', 'Quitando…', async () => { await cambiarRelacion(persona.id, 'quitar'); v.cerrar(); });
    alConfirmar(v, '[data-bloquear]', '¿Bloquear?', 'Bloqueando…', async () => { await cambiarRelacion(persona.id, 'bloquear'); v.cerrar(); cerrar(); });
  }

  function verGrupo() {
    const grupo = actual, yo = grupo.personas.find(p => p.yo);
    const dentro = new Set(grupo.personas.map(p => p.id));
    const faltan = contactos().filter(p => !dentro.has(p.id));
    const v = ventana(grupo.nombre, `
      ${grupo.administra ? `<div class="grupo"><label>Nombre del grupo<input name="nombre" maxlength="60" value="${e(grupo.nombre)}" autocomplete="off"></label><div class="botones"><button type="submit" class="secundario" data-nombrar>Guardar nombre</button></div></div>` : ''}
      <div class="grupo"><h4>Personas<span>${grupo.personas.length}</span></h4><ul class="filas miembros">${grupo.personas.map(p => `<li>${avatarHTML(p.nombre)}<span><b>${e(p.nombre)}${p.yo ? ' (tú)' : ''}</b>${p.administra ? '<small>Administra el grupo</small>' : ''}</span>${grupo.administra && !p.yo ? `<button type="button" class="secundario" data-sacar="${p.id}">Sacar</button>` : ''}</li>`).join('')}</ul></div>
      ${grupo.administra ? `<div class="grupo"><h4>Agregar personas</h4>${faltan.length ? `<p class="nota">Verán los mensajes desde que entren.</p>${eleccion(faltan)}<div class="botones"><button type="button" class="secundario" data-agregar>Agregar al grupo</button></div>` : '<p class="nota">Todos tus contactos ya están en el grupo.</p>'}</div>` : ''}
      <div class="grupo"><div class="botones"><button type="button" class="secundario" data-salir>Salir del grupo</button>${grupo.administra ? '<button type="button" class="peligro" data-eliminar>Eliminar grupo</button>' : ''}</div></div>`, {
      alEnviar: () => grupo.administra && v.trabajar(v.$('[data-nombrar]'), 'Guardando…', async () => {
        await pedir(ruta(grupo), { method: 'PATCH', datos: { nombre: v.$('[name=nombre]').value } });
        v.cerrar();
      }),
    });
    conFiltro(v);
    v.$('[data-agregar]')?.addEventListener('click', ev => v.trabajar(ev.currentTarget, 'Agregando…', async () => {
      await pedir(`${ruta(grupo)}/personas`, { datos: { personas: elegidas(v) } });
      v.cerrar();
    }));
    v.$$('[data-sacar]').forEach(b => b.addEventListener('click', () => {
      if (confirmado(b, '¿Sacar?')) v.trabajar(b, 'Sacando…', async () => {
        await pedir(`${ruta(grupo)}/personas/${b.dataset.sacar}`, { method: 'DELETE' });
        b.closest('li').remove();
        v.$('h4 span').textContent = v.$$('.miembros li').length;
      });
    }));
    alConfirmar(v, '[data-salir]', '¿Salir del grupo?', 'Saliendo…', async () => { await pedir(`${ruta(grupo)}/personas/${yo.id}`, { method: 'DELETE' }); v.cerrar(); });
    alConfirmar(v, '[data-eliminar]', '¿Eliminar para todos?', 'Eliminando…', async () => { await pedir(ruta(grupo), { method: 'DELETE' }); v.cerrar(); });
  }

  /* Envía a otro chat una tabla, por ejemplo la que hizo un asistente. */
  async function compartir(tabla) {
    await recargar();
    const destinos = [...(tablero() ? [{ tipo: 'tablero', id: tablero().id, nombre: `Chat del tablero «${tablero().name}»` }] : []), ...chats.filter(c => c.conectado !== false)];
    if (!destinos.length) return avisar('Todavía no tienes chats a donde enviarla.');
    const v = ventana('Enviar a un chat', `<ul class="filas">${destinos.map((c, i) => `<li>${c.tipo === 'persona' ? avatarHTML(c.nombre) : foto({ tipo: 'grupo' })}<span><b>${e(c.nombre)}</b></span><button type="button" class="secundario" data-destino="${i}">Enviar</button></li>`).join('')}</ul>`);
    v.contenido.addEventListener('click', ev => {
      const boton = ev.target.closest('[data-destino]');
      if (boton) v.trabajar(boton, 'Enviando…', async () => {
        await pedir(ruta(destinos[boton.dataset.destino]), { datos: { tabla } });
        v.cerrar();
        avisar('Enviada.');
      });
    });
  }

  // --- En vivo ---

  const enSuHilo = (datos, tarea) => hilos.forEach(h => { if (h.es(datos)) tarea(h); });
  socket.on('chats_cambio', recargarPronto);
  socket.on('chat_mensaje', datos => {
    hilos.forEach(h => h.llega(datos));
    if (mismo(datos, actual) && !datos.mensaje.mio) marcarLeido();
    if (datos.tipo !== 'tablero') recargarPronto();
  });
  socket.on('chat_editado', datos => enSuHilo(datos, h => h.editar(datos.mensaje)));
  socket.on('chat_borrado', datos => { enSuHilo(datos, h => h.borrar(datos.mensaje_id)); recargarPronto(); });
  socket.on('chat_fijado', datos => enSuHilo(datos, h => h.fijar(datos.mensaje_id, datos.fijado)));
  socket.on('chat_vacio', datos => { enSuHilo(datos, h => h.vaciar()); recargarPronto(); });
  socket.on('chat_cerrado', datos => {
    if (mismo(datos, actual)) cerrar();
    recargarPronto();
  });
  // Tras quedarse sin conexión pudieron llegar mensajes.
  socket.io.on('reconnect', () => hilos.forEach(h => { if (h.chat) h.abrir(h.chat, { seguir: true }); }));

  sinConversacion();
  return {
    recargar, alAbrir, compartir,
    /* El chat del tablero que está abierto en la página. */
    abrirTablero(id) {
      if (hiloTablero.es({ tipo: 'tablero', id })) return;
      // Los mensajes del tablero anterior no deben quedarse en pantalla.
      hiloTablero.cerrar();
      vistaTablero.innerHTML = '<p class="chat-cargando">Cargando…</p>';
      hiloTablero.abrir({ tipo: 'tablero', id });
    },
  };
}
