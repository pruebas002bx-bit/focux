/* Herramientas del tablero: Mi trabajo, papelera, importar, calendario, automatizaciones,
   enlace de solo lectura, notas de reunión, resumen semanal y campos nuevos de las tarjetas. */
const COLUMNA_FINAL = /(^|[^\p{L}])(hech[oa]s?|done|listos?|(complet|finaliz|termin|entreg)ad[oa]s?|cerrad[oa]s?)(?=$|[^\p{L}])/iu;
const PRIORIDADES = { alta: 'Alta', media: 'Media', baja: 'Baja' };
const REPETICIONES = { diaria: 'Cada día', semanal: 'Cada semana', quincenal: 'Cada dos semanas', mensual: 'Cada mes' };

/* `focux` da acceso al tablero abierto: ver iniciarHerramientas(...) en Tablero.html. */
function iniciarHerramientas(focux) {
  const e = escaparHTML;
  const trazo = d => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;
  const ICONOS = {
    candado: trazo('<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 018 0v4"/>'),
    repetir: trazo('<path d="M17 2l4 4-4 4"/><path d="M3 11V9a3 3 0 013-3h15"/><path d="M7 22l-4-4 4-4"/><path d="M21 13v2a3 3 0 01-3 3H3"/>'),
    bandera: trazo('<path d="M5 21V4m0 0h12l-2.5 4L17 12H5"/>'),
    rayo: trazo('<path d="M13 2L4 14h7l-1 8 9-12h-7z"/>'),
    nota: trazo('<path d="M14 3H6a2 2 0 00-2 2v14a2 2 0 002 2h12a2 2 0 002-2V9z"/><path d="M14 3v6h6M8 13h8M8 17h5"/>'),
    grafica: trazo('<path d="M3 3v16a2 2 0 002 2h16"/><path d="M7 15l4-4 3 3 6-7"/>'),
    enlace: trazo('<path d="M10 13a5 5 0 007.5.5l3-3a5 5 0 00-7-7l-1.700 1.700"/><path d="M14 11a5 5 0 00-7.500-.5l-3 3a5 5 0 007 7l1.700-1.700"/>'),
    importar: trazo('<path d="M12 3v12m0 0l-4-4m4 4l4-4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/>'),
    papelera: trazo('<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>'),
    campana: trazo('<path d="M6 8a6 6 0 0112 0c0 7 3 9 3 9H3s3-2 3-9M10 21a2 2 0 004 0"/>'),
  };

  // --- Piezas comunes ---

  async function pedir(ruta, opciones = {}) {
    const { datos, ...resto } = opciones;
    if (datos !== undefined) Object.assign(resto, { method: resto.method || 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(datos) });
    let respuesta, cuerpo;
    try {
      respuesta = await fetch(ruta, resto);
      cuerpo = await respuesta.json();
    } catch {
      throw new Error('El servidor no respondió. Inténtalo en un momento.');
    }
    if (!cuerpo.success) throw new Error(cuerpo.message || 'No se pudo completar.');
    return cuerpo;
  }

  let avisoFlotante;
  function avisar(texto) {
    avisoFlotante?.remove();
    avisoFlotante = document.createElement('div');
    avisoFlotante.className = 'fx-flotante';
    avisoFlotante.setAttribute('role', 'status');
    avisoFlotante.textContent = texto;
    document.body.append(avisoFlotante);
    const este = avisoFlotante;
    setTimeout(() => este.remove(), 5000);
  }

  /* Ventana con el estilo de FOCUX. Se borra de la página al cerrarla. */
  function ventana(titulo, contenido, { guia = '', principal = '', ancha = false, alEnviar } = {}) {
    const d = document.createElement('dialog');
    d.className = `fx-dialogo${ancha ? ' ancha' : ''}`;
    d.setAttribute('aria-label', titulo);
    d.innerHTML = `<form><header><h3>${e(titulo)}</h3><span class="cupo"></span></header>${guia ? `<p class="guia">${e(guia)}</p>` : ''}
      <div class="contenido">${contenido}</div><p class="aviso" role="alert"></p>
      <footer><button type="button" class="secundario" data-cerrar>${principal ? 'Cancelar' : 'Cerrar'}</button>${principal ? `<button type="submit" class="principal">${e(principal)}</button>` : ''}</footer></form>`;
    document.body.append(d);
    const formulario = d.querySelector('form');
    const v = {
      d, formulario,
      $: s => d.querySelector(s), $$: s => [...d.querySelectorAll(s)],
      contenido: d.querySelector('.contenido'),
      error: texto => { d.querySelector('.aviso').textContent = texto || ''; },
      cerrar: () => d.close(),
      /* Bloquea la ventana mientras trabaja y muestra el error si falla. */
      async trabajar(boton, texto, tarea) {
        const antes = boton.textContent;
        const controles = v.$$('button, input, select, textarea').filter(c => !c.disabled);
        v.error('');
        d.dataset.ocupado = 'si';
        controles.forEach(c => { c.disabled = true; });
        boton.textContent = texto;
        boton.classList.add('trabajando');
        try {
          return await tarea();
        } catch (error) {
          v.error(error.message);
        } finally {
          delete d.dataset.ocupado;
          controles.forEach(c => { c.disabled = false; });
          if (boton.textContent === texto) boton.textContent = antes;
          boton.classList.remove('trabajando');
        }
      },
    };
    d.addEventListener('cancel', ev => { if (d.dataset.ocupado) ev.preventDefault(); });
    d.addEventListener('close', () => d.remove());
    d.querySelector('[data-cerrar]').addEventListener('click', v.cerrar);
    formulario.addEventListener('submit', ev => { ev.preventDefault(); alEnviar?.(v); });
    d.showModal();
    return v;
  }

  /* Pide confirmar con un segundo clic en el mismo botón. */
  function confirmado(boton, texto) {
    if (boton.dataset.seguro) return true;
    const antes = boton.textContent;
    boton.dataset.seguro = 'si';
    boton.textContent = texto;
    setTimeout(() => { delete boton.dataset.seguro; if (boton.isConnected && boton.textContent === texto) boton.textContent = antes; }, 4000);
    return false;
  }

  const cargando = '<p class="vacio">Cargando…</p>';
  const opcion = (valor, texto, elegido) => `<option value="${e(valor)}"${valor === elegido ? ' selected' : ''}>${e(texto)}</option>`;
  const nombreDe = p => `${p.first_name || ''} ${p.last_name || ''}`.trim() || p.user_email;
  const personas = () => (focux.tablero()?.shared_with || []).filter(p => p?.user_email).map(p => ({ email: p.user_email, nombre: nombreDe(p) }));
  const fechaLocal = (f = new Date()) => `${f.getFullYear()}-${String(f.getMonth() + 1).padStart(2, '0')}-${String(f.getDate()).padStart(2, '0')}`;
  const corta = dia => new Date(`${dia.slice(0, 10)}T00:00:00`).toLocaleDateString('es-CO', { weekday: 'short', day: 'numeric', month: 'short' });

  async function copiar(texto, boton) {
    try {
      await navigator.clipboard.writeText(texto);
      const antes = boton.textContent;
      boton.textContent = 'Copiado';
      setTimeout(() => { boton.textContent = antes; }, 2000);
    } catch {
      avisar('No se pudo copiar. Selecciona el texto y cópialo.');
    }
  }

  // --- Mi trabajo ---

  async function miTrabajo() {
    const v = ventana('Mi trabajo', cargando, { ancha: true, guia: 'Tus tareas pendientes de todos los tableros. Abre una para verla.' });
    try {
      const { tareas, hoy } = await pedir('/mi-trabajo');
      const dentroDe = dias => { const f = new Date(`${hoy}T00:00:00`); f.setDate(f.getDate() + dias); return fechaLocal(f); };
      const semana = dentroDe(7);
      const grupos = [
        ['Vencidas', t => t.vence && t.vence < hoy, 'vencida'], ['Hoy', t => t.vence?.slice(0, 10) === hoy, 'hoy'],
        ['Próximos 7 días', t => t.vence > hoy && t.vence.slice(0, 10) <= semana], ['Más adelante', t => t.vence?.slice(0, 10) > semana], ['Sin fecha', t => !t.vence],
      ];
      const peso = { alta: 0, media: 1, baja: 2 };
      v.$('.cupo').textContent = tareas.length ? `${tareas.length} ${tareas.length === 1 ? 'pendiente' : 'pendientes'}` : '';
      v.contenido.innerHTML = tareas.length ? grupos.map(([nombre, es, clase]) => {
        const suyas = tareas.filter(es).sort((a, b) => (a.vence || '').localeCompare(b.vence || '') || (peso[a.prioridad] ?? 3) - (peso[b.prioridad] ?? 3));
        return suyas.length ? `<section class="grupo ${clase || ''}"><h4>${nombre} <span>${suyas.length}</span></h4>${suyas.map(t => `
          <button type="button" class="tarea" data-tablero="${t.board_id}" data-tarjeta="${e(t.id)}">
            <span><b>${e(t.titulo)}</b><small>${e(t.tablero)}, ${e(t.etapa || 'sin columna')}</small></span>
            ${PRIORIDADES[t.prioridad] ? `<i class="prioridad ${t.prioridad}">${PRIORIDADES[t.prioridad]}</i>` : ''}${t.vence ? `<time>${corta(t.vence)}</time>` : ''}
          </button>`).join('')}</section>` : '';
      }).join('') : '<p class="vacio">No tienes tareas pendientes. Aquí aparecen las que te asignen y las de tus tableros sin responsable.</p>';
      v.contenido.addEventListener('click', async ev => {
        const boton = ev.target.closest('.tarea');
        if (!boton) return;
        v.cerrar();
        if (Number(boton.dataset.tablero) !== focux.tableroId()) await focux.abrirTablero(Number(boton.dataset.tablero));
        focux.abrirTarjeta(boton.dataset.tarjeta);
      });
    } catch (error) { v.contenido.innerHTML = ''; v.error(error.message); }
  }

  // --- Papelera ---

  async function papelera() {
    const v = ventana('Papelera', cargando, { ancha: true });
    const pintar = async () => {
      const { tarjetas, tableros, dias } = await pedir('/papelera');
      const fila = (tipo, x) => `<li><span><b>${e(x.titulo)}</b><small>${tipo === 'tarjeta' ? `${e(x.tablero)}, ` : ''}borrad${tipo === 'tarjeta' ? 'a' : 'o'} el ${new Date(x.borrado_en).toLocaleDateString('es-CO', { day: 'numeric', month: 'long' })}</small></span>
        <button type="button" class="secundario" data-accion="POST" data-ruta="/papelera/${tipo}/${x.id}" data-tipo="${tipo}">Recuperar</button>
        <button type="button" class="peligro" data-accion="DELETE" data-ruta="/papelera/${tipo}/${x.id}">Borrar</button></li>`;
      const seccion = (titulo, tipo, lista) => lista.length ? `<section class="grupo"><h4>${titulo} <span>${lista.length}</span></h4><ul class="filas">${lista.map(x => fila(tipo, x)).join('')}</ul></section>` : '';
      v.contenido.innerHTML = seccion('Tableros', 'tablero', tableros) + seccion('Tarjetas', 'tarjeta', tarjetas)
        + `<p class="vacio">${tarjetas.length + tableros.length ? '' : 'La papelera está vacía. '}Lo que borres se guarda aquí ${dias} días.</p>`;
    };
    v.contenido.addEventListener('click', async ev => {
      const boton = ev.target.closest('[data-accion]');
      if (!boton) return;
      const borrar = boton.dataset.accion === 'DELETE';
      if (borrar && !confirmado(boton, '¿Borrar para siempre?')) return;
      await v.trabajar(boton, borrar ? 'Borrando…' : 'Recuperando…', async () => {
        const { message } = await pedir(boton.dataset.ruta, { method: boton.dataset.accion });
        if (boton.dataset.tipo === 'tablero') await focux.recargarTableros();
        if (message) avisar(message);
        await pintar();
      });
    });
    pintar().catch(error => { v.contenido.innerHTML = ''; v.error(error.message); });
  }

  // --- Importar ---

  function importar() {
    const ejemplo = '\ufeffTítulo;Columna;Descripción;Inicio;Fin;Etiquetas;Responsable;Prioridad\r\nLlamar al proveedor;Por hacer;Pedir la cotización;15/01/2027;20/01/2027;Compras;;Alta\r\n';
    const v = ventana('Importar un tablero', `
      <label>Archivo<input type="file" name="archivo" accept=".json,.xlsx,.csv" required></label>
      <div class="pistas"><p><b>Desde Trello.</b> En el menú del tablero entra a «Imprimir, exportar y compartir» y elige «Exportar como JSON».</p>
      <p><b>Desde Excel.</b> La primera fila lleva los nombres: Título, Columna, Descripción, Inicio, Fin, Etiquetas, Responsable y Prioridad. Solo Título es obligatorio.
      <a download="ejemplo-focux.csv" href="data:text/csv;charset=utf-8,${encodeURIComponent(ejemplo)}">Descargar un ejemplo</a></p></div>`, {
      guia: 'Se crea un tablero nuevo. Los que ya tienes no cambian.', principal: 'Importar',
      alEnviar: v => v.trabajar(v.$('.principal'), 'Importando…', async () => {
        const body = new FormData();
        body.append('archivo', v.$('[name=archivo]').files[0]);
        const r = await pedir('/importar', { method: 'POST', body });
        v.cerrar();
        await focux.recargarTableros();
        await focux.abrirTablero(r.board_id);
        avisar(`«${r.nombre}» quedó con ${r.tarjetas} ${r.tarjetas === 1 ? 'tarjeta' : 'tarjetas'}.${r.omitidas ? ` ${r.omitidas} no cupieron en el tablero.` : ''}`);
      }),
    });
    return v;
  }

  // --- Avisos y calendario ---

  async function avisosYCalendario() {
    const v = ventana('Avisos y calendario', cargando);
    try {
      const [a, c] = await Promise.all([pedir('/cuenta/avisos'), pedir('/cuenta/calendario')]);
      const casilla = (clave, titulo, texto) => `<label class="casilla"><input type="checkbox" name="${clave}"${a.avisos[clave] ? ' checked' : ''}><span><b>${titulo}</b><small>${texto}</small></span></label>`;
      v.contenido.innerHTML = `
        <section class="grupo"><h4>Qué quieres recibir</h4>
          ${casilla('recordatorios', 'Recordatorios', 'Cada mañana, las tareas que vencen hoy o mañana.')}
          ${casilla('resumen', 'Resumen de la semana', 'Los lunes: qué avanzó, qué está atrasado y qué sigue.')}</section>
        <section class="grupo"><h4>Por dónde</h4>
          ${casilla('correo', 'Correo', a.correo_activo ? 'A la dirección de tu cuenta.' : 'El administrador todavía no lo ha activado.')}
          ${casilla('telegram', 'Telegram', a.telegram_conectado ? 'Tu cuenta está conectada.' : 'Todavía no has conectado tu cuenta de Telegram.')}
          <p class="nota">Los avisos siempre aparecen también en la campana de Focux.</p></section>
        <section class="grupo"><h4>Google Calendar</h4>
          <p class="nota">Tus tareas con fecha aparecen en un calendario aparte. Google lo actualiza solo, pero puede tardar varias horas en mostrar un cambio.</p>
          <div class="botones"><a class="principal" href="${e(c.google)}" target="_blank" rel="noopener">Conectar con Google Calendar</a>
          <button type="button" class="secundario" data-copiar>Copiar dirección</button><button type="button" class="peligro" data-cambiar>Cambiar dirección</button></div>
          <p class="nota">Quien tenga esa dirección puede ver tus tareas. Si la compartiste por error, cámbiala.</p></section>`;
      v.contenido.addEventListener('change', async ev => {
        if (ev.target.type !== 'checkbox') return;
        v.error('');
        try { await pedir('/cuenta/avisos', { datos: { [ev.target.name]: ev.target.checked } }); }
        catch (error) { ev.target.checked = !ev.target.checked; v.error(error.message); }
      });
      let url = c.url;
      v.$('[data-copiar]').addEventListener('click', ev => copiar(url, ev.target));
      v.$('[data-cambiar]').addEventListener('click', ev => confirmado(ev.target, '¿Cambiarla? La anterior dejará de servir') && v.trabajar(ev.target, 'Cambiando…', async () => {
        const nueva = await pedir('/cuenta/calendario', { method: 'POST' });
        url = nueva.url;
        v.$('a.principal').href = nueva.google;
        avisar('Listo. Vuelve a conectar Google Calendar con la dirección nueva.');
      }));
    } catch (error) { v.contenido.innerHTML = ''; v.error(error.message); }
  }

  // --- Enlace de solo lectura ---

  async function enlacePublico() {
    const ruta = `/boards/${focux.tableroId()}/enlace`;
    const v = ventana('Enlace de solo lectura', cargando, { guia: 'Para que un cliente vea el avance sin crear una cuenta. No puede cambiar nada.' });
    const pintar = url => {
      v.contenido.innerHTML = url
        ? `<label>Dirección para compartir<input readonly value="${e(url)}"></label>
           <div class="botones"><button type="button" class="principal" data-copiar>Copiar enlace</button><a class="secundario" href="${e(url)}" target="_blank" rel="noopener">Ver cómo se ve</a><button type="button" class="peligro" data-metodo="DELETE">Desactivar</button></div>
           <p class="nota">Muestra columnas, tarjetas, descripciones y fechas. No muestra comentarios, responsables ni correos.</p>`
        : `<p class="nota">Este tablero todavía no tiene un enlace. Muestra columnas, tarjetas, descripciones y fechas. No muestra comentarios, responsables ni correos.</p>
           <div class="botones"><button type="button" class="principal" data-metodo="POST">Crear enlace</button></div>`;
    };
    v.contenido.addEventListener('click', async ev => {
      const boton = ev.target.closest('button');
      if (!boton) return;
      if ('copiar' in boton.dataset) return copiar(v.$('input').value, boton);
      const quitar = boton.dataset.metodo === 'DELETE';
      if (quitar && !confirmado(boton, '¿Desactivar? Dejará de abrir')) return;
      const r = await v.trabajar(boton, quitar ? 'Desactivando…' : 'Creando…', () => pedir(ruta, { method: boton.dataset.metodo }));
      if (r) pintar(r.url);
    });
    try { pintar((await pedir(ruta)).url); } catch (error) { v.contenido.innerHTML = ''; v.error(error.message); }
  }

  // --- Automatizaciones ---

  const ACCIONES = { avisar: 'Avisar a sus responsables', correo: 'Enviar un correo a', prioridad: 'Ponerle prioridad', asignar: 'Asignarla a', completar: 'Marcarla como completada' };

  function describirRegla(r) {
    const columna = focux.columnas().find(c => c.id === r.columna);
    const cuando = r.cuando === 'completar' ? 'Cuando una tarjeta se complete' : `Cuando una tarjeta pase a «${columna ? columna.title : 'una columna que ya no existe'}»`;
    const valor = r.accion === 'prioridad' ? PRIORIDADES[r.valor]?.toLowerCase() : r.accion === 'asignar' ? personas().find(p => p.email === r.valor)?.nombre || r.valor : r.accion === 'correo' ? r.valor : '';
    return `${cuando}, ${ACCIONES[r.accion].toLowerCase()}${valor ? ` ${valor}` : ''}.`;
  }

  function automatizaciones() {
    const reglas = () => focux.opciones().automatizaciones || [];
    const v = ventana('Automatizaciones', `<div data-reglas></div>
      <section class="grupo nueva"><h4>Agregar una</h4>
        <div class="dos"><label>Cuando una tarjeta<select name="cuando">${opcion('columna', 'pase a la columna')}${opcion('completar', 'se complete')}</select></label>
        <label data-columna>Columna<select name="columna">${focux.columnas().map(c => opcion(c.id, c.title)).join('')}</select></label></div>
        <div class="dos"><label>Entonces<select name="accion">${Object.entries(ACCIONES).map(([k, t]) => opcion(k, t)).join('')}</select></label><div data-valor></div></div>
        <p class="nota" data-pista></p>
        <div class="botones"><button type="submit" class="principal">Agregar</button></div></section>`, {
      ancha: true, guia: 'Focux hace estos pasos solo cada vez que alguien mueve o completa una tarjeta.',
      alEnviar: async v => {
        const datos = Object.fromEntries(new FormData(v.formulario));
        const regla = { id: `regla-${Date.now()}`, cuando: datos.cuando, accion: datos.accion, valor: (datos.valor || '').trim() };
        if (regla.cuando === 'columna') regla.columna = datos.columna;
        if (reglas().length >= 20) return v.error('Un tablero puede tener hasta 20 automatizaciones.');
        if (reglas().some(r => r.cuando === regla.cuando && r.columna === regla.columna && r.accion === regla.accion && r.valor === regla.valor)) return v.error('Esa automatización ya existe.');
        if (await guardar(v.$('.nueva .principal'), 'Agregando…', [...reglas(), regla])) ajustar();
      },
    });
    let correoActivo = true;
    async function guardar(boton, texto, nuevas) {
      const antes = reglas();
      return v.trabajar(boton, texto, async () => {
        focux.opciones().automatizaciones = nuevas;
        if (!await focux.guardar()) {
          focux.opciones().automatizaciones = antes;
          throw new Error('No se pudo guardar. Inténtalo de nuevo.');
        }
        pintar();
        return true;
      });
    }
    function pintar() {
      v.$('[data-reglas]').innerHTML = reglas().length
        ? `<ul class="filas">${reglas().map(r => `<li><span><b>${e(describirRegla(r))}</b></span><button type="button" class="peligro" data-quitar="${e(r.id)}">Quitar</button></li>`).join('')}</ul>`
        : '<p class="vacio">Este tablero todavía no tiene automatizaciones.</p>';
    }
    function ajustar() {
      const cuando = v.$('[name=cuando]').value, selector = v.$('[name=accion]');
      v.$('[data-columna]').hidden = cuando === 'completar';
      const completar = selector.querySelector('[value=completar]');
      completar.hidden = completar.disabled = cuando === 'completar';
      if (completar.disabled && selector.value === 'completar') selector.value = 'avisar';
      const accion = selector.value;
      v.$('[data-valor]').innerHTML = {
        correo: '<label>Correo<input type="email" name="valor" required placeholder="cliente@empresa.com"></label>',
        prioridad: `<label>Prioridad<select name="valor">${Object.entries(PRIORIDADES).map(([k, t]) => opcion(k, t)).join('')}</select></label>`,
        asignar: `<label>Persona<select name="valor">${personas().map(p => opcion(p.email, p.nombre)).join('')}</select></label>`,
      }[accion] || '';
      v.$('[data-pista]').textContent = accion !== 'correo' ? '' : correoActivo
        ? 'Recibe el nombre de la tarjeta y el paso al que llegó. Si responde, te llega a ti.'
        : 'El administrador todavía no ha activado los correos, así que por ahora no se enviará.';
    }
    v.contenido.addEventListener('change', ev => { if (['cuando', 'accion'].includes(ev.target.name)) ajustar(); });
    v.contenido.addEventListener('click', ev => {
      const id = ev.target.dataset?.quitar;
      if (id) guardar(ev.target, 'Quitando…', reglas().filter(r => r.id !== id));
    });
    pintar();
    ajustar();
    pedir('/cuenta/avisos').then(r => { correoActivo = r.correo_activo; if (v.$('[name=accion]').value === 'correo') ajustar(); }).catch(() => {});
  }

  // --- Notas de reunión ---

  /* `texto` llega lleno cuando las notas vienen de una videollamada: las tareas se buscan de una vez. */
  function notasDeReunion(texto = '') {
    const tableroId = focux.tableroId();
    let tareas = null;
    const v = ventana('Convertir notas en tarjetas', '<label>Notas de la reunión<textarea name="notas" rows="9" maxlength="9000" required placeholder="Por ejemplo: Carlos envía la propuesta el viernes. Falta reservar el salón para el 20 de enero."></textarea></label>', {
      ancha: true, guia: 'La IA saca las tareas con su responsable y su fecha. Las revisas antes de crearlas.', principal: 'Buscar tareas',
      alEnviar: v => tareas ? crear() : v.trabajar(v.$('.principal'), 'Leyendo las notas…', async () => {
        const r = await pedir(`/boards/${tableroId}/tareas-de-notas`, { datos: { notas: v.$('[name=notas]').value } });
        if (!r.tareas.length) throw new Error('No encontré tareas pendientes en esas notas. Escribe quién hace qué y para cuándo.');
        tareas = r.tareas;
        v.$('.guia').textContent = 'Corrige lo que haga falta y quita las que no quieras.';
        v.contenido.innerHTML = tareas.map((t, i) => `<fieldset class="tarea-nueva" data-i="${i}">
          <label class="casilla"><input type="checkbox" name="crear" checked aria-label="Crear esta tarjeta"><input name="titulo" value="${e(t.titulo)}" maxlength="200" aria-label="Título"></label>
          ${t.descripcion ? `<p class="nota">${e(t.descripcion)}</p>` : ''}
          <div class="tres"><label>Responsable<select name="persona">${opcion('', 'Sin responsable')}${personas().map(p => opcion(p.email, p.nombre, t.persona)).join('')}</select></label>
          <label>Fecha<input type="date" name="fecha" value="${e(t.fecha || '')}"></label>
          <label>Columna<select name="columna">${focux.columnas().map(c => opcion(c.id, c.title, t.columna)).join('')}</select></label></div></fieldset>`).join('');
      }).then(contar),
    });
    v.contenido.addEventListener('change', contar);
    if (texto) {
      v.$('[name=notas]').value = texto.slice(0, 9000);
      v.formulario.requestSubmit();
    }
    function contar() {
      if (!tareas) return;
      const total = v.$$('[name=crear]:checked').length;
      v.$('.principal').textContent = total ? `Crear ${total} ${total === 1 ? 'tarjeta' : 'tarjetas'}` : 'Crear tarjetas';
      v.$('.principal').disabled = !total;
    }
    async function crear() {
      const elegidas = v.$$('.tarea-nueva').filter(f => f.querySelector('[name=crear]').checked).map(f => {
        const valor = n => f.querySelector(`[name=${n}]`).value;
        const t = tareas[f.dataset.i];
        return { titulo: valor('titulo').trim() || t.titulo, descripcion: t.descripcion, persona: valor('persona'), fecha: valor('fecha'), columna: valor('columna'), prioridad: t.prioridad };
      });
      await v.trabajar(v.$('.principal'), 'Creando…', async () => {
        if (focux.tableroId() !== tableroId) throw new Error('Cambiaste de tablero. Vuelve a abrir las notas.');
        if (!await focux.crearTarjetas(elegidas)) throw new Error('No se pudieron guardar. Inténtalo de nuevo.');
        v.cerrar();
        avisar(elegidas.length === 1 ? 'Se creó una tarjeta.' : `Se crearon ${elegidas.length} tarjetas.`);
      });
      contar();
    }
  }

  /* Devuelve si se pudo abrir: las tarjetas se crean en el tablero que está abierto. */
  function notasATarjetas(texto) {
    if (!focux.esEditor()) {
      avisar('Abre primero un tablero donde puedas crear tarjetas.');
      return false;
    }
    notasDeReunion(texto);
    return true;
  }

  // --- Resumen semanal ---

  async function resumenSemanal() {
    const v = ventana('Resumen de la semana', '<p class="vacio">Preparando el resumen…</p>', { ancha: true, guia: focux.tablero()?.name || '' });
    try {
      const { datos, texto } = await pedir(`/boards/${focux.tableroId()}/resumen`, { method: 'POST' });
      const lista = (titulo, filas, clase = '') => filas.length ? `<section class="grupo ${clase}"><h4>${titulo} <span>${filas.length}</span></h4><ul class="puntos">${filas.slice(0, 12).map(f => `<li>${e(f.titulo || f)}${f.fecha ? `<time>${corta(f.fecha)}</time>` : ''}</li>`).join('')}</ul></section>` : '';
      const listas = lista('Terminadas esta semana', datos.terminadas) + lista('Atrasadas', datos.atrasadas, 'vencida') + lista('Vencen en 7 días', datos.siguen);
      v.contenido.innerHTML = (texto ? `<div class="respuesta-ia">${formatearRespuesta(texto)}</div>` : '')
        + (listas || '<p class="vacio">Esta semana no hubo tareas terminadas y no hay fechas cercanas. El resumen se llena a medida que completas tarjetas y les pones fecha.</p>');
      if (!listas) return;
      if (!texto) v.error('La IA no está disponible ahora. Estos son los datos de la semana.');
      const boton = document.createElement('button');
      Object.assign(boton, { type: 'button', className: 'principal', textContent: 'Copiar resumen' });
      const plano = [['Terminadas', datos.terminadas], ['Atrasadas', datos.atrasadas], ['Vencen en 7 días', datos.siguen]]
        .filter(([, f]) => f.length).map(([t, f]) => `${t}: ${f.map(x => x.titulo || x).join(', ')}.`).join('\n');
      boton.addEventListener('click', () => copiar(`${datos.tablero}\n\n${texto ? texto.replace(/\*\*/g, '') : plano}`, boton));
      v.$('footer').append(boton);
    } catch (error) { v.contenido.innerHTML = ''; v.error(error.message); }
  }

  // --- Menú ---

  const menu = document.createElement('div');
  menu.id = 'menu-herramientas';
  menu.popover = 'auto';
  document.body.append(menu);
  const HERRAMIENTAS = {
    automatizaciones: ['rayo', 'Automatizaciones', automatizaciones, 'editor'], notas: ['nota', 'Notas de reunión a tarjetas', notasDeReunion, 'editor'],
    resumen: ['grafica', 'Resumen de la semana', resumenSemanal], enlace: ['enlace', 'Enlace de solo lectura', enlacePublico, 'dueno'],
    importar: ['importar', 'Importar de Trello o Excel', importar], papelera: ['papelera', 'Papelera', papelera], avisos: ['campana', 'Avisos y calendario', avisosYCalendario],
  };
  menu.addEventListener('click', ev => {
    const boton = ev.target.closest('[data-herramienta]');
    if (!boton) return;
    menu.hidePopover();
    HERRAMIENTAS[boton.dataset.herramienta][2]();
  });
  function abrirMenu(boton) {
    const puede = { editor: focux.esEditor(), dueno: focux.esDueno() };
    menu.innerHTML = Object.entries(HERRAMIENTAS).filter(([, h]) => !h[3] || puede[h[3]])
      .map(([k, [icono, nombre]]) => `<button type="button" data-herramienta="${k}">${ICONOS[icono]}${nombre}</button>`).join('');
    menu.showPopover();
    const lugar = boton.getBoundingClientRect();
    menu.style.top = `${lugar.bottom + 6}px`;
    menu.style.left = `${Math.max(8, Math.min(lugar.right - menu.offsetWidth, innerWidth - menu.offsetWidth - 8))}px`;
  }

  // --- Tarjetas: prioridad, repetición y dependencias ---

  const terminada = t => t.isCompleted || COLUMNA_FINAL.test(focux.columnas().find(c => c.id === t.columnId)?.title || '');
  const esperas = t => (t.bloqueadaPor || []).map(id => focux.tarjetas().get(id)).filter(Boolean);
  const bloqueos = t => terminada(t) ? [] : esperas(t).filter(x => !terminada(x));

  /* Marcas que se ven en la tarjeta del tablero. */
  function marcas(t) {
    const bloqueada = bloqueos(t);
    return [
      bloqueada.length ? `<span class="card-bloqueada" title="Espera a: ${e(bloqueada.map(x => x.title).join(', '))}">${ICONOS.candado}Bloqueada</span>` : '',
      PRIORIDADES[t.prioridad] && !terminada(t) ? `<span class="prioridad ${t.prioridad}" title="Prioridad ${PRIORIDADES[t.prioridad].toLowerCase()}">${ICONOS.bandera}${PRIORIDADES[t.prioridad]}</span>` : '',
      REPETICIONES[t.repetir] ? `<span class="card-repite" title="Se repite: ${REPETICIONES[t.repetir].toLowerCase()}">${ICONOS.repetir}</span>` : '',
    ].filter(Boolean);
  }

  /* ¿`desde` depende de `hasta`, directa o indirectamente? */
  function dependeDe(desde, hasta, vistas = new Set()) {
    if (desde === hasta) return true;
    if (vistas.has(desde)) return false;
    vistas.add(desde);
    return (focux.tarjetas().get(desde)?.bloqueadaPor || []).some(id => dependeDe(id, hasta, vistas));
  }

  const campos = document.getElementById('campos-extra');
  let actual = null;
  const guardarCampo = cambios => {
    Object.assign(actual, cambios);
    if (actual.title) focux.guardar();
    focux.repintar();
  };
  function pintarDependencias() {
    const caja = campos.querySelector('[data-depende]');
    const puestas = esperas(actual);
    const posibles = [...focux.tarjetas().values()].filter(t => t.title && !puestas.includes(t) && !terminada(t) && !dependeDe(t.id, actual.id));
    caja.innerHTML = `${puestas.map(t => `<span class="espera${terminada(t) ? ' lista' : ''}">${e(t.title)}<button type="button" data-soltar="${e(t.id)}" aria-label="Quitar «${e(t.title)}»">&times;</button></span>`).join('')}
      <select id="card-depende" aria-label="Agregar una tarjeta de la que depende"${posibles.length ? '' : ' disabled'}><option value="">${posibles.length ? 'Agregar una tarjeta…' : 'No hay más tarjetas pendientes'}</option>${posibles.map(t => opcion(t.id, t.title)).join('')}</select>`;
  }
  function abrirCampos(tarjeta) {
    actual = tarjeta;
    campos.querySelector('#card-prioridad').value = PRIORIDADES[tarjeta.prioridad] ? tarjeta.prioridad : '';
    campos.querySelector('#card-repetir').value = REPETICIONES[tarjeta.repetir] ? tarjeta.repetir : '';
    pintarDependencias();
    cerrarMenciones();
  }
  campos.addEventListener('change', ev => {
    if (!actual) return;
    if (ev.target.id === 'card-prioridad') guardarCampo({ prioridad: ev.target.value || null });
    if (ev.target.id === 'card-repetir') guardarCampo({ repetir: ev.target.value || null });
    if (ev.target.id === 'card-depende' && ev.target.value) {
      guardarCampo({ bloqueadaPor: [...esperas(actual).map(t => t.id), ev.target.value] });
      pintarDependencias();
    }
  });
  campos.addEventListener('click', ev => {
    const id = ev.target.dataset?.soltar;
    if (!id) return;
    guardarCampo({ bloqueadaPor: (actual.bloqueadaPor || []).filter(x => x !== id) });
    pintarDependencias();
  });
  document.getElementById('card-a-google').addEventListener('click', () => {
    const f = document.getElementById('add-card-form').elements;
    const fin = f.endDate.value || f.startDate.value, inicio = f.startDate.value || fin;
    if (!fin) return avisar('Ponle una fecha a la tarjeta para llevarla al calendario.');
    const pegar = (dia, hora) => dia.replace(/-/g, '') + (hora ? `T${hora.replace(':', '')}00` : '');
    const siguiente = new Date(`${fin}T00:00:00`);
    siguiente.setDate(siguiente.getDate() + 1);
    const conHora = !f.allDay.checked && f.startTime.value && f.endTime.value;
    const fechas = conHora ? `${pegar(inicio, f.startTime.value)}/${pegar(fin, f.endTime.value)}` : `${pegar(inicio)}/${pegar(fechaLocal(siguiente))}`;
    const detalle = new DOMParser().parseFromString(f.description.value, 'text/html').body.textContent.slice(0, 1000);
    window.open(`https://calendar.google.com/calendar/render?${new URLSearchParams({ action: 'TEMPLATE', text: f.title.value, dates: fechas, details: detalle, ctz: 'America/Bogota' })}`, '_blank', 'noopener');
  });

  // --- Menciones ---

  const comentario = document.getElementById('new-comment-input');
  const sugerencias = document.createElement('div');
  sugerencias.className = 'menciones';
  sugerencias.hidden = true;
  sugerencias.setAttribute('role', 'listbox');
  comentario.after(sugerencias);
  const plano = t => t.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
  const cerrarMenciones = () => { sugerencias.hidden = true; };
  function elegirMencion(nombre) {
    const hasta = comentario.selectionStart;
    const antes = comentario.value.slice(0, hasta).replace(/@[^@\n]*$/, `@${nombre} `);
    comentario.value = antes + comentario.value.slice(hasta);
    comentario.focus();
    comentario.setSelectionRange(antes.length, antes.length);
    cerrarMenciones();
  }
  comentario.addEventListener('input', () => {
    const buscado = comentario.value.slice(0, comentario.selectionStart).match(/(?:^|\s)@([^@\n]{0,30})$/)?.[1];
    const encontradas = buscado === undefined ? [] : personas().filter(p => p.email !== focux.usuario().email && plano(p.nombre).includes(plano(buscado))).slice(0, 6);
    sugerencias.hidden = !encontradas.length;
    sugerencias.innerHTML = encontradas.map((p, i) => `<button type="button" role="option" data-nombre="${e(p.nombre)}" class="${i ? '' : 'activa'}">${avatarHTML(p.nombre)}<span>${e(p.nombre)}</span></button>`).join('');
  });
  comentario.addEventListener('keydown', ev => {
    if (sugerencias.hidden) return;
    const botones = [...sugerencias.children], i = botones.findIndex(b => b.classList.contains('activa'));
    if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
      botones[i].classList.remove('activa');
      botones[(i + (ev.key === 'ArrowDown' ? 1 : -1) + botones.length) % botones.length].classList.add('activa');
    } else if (ev.key === 'Enter' || ev.key === 'Tab') elegirMencion(botones[i].dataset.nombre);
    else if (ev.key === 'Escape') { ev.stopPropagation(); cerrarMenciones(); }
    else return;
    ev.preventDefault();
  });
  sugerencias.addEventListener('mousedown', ev => ev.preventDefault());
  sugerencias.addEventListener('click', ev => { const b = ev.target.closest('button'); if (b) elegirMencion(b.dataset.nombre); });
  comentario.addEventListener('blur', cerrarMenciones);

  /* Correos de las personas nombradas con @ en un comentario. */
  const mencionados = texto => personas().filter(p => texto.includes(`@${p.nombre}`)).map(p => p.email);
  /* Texto del comentario, seguro y con las menciones resaltadas. */
  const textoDeComentario = texto => personas().map(p => `@${p.nombre}`).sort((a, b) => b.length - a.length)
    .reduce((html, m) => html.replaceAll(e(m), `<b class="mencion">${e(m)}</b>`), e(texto));

  document.addEventListener('click', ev => {
    if (ev.target.closest('[data-mi-trabajo]')) miTrabajo();
    const mas = ev.target.closest('[data-mas-herramientas]');
    if (mas) abrirMenu(mas);
    const directa = ev.target.closest('[data-abrir-herramienta]');
    if (directa) HERRAMIENTAS[directa.dataset.abrirHerramienta][2]();
  });

  return { marcas, terminada, abrirCampos, mencionados, textoDeComentario, avisar, notasATarjetas, piezas: { pedir, ventana, confirmado, avisar } };
}
