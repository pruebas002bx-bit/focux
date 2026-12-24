/* Videollamadas de los chats: vista previa, llamada, notas de la IA y ventana con el resumen.
   El video pasa por LiveKit (static/vendor/livekit-client.umd.js), que se descarga solo al usarlo. */
function iniciarLlamadas({ socket, pedir, ventana, confirmado, avisar, notasATarjetas, alEntrar }) {
  const e = escaparHTML;
  const trazo = d => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;
  const ICONO = {
    mic: trazo('<rect x="9" y="2" width="6" height="13" rx="3"/><path d="M19 10v2a7 7 0 01-14 0v-2M12 19v3"/>'),
    sinMic: trazo('<path d="M2 2l20 20M9 9v3a3 3 0 005.100 2.100M15 9.300V5a3 3 0 00-5.700-1.300M19 10v2a7 7 0 01-.600 2.800M5 10v2a7 7 0 0012 5M12 19v3"/>'),
    camara: trazo('<rect x="2" y="6" width="14" height="12" rx="2"/><path d="M16 11l5.200-3.500a.5.5 0 01.8.4v8.200a.5.5 0 01-.8.4L16 13"/>'),
    sinCamara: trazo('<path d="M2 2l20 20M10.700 6H14a2 2 0 012 2v2.500l1 1 4.200-4a.5.5 0 01.8.4v8.200M16 16a2 2 0 01-2 2H4a2 2 0 01-2-2V8a2 2 0 012-2"/>'),
    pantalla: trazo('<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4M9 10l3-3 3 3M12 7v6"/>'),
    mano: trazo('<path d="M18 11V6a2 2 0 00-4 0M14 10V4a2 2 0 00-4 0v2M10 10.500V6a2 2 0 00-4 0v8"/><path d="M18 8a2 2 0 114 0v6a8 8 0 01-8 8h-2c-2.800 0-4.500-.9-6-2.300l-3.600-3.600a2 2 0 012.800-2.800L7 15"/>'),
    notas: trazo('<path d="M14 3H6a2 2 0 00-2 2v14a2 2 0 002 2h12a2 2 0 002-2V9z"/><path d="M14 3v6h6M8 13h8M8 17h5"/>'),
    personas: trazo('<circle cx="9" cy="8" r="3.500"/><path d="M2.500 20a6.500 6.500 0 0113 0M16 4.700a3.500 3.500 0 010 6.600M18.500 14.200a6.500 6.500 0 013 5.800"/>'),
    ajustes: trazo('<path d="M4 7h10M18 7h2M4 17h2M10 17h10"/><circle cx="16" cy="7" r="2"/><circle cx="8" cy="17" r="2"/>'),
    colgar: trazo('<path d="M12 9c-3.500 0-6.500.9-8.700 2.400A3 3 0 002 14v1.500a1.500 1.500 0 001.900 1.400l3-.8A1.500 1.500 0 008 14.700V13c2.500-.8 5.500-.8 8 0v1.700a1.500 1.500 0 001.100 1.400l3 .8a1.500 1.500 0 001.900-1.400V14a3 3 0 00-1.300-2.600C18.500 9.900 15.500 9 12 9z"/>'),
    achicar: trazo('<path d="M4 14h6v6M20 10h-6V4M14 10l7-7M3 21l7-7"/>'),
    agrandar: trazo('<path d="M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7"/>'),
    fijar: trazo('<path d="M12 17v5M8 3h8l-1 7 3 3v2H6v-2l3-3z"/>'),
    cerrar: trazo('<path d="M18 6L6 18M6 6l12 12"/>'),
  };
  const AVISO_NOTAS = 'Lo que digas se convierte en texto con el servicio de voz de tu navegador o con Groq, y una IA escribe el resumen. El texto y el resumen quedan en este chat. Focux no guarda el audio ni el video.';
  const rutaDe = c => `/chats/${c.tipo}/${c.id}/reunion`;
  const nombres = lista => lista.length < 2 ? lista.join('') : `${lista.slice(0, -1).join(', ')} y ${lista.at(-1)}`;
  const reloj = s => `${s >= 3600 ? `${Math.floor(s / 3600)}:` : ''}${String(Math.floor(s / 60) % 60).padStart(s >= 3600 ? 2 : 1, '0')}:${String(Math.floor(s) % 60).padStart(2, '0')}`;
  const duracion = s => s < 60 ? 'menos de 1 min' : s < 3600 ? `${Math.round(s / 60)} min` : `${Math.floor(s / 3600)} h ${Math.round(s % 3600 / 60)} min`;

  // Lo último que eligió esta persona en este dispositivo.
  const gustos = (() => { try { return JSON.parse(localStorage.getItem('focux-llamada')) || {}; } catch { return {}; } })();
  const recordar = cambios => { Object.assign(gustos, cambios); try { localStorage.setItem('focux-llamada', JSON.stringify(gustos)); } catch { /* sin espacio o en modo privado */ } };

  let LK = null, cargando = null;
  function cargarVideo() {
    cargando ??= new Promise((si, no) => {
      const s = document.createElement('script');
      s.src = '/static/vendor/livekit-client.umd.js';
      s.onload = () => { LK = window.LivekitClient; si(); };
      s.onerror = () => { cargando = null; s.remove(); no(new Error('No se pudo cargar la videollamada. Revisa tu conexión.')); };
      document.head.append(s);
    });
    return cargando;
  }

  const APARATOS = { audioinput: ['mic', 'Micrófono'], videoinput: ['camara', 'Cámara'], audiooutput: ['parlante', 'Parlantes'] };
  function explicar(error, que) {
    const cosa = { mic: 'el micrófono', camara: 'la cámara', pantalla: 'la pantalla' }[que];
    return {
      NotAllowedError: `El navegador no tiene permiso para usar ${cosa}. Actívalo en el icono que está junto a la dirección de la página.`,
      NotFoundError: `No encontramos ${cosa}. Revisa que esté conectad${que === 'mic' ? 'o' : 'a'}.`,
      NotReadableError: `Otra aplicación está usando ${cosa}. Ciérrala e inténtalo otra vez.`,
    }[error?.name] || `No se pudo usar ${cosa}.`;
  }

  const VIDEO = { resolution: { width: 960, height: 540, frameRate: 24 } };
  const VOZ = { echoCancellation: true, noiseSuppression: true, autoGainControl: true };
  async function crearPista(que) {
    const crear = id => que === 'mic' ? LK.createLocalAudioTrack({ ...VOZ, deviceId: id }) : LK.createLocalVideoTrack({ ...VIDEO, deviceId: id });
    if (!navigator.mediaDevices) throw Object.assign(new Error(), { name: 'NotAllowedError' });
    return crear(gustos[que]);
  }

  async function llenarAparatos(caja, elegidoDe) {
    const todos = await navigator.mediaDevices?.enumerateDevices().catch(() => []) || [];
    for (const selector of caja.querySelectorAll('select[data-aparato]')) {
      const clase = selector.dataset.aparato;
      const lista = todos.filter(a => a.kind === clase && a.deviceId);
      selector.closest('label').hidden = clase === 'audiooutput' && (!lista.length || !('setSinkId' in HTMLMediaElement.prototype));
      selector.disabled = !lista.length;
      const elegido = elegidoDe(clase);
      selector.innerHTML = lista.length
        ? lista.map((a, i) => `<option value="${e(a.deviceId)}"${a.deviceId === elegido ? ' selected' : ''}>${e(a.label || `${APARATOS[clase][1]} ${i + 1}`)}</option>`).join('')
        : '<option>No disponible</option>';
    }
  }
  const selectores = clases => clases.map(c => `<label>${APARATOS[c][1]}<select data-aparato="${c}" disabled><option>Buscando…</option></select></label>`).join('');

  // --- Antes de entrar ---

  let abriendo = false;
  /* `reunion` es la llamada a la que se quiere entrar. Sin ella, entra a la que esté activa o empieza una. */
  async function llamar(chat, reunion = null) {
    if (llamada) {
      if (!reunion || llamada.id === reunion) return llamada.achicar(false);
      return avisar('Ya estás en otra videollamada. Sal de ella para entrar a esta.');
    }
    if (document.getElementById('llamada')) return avisar('Estás en una llamada con un asistente. Sal de ella para entrar a esta.');
    if (abriendo) return;
    abriendo = true;
    try {
      const [info] = await Promise.all([pedir(rutaDe(chat), { datos: { consultar: true, reunion } }), cargarVideo()]);
      quitarEntrante(info.reunion);
      vistaPrevia(chat, info);
    } catch (error) {
      avisar(error.message);
    } finally {
      abriendo = false;
    }
  }

  function vistaPrevia(chat, info) {
    const pistas = { mic: null, camara: null };
    const activo = { mic: gustos.conMic !== false, camara: gustos.conCamara !== false };
    let cerrada = false, medidor = null, analizador = null;
    const quienes = info.personas.length ? `${nombres(info.personas)} ${info.personas.length === 1 ? 'está' : 'están'} en la llamada.` : 'Todavía no hay nadie más. Al empezar, las demás personas reciben un aviso.';
    const v = ventana(info.nombre, `
      <div class="previa">
        <div class="previa-video"><video autoplay playsinline muted></video><p></p>
          <div class="previa-botones">
            <button type="button" data-prender="mic"></button><button type="button" data-prender="camara"></button>
          </div></div>
        <div class="previa-lado">${selectores(['audioinput', 'videoinput', 'audiooutput'])}
          <div class="previa-nivel"><span>Tu voz</span><i><u></u></i></div></div>
      </div>
      <p class="nota" data-problema role="status"></p>
      <div class="previa-notas" hidden><b>La IA está tomando notas de esta llamada</b><p>${AVISO_NOTAS} Al entrar, lo aceptas.</p></div>`, {
      ancha: true, guia: quienes, principal: info.reunion ? 'Entrar' : 'Empezar', alEnviar: () => entrar(),
    });
    v.d.classList.add('dialogo-previa');
    const video = v.$('video');

    function pintar() {
      for (const [que, si, no, nombre] of [['mic', ICONO.mic, ICONO.sinMic, 'micrófono'], ['camara', ICONO.camara, ICONO.sinCamara, 'cámara']]) {
        const b = v.$(`[data-prender=${que}]`), prendido = activo[que] && Boolean(pistas[que]);
        b.innerHTML = prendido ? si : no;
        b.classList.toggle('apagado', !prendido);
        b.setAttribute('aria-label', `${prendido ? 'Apagar' : 'Prender'} ${nombre}`);
        b.title = b.getAttribute('aria-label');
      }
      const conVideo = activo.camara && pistas.camara;
      video.hidden = !conVideo;
      v.$('.previa-video p').textContent = conVideo ? '' : 'Tu cámara está apagada';
      v.$('.previa-notas').hidden = info.notas !== 'si';
    }

    async function prender(que) {
      try {
        const pista = await crearPista(que);
        if (cerrada || !activo[que]) return pista.stop();
        pistas[que] = pista;
        if (que === 'camara') pista.attach(video);
        else analizador = LK.createAudioAnalyser(pista);
      } catch (error) {
        activo[que] = false;
        if (!cerrada) v.$('[data-problema]').textContent = `${v.$('[data-problema]').textContent} ${explicar(error, que)} Puedes entrar así.`.trim();
      }
    }
    function apagar(que) {
      if (que === 'mic') { analizador?.cleanup(); analizador = null; }
      pistas[que]?.stop();
      pistas[que]?.detach();
      pistas[que] = null;
    }
    const aparatos = () => llenarAparatos(v.d, clase => pistas[APARATOS[clase][0]]?.mediaStreamTrack.getSettings().deviceId || gustos[APARATOS[clase][0]]);

    v.contenido.addEventListener('click', async ev => {
      const b = ev.target.closest('[data-prender]');
      if (!b) return;
      const que = b.dataset.prender;
      activo[que] = !(activo[que] && pistas[que]);
      v.$('[data-problema]').textContent = '';
      if (activo[que]) { b.disabled = true; await prender(que); b.disabled = false; await aparatos(); } else apagar(que);
      recordar({ [que === 'mic' ? 'conMic' : 'conCamara']: activo[que] });
      pintar();
    });
    v.contenido.addEventListener('change', async ev => {
      const clase = ev.target.dataset.aparato;
      if (!clase) return;
      const que = APARATOS[clase][0];
      recordar({ [que]: ev.target.value });
      if (!pistas[que]) return;
      apagar(que);
      await prender(que);
      pintar();
    });
    v.d.addEventListener('close', () => {
      cerrada = true;
      clearInterval(medidor);
      analizador?.cleanup();
      Object.keys(pistas).forEach(que => pistas[que] && apagar(que));
    });

    async function entrar() {
      await v.trabajar(v.$('.principal'), 'Entrando…', async () => {
        const datos = await pedir(rutaDe(chat), { datos: { reunion: info.reunion, acepta_notas: info.notas === 'si' } });
        if (datos.pide_notas) {
          info.notas = 'si';
          pintar();
          throw new Error('La IA acaba de empezar a tomar notas. Lee el aviso y, si estás de acuerdo, entra.');
        }
        // Las pistas pasan a la llamada: al cerrar esta ventana no deben apagarse.
        const mias = { ...pistas };
        await conectar(chat, datos, mias);
        analizador?.cleanup();
        analizador = null;
        mias.camara?.detach(video);
        pistas.mic = pistas.camara = null;
        v.cerrar();
      });
      if (!cerrada) pintar();
    }

    pintar();
    v.$('[data-problema]').textContent = 'Permite el uso de la cámara y el micrófono si el navegador lo pregunta.';
    const listo = ['mic', 'camara'].filter(que => activo[que]);
    v.$$('[data-prender]').forEach(b => { b.disabled = true; });
    Promise.resolve().then(async () => {
      if (listo.length) await Promise.all(listo.map(que => prender(que)));
      if (cerrada) return;
      const p = v.$('[data-problema]');
      p.textContent = p.textContent.replace('Permite el uso de la cámara y el micrófono si el navegador lo pregunta.', '').trim();
      v.$$('[data-prender]').forEach(b => { b.disabled = false; });
      pintar();
      await aparatos();
    });
    medidor = setInterval(() => { v.$('.previa-nivel u').style.width = `${Math.min(100, (analizador?.calculateVolume() || 0) * 160)}%`; }, 100);
  }

  // --- La llamada ---

  let llamada = null;

  async function conectar(chat, datos, pistas) {
    const sala = new LK.Room({
      adaptiveStream: true, dynacast: true,
      audioCaptureDefaults: { ...VOZ, deviceId: gustos.mic }, videoCaptureDefaults: { ...VIDEO, deviceId: gustos.camara },
      // Calidad media: los datos del plan gratuito son limitados.
      publishDefaults: {
        videoEncoding: { maxBitrate: 700000, maxFramerate: 24 }, screenShareEncoding: { maxBitrate: 1500000, maxFramerate: 12 },
        videoSimulcastLayers: [new LK.VideoPreset(320, 180, 120000, 15), new LK.VideoPreset(640, 360, 350000, 20)],
      },
    });
    const c = crearLlamada(chat, datos, sala);
    try {
      await sala.connect(datos.url, datos.pase);
    } catch (error) {
      console.error('Videollamada:', error);
      c.descartar();
      pedir(`/reuniones/${datos.reunion}/salir`, { datos: {} }).catch(() => {});
      throw new Error('No se pudo conectar con el servicio de video. Puede que tu red lo bloquee o que se hayan agotado los minutos gratuitos del mes.');
    }
    llamada = c;
    alEntrar();
    await c.empezar(pistas);
  }

  function crearLlamada(chat, datos, sala) {
    const yo = sala.localParticipant;
    const S = LK.Track.Source;
    const baldosas = new Map();   // clave → { el, video, persona, fuente }
    const manos = new Set();
    const hablo = new Map();      // identidad → última vez que habló
    const puedeCompartir = Boolean(navigator.mediaDevices?.getDisplayMedia);
    let fijada = null, mini = false, panel = null, notas = datos.notas, frases = [], parcial = '';
    let escucha = null, latidos, segundero, saliendo = false, despierta = null, conAvisoDeVoz = false;

    const el = document.createElement('section');
    el.id = 'llamada';
    el.tabIndex = -1;
    el.setAttribute('aria-label', 'Videollamada');
    const boton = (accion, icono, texto, extra = '') => `<button type="button" data-hacer="${accion}" ${extra}>${ICONO[icono]}<span>${texto}</span></button>`;
    el.innerHTML = `
      <header><div class="ll-nombre"><strong>${e(datos.nombre)}</strong><span><time>0:00</time> · <i data-cuantas></i></span></div>
        <button type="button" class="ll-marca" data-hacer="notas" hidden>La IA está tomando notas</button>
        <button type="button" class="ll-icono" data-hacer="achicar"></button></header>
      <div class="ll-cuerpo"><div class="ll-escena"></div><aside hidden></aside></div>
      <div class="ll-avisos"></div>
      <footer>
        ${boton('mic', 'mic', 'Micrófono')}${boton('camara', 'camara', 'Cámara')}
        ${puedeCompartir ? boton('pantalla', 'pantalla', 'Compartir') : ''}${boton('mano', 'mano', 'Mano')}
        ${boton('notas', 'notas', 'Notas')}${boton('personas', 'personas', 'Personas')}${boton('ajustes', 'ajustes', 'Ajustes')}
        ${boton('salir', 'colgar', 'Salir', 'class="ll-salir"')}
      </footer><div class="ll-audios" hidden></div>`;
    const $ = s => el.querySelector(s);
    const escena = $('.ll-escena'), lado = $('aside'), audios = $('.ll-audios');
    const marcar = (accion, clases) => Object.entries(clases).forEach(([k, v]) => $(`footer [data-hacer=${accion}]`)?.classList.toggle(k, v));

    // Personas y pantallas

    const personas = () => [yo, ...[...sala.remoteParticipants.values()].sort((a, b) => a.joinedAt - b.joinedAt)];
    const nombreDe = p => p.name || 'Invitado';

    function sincronizar() {
      const vivas = new Set();
      const poner = (persona, fuente) => {
        const clave = `${persona.identity}:${fuente}`, propia = persona === yo, pantalla = fuente === S.ScreenShare;
        vivas.add(clave);
        let b = baldosas.get(clave);
        if (!b) {
          const caja = document.createElement('div');
          caja.className = `baldosa${propia ? ' propia' : ''}${pantalla ? ' de-pantalla' : ''}`;
          caja.innerHTML = `<div class="b-avatar">${avatarHTML(nombreDe(persona))}</div><video autoplay playsinline muted></video>
            <div class="b-nombre"><em></em><span>${pantalla ? `Pantalla de ${e(nombreDe(persona))}` : e(propia ? 'Tú' : nombreDe(persona))}</span></div>
            <span class="b-mano" hidden>${ICONO.mano}</span>
            <button type="button" class="b-fijar" title="Ver en grande" aria-label="Ver en grande">${ICONO.fijar}</button>`;
          caja.dataset.clave = clave;
          escena.append(caja);
          b = { el: caja, video: caja.querySelector('video'), persona, fuente, pista: null };
          baldosas.set(clave, b);
        }
        b.persona = persona;
        const publicada = persona.getTrackPublication(fuente);
        const pista = publicada && !publicada.isMuted ? publicada.videoTrack : null;
        if (b.pista !== pista) {
          b.pista?.detach(b.video);
          pista?.attach(b.video);
          b.pista = pista;
        }
        b.el.classList.toggle('con-video', Boolean(pista));
        const callada = !pantalla && !persona.isMicrophoneEnabled;
        b.el.querySelector('em').innerHTML = callada ? ICONO.sinMic : '';
        b.el.querySelector('.b-mano').hidden = pantalla || !manos.has(persona.identity);
        b.el.classList.toggle('inestable', !pantalla && [LK.ConnectionQuality.Poor, LK.ConnectionQuality.Lost].includes(persona.connectionQuality));
      };
      for (const p of personas()) {
        poner(p, S.Camera);
        // La pantalla propia no se muestra: se vería repetida hasta el infinito.
        if (p !== yo && p.getTrackPublication(S.ScreenShare)?.videoTrack) poner(p, S.ScreenShare);
      }
      for (const [clave, b] of baldosas) {
        if (vivas.has(clave)) continue;
        b.pista?.detach(b.video);
        b.el.remove();
        baldosas.delete(clave);
        if (fijada === clave) fijada = null;
      }
      const n = personas().length;
      $('[data-cuantas]').textContent = n === 1 ? 'Solo tú' : `${n} personas`;
      const compartiendo = yo.isScreenShareEnabled;
      for (const [accion, prendido, si, no, nombre] of [['mic', yo.isMicrophoneEnabled, ICONO.mic, ICONO.sinMic, 'micrófono (M)'], ['camara', yo.isCameraEnabled, ICONO.camara, ICONO.sinCamara, 'cámara (V)']]) {
        const b = $(`footer [data-hacer=${accion}]`);
        if (b.dataset.estado !== String(prendido)) { b.querySelector('svg').outerHTML = prendido ? si : no; b.dataset.estado = prendido; }
        b.setAttribute('aria-label', `${prendido ? 'Apagar' : 'Prender'} ${nombre}`);
        b.title = b.getAttribute('aria-label');
        marcar(accion, { apagado: !prendido });
      }
      marcar('pantalla', { activo: compartiendo });
      const compartir = $('footer [data-hacer=pantalla]');
      if (compartir) compartir.title = compartiendo ? 'Dejar de compartir' : 'Compartir pantalla';
      marcar('mano', { activo: manos.has(yo.identity) });
      acomodar();
      pintarPanel();
    }

    /* Ubica las baldosas sin moverlas de sitio en la página, porque eso detendría el video. */
    function acomodar() {
      const W = escena.clientWidth, H = escena.clientHeight, aire = mini ? 0 : 10;
      if (!W || !H || !baldosas.size) return;
      const todas = [...baldosas.values()];
      const reciente = (a, b) => (hablo.get(b.persona.identity) || 0) - (hablo.get(a.persona.identity) || 0);
      const grande = baldosas.get(fijada) || todas.find(b => b.fuente === S.ScreenShare);
      const lugares = new Map();
      if (mini) {
        const ajenas = todas.filter(b => b.persona !== yo).sort(reciente);
        lugares.set(grande || ajenas[0] || todas[0], [0, 0, W, H]);
      } else if (grande && todas.length > 1) {
        const resto = todas.filter(b => b !== grande).sort(reciente), alLado = W > 720;
        const ancho = alLado ? Math.min(230, W * .24) : Math.min(150, W * .38), alto = ancho * 9 / 16 + (alLado ? 0 : 10);
        lugares.set(grande, alLado ? [0, 0, W - ancho - aire, H] : [0, 0, W, H - alto - aire]);
        const caben = Math.max(1, Math.floor(alLado ? (H + aire) / (alto + aire) : (W + aire) / (ancho + aire)));
        const vistas = resto.slice(0, caben);
        const inicio = ((alLado ? H : W) - vistas.length * ((alLado ? alto : ancho) + aire) + aire) / 2;
        vistas.forEach((b, i) => lugares.set(b, alLado ? [W - ancho, inicio + i * (alto + aire), ancho, alto] : [inicio + i * (ancho + aire), H - alto, ancho, alto]));
      } else {
        const maximo = W > 720 ? 16 : 8;
        // Si no caben, primero quienes hablaron hace poco.
        const vistas = todas.length > maximo ? [...todas].sort(reciente).slice(0, maximo) : todas;
        const n = vistas.length, forma = W > H ? 9 / 16 : 1;
        let mejor = null;
        for (let columnas = 1; columnas <= n; columnas++) {
          const filas = Math.ceil(n / columnas);
          const cw = (W - aire * (columnas - 1)) / columnas, ch = (H - aire * (filas - 1)) / filas;
          const w = Math.min(cw, ch / forma), h = w * forma;
          if (!mejor || w * h > mejor.w * mejor.h) mejor = { columnas, filas, w, h };
        }
        const { columnas, filas, w, h } = mejor;
        const y0 = (H - filas * h - (filas - 1) * aire) / 2;
        vistas.forEach((b, i) => {
          const fila = Math.floor(i / columnas), enFila = fila === filas - 1 ? n - fila * columnas : columnas;
          const x0 = (W - enFila * w - (enFila - 1) * aire) / 2;
          lugares.set(b, [x0 + (i % columnas) * (w + aire), y0 + fila * (h + aire), w, h]);
        });
      }
      for (const b of todas) {
        const lugar = lugares.get(b);
        b.el.hidden = !lugar;
        b.el.classList.toggle('fijada', b.el.dataset.clave === fijada);
        if (!lugar) continue;
        const [x, y, w, h] = lugar;
        Object.assign(b.el.style, { left: `${x}px`, top: `${y}px`, width: `${w}px`, height: `${h}px` });
        b.el.classList.toggle('chica', w < 260);
      }
    }
    const tamano = new ResizeObserver(acomodar);

    // Panel del lado: personas o notas

    function abrirPanel(cual) {
      panel = panel === cual ? null : cual;
      lado.hidden = !panel;
      marcar('personas', { activo: panel === 'personas' });
      marcar('notas', { activo: panel === 'notas' });
      lado.replaceChildren();
      pintarPanel();
    }

    function pintarPanel() {
      if (!panel) return;
      if (!lado.firstChild) {
        lado.innerHTML = `<header><h3>${panel === 'personas' ? 'Personas' : 'Notas de la IA'}</h3><button type="button" class="ll-icono" data-hacer="cerrar-panel" aria-label="Cerrar">${ICONO.cerrar}</button></header><div class="ll-panel"></div>`;
      }
      const caja = lado.querySelector('.ll-panel');
      if (panel === 'personas') {
        const otras = personas().length > 1;
        caja.innerHTML = `<ul>${personas().map(p => `<li>${avatarHTML(nombreDe(p))}<span>${e(nombreDe(p))}${p === yo ? ' (tú)' : ''}</span>
          ${manos.has(p.identity) ? `<i class="con-mano" title="Levantó la mano">${ICONO.mano}</i>` : ''}
          ${datos.organiza && p !== yo && p.isMicrophoneEnabled ? `<button type="button" data-silenciar="${e(p.identity)}">Silenciar</button>` : `<i title="${p.isMicrophoneEnabled ? 'Micrófono prendido' : 'Micrófono apagado'}">${p.isMicrophoneEnabled ? ICONO.mic : ICONO.sinMic}</i>`}</li>`).join('')}</ul>
          ${datos.organiza && otras ? '<button type="button" class="ll-secundario" data-silenciar="">Silenciar a todas las personas</button>' : ''}`;
        return;
      }
      const abajo = caja.scrollHeight - caja.scrollTop - caja.clientHeight < 60;
      const estado = {
        no: `<p>La IA escribe lo que se dice y, al terminar, deja en el chat un resumen con los acuerdos y las tareas.</p><p>Empieza solo si todas las personas aceptan.</p><button type="button" class="ll-principal" data-notas="pedir">Pedir que tome notas</button>`,
        pidiendo: `<p>Esperando la respuesta de ${e(nombres(notas.faltan)) || 'todas las personas'}.</p><button type="button" class="ll-secundario" data-notas="detener">Cancelar</button>`,
        si: `<p>${frases.length || parcial ? '' : 'La IA está escuchando. Lo que se diga aparecerá aquí.'}</p>`,
      }[notas.notas];
      caja.innerHTML = `${frases.map((f, i) => `<div class="ll-frase">${frases[i - 1]?.nombre === f.nombre ? '' : `<b>${e(f.nombre)}</b>`}<span>${e(f.texto)}</span></div>`).join('')}
        ${parcial ? `<div class="ll-frase parcial"><span>${e(parcial)}…</span></div>` : ''}<div class="ll-estado">${estado}</div>
        ${notas.notas === 'si' ? '<button type="button" class="ll-secundario" data-notas="detener">Detener las notas</button>' : ''}`;
      if (abajo) caja.scrollTop = caja.scrollHeight;
    }

    // Avisos sobre la escena

    function aviso(clave, html) {
      const caja = $('.ll-avisos');
      let a = caja.querySelector(`[data-aviso="${clave}"]`);
      if (!html) return a?.remove();
      if (!a) { a = document.createElement('div'); a.dataset.aviso = clave; a.setAttribute('role', 'status'); caja.append(a); }
      if (a.dataset.html !== html) { a.innerHTML = html; a.dataset.html = html; }
    }
    function mensaje(texto) {
      aviso('mensaje', `<p>${e(texto)}</p>`);
      clearTimeout(mensaje.espera);
      mensaje.espera = setTimeout(() => aviso('mensaje', ''), 5000);
    }

    // Notas de la IA

    function aplicarNotas(nuevas) {
      const antes = notas.notas;
      notas = nuevas;
      const activas = notas.notas === 'si';
      $('.ll-marca').hidden = !activas;
      aviso('permiso', notas.notas === 'pidiendo' && notas.mi_respuesta === null
        ? `<b>¿Aceptas que la IA tome notas de esta llamada?</b><p>${AVISO_NOTAS}</p><div><button type="button" class="ll-secundario" data-notas="rechazar">No acepto</button><button type="button" class="ll-principal" data-notas="aceptar">Acepto</button></div>` : '');
      if (notas.motivo) mensaje(notas.motivo);
      if (antes !== notas.notas || !activas) escuchar();
      pintarPanel();
    }

    async function responderNotas(accion, b) {
      if (b) b.disabled = true;
      try {
        aplicarNotas((await pedir(`/reuniones/${datos.reunion}/notas`, { datos: { accion } })).notas);
      } catch (error) {
        mensaje(error.message);
        if (b) b.disabled = false;
      }
    }

    /* Solo se escucha el micrófono propio, con las notas activas y sin silenciar. */
    async function escuchar() {
      if (saliendo) return;
      if (notas.notas !== 'si') {
        const vieja = escucha;
        escucha = null;
        parcial = '';
        vieja?.terminar();
        return;
      }
      const enviar = (ruta, opciones) => pedir(`/reuniones/${datos.reunion}/${ruta}`, opciones);
      escucha ??= escucharVoz({
        alOir: (texto, hace) => enviar('frases', { datos: { texto, hace } }).catch(() => {}),
        alEscribir(texto) { parcial = texto; if (panel === 'notas') pintarPanel(); },
        enviarAudio(audio, hace) {
          const cuerpo = new FormData();
          cuerpo.append('audio', audio, 'audio');
          cuerpo.append('hace', hace);
          return enviar('audio', { method: 'POST', body: cuerpo });
        },
        alFallar(texto) { if (!conAvisoDeVoz && !saliendo) mensaje(texto); conAvisoDeVoz = true; },
      });
      const mic = yo.getTrackPublication(S.Microphone);
      await escucha.usar(mic?.track && !mic.isMuted ? mic.track.mediaStreamTrack : null);
    }

    // Lo que pasa en la sala

    const E = LK.RoomEvent;
    for (const evento of [E.ParticipantConnected, E.ParticipantDisconnected, E.TrackPublished, E.TrackUnpublished, E.TrackSubscribed, E.TrackUnsubscribed,
      E.TrackMuted, E.TrackUnmuted, E.LocalTrackPublished, E.LocalTrackUnpublished, E.ConnectionQualityChanged, E.ParticipantNameChanged]) sala.on(evento, () => sincronizar());
    const contarMano = quien => yo.publishData(new TextEncoder().encode(JSON.stringify({ mano: manos.has(yo.identity) })), { reliable: true, topic: 'focux', destinationIdentities: quien }).catch(() => {});
    sala
      .on(E.TrackSubscribed, pista => { if (pista.kind === LK.Track.Kind.Audio) audios.append(pista.attach()); })
      .on(E.TrackUnsubscribed, pista => { if (pista.kind === LK.Track.Kind.Audio) pista.detach().forEach(x => x.remove()); })
      .on(E.ParticipantConnected, p => { mensaje(`${nombreDe(p)} entró.`); if (manos.has(yo.identity)) contarMano([p.identity]); })
      .on(E.ParticipantDisconnected, p => { manos.delete(p.identity); if (!saliendo) mensaje(`${nombreDe(p)} salió.`); sincronizar(); })
      .on(E.ActiveSpeakersChanged, lista => {
        const hablan = new Set(lista.map(p => p.identity));
        hablan.forEach(id => hablo.set(id, Date.now()));
        baldosas.forEach(b => b.el.classList.toggle('habla', b.fuente === S.Camera && hablan.has(b.persona.identity)));
        if (mini || baldosas.size > 8) acomodar();
      })
      .on(E.DataReceived, (carga, persona, _, tema) => {
        if (!persona || tema !== 'focux') return;
        let arriba;
        try { arriba = JSON.parse(new TextDecoder().decode(carga)).mano === true; } catch { return; }
        if (arriba && !manos.has(persona.identity)) mensaje(`${nombreDe(persona)} levantó la mano.`);
        manos[arriba ? 'add' : 'delete'](persona.identity);
        sincronizar();
      })
      .on(E.TrackMuted, (_, p) => { if (p === yo) escuchar(); })
      .on(E.TrackUnmuted, (_, p) => { if (p === yo) escuchar(); })
      .on(E.LocalTrackPublished, escuchar)
      .on(E.LocalTrackUnpublished, publicada => { if (publicada.source === S.ScreenShare) aviso('pantalla', ''); })
      .on(E.AudioPlaybackStatusChanged, () => aviso('sonido', sala.canPlaybackAudio ? '' : '<p>El navegador tiene el sonido detenido.</p><button type="button" class="ll-principal" data-hacer="sonido">Activar el sonido</button>'))
      .on(E.Reconnecting, () => aviso('conexion', '<p>Se perdió la conexión. Intentando volver…</p>'))
      .on(E.Reconnected, () => { aviso('conexion', ''); sincronizar(); })
      .on(E.Disconnected, motivo => {
        if (saliendo) return;
        const R = LK.DisconnectReason;
        // Si entró desde otra ventana, la persona sigue en la llamada.
        const texto = { [R.DUPLICATE_IDENTITY]: 'Entraste a esta videollamada desde otra ventana.', [R.PARTICIPANT_REMOVED]: 'Ya no haces parte de esta videollamada.', [R.ROOM_DELETED]: 'La videollamada terminó.' }[motivo];
        irse({ avisarServidor: motivo !== R.DUPLICATE_IDENTITY, texto: texto || 'Se perdió la conexión con la videollamada. Puedes volver a entrar desde el chat.' });
      });

    // Botones

    async function prender(que, valor) {
      const b = $(`footer [data-hacer=${que}]`);
      b.disabled = true;
      try {
        if (que === 'mic') await yo.setMicrophoneEnabled(valor);
        else if (que === 'camara') await yo.setCameraEnabled(valor);
        else {
          await yo.setScreenShareEnabled(valor, { audio: true, contentHint: 'detail', resolution: { width: 1920, height: 1080, frameRate: 12 } });
          aviso('pantalla', valor ? '<p>Estás compartiendo tu pantalla.</p><button type="button" class="ll-principal" data-hacer="pantalla">Dejar de compartir</button>' : '');
        }
        if (que !== 'pantalla') recordar({ [que === 'mic' ? 'conMic' : 'conCamara']: valor });
      } catch (error) {
        // Cerrar la ventana donde se elige la pantalla no es un error.
        if (que !== 'pantalla' || error?.name !== 'NotAllowedError') mensaje(explicar(error, que));
      }
      b.disabled = false;
      sincronizar();
    }

    function ajustes() {
      const v = ventana('Cámara y sonido', selectores(['audioinput', 'videoinput', 'audiooutput']));
      llenarAparatos(v.d, clase => sala.getActiveDevice(clase) || gustos[APARATOS[clase][0]]);
      v.contenido.addEventListener('change', async ev => {
        const clase = ev.target.dataset.aparato, que = APARATOS[clase][0];
        v.error('');
        try {
          await sala.switchActiveDevice(clase, ev.target.value);
          recordar({ [que]: ev.target.value });
          if (que === 'mic') escuchar();
        } catch (error) {
          v.error(que === 'parlante' ? 'No se pudieron cambiar los parlantes.' : explicar(error, que));
        }
      });
    }

    function preguntarSalida() {
      if (!datos.organiza || personas().length < 2) return irse({ avisarServidor: true });
      aviso('salida', `<b>¿Cómo quieres salir?</b><div><button type="button" class="ll-secundario" data-hacer="quedarse">Seguir en la llamada</button><button type="button" class="ll-secundario" data-hacer="irse">Salir</button><button type="button" class="ll-salir" data-hacer="terminar">Terminar para todos</button></div>`);
    }

    async function irse({ avisarServidor = false, terminar = false, texto = '' } = {}) {
      if (saliendo) return;
      saliendo = true;
      clearInterval(latidos);
      clearInterval(segundero);
      el.classList.add('saliendo');
      // Antes de apagar el micrófono se envía lo último que se dijo.
      await escucha?.terminar().catch(() => {});
      if (avisarServidor) await pedir(`/reuniones/${datos.reunion}/${terminar ? 'terminar' : 'salir'}`, { datos: {} }).catch(error => { if (terminar) avisar(error.message); });
      await sala.disconnect().catch(() => {});
      descartar();
      if (texto) avisar(texto);
    }

    function descartar() {
      tamano.disconnect();
      sala.removeAllListeners();
      removeEventListener('pagehide', alCerrarPagina);
      document.removeEventListener('keydown', teclas);
      document.removeEventListener('visibilitychange', noDormir);
      despierta?.release().catch(() => {});
      el.remove();
      if (llamada === c) llamada = null;
    }

    const alCerrarPagina = () => { if (!saliendo) navigator.sendBeacon(`/reuniones/${datos.reunion}/salir`); };
    // La pantalla del celular no se apaga durante la llamada.
    async function noDormir() { if (document.visibilityState === 'visible') despierta = await navigator.wakeLock?.request('screen').catch(() => null); }
    function teclas(ev) {
      if (mini || ev.ctrlKey || ev.metaKey || ev.altKey || ev.repeat || document.querySelector('dialog[open]') || ev.target.closest?.('input, textarea, select, [contenteditable]')) return;
      const que = { m: 'mic', v: 'camara' }[ev.key.toLowerCase()];
      if (que && !$(`footer [data-hacer=${que}]`).disabled) prender(que, que === 'mic' ? !yo.isMicrophoneEnabled : !yo.isCameraEnabled);
    }

    const HACER = {
      mic: () => prender('mic', !yo.isMicrophoneEnabled),
      camara: () => prender('camara', !yo.isCameraEnabled),
      pantalla: () => prender('pantalla', !yo.isScreenShareEnabled),
      mano() { manos[manos.has(yo.identity) ? 'delete' : 'add'](yo.identity); contarMano(); sincronizar(); },
      notas: () => { if (mini) c.achicar(false); abrirPanel('notas'); },
      personas: () => abrirPanel('personas'),
      'cerrar-panel': () => abrirPanel(panel),
      ajustes,
      achicar: () => c.achicar(!mini),
      sonido: () => sala.startAudio(),
      salir: preguntarSalida,
      quedarse: () => aviso('salida', ''),
      irse: () => irse({ avisarServidor: true }),
      terminar: () => irse({ avisarServidor: true, terminar: true }),
    };
    el.addEventListener('click', async ev => {
      const b = ev.target.closest('button');
      if (!b || saliendo) return;
      if (b.dataset.hacer) HACER[b.dataset.hacer]();
      else if (b.dataset.notas) responderNotas(b.dataset.notas, b);
      else if (b.classList.contains('b-fijar')) {
        const { clave } = b.closest('.baldosa').dataset;
        fijada = fijada === clave ? null : clave;
        acomodar();
      } else if (b.dataset.silenciar !== undefined) {
        b.disabled = true;
        pedir(`/reuniones/${datos.reunion}/silenciar`, { datos: { persona: b.dataset.silenciar || null } }).catch(error => mensaje(error.message)).finally(() => { b.disabled = false; });
      }
    });

    const c = {
      id: datos.reunion,
      descartar,
      achicar(si) {
        mini = si;
        el.classList.toggle('mini', mini);
        const b = $('header > [data-hacer=achicar]');
        b.innerHTML = mini ? ICONO.agrandar : ICONO.achicar;
        b.title = mini ? 'Ver en grande' : 'Minimizar y seguir en la llamada';
        b.setAttribute('aria-label', b.title);
        acomodar();
        if (!mini) el.focus();
      },
      async empezar(pistas) {
        document.body.append(el);
        tamano.observe(escena);
        addEventListener('pagehide', alCerrarPagina);
        document.addEventListener('keydown', teclas);
        document.addEventListener('visibilitychange', noDormir);
        noDormir();
        c.achicar(false);
        const inicio = Math.min(Date.now(), Date.parse(datos.inicio));
        segundero = setInterval(() => { $('header time').textContent = reloj((Date.now() - inicio) / 1000); }, 1000);
        latidos = setInterval(latir, 30000);
        if (gustos.parlante) sala.switchActiveDevice('audiooutput', gustos.parlante).catch(() => {});
        // Quien entra con las notas activas ya las aceptó en la pantalla anterior.
        aplicarNotas(notas);
        sincronizar();
        for (const pista of [pistas.mic, pistas.camara]) {
          if (pista) await yo.publishTrack(pista).catch(error => { console.error('Videollamada:', error); mensaje('No se pudo enviar tu cámara o tu micrófono. Apágalo y préndelo de nuevo.'); });
        }
        pedir(`/reuniones/${datos.reunion}`).then(r => { frases = r.frases; pintarPanel(); }).catch(() => {});
        sincronizar();
      },
      notas: aplicarNotas,
      frase(f) {
        if (frases.some(x => x.id === f.id)) return;
        frases.push(f);
        frases.sort((a, b) => a.momento.localeCompare(b.momento));
        if (panel === 'notas') pintarPanel();
      },
      async silencio(quien) {
        if (!yo.isMicrophoneEnabled) return;
        await prender('mic', false);
        mensaje(`${quien} apagó tu micrófono. Puedes prenderlo cuando quieras hablar.`);
      },
      termino: () => irse({ texto: 'La videollamada terminó.' }),
    };

    async function latir() {
      const respuesta = await fetch(`/reuniones/${datos.reunion}/latido`, { method: 'POST' }).catch(() => null);
      if (!respuesta || saliendo) return;
      if ([403, 404].includes(respuesta.status)) return irse({ texto: 'Ya no haces parte de esta videollamada.' });
      const r = await respuesta.json().catch(() => ({}));
      if (r.success && !r.activa) c.termino();
      else if (r.success) aplicarNotas(r.notas);
    }
    return c;
  }

  const enMiLlamada = (datos, tarea) => { if (llamada?.id === datos.reunion) tarea(llamada); };
  socket.on('reunion_notas', datos => enMiLlamada(datos, l => l.notas(datos)));
  socket.on('reunion_frase', datos => enMiLlamada(datos, l => l.frase(datos.frase)));
  socket.on('reunion_silencio', datos => enMiLlamada(datos, l => l.silencio(datos.quien)));
  socket.on('reunion_fin', datos => enMiLlamada(datos, l => l.termino()));

  // --- Llamada entrante ---

  let entrante = null;
  function quitarEntrante(reunion) {
    if (!entrante || reunion && entrante.reunion !== reunion) return;
    clearTimeout(entrante.espera);
    entrante.el.remove();
    entrante = null;
  }
  function timbre() {
    try {
      const a = new AudioContext();
      [[0, 660], [.22, 880], [1.4, 660], [1.62, 880]].forEach(([cuando, tono]) => {
        const o = a.createOscillator(), v = a.createGain();
        o.frequency.value = tono;
        v.gain.setValueAtTime(.0001, a.currentTime + cuando);
        v.gain.exponentialRampToValueAtTime(.12, a.currentTime + cuando + .02);
        v.gain.exponentialRampToValueAtTime(.0001, a.currentTime + cuando + .35);
        o.connect(v).connect(a.destination);
        o.start(a.currentTime + cuando);
        o.stop(a.currentTime + cuando + .4);
      });
      setTimeout(() => a.close(), 2500);
    } catch { /* sin sonido, queda el aviso en pantalla */ }
  }
  socket.on('reunion_entrante', datos => {
    if (llamada?.id === datos.reunion) return;
    quitarEntrante();
    const caja = document.createElement('div');
    caja.className = 'llamada-entrante';
    caja.setAttribute('role', 'alert');
    caja.innerHTML = `${avatarHTML(datos.quien)}<div><strong>${e(datos.quien)}</strong><span>${datos.nombre ? `Videollamada en «${e(datos.nombre)}»` : 'Te invita a una videollamada'}</span></div>
      <button type="button" class="ahora-no">Ahora no</button><button type="button" class="unirse">Unirme</button>`;
    caja.querySelector('.ahora-no').addEventListener('click', () => quitarEntrante());
    caja.querySelector('.unirse').addEventListener('click', () => llamar({ tipo: datos.tipo, id: datos.id }, datos.reunion));
    document.body.append(caja);
    entrante = { el: caja, reunion: datos.reunion, espera: setTimeout(() => quitarEntrante(datos.reunion), 45000) };
    if (!llamada) timbre();
  });

  // --- En el chat ---

  /* Lo que se ve en el mensaje de una videollamada. chat.js atiende los botones. */
  function ficha(a) {
    const notas = { preparando: 'La IA está escribiendo las notas…', listo: '', fallo: 'No se pudieron escribir las notas.', vacio: 'No se dijo nada para anotar.' }[a.notas] || '';
    const detalle = a.activa ? 'En curso' : `${duracion(a.segundos)} · ${a.personas === 1 ? '1 persona' : `${a.personas} personas`}`;
    const boton = a.activa ? `<button type="button" class="chat-nuevo" data-unirse="${e(a.reunion)}">Unirme</button>`
      : ['listo', 'fallo'].includes(a.notas) ? `<button type="button" class="chat-nuevo" data-ver-notas="${e(a.reunion)}">Ver notas</button>` : '';
    return `<div class="ficha-llamada${a.activa ? ' activa' : ''}"><i>${ICONO.camara}</i><div><b>${e(a.titulo || 'Videollamada')}</b><small>${detalle}</small>${notas ? `<small>${notas}</small>` : ''}</div>${boton}</div>`;
  }

  // --- Notas al terminar ---

  let abierta = null;
  async function verNotas(id) {
    const v = ventana('Notas de la videollamada', '<p class="vacio">Cargando…</p>', { ancha: true });
    abierta = { id, v, cargar };
    v.d.addEventListener('close', () => { if (abierta?.v === v) abierta = null; });
    const pie = v.$('footer');

    async function cargar() {
      let r;
      try { r = await pedir(`/reuniones/${id}`); } catch (error) { v.contenido.innerHTML = ''; return v.error(error.message); }
      const n = r.resumen;
      const lista = (titulo, filas) => filas?.length ? `<section class="grupo"><h4>${titulo}</h4><ul class="puntos">${filas.map(f => `<li>${f}</li>`).join('')}</ul></section>` : '';
      const tareas = (n?.tareas || []).map(t => `<span>${e(t.tarea)}</span>${t.persona || t.fecha ? `<small>${e([t.persona, t.fecha].filter(Boolean).join(' · '))}</small>` : ''}`);
      v.$('h3').textContent = n?.titulo || 'Notas de la videollamada';
      v.contenido.classList.add('notas-llamada');
      v.contenido.innerHTML = `<p class="nota">${e(r.nombre)} · ${new Date(r.inicio).toLocaleString('es-CO', { day: 'numeric', month: 'long', hour: 'numeric', minute: '2-digit' })} · ${duracion(r.segundos)}<br>${e(nombres(r.personas))}</p>
        ${n ? `<p>${e(n.resumen)}</p>${lista('Acuerdos', n.acuerdos.map(e))}${lista('Tareas', tareas)}${lista('Temas', n.temas.map(e))}${lista('Por resolver', n.pendientes.map(e))}`
          : `<p class="vacio">${r.estado === 'fallo' ? 'La IA no pudo escribir el resumen. La transcripción está completa abajo.' : 'La IA está escribiendo el resumen. Puede tardar unos minutos.'}</p>`}
        ${r.frases.length ? `<details><summary>Lo que se dijo</summary>${r.frases.map((f, i) => `<p>${r.frases[i - 1]?.nombre === f.nombre ? '' : `<b>${e(f.nombre)}</b> `}${e(f.texto)}</p>`).join('')}</details>` : ''}`;
      pie.querySelectorAll('[data-extra]').forEach(b => b.remove());
      const agregar = (texto, clase, tarea) => {
        const b = Object.assign(document.createElement('button'), { type: 'button', className: clase, textContent: texto });
        b.dataset.extra = '';
        b.addEventListener('click', () => tarea(b));
        pie.append(b);
      };
      if (n) {
        const deTareas = n.tareas.map(t => `- ${t.tarea}${t.persona ? `. Encargado: ${t.persona}` : ''}${t.fecha ? `. Fecha: ${t.fecha}` : ''}`).join('\n');
        const seccion = (titulo, filas) => filas.length ? `\n\n${titulo}\n${filas.map(f => `- ${f}`).join('\n')}` : '';
        const texto = `${n.titulo}\n\n${n.resumen}${seccion('Acuerdos', n.acuerdos)}${deTareas ? `\n\nTareas\n${deTareas}` : ''}${seccion('Temas', n.temas)}${seccion('Por resolver', n.pendientes)}`;
        agregar('Copiar', 'secundario', async b => {
          try { await navigator.clipboard.writeText(texto); b.textContent = 'Copiado'; } catch { v.error('No se pudo copiar.'); }
        });
        if (n.tareas.length) agregar('Crear tarjetas', 'principal', () => { if (notasATarjetas(`${n.resumen}\n\nTareas:\n${deTareas}`)) v.cerrar(); });
      } else if (r.estado === 'fallo') {
        agregar('Intentar otra vez', 'principal', b => v.trabajar(b, 'Pidiendo…', async () => { await pedir(`/reuniones/${id}/resumen`, { datos: {} }); await cargar(); }));
      }
    }
    await cargar();
  }
  socket.on('chat_editado', ({ mensaje }) => { if (abierta && mensaje.adjunto?.reunion === abierta.id) abierta.cargar(); });

  return { llamar, ficha, verNotas, icono: ICONO.camara };
}
