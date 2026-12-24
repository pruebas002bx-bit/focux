/* Llamada de voz con uno o varios asistentes de IA. La persona habla, el asistente responde en voz alta y ve
   la pantalla o la cámara que le muestren en el momento de cada pregunta.
   No usa el servicio de video: la voz del asistente la pone el navegador. Los estilos están en llamada.css. */
function iniciarLlamadaConAsistentes({ pedir, avisar, ventana, responder, crearPropuesta, alEntrar, alSalir }) {
  const e = escaparHTML;
  const trazo = d => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;
  const ICONO = {
    mic: trazo('<rect x="9" y="2" width="6" height="13" rx="3"/><path d="M19 10v2a7 7 0 01-14 0v-2M12 19v3"/>'),
    sinMic: trazo('<path d="M2 2l20 20M9 9v3a3 3 0 005.1 2.1M15 9.3V5a3 3 0 00-5.7-1.3M19 10v2a7 7 0 01-.6 2.8M5 10v2a7 7 0 0012 5M12 19v3"/>'),
    camara: trazo('<rect x="2" y="6" width="14" height="12" rx="2"/><path d="M16 11l5.2-3.5a.5.5 0 01.8.4v8.2a.5.5 0 01-.8.4L16 13"/>'),
    pantalla: trazo('<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4M9 10l3-3 3 3M12 7v6"/>'),
    texto: trazo('<path d="M21 12a8 8 0 01-8 8H4l2-3a8 8 0 1115-5z"/>'),
    voz: trazo('<path d="M11 5L6 9H3v6h3l5 4zM15.5 8.5a5 5 0 010 7M18.5 5.5a9 9 0 010 13"/>'),
    colgar: trazo('<path d="M12 9c-3.5 0-6.5.9-8.7 2.4A3 3 0 002 14v1.5a1.5 1.5 0 001.9 1.4l3-.8A1.5 1.5 0 008 14.7V13c2.500-.8 5.500-.8 8 0v1.700a1.500 1.500 0 001.100 1.400l3 .8a1.500 1.500 0 001.900-1.400V14a3 3 0 00-1.300-2.600C18.500 9.900 15.500 9 12 9z"/>'),
    achicar: trazo('<path d="M4 14h6v6M20 10h-6V4M14 10l7-7M3 21l7-7"/>'),
    agrandar: trazo('<path d="M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7"/>'),
    cerrar: trazo('<path d="M18 6L6 18M6 6l12 12"/>'),
    enviar: trazo('<path d="M22 2L11 13M22 2l-7 20-4-9-9-4 20-7z"/>'),
  };
  const ESTADOS = { abre: 'Conectando…', escucha: 'Te escucho', silencio: 'Tu micrófono está apagado', piensa: 'Pensando…', habla: 'Hablando' };
  const gustos = (() => { try { return JSON.parse(localStorage.getItem('focux-voz')) || {}; } catch { return {}; } })();
  const recordar = cambios => { Object.assign(gustos, cambios); try { localStorage.setItem('focux-voz', JSON.stringify(gustos)); } catch { /* en modo privado */ } };

  // --- La voz del asistente ---

  const parlante = window.speechSynthesis;
  /* Las voces en español, primero las más naturales y las latinoamericanas. */
  const voces = () => (parlante?.getVoices() || []).filter(v => /^es\b/i.test(v.lang)).map(v => ({
    v, puntos: (/natural|premium|enhanced|mejorad/i.test(v.name) ? 8 : 0) + (/google/i.test(v.name) ? 4 : 0) + (/es[-_]CO/i.test(v.lang) ? 3 : /es[-_]ES/i.test(v.lang) ? 0 : 2),
  })).sort((a, b) => b.puntos - a.puntos).map(x => x.v);
  const esperarVoces = () => !parlante || parlante.getVoices().length ? Promise.resolve() : new Promise(si => {
    parlante.addEventListener('voiceschanged', si, { once: true });
    setTimeout(si, 1200);
  });
  const paraDecir = texto => String(texto).replace(/```[\s\S]*?```/g, ' ').replace(/\[grafico:\w+\]/g, ' ').replace(/^\s*\|.*$/gm, ' ')
    .replace(/https?:\/\/\S+/g, 'el enlace').replace(/[*_#`>|]/g, '').replace(/\s+/g, ' ').trim();
  /* Frases cortas: algunos navegadores se callan a los 15 segundos de una misma frase. */
  const enFrases = texto => (texto.match(/[^.!?…]+[.!?…]*["»)]?\s*/g) || []).reduce((lista, f) => {
    if (lista.length && lista.at(-1).length + f.length < 90) lista[lista.length - 1] += f; else lista.push(f);
    return lista;
  }, []);
  // Las voces no dicen si son de hombre o mujer; se reconocen por su nombre.
  const GENERO_VOZ = {
    f: /salome|sabina|helena|laura|elvira|dalia|paulina|monica|mónica|marisol|angelica|angélica|francisca|elena|camila|catalina|valentina|ximena|paloma|lucia|lucía|isabela|soledad|google|female|mujer/i,
    m: /gonzalo|raul|raúl|pablo|jorge|juan|diego|alvaro|álvaro|tomas|tomás|carlos|enrique|alonso|lorenzo|mateo|sebastian|sebastián|emilio|rodrigo|andres|andrés|\bmale|hombre/i,
  };
  /* La voz que eligió la persona, o una que vaya con el personaje. En una reunión se reparten para que suenen distinto. */
  function vozDe(asistente, asistentes) {
    const lista = voces(), genero = Rostros.genero(asistente);
    const elegida = lista.find(v => v.voiceURI === gustos.voces?.[asistente.id]);
    if (elegida) return { voz: elegida, tono: 1 };
    const propias = lista.filter(v => GENERO_VOZ[genero].test(v.name));
    const iguales = asistentes.filter(a => Rostros.genero(a) === genero), puesto = iguales.indexOf(asistente);
    if (propias.length) return { voz: propias[puesto % propias.length], tono: 1 + Math.floor(puesto / propias.length) * .08 };
    return { voz: lista[0], tono: genero === 'm' ? .8 : 1.12 };
  }
  function decirFrase(texto, { voz, tono }, boca) {
    return new Promise(si => {
      const velocidad = gustos.velocidad || 1.05;
      let reserva, arranque;
      const terminar = completa => { clearTimeout(reserva); clearTimeout(arranque); boca.callar(completa); si(); };
      boca.preparar(texto, velocidad);
      if (!voz) { // sin voz en español, el texto se lee en pantalla
        boca.empezar();
        reserva = setTimeout(terminar, 900 + texto.length * 60);
        return;
      }
      const f = new SpeechSynthesisUtterance(texto);
      Object.assign(f, { voice: voz, lang: voz.lang, rate: velocidad, pitch: tono });
      // A veces el navegador no avisa que empezó a hablar, o que terminó.
      reserva = setTimeout(terminar, 3000 + texto.length * 130);
      arranque = setTimeout(() => boca.empezar(), 900);
      f.onstart = () => boca.empezar();
      f.onboundary = ev => { boca.empezar(); boca.palabra(ev.charIndex); };
      f.onend = () => terminar(true);
      f.onerror = () => terminar();
      decirFrase.actual = f; // si nadie la guarda, algunos navegadores la borran antes de terminar
      parlante.speak(f);
    });
  }

  let abierta = false;

  async function llamar({ asistentes, hilo }) {
    if (abierta || document.getElementById('llamada')) return avisar('Ya estás en una llamada. Sal de ella para empezar otra.');
    abierta = true;
    // En iPhone la voz solo se activa si empieza con el toque del botón.
    if (parlante) { parlante.cancel(); parlante.speak(new SpeechSynthesisUtterance('')); }

    const enGrupo = asistentes.length > 1;
    const enCelular = matchMedia('(pointer: coarse)').matches;
    const puedeCompartir = Boolean(navigator.mediaDevices?.getDisplayMedia);
    const inicio = Date.now();
    let estado = 'abre', micPrendido = true, micro = null, muestra = null, turno = 0, cerrada = false;
    let dicho = '', parcial = '', espera, panel = false, mini = false, hablando = asistentes[0], dirigido = null, lineas = [];

    const el = document.createElement('section');
    el.id = 'llamada';
    el.className = enGrupo ? 'de-ia en-grupo' : 'de-ia';
    el.tabIndex = -1;
    el.setAttribute('aria-label', 'Llamada con un asistente');
    const boton = (accion, icono, texto, extra = '') => `<button type="button" data-hacer="${accion}" ${extra}>${ICONO[icono]}<span>${texto}</span></button>`;
    const nombre = enGrupo ? 'Reunión con asistentes' : asistentes[0].name;
    el.innerHTML = `
      <header><div class="ll-nombre"><strong>${e(nombre)}</strong><span><time>0:00</time> · <i data-estado role="status"></i></span></div>
        <button type="button" class="ll-icono" data-hacer="achicar"></button></header>
      <div class="ll-cuerpo"><div class="ll-escena">
          <div class="ia-muestra" hidden><video autoplay playsinline muted></video><div class="b-nombre"><span></span></div></div>
          <div class="ia-quienes">${asistentes.map(a => `<div class="ia-asistente" data-id="${e(a.id)}"${enGrupo ? ` role="button" tabindex="0" aria-pressed="false" data-hacer="dirigir" title="Hablarle solo a ${e(a.name)}"` : ''}><div class="ia-orbe"><div class="ia-rostro">${Rostros.dibujar(a)}</div></div><b>${e(a.name)}</b></div>`).join('')}
            <p class="ia-estado"></p><p class="ia-subtitulo"></p><div class="ia-fila"><button type="button" class="ll-secundario" data-hacer="interrumpir" hidden>Interrumpir</button></div></div>
        </div><aside hidden><header><h3>Conversación</h3><button type="button" class="ll-icono" data-hacer="texto" aria-label="Cerrar">${ICONO.cerrar}</button></header>
          <div class="ll-panel"></div><form><input type="text" placeholder="También puedes escribir" aria-label="Escribirle al asistente" maxlength="2000" autocomplete="off"><button type="submit" aria-label="Enviar">${ICONO.enviar}</button></form></aside></div>
      <div class="ll-avisos"></div>
      <footer>${boton('mic', 'mic', 'Micrófono')}${boton('camara', 'camara', 'Cámara')}${puedeCompartir ? boton('pantalla', 'pantalla', 'Compartir') : ''}
        ${boton('texto', 'texto', 'Conversación')}${boton('voz', 'voz', 'Voz')}${boton('salir', 'colgar', 'Salir', 'class="ll-salir"')}</footer>`;
    const $ = s => el.querySelector(s);
    const rostros = new Map([...el.querySelectorAll('.ia-asistente')].map((x, i) => [asistentes[i], Rostros.vivo(x)]));
    const marcar = (accion, clase, si) => $(`footer [data-hacer=${accion}]`)?.classList.toggle(clase, si);

    function pintar() {
      const visible = estado === 'escucha' && !micPrendido ? 'silencio' : estado;
      $('[data-estado]').textContent = ESTADOS[visible];
      $('.ia-estado').textContent = visible === 'escucha' && dirigido ? `Le hablas a ${dirigido.name}` : visible === 'escucha' && enGrupo ? 'Te escuchamos' : ESTADOS[visible];
      el.dataset.estado = visible;
      el.querySelectorAll('.ia-asistente').forEach(x => { const suyo = ['piensa', 'habla'].includes(estado) && x.dataset.id === String(hablando.id); x.classList.toggle('activo', suyo); if (enGrupo) { const elegido = x.dataset.id === String(dirigido?.id); x.classList.toggle('dirigido', elegido); x.setAttribute('aria-pressed', elegido); } });
      $('[data-hacer=interrumpir]').hidden = estado !== 'habla';
      const mic = $('footer [data-hacer=mic]');
      if (mic.dataset.icono !== String(micPrendido)) { mic.querySelector('svg').outerHTML = micPrendido ? ICONO.mic : ICONO.sinMic; mic.dataset.icono = micPrendido; }
      mic.title = micPrendido ? 'Apagar el micrófono' : 'Prender el micrófono';
      marcar('mic', 'apagado', !micPrendido);
      marcar('camara', 'activo', muestra?.que === 'camara');
      marcar('pantalla', 'activo', muestra?.que === 'pantalla');
      marcar('texto', 'activo', panel);
    }
    const subtitulo = texto => { $('.ia-subtitulo').textContent = texto; };

    function aviso(texto) {
      const caja = $('.ll-avisos');
      caja.replaceChildren();
      clearTimeout(aviso.espera);
      if (!texto) return;
      caja.innerHTML = `<div role="status"><p>${e(texto)}</p></div>`;
      aviso.espera = setTimeout(() => caja.replaceChildren(), 8000);
    }

    // Conversación escrita

    function anotar(quien, texto, caja = null) {
      lineas.push({ quien, texto });
      const zona = $('.ll-panel');
      const linea = document.createElement('div');
      linea.className = 'll-frase';
      linea.innerHTML = `${lineas.at(-2)?.quien === quien ? '' : `<b>${e(quien)}</b>`}<span>${e(texto)}</span>`;
      if (caja) linea.append(caja);
      zona.append(linea);
      zona.scrollTop = zona.scrollHeight;
    }
    function abrirPanel(si) {
      panel = si;
      $('aside').hidden = !si;
      if (si) aviso('');
      $('.ll-panel').scrollTop = $('.ll-panel').scrollHeight;
      pintar();
    }

    // Escuchar

    const escucha = escucharVoz({
      conversar: true,
      alOir(texto) {
        if (estado !== 'escucha') return;
        dicho = `${dicho} ${texto}`.trim();
        parcial = '';
        subtitulo(dicho);
        clearTimeout(espera);
        // Una pausa corta puede ser para tomar aire.
        espera = setTimeout(entregar, 900);
      },
      alEscribir(texto) {
        parcial = texto;
        if (estado !== 'escucha' || !texto) return;
        clearTimeout(espera);
        subtitulo(`${dicho} ${texto}`.trim());
        // Si el navegador nunca confirma la frase, se usa lo que alcanzó a oír.
        espera = setTimeout(() => { dicho = `${dicho} ${parcial}`.trim(); parcial = ''; entregar(); }, 3500);
      },
      async enviarAudio(audio) {
        const cuerpo = new FormData();
        cuerpo.append('audio', audio, 'audio');
        const { texto } = await pedir('/chat/voz', { method: 'POST', body: cuerpo });
        if (texto && estado === 'escucha') { dicho = `${dicho} ${texto}`.trim(); entregar(); }
      },
      async pedirPista() {
        if (micro?.readyState === 'live') return micro;
        try {
          [micro] = (await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true } })).getAudioTracks();
        } catch {
          micPrendido = false;
          pintar();
          throw new Error('No se pudo usar el micrófono. Dale permiso en el icono que está junto a la dirección de la página, o escribe en «Conversación».');
        }
        if (cerrada) micro.stop();
        return micro;
      },
      alFallar: aviso,
    });
    /* Mientras el asistente piensa o habla no se escucha: si no, se oiría a sí mismo por los parlantes. */
    const revisarMicro = () => escucha.usar(estado === 'escucha' && micPrendido && !cerrada ? true : null);

    function pasarA(nuevo) {
      estado = nuevo;
      pintar();
      revisarMicro();
    }

    function entregar() {
      clearTimeout(espera);
      const texto = dicho;
      dicho = parcial = '';
      if (texto && estado === 'escucha') preguntar(texto);
    }

    // Preguntar y responder

    /* La imagen se toma al preguntar: el asistente ve lo que hay en pantalla en ese momento. */
    function foto() {
      const video = $('.ia-muestra video');
      if (!muestra || !video.videoWidth) return null;
      const escala = Math.min(1, 1600 / Math.max(video.videoWidth, video.videoHeight));
      const lienzo = Object.assign(document.createElement('canvas'), { width: Math.round(video.videoWidth * escala), height: Math.round(video.videoHeight * escala) });
      lienzo.getContext('2d').drawImage(video, 0, 0, lienzo.width, lienzo.height);
      return lienzo.toDataURL('image/jpeg', .75);
    }

    async function preguntar(texto) {
      const mio = ++turno;
      subtitulo(texto);
      anotar('Tú', texto);
      pasarA('piensa');
      const imagen = foto();
      let siguiente = null, fila = Promise.resolve();
      await responder(texto, {
        asistentes, hilo, imagen, para: dirigido,
        sigue: () => mio === turno && !cerrada,
        alElegir(a) { siguiente = a; if (estado === 'piensa' && mio === turno) { hablando = a; pintar(); } },
        // Mientras uno habla, el siguiente ya está preparando su respuesta.
        alResponder(r) { fila = fila.then(() => presentar(r)); },
      });
      await fila;
      async function presentar(r) {
        if (cerrada) return;
        anotar(r.assistant.name, r.reply, r.propuesta ? crearPropuesta(r.propuesta) : null);
        if (r.propuesta?.estado === 'aplicada' && !panel) aviso('El tablero cambió. Para volver atrás di «deshazlo» o abre Conversación.');
        if (mio !== turno) return;
        hablando = r.assistant;
        await decir(r.reply, mio);
        if (mio !== turno || cerrada || !siguiente || siguiente === r.assistant) return;
        hablando = siguiente;
        pasarA('piensa');
      }
      if (mio === turno && !cerrada) pasarA('escucha');
    }

    async function decir(texto, mio) {
      const frases = enFrases(paraDecir(texto));
      if (cerrada || !frases.length) return;
      pasarA('habla');
      const voz = vozDe(hablando, asistentes), boca = rostros.get(hablando);
      for (const frase of frases) {
        subtitulo(frase.trim());
        await decirFrase(frase, voz, boca);
        if (mio !== turno || cerrada) return;
      }
      subtitulo('');
    }

    function interrumpir() {
      turno++;
      parlante?.cancel();
      rostros.forEach(r => r.callar());
      subtitulo('');
      pasarA('escucha');
    }

    // Mostrar la pantalla o la cámara

    function dejarDeMostrar() {
      muestra?.flujo.getTracks().forEach(p => p.stop());
      muestra = null;
      $('.ia-muestra').hidden = true;
      $('.ia-muestra video').srcObject = null;
      el.classList.remove('mostrando');
      pintar();
    }
    async function mostrar(que) {
      if (muestra?.que === que) return dejarDeMostrar();
      let flujo;
      try {
        flujo = que === 'pantalla'
          ? await navigator.mediaDevices.getDisplayMedia({ video: { width: { max: 1920 }, frameRate: { max: 10 } }, audio: false })
          : await navigator.mediaDevices.getUserMedia({ video: { width: { ideal: 1280 }, facingMode: enCelular ? 'environment' : 'user' } });
      } catch (error) {
        // Cerrar la ventana donde se elige la pantalla no es un error.
        if (que === 'camara' || error?.name !== 'NotAllowedError') aviso(que === 'camara' ? 'No se pudo usar la cámara. Revisa que tenga permiso y que otra aplicación no la esté usando.' : 'No se pudo compartir la pantalla.');
        return;
      }
      if (cerrada) return flujo.getTracks().forEach(p => p.stop());
      dejarDeMostrar();
      muestra = { que, flujo };
      flujo.getVideoTracks()[0].addEventListener('ended', () => { if (muestra?.flujo === flujo) dejarDeMostrar(); });
      const video = $('.ia-muestra video');
      video.srcObject = flujo;
      video.play().catch(() => {});
      // La cámara frontal se ve como en un espejo. Al asistente le llega al derecho, para que pueda leer.
      $('.ia-muestra').classList.toggle('espejo', que === 'camara' && !enCelular);
      $('.ia-muestra .b-nombre span').textContent = `${enGrupo ? 'Los asistentes ven' : `${asistentes[0].name} ve`} ${que === 'pantalla' ? 'tu pantalla' : 'tu cámara'} cuando ${enGrupo ? 'les' : 'le'} hablas`;
      $('.ia-muestra').hidden = false;
      el.classList.add('mostrando');
      pintar();
    }

    // Ajustes de la voz

    function ajustes() {
      const lista = voces();
      const opciones = actual => lista.map(x => `<option value="${e(x.voiceURI)}"${x === actual ? ' selected' : ''}>${e(x.name.replace(/^Microsoft |Online |\(Natural\) /g, ''))}</option>`).join('');
      const v = ventana(enGrupo ? 'Voces de los asistentes' : 'Voz del asistente', lista.length
        ? `${asistentes.map((a, i) => `<label>${enGrupo ? e(a.name) : 'Voz'}<select data-quien="${i}">${opciones(vozDe(a, asistentes).voz)}</select></label>`).join('')}
          <label>Velocidad<select name="velocidad">${[[.9, 'Lenta'], [1.05, 'Normal'], [1.25, 'Rápida']].map(([n, t]) => `<option value="${n}"${n === (gustos.velocidad || 1.05) ? ' selected' : ''}>${t}</option>`).join('')}</select></label>
          <p class="nota">Las voces las pone tu navegador. Microsoft Edge suele tener las más naturales.</p>`
        : '<p class="vacio">Este dispositivo no tiene una voz en español. Las respuestas aparecen escritas. Prueba con Microsoft Edge o Chrome.</p>');
      v.contenido.addEventListener('change', async ev => {
        const quien = asistentes[ev.target.dataset.quien];
        recordar(quien ? { voces: { ...gustos.voces, [quien.id]: ev.target.value } } : { velocidad: Number(ev.target.value) });
        if (estado !== 'escucha') return;
        // La muestra no debe entrar por el micrófono.
        const mio = ++turno;
        hablando = quien || hablando;
        await decir('Así voy a sonar.', mio);
        if (mio === turno && !cerrada) pasarA('escucha');
      });
    }

    function salir() {
      if (cerrada) return;
      cerrada = true;
      abierta = false;
      turno++;
      clearTimeout(espera);
      clearTimeout(aviso.espera);
      clearInterval(segundero);
      parlante?.cancel();
      escucha.terminar().finally(() => micro?.stop());
      rostros.forEach(r => r.apagar());
      dejarDeMostrar();
      despierta?.release().catch(() => {});
      removeEventListener('pagehide', callar);
      el.remove();
      alSalir(hilo);
    }
    const callar = () => parlante?.cancel();

    function achicar(si) {
      mini = si;
      el.classList.toggle('mini', mini);
      const b = $('header > [data-hacer=achicar]');
      b.innerHTML = mini ? ICONO.agrandar : ICONO.achicar;
      b.title = mini ? 'Ver en grande' : 'Minimizar y seguir hablando';
      b.setAttribute('aria-label', b.title);
    }

    const HACER = {
      dirigir(b) { const a = asistentes.find(x => String(x.id) === b.dataset.id); dirigido = dirigido === a ? null : a; pintar(); },
      mic() { micPrendido = !micPrendido; dicho = parcial = ''; clearTimeout(espera); if (estado === 'escucha') subtitulo(''); pintar(); revisarMicro(); },
      camara: () => mostrar('camara'), pantalla: () => mostrar('pantalla'),
      texto: () => abrirPanel(!panel), voz: ajustes, achicar: () => achicar(!mini), interrumpir, salir,
    };
    el.addEventListener('click', ev => { const b = ev.target.closest('[data-hacer]'); if (b) HACER[b.dataset.hacer](b); });
    el.addEventListener('keydown', ev => { if (ev.target.matches('.ia-asistente') && ['Enter', ' '].includes(ev.key)) { ev.preventDefault(); ev.target.click(); } });
    $('aside form').addEventListener('submit', ev => {
      ev.preventDefault();
      const campo = $('aside input'), texto = campo.value.trim();
      if (!texto || ['abre', 'piensa'].includes(estado)) return;
      campo.value = '';
      if (estado === 'habla') interrumpir();
      dicho = parcial = '';
      clearTimeout(espera);
      preguntar(texto);
    });

    document.body.append(el);
    alEntrar();
    achicar(false);
    el.focus();
    addEventListener('pagehide', callar);
    const segundero = setInterval(() => { const s = Math.floor((Date.now() - inicio) / 1000); $('time').textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`; }, 1000);
    const despierta = await navigator.wakeLock?.request('screen').catch(() => null);
    pintar();
    await esperarVoces();
    if (cerrada) return;
    if (!voces().length) aviso('Este dispositivo no tiene una voz en español, así que las respuestas aparecerán escritas.');
    const mio = ++turno;
    await decir(enGrupo ? 'Hola, ya estamos aquí. ¿Con qué empezamos?' : 'Hola, te escucho. ¿En qué te ayudo?', mio);
    if (mio === turno && !cerrada) pasarA('escucha');
  }

  return { llamar };
}
