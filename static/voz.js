/* Pasa a texto la voz de esta persona. Lo usan las notas de las videollamadas y las llamadas con asistentes.
   Chrome, Edge y Safari lo hacen en el navegador. En los demás se envían trozos cortos de audio al servidor.
   `conversar`: hay alguien esperando la respuesta, así que cada frase se entrega apenas termina.
   `pedirPista` consigue el micrófono si hay que grabar y todavía no hay una pista. */
function escucharVoz({ alOir, alEscribir, enviarAudio, alFallar, conversar = false, pedirPista }) {
  const Reconocedor = window.SpeechRecognition || window.webkitSpeechRecognition;
  const esMovil = /Android|iPhone|iPad|Mobile/i.test(navigator.userAgent) || (/Mac/.test(navigator.userAgent) && navigator.maxTouchPoints > 1);
  // En un celular, el reconocimiento del navegador no funciona mientras otra función usa el micrófono.
  let conNavegador = Boolean(Reconocedor) && (!esMovil || conversar) && !navigator.brave;
  let pista = null, motor = null, terminado = false;

  /* Cada motor devuelve una función que lo detiene y espera a que entregue lo último que oyó. */
  function motorDelNavegador(deEsta) {
    let parar = false, empezo = 0, caidas = 0, listo;
    const fin = new Promise(si => { listo = si; });
    const r = new Reconocedor();
    Object.assign(r, { lang: 'es-CO', continuous: true, interimResults: true });
    r.onresult = ev => {
      let parcial = '';
      for (let i = ev.resultIndex; i < ev.results.length; i++) {
        const texto = ev.results[i][0].transcript.trim();
        if (!ev.results[i].isFinal) { parcial += `${texto} `; continue; }
        if (texto) alOir(texto, empezo ? (Date.now() - empezo) / 1000 : 0);
        empezo = 0;
        caidas = 0;
      }
      if (parcial && !empezo) empezo = Date.now();
      alEscribir(parcial.trim());
    };
    r.onerror = ev => { if (['not-allowed', 'service-not-allowed', 'network', 'language-not-supported'].includes(ev.error)) conNavegador = false; };
    // El navegador deja de escuchar cada cierto tiempo: se vuelve a empezar.
    r.onend = () => {
      alEscribir('');
      if (parar) return listo();
      if (++caidas > 20) conNavegador = false;
      if (!conNavegador) { motor = null; listo(); revisar(); return; }
      setTimeout(() => { if (parar) listo(); else arrancar(); }, 300);
    };
    function arrancar() {
      try {
        if (deEsta instanceof MediaStreamTrack) r.start(deEsta); else r.start();
      } catch { try { r.start(); } catch { /* ya estaba escuchando */ } }
    }
    arrancar();
    return () => {
      parar = true;
      try { r.stop(); } catch { listo(); }
      return Promise.race([fin, new Promise(si => setTimeout(si, 2000))]);
    };
  }

  function motorDeGrabacion(deEsta) {
    const copia = deEsta.clone();
    const flujo = new MediaStream([copia]);
    const contexto = new AudioContext();
    const analizador = contexto.createAnalyser();
    contexto.createMediaStreamSource(flujo).connect(analizador);
    contexto.resume().catch(() => {});
    const muestras = new Float32Array(analizador.fftSize);
    const formato = ['audio/webm;codecs=opus', 'audio/mp4', 'audio/ogg;codecs=opus'].find(f => MediaRecorder.isTypeSupported(f));
    let actual;

    function grabar() {
      const g = { desde: Date.now(), conVoz: 0, ultimaVoz: 0, partes: [] };
      g.grabador = new MediaRecorder(flujo, { mimeType: formato, audioBitsPerSecond: 32000 });
      g.fin = new Promise(si => { g.grabador.onstop = si; });
      g.grabador.ondataavailable = ev => g.partes.push(ev.data);
      g.grabador.start();
      actual = g;
    }
    async function cortar(seguir) {
      const g = actual;
      if (seguir) grabar();
      if (g.grabador.state !== 'inactive') g.grabador.stop();
      await g.fin;
      // Menos de medio segundo de voz suele ser un ruido.
      if (g.conVoz > 500) await enviarAudio(new Blob(g.partes, { type: formato }), (Date.now() - g.primeraVoz) / 1000).catch(error => alFallar(error.message));
    }
    grabar();
    const reloj = setInterval(() => {
      analizador.getFloatTimeDomainData(muestras);
      const fuerza = Math.sqrt(muestras.reduce((s, x) => s + x * x, 0) / muestras.length);
      const ahora = Date.now(), largo = ahora - actual.desde;
      if (fuerza > .012) { actual.conVoz += 200; actual.primeraVoz ||= ahora; actual.ultimaVoz = ahora; }
      const callado = ahora - (actual.ultimaVoz || actual.desde);
      // Los silencios no se envían, y cada trozo termina en una pausa para no partir palabras.
      const completo = conversar ? callado > 1300 || largo > 60000 : callado > 15000 || (callado > 1200 && largo > 60000) || largo > 110000;
      if (actual.conVoz ? completo : largo > 5000) cortar(true);
    }, 200);
    return async () => {
      clearInterval(reloj);
      await cortar(false);
      copia.stop();
      contexto.close();
    };
  }

  async function revisar() {
    if (motor || !pista || terminado) return;
    if (conNavegador) { motor = motorDelNavegador(pista); return; }
    if (!window.MediaRecorder) { alFallar('Este navegador no permite pasar tu voz a texto.'); return; }
    const pedida = pista;
    try {
      const mic = pedida instanceof MediaStreamTrack ? pedida : await pedirPista();
      if (pista === pedida && !motor && !terminado) motor = motorDeGrabacion(mic);
    } catch (error) {
      alFallar(error.message);
    }
  }

  return {
    /* La pista del micrófono, o nada si está silenciado. Con `conversar` basta con `true`: el navegador usa el micrófono principal. */
    async usar(nueva) {
      if (nueva === pista) return;
      pista = nueva;
      const anterior = motor;
      motor = null;
      await anterior?.();
      revisar();
    },
    async terminar() {
      terminado = true;
      pista = null;
      const anterior = motor;
      motor = null;
      await anterior?.();
    },
  };
}
