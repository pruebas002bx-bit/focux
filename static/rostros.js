/* Personajes ilustrados de los asistentes de IA. El nombre decide sus rasgos, así que siempre es el mismo.
   En las listas y los chats van como imagen fija. En las llamadas, `rostroVivo` mueve la boca, los ojos y la cabeza;
   los gestos de cada estado están en llamada.css (clases r-…). */
const Rostros = (() => {
  const normal = t => String(t || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').trim();

  // piel, sombra de la piel, labios, cabello, brillo del cabello, ojos
  const PIELES = [
    ['#f6d3bd', '#dfa68a', '#c4625c', '#5b3a29', '#7d5440', '#5a7184'],
    ['#eec1a0', '#d19772', '#b85a50', '#2b211f', '#4b3a35', '#4a3427'],
    ['#dca67f', '#b97e58', '#a64c42', '#231a18', '#43322d', '#3b281d'],
    ['#bd8259', '#97603e', '#8f4238', '#1d1615', '#3b2d2a', '#33211a'],
    ['#8a5a3f', '#6a412c', '#7c3a35', '#161112', '#332828', '#2a1b16'],
    ['#f3cbb0', '#d99e7f', '#c05d55', '#9a5a2e', '#bd7a48', '#4f6b52'],
  ];
  // chaqueta, solapa, camisa, fondo claro, fondo oscuro
  const ROPAS = [
    ['#1f2937', '#2f3b4d', '#ffffff', '#ffe3c7', '#fbb677'],
    ['#c2410c', '#a83509', '#fff7ed', '#e6ebf2', '#b9c5d6'],
    ['#334e68', '#27405a', '#f8fafc', '#fff0dd', '#fdcb93'],
    ['#4b5563', '#3b4452', '#ffedd5', '#fde4d0', '#f4a56c'],
    ['#7c3f1d', '#653115', '#fffaf3', '#e2eaea', '#a9bfc1'],
    ['#26505a', '#1c4049', '#fff7ed', '#ffe8d2', '#f9bd86'],
  ];
  const CONTORNO = {
    f: 'M65 86C65 58 79 45 100 45s35 13 35 41c0 25-8 41-19 52-6 6-11 9-16 9s-10-3-16-9C73 127 65 111 65 86Z',
    m: 'M64 86C64 57 78 44 100 44s36 13 36 42c0 25-4 40-15 53-6 7-13 11-21 11s-15-4-21-11C68 126 64 111 64 86Z',
  };

  /* Cada peinado: lo que va detrás de la cabeza y lo que va delante de la frente. `c` es el color y `b` el brillo. */
  const PEINADOS = {
    f: [
      { // largo con raya al lado
        atras: c => `<path fill="${c}" d="M100 30c-32 0-46 24-46 56 0 30-4 56-9 78 16 12 94 12 110 0-5-22-9-48-9-78 0-32-14-56-46-56Z"/>`,
        delante: (c, b) => `<path fill="${c}" d="M112 38C82 30 58 46 58 84c0 14 0 24 3 34 5-12 6-22 8-32 18-6 34-20 43-38 6 18 14 30 21 38 1 10 3 20 7 32 3-12 3-22 2-36 0-26-10-40-30-44Z"/><path fill="none" stroke="${b}" stroke-width="2.2" stroke-linecap="round" opacity=".7" d="M106 44c-14 14-28 20-38 30M118 45c8 8 14 18 17 28"/>`,
      },
      { // corto a la altura del mentón
        atras: c => `<path fill="${c}" d="M100 30c-33 0-48 22-48 54 0 24-1 42 3 56 10 8 26 8 30 4h30c4 4 20 4 30-4 4-14 3-32 3-56 0-32-15-54-48-54Z"/>`,
        delante: (c, b) => `<path fill="${c}" d="M88 38c-24 5-34 24-33 52 0 18 0 34 3 48 8 0 11-3 11-8-4-14-4-28-1-42 12-8 20-20 24-34 14 18 28 26 41 32 2 16 2 30-2 44 0 5 3 8 11 8 3-14 3-30 3-48C146 54 126 30 88 38Z"/><path fill="none" stroke="${b}" stroke-width="2.2" stroke-linecap="round" opacity=".7" d="M88 46C76 54 66 66 63 84M100 45c16 6 30 16 36 32"/>`,
      },
      { // recogido
        atras: c => `<circle cx="100" cy="27" r="16" fill="${c}"/><path fill="${c}" d="M100 34c-28 0-41 20-41 50h82c0-30-13-50-41-50Z"/>`,
        delante: (c, b) => `<path fill="${c}" d="M100 36c-28 0-41 18-39 52 1 5 3 8 5 10 0-22 8-34 26-40 14 8 34 14 42 40 2-2 4-5 5-10 2-34-11-52-39-52Z"/><path fill="none" stroke="${b}" stroke-width="2" stroke-linecap="round" opacity=".7" d="M90 44c-12 5-20 14-23 28M104 43c14 4 24 14 28 27M91 22c5-5 12-6 18-2"/>`,
      },
      { // rizado
        atras: c => `<g fill="${c}"><circle cx="100" cy="50" r="28"/><circle cx="72" cy="58" r="22"/><circle cx="128" cy="58" r="22"/><circle cx="58" cy="82" r="20"/><circle cx="142" cy="82" r="20"/><circle cx="54" cy="108" r="18"/><circle cx="146" cy="108" r="18"/><circle cx="60" cy="130" r="16"/><circle cx="140" cy="130" r="16"/></g>`,
        delante: (c, b) => `<g fill="${c}"><circle cx="70" cy="66" r="11"/><circle cx="82" cy="54" r="12"/><circle cx="99" cy="49" r="12"/><circle cx="116" cy="53" r="12"/><circle cx="130" cy="66" r="11"/><circle cx="64" cy="80" r="8"/><circle cx="136" cy="80" r="8"/></g><path fill="none" stroke="${b}" stroke-width="2.2" stroke-linecap="round" opacity=".7" d="M68 50c4-6 10-9 16-8M96 34c6-3 12-2 16 1M122 45c6 1 10 5 12 9M48 78c1-5 4-9 8-11M146 70c5 3 8 8 8 13M46 106c0-4 2-8 4-10"/>`,
      },
      { // ondulado con flequillo
        atras: c => `<path fill="${c}" d="M100 30c-32 0-47 23-46 52 1 16-9 22-8 38s-6 20 0 38c18 12 90 12 108 0 6-18-1-22 0-38s-9-22-8-38c1-29-14-52-46-52Z"/>`,
        delante: (c, b) => `<path fill="${c}" d="M100 34c-30 0-44 19-43 48 0 12-3 20-2 34 8-6 11-18 12-32 4-2 7-5 9-9 7 3 16 3 23-2 8 5 17 5 25 1 2 4 5 7 9 9 1 15 4 27 12 33 1-14-2-22-2-34 1-29-13-48-43-48Z"/><path fill="none" stroke="${b}" stroke-width="2.2" stroke-linecap="round" opacity=".7" d="M94 42c-14 4-22 13-26 26M110 42c12 4 20 12 23 24M99 44c-2 8-2 16 0 24"/>`,
      },
    ],
    m: [
      { // raya al lado
        atras: () => '',
        delante: (c, b) => `<path fill="${c}" d="M62 92c-6-28 0-50 24-56 18-6 42-4 50 14 5 11 4 26 2 42-2 0-4-3-4-6 0-11-2-18-6-24-14 2-34 0-46-8-8 6-13 16-15 32 0 3-3 6-5 6Z"/><path fill="none" stroke="${b}" stroke-width="2.2" stroke-linecap="round" opacity=".7" d="M84 48c14 7 30 8 44 5M90 41c12 4 26 4 36 1M74 52c-5 6-8 14-8 22"/>`,
      },
      { // muy corto
        atras: () => '',
        delante: (c, b) => `<path fill="${c}" d="M62 90c-5-32 8-52 38-52s43 20 38 52c-2 0-4-2-4-6 0-12-4-20-10-25-8-3-40-3-48 0-6 5-10 13-10 25 0 4-2 6-4 6Z"/><path fill="none" stroke="${b}" stroke-width="2" stroke-linecap="round" opacity=".5" d="M78 48c12-6 32-6 44 0"/>`,
      },
      { // rizado arriba
        atras: () => '',
        delante: (c, b) => `<path fill="${c}" d="M62 92c-3-14-2-26 4-34h68c6 8 7 20 4 34-2 0-4-3-4-7 0-9-2-15-6-20H72c-4 5-6 11-6 20 0 4-2 7-4 7Z"/><g fill="${c}"><circle cx="71" cy="52" r="12"/><circle cx="84" cy="42" r="13"/><circle cx="101" cy="38" r="14"/><circle cx="118" cy="43" r="13"/><circle cx="130" cy="53" r="12"/><ellipse cx="100" cy="55" rx="34" ry="13"/><circle cx="80" cy="60" r="8"/><circle cx="95" cy="60" r="9"/><circle cx="110" cy="60" r="9"/><circle cx="122" cy="61" r="8"/></g><path fill="none" stroke="${b}" stroke-width="2.2" stroke-linecap="round" opacity=".7" d="M66 47c2-4 6-6 9-6M80 36c4-3 8-4 12-2M100 31c5-1 9 1 12 4M120 37c4 1 7 4 9 7M88 52c4-3 8-3 11-1M106 52c4-2 8-1 10 2"/>`,
      },
      { // peinado hacia atrás
        atras: () => '',
        delante: (c, b) => `<path fill="${c}" d="M62 92c-7-34 4-60 38-60s45 26 38 60c-2 0-4-3-4-7-1-14-4-24-14-31-12-4-28-4-40 0-10 7-13 17-14 31 0 4-2 7-4 7Z"/><path fill="none" stroke="${b}" stroke-width="2.2" stroke-linecap="round" opacity=".7" d="M80 52c1-8 5-12 10-14M93 50c0-6 2-10 5-13M107 50c0-6-1-9-3-13M120 52c-1-8-5-12-9-14"/>`,
      },
    ],
  };
  const BARBA = c => `<path fill="${c}" opacity=".93" d="M64 96c2 8 5 13 10 17 6 2 11 5 15 6 7-3 15-3 22 0 4-1 9-4 15-6 5-4 8-9 10-17 1 22-6 36-16 46-6 6-13 9-20 9s-14-3-20-9c-10-10-17-24-16-46Zm25 32c0 8 5 11 11 11s11-3 11-11c-7-3-15-3-22 0Z" fill-rule="evenodd"/>`;
  const SOMBRA_BARBA = c => `<path fill="${c}" opacity=".13" d="M65 104c6 8 14 12 22 14 8-3 18-3 26 0 8-2 16-6 22-14-2 18-7 28-15 36-6 7-13 10-20 10s-14-3-20-10c-8-8-13-18-15-36Z"/>`;
  const ANTEOJOS = '<g fill="#fff" fill-opacity=".14" stroke="#27303d" stroke-width="2.4"><rect x="71" y="87" width="25" height="20" rx="8"/><rect x="104" y="87" width="25" height="20" rx="8"/><path fill="none" d="M96 95q4-3 8 0M71 94l-6-2M129 94l6-2"/></g>';

  /* El nombre puede decir si el personaje es hombre o mujer: redactora, asesor. Si no, se reparte. */
  function generoDe(nombre, h) {
    const primera = normal(nombre).split(/[^a-z]+/).filter(p => !['el', 'la', 'mi', 'dr', 'dra'].includes(p))[0] || '';
    if (/^la |^dra\b/.test(normal(nombre)) || /(ora|ogada|iera|aria|ica|tiva|triz|enta|eria)$/.test(primera)) return 'f';
    if (/^el |^dr\b/.test(normal(nombre)) || /(or|ogado|ero|ario|ico|tivo)$/.test(primera)) return 'm';
    return h % 2 ? 'f' : 'm';
  }

  function rasgos(asistente) {
    const nombre = normal(asistente?.name) || 'asistente';
    let h = 2166136261;
    for (const letra of nombre) h = Math.imul(h ^ letra.charCodeAt(0), 16777619) >>> 0;
    const sacar = n => { h = Math.imul(h ^ (h >>> 15), 2246822507) >>> 0; h = (h ^ (h >>> 13)) >>> 0; return h % n; };
    const genero = generoDe(asistente?.name, sacar(97));
    const piel = PIELES[sacar(PIELES.length)], canas = genero === 'm' && sacar(6) === 0;
    return {
      genero, piel, pelo: canas ? '#8b929c' : piel[3], brillo: canas ? '#b4bac3' : piel[4],
      peinado: PEINADOS[genero][sacar(PEINADOS[genero].length)], ropa: ROPAS[sacar(ROPAS.length)],
      anteojos: sacar(3) === 0, barba: genero === 'm' ? sacar(3) : 0, cuello: sacar(3), aretes: sacar(2) === 0,
    };
  }

  let numero = 0;
  /* Boca en reposo: una sonrisa leve. `boca()` la vuelve a dibujar mientras habla. */
  const BOCA_QUIETA = { ancho: 13, alto: 0, sonrisa: 3.2 };
  function trazosDeBoca({ ancho: a, alto: h, sonrisa: s }) {
    const y = 128, n = x => x.toFixed(2);
    const arriba = y - h * .28, abajo = y + h;
    // Comisuras, borde de arriba y borde de abajo de la abertura.
    const hueco = `M${n(100 - a)} ${n(y - s * .35)}Q${n(100 - a * .45)} ${n(arriba + s * .3)} 100 ${n(arriba + s * .45)}T${n(100 + a)} ${n(y - s * .35)}Q${n(100 + a * .62)} ${n(abajo + s)} 100 ${n(abajo + s)}T${n(100 - a)} ${n(y - s * .35)}Z`;
    const labioA = `M${n(100 - a - 1)} ${n(y - s * .35)}Q${n(100 - a * .5)} ${n(arriba - 3.6)} ${n(100 - 3)} ${n(arriba - 3.4)}Q100 ${n(arriba - 2.2)} ${n(103)} ${n(arriba - 3.4)}Q${n(100 + a * .5)} ${n(arriba - 3.6)} ${n(100 + a + 1)} ${n(y - s * .35)}Q${n(100 + a * .45)} ${n(arriba + s * .3)} 100 ${n(arriba + s * .45)}T${n(100 - a - 1)} ${n(y - s * .35)}Z`;
    const labioB = `M${n(100 - a - .5)} ${n(y - s * .35)}Q${n(100 - a * .62)} ${n(abajo + s)} 100 ${n(abajo + s)}T${n(100 + a + .5)} ${n(y - s * .35)}Q${n(100 + a * .6)} ${n(abajo + s + 4.4)} 100 ${n(abajo + s + 4.6)}T${n(100 - a - .5)} ${n(y - s * .35)}Z`;
    return { hueco, labioA, labioB, dientes: arriba + s * .3 - 1.5, lengua: abajo + s + 2 };
  }

  function dibujar(asistente, vista) {
    const r = rasgos(asistente), id = `rostro${++numero}`, mujer = r.genero === 'f';
    const [piel, sombra, labios, , , iris] = r.piel, [saco, solapa, camisa, claro, oscuro] = r.ropa;
    const m = trazosDeBoca(BOCA_QUIETA), cara = CONTORNO[r.genero];
    const ojo = x => {
      const lado = x < 100 ? -1 : 1;
      return `<g><path fill="#fff" d="M${x - 8} 98q8-10 16 0q-8 7-16 0Z"/><g clip-path="url(#${id}o${lado})"><g class="r-mirada"><circle cx="${x}" cy="97" r="4.7" fill="${iris}"/><circle cx="${x}" cy="97" r="2.3" fill="#140f0e"/><circle cx="${x + 1.6}" cy="95.2" r="1.25" fill="#fff"/></g>
        <path fill="${sombra}" opacity=".35" d="M${x - 9} 90h18v4.500q-9-3-18 0Z"/></g>
        <path class="r-parpado" opacity="0" fill="${piel}" d="M${x - 9} 98.500q9-13 18 0q-9 7-18 0Z"/>
        <path fill="none" stroke="#231917" stroke-width="${mujer ? 2.1 : 1.6}" stroke-linecap="round" d="M${x - 8} 98q8-10 16 0${mujer ? `M${x + 8 * lado} 97.500l${2.4 * lado}-2.2` : ''}" class="r-pestana"/></g>`;
    };
    const ceja = x => {
      const l = x < 100 ? 1 : -1, g = mujer ? 2.6 : 3.6;
      return `<path fill="none" stroke="${r.pelo}" stroke-width="${g}" stroke-linecap="round" d="M${x + 7.5 * l} ${mujer ? 86 : 86.5}Q${x} ${mujer ? 81.5 : 83} ${x - 9 * l} ${mujer ? 86.5 : 86.5}"/>`;
    };
    const cuello = [
      `<path fill="${camisa}" d="M84 160l16 24 16-24 8 6-10 36H86l-10-36Z"/><path fill="none" stroke="${sombra}" stroke-opacity=".35" d="M100 184v18"/>`,
      `<path fill="${camisa}" d="M80 164q20 22 40 0l8 38H72Z"/>`,
      `<path fill="${camisa}" d="M85 152q15 9 30 0l4 14 8 36H73l8-36Z"/><path fill="none" stroke="${sombra}" stroke-opacity=".3" stroke-width="1.5" d="M84 159q16 9 32 0"/>`,
    ][r.cuello];
    return `<svg class="rostro" viewBox="${vista}" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><defs>
      <radialGradient id="${id}f" cx=".5" cy=".38" r=".75"><stop stop-color="${claro}"/><stop offset="1" stop-color="${oscuro}"/></radialGradient>
      <linearGradient id="${id}p" x1=".15" y1="0" x2=".95" y2=".9"><stop offset=".45" stop-color="${piel}"/><stop offset="1" stop-color="${sombra}"/></linearGradient>
      <clipPath id="${id}c"><path d="${cara}"/></clipPath><clipPath id="${id}b"><path class="r-hueco" d="${m.hueco}"/></clipPath>
      <clipPath id="${id}o-1"><path d="M76 98q8-10 16 0q-8 7-16 0Z"/></clipPath><clipPath id="${id}o1"><path d="M108 98q8-10 16 0q-8 7-16 0Z"/></clipPath></defs>
      <rect width="200" height="200" fill="url(#${id}f)"/>
      <g class="r-cabeza">${r.peinado.atras(r.pelo)}</g>
      <g class="r-cuerpo"><path fill="${piel}" d="M86 134h28v24c0 6 4 9 10 11-6 14-42 14-48 0 6-2 10-5 10-11Z"/><path fill="${sombra}" opacity=".6" d="M86 140q14 14 28 0v8q-14 16-28 4Z"/>
        ${cuello}
        <path fill="${saco}" d="M78 163c-22 6-40 10-48 22-4 6-5 12-5 17h75L78 163ZM122 163c22 6 40 10 48 22 4 6 5 12 5 17h-75l22-39Z"/>
        <path fill="${solapa}" d="M78 162l22 40H88l-23-23 8-3-3-10ZM122 162l-22 40h12l23-23-8-3 3-10Z"/></g>
      <g class="r-cabeza"><g fill="${piel}"><ellipse cx="63.5" cy="99" rx="5.5" ry="9.5"/><ellipse cx="136.5" cy="99" rx="5.5" ry="9.5"/></g><path fill="none" stroke="${sombra}" stroke-width="1.5" stroke-linecap="round" d="M62 95q3 3 1 8M138 95q-3 3-1 8"/>
        ${mujer && r.aretes ? '<g fill="#f5b942"><circle cx="63" cy="110.5" r="2.4"/><circle cx="137" cy="110.5" r="2.4"/></g>' : ''}
        <path fill="url(#${id}p)" d="${cara}"/>
        <g clip-path="url(#${id}c)"><ellipse cx="77" cy="114" rx="10" ry="6.5" fill="${labios}" opacity=".13"/><ellipse cx="123" cy="114" rx="10" ry="6.5" fill="${labios}" opacity=".13"/><path fill="${sombra}" opacity=".3" d="M60 40h80v34q-40-20-80 0Z"/>
          ${r.barba === 1 ? BARBA(r.pelo) : r.barba === 2 ? SOMBRA_BARBA(r.pelo) : ''}</g>
        <path fill="${sombra}" opacity=".5" d="M102 92c1 9 5 14 6 19 0 4-4 5-8 5 4-2 4-5 3-9-1-5-2-9-1-15Z"/><path fill="none" stroke="${sombra}" stroke-width="1.8" stroke-linecap="round" d="M93.5 113.500q2 3.5 6.5 3.200q4.5.3 6.5-3.2"/>
        ${ojo(84)}${ojo(116)}<g class="r-cejas">${ceja(84)}${ceja(116)}</g>
        <g class="r-boca"><path class="r-hueco" fill="#5a1f1f" d="${m.hueco}"/><g clip-path="url(#${id}b)"><ellipse class="r-lengua" cx="100" cy="${m.lengua}" rx="9" ry="5" fill="#d9736c"/><rect class="r-dientes" x="84" y="${m.dientes}" width="32" height="5" rx="2" fill="#fff"/></g>
          <path class="r-labio-a" fill="${labios}" d="${m.labioA}"/><path class="r-labio-b" fill="${labios}" d="${m.labioB}"/></g>
        ${r.peinado.delante(r.pelo, r.brillo)}${r.anteojos ? ANTEOJOS : ''}</g></svg>`;
  }

  const imagenes = new Map();
  /* Dirección de la imagen fija, para listas y mensajes. */
  function imagen(asistente) {
    const clave = normal(asistente?.name);
    if (!imagenes.has(clave)) imagenes.set(clave, `data:image/svg+xml,${encodeURIComponent(dibujar(asistente, '32 15 136 136'))}`);
    return imagenes.get(clave);
  }

  // --- Boca que sigue la voz ---

  // Forma de la boca para cada sonido: ancho, alto y sonrisa.
  const FORMAS = { a: [12.5, 9.5, 1.2], e: [14, 6, 2.3], i: [15, 4, 3], o: [8.5, 8.5, 0], u: [6.5, 5.5, 0], cerrada: [12, 0, 1.5], labial: [12.5, 1.8, 1.5], media: [12, 3.6, 1.8] };
  function formaDe(letra) {
    const l = normal(letra);
    if ('aeiou'.includes(l) && l) return FORMAS[l];
    if (l === 'y') return FORMAS.i;
    if (l === 'w') return FORMAS.u;
    if (/[mbp]/.test(l)) return FORMAS.cerrada;
    if (/[fv]/.test(l)) return FORMAS.labial;
    return /[a-z0-9ñ]/.test(l) ? FORMAS.media : null; // espacios y signos: pausa
  }

  let ritmo = 14.5; // letras por segundo a velocidad normal; se ajusta con lo que tarda cada frase

  /* Le da vida al rostro que está dentro de `caja`. El navegador no entrega el audio de la voz, así que la boca
     sigue el texto y se corrige con cada palabra que el navegador avisa. */
  function vivo(caja) {
    const partes = c => [...caja.querySelectorAll(c)];
    const [huecos, [labioA], [labioB], [dientes], [lengua]] = ['.r-hueco', '.r-labio-a', '.r-labio-b', '.r-dientes', '.r-lengua'].map(partes);
    let actual = Object.values(BOCA_QUIETA), habla = null, cuadro = 0, antes = 0;

    function pintar() {
      const t = trazosDeBoca({ ancho: actual[0], alto: actual[1], sonrisa: actual[2] });
      huecos.forEach(h => h.setAttribute('d', t.hueco));
      labioA.setAttribute('d', t.labioA);
      labioB.setAttribute('d', t.labioB);
      dientes.setAttribute('y', t.dientes.toFixed(2));
      lengua.setAttribute('cy', t.lengua.toFixed(2));
    }
    function paso(ahora) {
      const dt = Math.min(60, ahora - (antes || ahora - 16));
      antes = ahora;
      let meta = Object.values(BOCA_QUIETA);
      if (habla?.desde) {
        const donde = habla.letra + (ahora - habla.desde) / 1000 * ritmo * habla.velocidad;
        // Si la voz tarda más de lo calculado, la boca sigue moviéndose hasta que termine.
        const i = donde < habla.texto.length ? Math.floor(donde) : Math.floor(habla.texto.length * .3 + donde % (habla.texto.length * .6 || 1));
        meta = formaDe(habla.texto[i]) || [12, .4, 2];
      }
      const k = 1 - Math.exp(-dt / 42);
      actual = actual.map((v, i) => v + (meta[i] - v) * k);
      pintar();
      const quieta = !habla && actual.every((v, i) => Math.abs(v - meta[i]) < .05);
      cuadro = quieta ? 0 : requestAnimationFrame(paso);
      if (quieta) antes = 0;
    }
    const mover = () => { cuadro ||= requestAnimationFrame(paso); };
    return {
      /* La voz va a empezar a decir `texto`. */
      preparar(texto, velocidad) { habla = { texto, velocidad, letra: 0, desde: 0 }; mover(); },
      empezar() { if (habla && !habla.desde) habla.desde = habla.inicio = performance.now(); },
      /* El navegador avisa que va en esta letra. */
      palabra(letra) { if (habla?.desde) { habla.letra = letra; habla.desde = performance.now(); } },
      callar(completa = false) {
        if (completa && habla?.inicio && habla.texto.length > 25) {
          const medido = habla.texto.length / ((performance.now() - habla.inicio) / 1000) / habla.velocidad;
          if (medido > 8 && medido < 24) ritmo += (medido - ritmo) * .5;
        }
        habla = null;
        mover();
      },
      apagar() { cancelAnimationFrame(cuadro); cuadro = 0; habla = null; },
    };
  }

  return { imagen, vivo, dibujar: asistente => dibujar(asistente, '10 6 180 180'), genero: asistente => rasgos(asistente).genero };
})();

/* Imagen genérica que antes se asignaba a todos los asistentes nuevos. */
const AVATAR_GENERICO = 'i.ibb.co/ZR8zNXGn/';

/* Retrato del asistente. Una foto propia tiene prioridad. */
function avatarAsistenteHTML(asistente) {
  const { name = '', avatar_url: url } = asistente || {};
  const foto = url && !url.includes(AVATAR_GENERICO)
    ? `<img src="${escaparHTML(url)}" alt="" loading="lazy" decoding="async" onerror="this.remove()">` : '';
  return `<span class="fx-avatar asistente" title="${escaparHTML(name)}"><img src="${Rostros.imagen(asistente)}" alt="">${foto}</span>`;
}
