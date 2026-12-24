/* Tablas y gráficos del chat. Un gráfico es una tabla con otra vista:
   { titulo, vista: 'tabla' | 'barras' | 'lineas' | 'torta', columnas: [], filas: [[]] }
   La primera columna son los nombres y las demás, los números. */
const VISTAS_DE_TABLA = { tabla: 'Tabla', barras: 'Barras', lineas: 'Líneas', torta: 'Torta' };
/* Orden fijo, revisado para que se distingan también con daltonismo. */
const COLORES_DE_GRAFICO = ['#ea580c', '#2563eb', '#0d9488', '#d946ef', '#ca8a04', '#7c3aed'];
const COLOR_OTROS = '#94a3b8';

/* Entiende «1.200.000», «1.234,5», «$ 3.000», «45 %» y «12 h». Devuelve null si no es un número. */
function numeroDe(texto) {
  const t = String(texto ?? '').trim();
  if (!/\d/.test(t) || (t.match(/\p{L}/gu) || []).length > 4 || !/^[^\d]*\d[\d.,\s]*[^\d]*$/.test(t)) return null;
  let n = t.match(/\d[\d.,\s]*/)[0].replace(/\s/g, '').replace(/[.,]+$/, '');
  const punto = n.lastIndexOf('.'), coma = n.lastIndexOf(',');
  if (punto >= 0 && coma >= 0) n = punto > coma ? n.replace(/,/g, '') : n.replace(/\./g, '').replace(',', '.');
  else if (coma >= 0) n = n.split(',').length > 2 ? n.replace(/,/g, '') : n.replace(',', '.');
  else if (/^\d{1,3}(\.\d{3})+$/.test(n)) n = n.replace(/\./g, '');
  const valor = Number(n);
  if (!Number.isFinite(valor)) return null;
  return /^[^\d]*[-−]/.test(t) ? -valor : valor;
}

/* Columnas con números y cómo se escriben. Devuelve null si la tabla no se puede dibujar. */
function datosDeGrafico(tabla) {
  const filas = tabla.filas.filter(f => f.some(Boolean));
  const series = [];
  let unidad = null;
  for (let c = 1; c < tabla.columnas.length; c++) {
    const textos = filas.map(f => f[c]).filter(Boolean);
    if (!textos.length || textos.some(t => numeroDe(t) === null)) continue;
    const suya = textos.every(t => t.includes('%')) ? '%' : textos.every(t => t.includes('$')) ? '$' : '';
    unidad = unidad === null || unidad === suya ? suya : '';
    series.push({ nombre: tabla.columnas[c] || `Serie ${c}`, valores: filas.map(f => f[c] ? numeroDe(f[c]) : null) });
  }
  if (!series.length) return null;
  const formato = opciones => n => {
    const t = new Intl.NumberFormat('es-CO', { maximumFractionDigits: 2, ...opciones }).format(n);
    return unidad === '%' ? `${t} %` : unidad === '$' ? `$ ${t}` : t;
  };
  return { etiquetas: filas.map(f => f[0] || '—'), series, escribir: formato({}), corto: formato({ notation: 'compact', maximumFractionDigits: 1 }) };
}

/* Marcas redondas para el eje, de `min` a `max`. */
function marcasDeEje(min, max) {
  if (min === max) { min = Math.min(0, min); max = Math.max(max, min + 1); }
  const bruto = (max - min) / 4, base = 10 ** Math.floor(Math.log10(bruto));
  const paso = [1, 2, 2.5, 5, 10].map(m => m * base).find(p => p >= bruto * 0.999);
  const marcas = [];
  for (let k = Math.floor(min / paso + 1e-9); k <= Math.ceil(max / paso - 1e-9); k++) marcas.push(Number((k * paso).toPrecision(12)));
  return marcas;
}

function dibujarGrafico(tabla, ancho = 480) {
  const datos = datosDeGrafico(tabla);
  if (!datos) return null;
  const e = escaparHTML;
  const series = datos.series.slice(0, COLORES_DE_GRAFICO.length);
  const { etiquetas, escribir, corto } = datos;
  const recortar = (t, n) => t.length > n ? `${t.slice(0, Math.max(1, n - 1))}…` : t;
  const anchoTexto = t => t.length * 6.6;
  const pista = i => e(JSON.stringify({ titulo: etiquetas[i], filas: series.map((s, k) => [COLORES_DE_GRAFICO[k], series.length > 1 ? s.nombre : '', s.valores[i] === null ? 'Sin dato' : escribir(s.valores[i])]) }));
  const svg = (alto, dentro) => `<svg viewBox="0 0 ${ancho} ${alto}" width="${ancho}" height="${alto}" role="img" aria-label="${e(`Gráfico de ${VISTAS_DE_TABLA[tabla.vista].toLowerCase()}${tabla.titulo ? `: ${tabla.titulo}` : ''}`)}">${dentro}</svg>`;
  const leyenda = series.length < 2 ? '' : `<ul class="leyenda">${series.map((s, k) => `<li><i style="background:${COLORES_DE_GRAFICO[k]}"></i>${e(s.nombre)}</li>`).join('')}</ul>`;
  const aviso = datos.series.length > series.length ? `<p class="nota-grafico">Se dibujan las primeras ${series.length} columnas. Las demás están en los datos.</p>` : '';

  if (tabla.vista === 'torta') {
    let partes = etiquetas.map((nombre, i) => ({ nombre, valor: series[0].valores[i] || 0 })).filter(p => p.valor !== 0);
    if (!partes.length || partes.some(p => p.valor < 0)) return null;
    if (partes.length > 6) {
      const grandes = new Set([...partes].sort((a, b) => b.valor - a.valor).slice(0, 5));
      const resto = partes.filter(p => !grandes.has(p));
      partes = [...partes.filter(p => grandes.has(p)), { nombre: `Otros (${resto.length})`, valor: resto.reduce((n, p) => n + p.valor, 0), otros: true }];
    }
    const total = partes.reduce((n, p) => n + p.valor, 0);
    const R = 84, r = 50, c = 90;
    let angulo = -Math.PI / 2;
    const punto = (a, radio) => `${(c + radio * Math.cos(a)).toFixed(2)} ${(c + radio * Math.sin(a)).toFixed(2)}`;
    const color = (p, i) => p.otros ? COLOR_OTROS : COLORES_DE_GRAFICO[i];
    const porcentaje = p => `${new Intl.NumberFormat('es-CO', { maximumFractionDigits: 1 }).format(p.valor / total * 100)} %`;
    const trozos = partes.map((p, i) => {
      const desde = angulo, hasta = angulo += p.valor / total * Math.PI * 2, medio = (desde + hasta) / 2;
      const arco = (a, b, radio, giro) => `A ${radio} ${radio} 0 0 ${giro} ${punto(b, radio)}`;
      const tip = e(JSON.stringify({ titulo: p.nombre, filas: [[color(p, i), '', `${escribir(p.valor)} (${porcentaje(p)})`]] }));
      // Dos arcos por trozo: así también funciona cuando uno solo ocupa todo el círculo.
      return `<path class="zona" data-pista="${tip}" fill="${color(p, i)}" stroke="#fff" stroke-width="2" d="M ${punto(desde, R)} ${arco(desde, medio, R, 1)} ${arco(medio, hasta, R, 1)} L ${punto(hasta, r)} ${arco(hasta, medio, r, 0)} ${arco(medio, desde, r, 0)} Z"/>`;
    }).join('');
    const nota = series.length > 1 ? `<p class="nota-grafico">La torta muestra «${e(series[0].nombre)}». Las demás columnas están en los datos.</p>` : '';
    return `<div class="torta"><svg viewBox="0 0 180 180" width="180" height="180" role="img" aria-label="${e(`Gráfico de torta${tabla.titulo ? `: ${tabla.titulo}` : ''}`)}">${trozos}</svg>
      <ul class="leyenda">${partes.map((p, i) => `<li><i style="background:${color(p, i)}"></i><span>${e(p.nombre)}</span><b>${e(escribir(p.valor))}</b><em>${porcentaje(p)}</em></li>`).join('')}</ul></div>${nota}`;
  }

  const todos = series.flatMap(s => s.valores).filter(v => v !== null);
  const enLineas = tabla.vista === 'lineas';
  let min = Math.min(...todos), max = Math.max(...todos);
  // Las barras siempre arrancan en cero; las líneas solo si los datos están cerca.
  if (!enLineas || min > 0 && min < max * 0.6) min = Math.min(0, min);
  if (!enLineas || max < 0) max = Math.max(0, max);
  const marcas = marcasDeEje(min, max);
  [min, max] = [marcas[0], marcas.at(-1)];
  const n = etiquetas.length;
  const texto = (x, y, t, ancla, clase = '') => `<text x="${x.toFixed(1)}" y="${y.toFixed(1)}" text-anchor="${ancla}"${clase ? ` class="${clase}"` : ''}>${e(t)}</text>`;
  const izquierda = Math.max(...marcas.map(m => anchoTexto(corto(m)))) + 10;
  const paso = (ancho - izquierda - 8) / n;
  const acostadas = !enLineas && (paso < series.length * 9 + 10 || etiquetas.some(t => anchoTexto(t) > Math.max(paso - 4, 34)));

  if (acostadas) {
    const margen = Math.min(Math.max(...etiquetas.map(anchoTexto)) + 10, ancho * 0.36);
    const grosor = series.length > 1 ? 11 : 18, alto = series.length * (grosor + 2) + 12;
    const libre = series.length === 1 ? Math.max(...todos.map(v => anchoTexto(corto(v)))) + 12 : 12;
    const x = v => margen + (v - min) / (max - min) * (ancho - margen - libre);
    const pie = n * alto + 8;
    const rejilla = marcas.map(m => `<line x1="${x(m)}" x2="${x(m)}" y1="0" y2="${pie}" class="${m === 0 ? 'base' : 'rejilla'}"/>`).join('');
    const pocas = marcas.filter((_, i) => marcas.length < 5 || i % 2 === 0);
    const barras = etiquetas.map((t, i) => {
      const y = i * alto + 6;
      return texto(margen - 8, y + alto / 2 - 2, recortar(t, Math.floor((margen - 8) / 6.6)), 'end') + series.map((s, k) => {
        const v = s.valores[i];
        return v === null ? '' : barra(x(0), x(v), y + k * (grosor + 2), grosor, true, COLORES_DE_GRAFICO[k])
          + (series.length === 1 ? texto(v < 0 ? x(0) + 6 : x(v) + 6, y + grosor / 2 + 4, corto(v), 'start', 'valor') : '');
      }).join('') + `<rect class="zona banda" x="0" y="${y - 6}" width="${ancho}" height="${alto}" data-pista="${pista(i)}"/>`;
    }).join('');
    return `${leyenda}<div class="lienzo">${svg(pie + 20, rejilla + pocas.map(m => texto(x(m), pie + 15, corto(m), 'middle')).join('') + barras)}</div>${aviso}`;
  }

  const arriba = 16, piso = 190, alto = 214;
  const y = v => piso - (v - min) / (max - min) * (piso - arriba);
  const centro = i => izquierda + paso * (i + .5);
  let dentro = marcas.map(m => `<line x1="${izquierda}" x2="${ancho}" y1="${y(m)}" y2="${y(m)}" class="${m === 0 || m === min ? 'base' : 'rejilla'}"/>${texto(izquierda - 8, y(m) + 4, corto(m), 'end')}`).join('');
  const cada = Math.ceil(Math.max(...etiquetas.map(t => Math.min(anchoTexto(t), 90) + 10)) / paso);
  dentro += etiquetas.map((t, i) => enLineas && i % cada ? '' : texto(centro(i), alto - 6, recortar(t, Math.max(5, Math.floor(Math.max(paso * (enLineas ? cada : 1), 34) / 6.6))), 'middle')).join('');
  if (enLineas) {
    dentro += series.map((s, k) => {
      let trazo = '', anterior = false;
      s.valores.forEach((v, i) => {
        if (v !== null) trazo += `${anterior ? 'L' : 'M'}${centro(i).toFixed(1)} ${y(v).toFixed(1)}`;
        anterior = v !== null;
      });
      const sueltos = s.valores.map((v, i) => v !== null && (n <= 12 || i === n - 1) ? `<circle cx="${centro(i)}" cy="${y(v)}" r="4" fill="${COLORES_DE_GRAFICO[k]}" stroke="#fff" stroke-width="2"/>` : '').join('');
      return `<path d="${trazo}" fill="none" stroke="${COLORES_DE_GRAFICO[k]}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>${sueltos}`;
    }).join('');
  } else {
    const grosor = Math.min(24, (paso - 10) / series.length - 2);
    const conValor = series.length === 1 && etiquetas.every((_, i) => anchoTexto(corto(series[0].valores[i] ?? 0)) < paso - 2);
    dentro += etiquetas.map((_, i) => series.map((s, k) => {
      const v = s.valores[i];
      if (v === null) return '';
      const x = centro(i) - (grosor + 2) * series.length / 2 + k * (grosor + 2) + 1;
      return barra(y(0), y(v), x, grosor, false, COLORES_DE_GRAFICO[k]) + (conValor ? texto(x + grosor / 2, v < 0 ? y(v) + 14 : y(v) - 5, corto(v), 'middle', 'valor') : '');
    }).join('')).join('');
  }
  dentro += etiquetas.map((_, i) => `<rect class="zona banda" x="${izquierda + paso * i}" y="0" width="${paso}" height="${piso}" data-pista="${pista(i)}"/>`).join('');
  return `${leyenda}<div class="lienzo">${svg(alto, dentro)}</div>${aviso}`;

  /* Barra recta en la base y redondeada en la punta. */
  function barra(base, punta, lado, grosor, horizontal, color) {
    const largo = Math.abs(punta - base), signo = punta < base ? -1 : 1, radio = Math.min(4, largo, grosor / 2);
    if (largo < .5) return '';
    const p = (a, b) => (horizontal ? `${a.toFixed(1)} ${b.toFixed(1)}` : `${b.toFixed(1)} ${a.toFixed(1)}`);
    const recta = punta - signo * radio;
    return `<path fill="${color}" d="M${p(base, lado)}L${p(recta, lado)}Q${p(punta, lado)} ${p(punta, lado + radio)}L${p(punta, lado + grosor - radio)}Q${p(punta, lado + grosor)} ${p(recta, lado + grosor)}L${p(base, lado + grosor)}Z"/>`;
  }
}

function tablaHTML(tabla) {
  const numericas = tabla.columnas.map((_, c) => c > 0 && tabla.filas.some(f => f[c]) && tabla.filas.every(f => !f[c] || numeroDe(f[c]) !== null));
  const clase = c => numericas[c] ? ' class="numero"' : '';
  const titulos = tabla.columnas.some(Boolean) ? `<thead><tr>${tabla.columnas.map((t, c) => `<th${clase(c)}>${escaparHTML(t)}</th>`).join('')}</tr></thead>` : '';
  return `<div class="tabla-ia" tabindex="0" role="region" aria-label="${escaparHTML(tabla.titulo || 'Tabla')}"><table>${titulos}<tbody>${tabla.filas.map(f => `<tr>${f.map((v, c) => `<td${clase(c)}>${escaparHTML(v)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
}

/* Tabla o gráfico listo para poner en la página, con el botón para cambiar entre los dos.
   `acciones`: otros botones, como [texto, función]. */
function fichaTabla(tabla, acciones = []) {
  const ficha = document.createElement('figure');
  ficha.className = 'ficha-tabla';
  const dibujable = Boolean(datosDeGrafico(tabla));
  const comoGrafico = dibujable && tabla.vista !== 'tabla' ? tabla.vista : 'barras';
  let vista = dibujable ? tabla.vista : 'tabla';
  const pintar = () => {
    const dibujo = vista === 'tabla' ? null : dibujarGrafico({ ...tabla, vista }, Math.min(480, Math.max(240, innerWidth - 118)));
    ficha.innerHTML = `${tabla.titulo ? `<figcaption>${escaparHTML(tabla.titulo)}</figcaption>` : ''}<div class="ficha-cuerpo">${dibujo || tablaHTML(tabla)}</div><div class="ficha-acciones"></div>`;
    const botones = [...acciones];
    if (dibujable) botones.unshift([dibujo ? 'Ver datos' : 'Ver gráfico', () => { vista = dibujo ? 'tabla' : comoGrafico; pintar(); }]);
    ficha.querySelector('.ficha-acciones').append(...botones.map(([texto, alPulsar]) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.textContent = texto;
      b.addEventListener('click', () => alPulsar(tabla));
      return b;
    }));
  };
  pintar();
  return ficha;
}

/* Cambia las tablas de una respuesta de la IA por fichas. Una línea [grafico:barras] antes de la tabla la dibuja. */
function mejorarTablas(contenedor, acciones) {
  const MARCA = /\[gr[aá]fico:\s*(barras|l[ií]neas|torta)\s*\]/i;
  contenedor.querySelectorAll('.tabla-ia').forEach(t => {
    const previo = t.previousElementSibling, marca = previo?.textContent.match(MARCA);
    const textos = (fila, celda) => [...fila.querySelectorAll(celda)].map(x => x.textContent.trim());
    const tabla = {
      titulo: '', vista: marca ? marca[1].toLowerCase().replace('í', 'i') : 'tabla',
      columnas: textos(t, 'th'), filas: [...t.querySelectorAll('tbody tr')].map(f => textos(f, 'td')),
    };
    if (tabla.filas.length) t.replaceWith(fichaTabla(tabla, acciones));
  });
  contenedor.querySelectorAll('p').forEach(p => {
    if (!MARCA.test(p.textContent)) return;
    p.innerHTML = p.innerHTML.replace(new RegExp(MARCA, 'gi'), '').replace(/^(<br>|\s)+|(<br>|\s)+$/g, '');
    if (!p.textContent.trim()) p.remove();
  });
}

/* Ventana para escribir una tabla o un gráfico. `alGuardar` recibe la tabla; si falla, la ventana queda abierta. */
function editorDeTabla({ ventana, inicial, titulo, principal, alGuardar }) {
  const MAX_COLUMNAS = 12, MAX_FILAS = 100;
  const vacias = (n, valor) => Array.from({ length: n }, valor);
  const base = inicial.columnas ? inicial : {
    titulo: '', vista: inicial.vista,
    ...(inicial.vista === 'tabla' ? { columnas: vacias(3, () => ''), filas: vacias(3, () => vacias(3, () => '')) } : { columnas: ['', ''], filas: vacias(4, () => ['', '']) }),
  };
  let columnas = [...base.columnas], filas = base.filas.map(f => [...f]), vista = base.vista;

  const v = ventana(titulo, `
    <label>Título<input name="titulo" maxlength="100" autocomplete="off" placeholder="Opcional" value="${escaparHTML(base.titulo)}"></label>
    <fieldset class="vistas"><legend>Mostrar como</legend>${Object.entries(VISTAS_DE_TABLA).map(([k, t]) => `<label><input type="radio" name="vista" value="${k}"${k === vista ? ' checked' : ''}><span>${t}</span></label>`).join('')}</fieldset>
    <div class="grupo"><div class="rejilla-editar"></div>
      <div class="botones"><button type="button" class="secundario" data-mas="fila">Agregar fila</button><button type="button" class="secundario" data-mas="columna">Agregar columna</button></div>
      <p class="nota">También puedes pegar celdas copiadas de Excel o Google Sheets.</p></div>
    <div class="previa" aria-live="polite"></div>`, {
    principal, ancha: true,
    alEnviar: () => v.trabajar(v.$('.principal'), 'Enviando…', async () => {
      const tabla = limpia();
      if (!tabla.filas.length) throw new Error('Escribe al menos un dato en la tabla.');
      if (vista !== 'tabla' && !dibujarGrafico(tabla)) throw new Error(AYUDA[vista === 'torta' ? 'torta' : 'grafico']);
      await alGuardar(tabla);
      v.cerrar();
    }),
  });
  const AYUDA = {
    grafico: 'Para el gráfico, escribe nombres en la primera columna y números en las demás.',
    torta: 'Para la torta, escribe nombres en la primera columna y números mayores que cero en la segunda.',
  };
  const rejilla = v.$('.rejilla-editar');

  /* Sin las filas y columnas que quedaron vacías. */
  function limpia() {
    const usadas = columnas.map((c, i) => Boolean(c.trim()) || filas.some(f => f[i].trim()));
    if (vista !== 'tabla') usadas[0] = true;
    const solo = fila => fila.filter((_, i) => usadas[i]).map(x => x.trim());
    return { titulo: v.$('[name=titulo]').value.trim(), vista, columnas: solo(columnas), filas: filas.filter(f => f.some(x => x.trim())).map(solo) };
  }

  function previa() {
    const caja = v.$('.previa');
    if (vista === 'tabla') { caja.replaceChildren(); return; }
    const tabla = limpia(), dibujo = tabla.filas.length && dibujarGrafico(tabla, Math.min(620, Math.max(240, innerWidth - 100)));
    caja.innerHTML = dibujo ? `<div class="ficha-tabla">${dibujo}</div>` : `<p class="nota">${AYUDA[vista === 'torta' ? 'torta' : 'grafico']}</p>`;
  }

  function pintar(foco) {
    const quitar = (que, i, nombre) => `<button type="button" class="quitar" data-quitar="${que}" data-i="${i}" aria-label="Quitar ${nombre} ${i + 1}">×</button>`;
    const pistaColumna = c => vista === 'tabla' ? `Columna ${c + 1}` : c ? columnas.length === 2 ? 'Valor' : `Serie ${c}` : 'Nombre';
    const campo = (f, c, valor, pista) => `<input data-f="${f}" data-c="${c}" maxlength="300" autocomplete="off" value="${escaparHTML(valor)}" ${pista ? `placeholder="${pista}"` : ''} aria-label="${f < 0 ? `Título de la columna ${c + 1}` : `Fila ${f + 1}, columna ${c + 1}`}">`;
    rejilla.innerHTML = `<table><thead><tr>${columnas.map((t, c) => `<th>${campo(-1, c, t, pistaColumna(c))}${columnas.length > 1 ? quitar('columna', c, 'columna') : ''}</th>`).join('')}<td></td></tr></thead>
      <tbody>${filas.map((fila, f) => `<tr>${fila.map((t, c) => `<td>${campo(f, c, t)}</td>`).join('')}<td>${filas.length > 1 ? quitar('fila', f, 'fila') : ''}</td></tr>`).join('')}</tbody></table>`;
    v.$('[data-mas=fila]').disabled = filas.length >= MAX_FILAS;
    v.$('[data-mas=columna]').disabled = columnas.length >= MAX_COLUMNAS;
    if (foco) enfocar(...foco);
    previa();
  }
  const enfocar = (f, c) => rejilla.querySelector(`[data-f="${f}"][data-c="${c}"]`)?.focus();
  const agregarFila = () => filas.length < MAX_FILAS && filas.push(vacias(columnas.length, () => ''));
  const agregarColumna = () => columnas.length < MAX_COLUMNAS && (columnas.push(''), filas.forEach(f => f.push('')));

  rejilla.addEventListener('input', ev => {
    const { f, c } = ev.target.dataset;
    if (f < 0) columnas[c] = ev.target.value;
    else filas[f][c] = ev.target.value;
    previa();
  });
  rejilla.addEventListener('keydown', ev => {
    if (ev.key !== 'Enter' || ev.target.dataset.f === undefined) return;
    ev.preventDefault();
    const f = Number(ev.target.dataset.f) + 1, c = Number(ev.target.dataset.c);
    if (f === filas.length && agregarFila()) pintar([f, c]);
    else enfocar(f, c);
  });
  rejilla.addEventListener('paste', ev => {
    const texto = ev.clipboardData.getData('text').replace(/\r/g, '').replace(/\n+$/, '');
    if (!/[\t\n]/.test(texto) || ev.target.dataset.f === undefined) return;
    ev.preventDefault();
    const f0 = Number(ev.target.dataset.f), c0 = Number(ev.target.dataset.c);
    texto.split('\n').forEach((linea, i) => linea.split('\t').forEach((valor, j) => {
      const f = f0 + i, c = c0 + j;
      while (c >= columnas.length && agregarColumna());
      while (f >= filas.length && agregarFila());
      if (c >= columnas.length || f >= filas.length) return;
      if (f < 0) columnas[c] = valor.trim().slice(0, 300);
      else filas[f][c] = valor.trim().slice(0, 300);
    }));
    pintar([f0, c0]);
  });
  v.d.addEventListener('click', ev => {
    const mas = ev.target.closest('[data-mas]'), quitar = ev.target.closest('[data-quitar]');
    if (mas) {
      if (mas.dataset.mas === 'fila') { agregarFila(); pintar([filas.length - 1, 0]); } else { agregarColumna(); pintar([-1, columnas.length - 1]); }
    } else if (quitar) {
      const i = Number(quitar.dataset.i);
      if (quitar.dataset.quitar === 'fila') filas.splice(i, 1);
      else { columnas.splice(i, 1); filas.forEach(f => f.splice(i, 1)); }
      pintar();
    }
  });
  v.formulario.addEventListener('change', ev => { if (ev.target.name === 'vista') { vista = ev.target.value; pintar(); } });
  pintar();
}

/* Los datos de cada punto al pasar el cursor o tocarlo. */
document.addEventListener('pointerover', ev => {
  document.querySelector('.pista-grafico')?.remove();
  const zona = ev.target.closest?.('.zona[data-pista]');
  if (!zona) return;
  const { titulo, filas } = JSON.parse(zona.dataset.pista);
  const pista = document.createElement('div');
  pista.className = 'pista-grafico';
  pista.innerHTML = `<b>${escaparHTML(titulo)}</b>${filas.map(([color, nombre, valor]) => `<span><i style="background:${color}"></i>${escaparHTML(nombre)}<strong>${escaparHTML(valor)}</strong></span>`).join('')}`;
  // Una ventana abierta queda encima de la página, así que la pista va adentro de ella.
  (zona.closest('dialog') || document.body).append(pista);
  const z = zona.getBoundingClientRect();
  pista.style.left = `${Math.max(8, Math.min(z.left + z.width / 2 - pista.offsetWidth / 2, innerWidth - pista.offsetWidth - 8))}px`;
  pista.style.top = `${Math.max(8, zona.classList.contains('banda') && z.height > 60 ? ev.clientY - pista.offsetHeight - 14 : z.top - pista.offsetHeight - 6)}px`;
});
