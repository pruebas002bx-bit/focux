/* Comportamiento común de FOCUX: sesión vencida y detalles compartidos. */
(() => {
  const fetchOriginal = window.fetch.bind(window);
  let saliendo = false;

  window.fetch = async (recurso, opciones) => {
    const respuesta = await fetchOriginal(recurso, opciones);
    const url = new URL(respuesta.url || String(recurso), location.href);
    const esIngreso = url.pathname === '/login' || url.pathname === '/admin/login';
    if (respuesta.status === 401 && url.origin === location.origin && !esIngreso && !saliendo) {
      saliendo = true;
      const admin = location.pathname.startsWith('/admin/');
      if (!admin) localStorage.removeItem('user');
      window.top.location.href = admin ? '/?admin=1' : '/?ingresar=1';
    }
    return respuesta;
  };
})();

/* Texto seguro para insertar en HTML. */
function escaparHTML(texto) {
  return String(texto ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

/* HTML escrito por otras personas: deja solo formato sencillo y enlaces. */
function limpiarHTML(html, permitidas = ['DIV', 'P', 'BR', 'STRONG', 'B', 'EM', 'I', 'U', 'DEL', 'H1', 'H2', 'H3', 'UL', 'OL', 'LI', 'BLOCKQUOTE', 'PRE', 'CODE', 'A', 'SPAN']) {
  const limpiar = nodo => [...nodo.childNodes].map(n => {
    if (n.nodeType === Node.TEXT_NODE) return escaparHTML(n.data);
    if (n.nodeType !== Node.ELEMENT_NODE || ['SCRIPT', 'STYLE', 'TEMPLATE'].includes(n.nodeName)) return '';
    const dentro = limpiar(n), etiqueta = n.nodeName;
    if (!permitidas.includes(etiqueta)) return dentro;
    if (etiqueta === 'BR') return '<br>';
    if (etiqueta === 'A') return /^(https?:|mailto:)/i.test(n.getAttribute('href') || '') ? `<a href="${escaparHTML(n.getAttribute('href'))}" target="_blank" rel="noopener noreferrer">${dentro}</a>` : dentro;
    return `<${etiqueta.toLowerCase()}>${dentro}</${etiqueta.toLowerCase()}>`;
  }).join('');
  return limpiar(new DOMParser().parseFromString(String(html ?? ''), 'text/html').body);
}

function inicialesDe(nombre) {
  const partes = String(nombre || '').trim().split('@')[0].split(/[\s._-]+/).filter(Boolean);
  if (partes.length === 1) return partes[0].slice(0, 2).toUpperCase();
  return ((partes[0]?.[0] || '?') + (partes[1]?.[0] || '')).toUpperCase();
}

/* Círculo con iniciales. Si hay foto, aparece encima cuando termina de cargar. */
function avatarHTML(nombre, url = '') {
  const tono = [...String(nombre || '')].reduce((h, c) => (h * 31 + c.charCodeAt(0)) % 997, 7) % 6;
  const foto = url ? `<img src="${escaparHTML(url)}" alt="" loading="lazy" decoding="async" onerror="this.remove()">` : '';
  return `<span class="fx-avatar" data-tono="${tono}" title="${escaparHTML(nombre)}"><b>${escaparHTML(inicialesDe(nombre))}</b>${foto}</span>`;
}

/* Iconos de los asistentes de IA (trazos de Lucide, licencia ISC). */
const ICONOS_ASISTENTE = {
  tablero: '<rect width="18" height="18" x="3" y="3" rx="2"/><path d="M8 7v7"/><path d="M12 7v4"/><path d="M16 7v9"/>',
  calendario: '<path d="M8 2v3"/><path d="M16 2v3"/><rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18"/><path d="M8 13h.01"/><path d="M12 13h.01"/><path d="M16 13h.01"/><path d="M8 17h.01"/><path d="M12 17h.01"/><path d="M16 17h.01"/>',
  datos: '<path d="M3 3v16a2 2 0 0 0 2 2h16"/><path d="M18 17V9"/><path d="M13 17V5"/><path d="M8 17v-3"/>',
  finanzas: '<path d="M19 7V4a1 1 0 0 0-1-1H5a2 2 0 0 0 0 4h15a1 1 0 0 1 1 1v4h-3a2 2 0 0 0 0 4h3a1 1 0 0 0 1-1v-2a1 1 0 0 0-1-1"/><path d="M3 5v14a2 2 0 0 0 2 2h15a1 1 0 0 0 1-1v-4"/>',
  legal: '<path d="M12 3v18"/><path d="m19 8 3 8a5 5 0 0 1-6 0zV7"/><path d="M3 7h1a17 17 0 0 0 8-2 17 17 0 0 0 8 2h1"/><path d="m5 8 3 8a5 5 0 0 1-6 0zV7"/><path d="M7 21h10"/>',
  difusion: '<path d="M11 6a13 13 0 0 0 8.4-2.8A1 1 0 0 1 21 4v12a1 1 0 0 1-1.6.8A13 13 0 0 0 11 14H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2z"/><path d="M6 14a12 12 0 0 0 2.4 7.2 2 2 0 0 0 3.2-2.4A8 8 0 0 1 10 14"/><path d="M8 6v8"/>',
  texto: '<path d="M13 21h8"/><path d="M21.174 6.812a1 1 0 0 0-3.986-3.987L3.842 16.174a2 2 0 0 0-.5.83l-1.321 4.352a.5.5 0 0 0 .623.622l4.353-1.32a2 2 0 0 0 .83-.497z"/>',
  codigo: '<path d="m16 18 6-6-6-6"/><path d="m8 6-6 6 6 6"/>',
  soporte: '<path d="M3 11h3a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2zm0 0a9 9 0 1 1 18 0m0 0v5a2 2 0 0 1-2 2h-1a2 2 0 0 1-2-2v-3a2 2 0 0 1 2-2z"/><path d="M21 16v2a4 4 0 0 1-4 4h-5"/>',
  formacion: '<path d="M21.42 10.922a1 1 0 0 0-.019-1.838L12.83 5.18a2 2 0 0 0-1.66 0L2.6 9.08a1 1 0 0 0 0 1.832l8.57 3.908a2 2 0 0 0 1.66 0z"/><path d="M22 10v6"/><path d="M6 12.5V16a6 3 0 0 0 12 0v-3.5"/>',
  personas: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><path d="M16 3.128a4 4 0 0 1 0 7.744"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><circle cx="9" cy="7" r="4"/>',
  ideas: '<path d="M15 14c.2-1 .7-1.7 1.5-2.5 1-.9 1.5-2.2 1.5-3.5A6 6 0 0 0 6 8c0 1 .2 2.2 1.5 3.5.7.7 1.3 1.5 1.5 2.5"/><path d="M9 18h6"/><path d="M10 22h4"/>',
  seguridad: '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>',
  salud: '<path d="M2 9.5a5.5 5.5 0 0 1 9.591-3.676.56.56 0 0 0 .818 0A5.49 5.49 0 0 1 22 9.5c0 2.29-1.5 4-3 5.5l-5.492 5.313a2 2 0 0 1-3 .019L5 15c-1.5-1.5-3-3.2-3-5.5"/><path d="M3.22 13H9.5l.5-1 2 4.5 2-7 1.5 3.5h5.27"/>',
  metas: '<circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/>',
  general: '<path d="M11.017 2.814a1 1 0 0 1 1.966 0l1.051 5.558a2 2 0 0 0 1.594 1.594l5.558 1.051a1 1 0 0 1 0 1.966l-5.558 1.051a2 2 0 0 0-1.594 1.594l-1.051 5.558a1 1 0 0 1-1.966 0l-1.051-5.558a2 2 0 0 0-1.594-1.594l-5.558-1.051a1 1 0 0 1 0-1.966l5.558-1.051a2 2 0 0 0 1.594-1.594z"/><path d="M20 2v4"/><path d="M22 4h-4"/><circle cx="4" cy="20" r="2"/>',
};

/* El primer tema que coincida con el nombre, o si no con la descripción, decide el icono. */
const TEMAS_ASISTENTE = [
  ['legal', /\b(legal|jurid|abogad|contrat|normativ|derecho)/],
  ['finanzas', /\b(financ|finanz|contab|contador|presupuest|factur|impuest|tribut|costos)/],
  ['salud', /\b(salud|medic|nutri|bienestar|psicolog|clinic|deport)/],
  ['seguridad', /\b(segurid|ciberseg|riesgo|auditor|calidad)/],
  ['codigo', /\b(program|codigo|software|desarroll|tecnolog|web|cloud|nube|devops|sistemas)/],
  ['datos', /\b(datos|analista|analis|metric|estadist|reporte|informes?\b|kpi)/],
  ['difusion', /\b(marketing|mercad|venta|comercial|publicid|redes sociales|campan)/],
  ['texto', /\b(redac|escrit|contenid|copy|traduc|correo|documentac)/],
  ['soporte', /\b(soporte|cliente|atencion|servicio|mesa de ayuda)/],
  ['formacion', /\b(formacion|capacit|educa|profesor|docente|tutor|ensen|curso|adopcion)/],
  ['personas', /\b(recursos humanos|rrhh|talento|equipo|seleccion|reclut|liderazgo)/],
  ['calendario', /\b(calendario|agenda|cronograma|planific|horario|reunion)/],
  ['tablero', /\b(tablero|canvas|kanban|scrum|agil|agile|tarea|proyecto|gestion|flujo|proceso)/],
  ['metas', /\b(meta|objetivo|estrateg|productiv|enfoque|habito)/],
  ['ideas', /\b(idea|creativ|innova|diseno)/],
];

/* Imagen genérica que antes se asignaba a todos los asistentes nuevos. */
const AVATAR_GENERICO = 'i.ibb.co/ZR8zNXGn/';

/* Icono del asistente según su tema. Una foto propia tiene prioridad. */
function avatarAsistenteHTML(asistente) {
  const { name = '', description = '', avatar_url: url } = asistente || {};
  const normalizar = t => String(t || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
  const temaDe = t => TEMAS_ASISTENTE.find(([, patron]) => patron.test(normalizar(t)))?.[0];
  const tema = temaDe(name) || temaDe(description) || 'general';
  const foto = url && !url.includes(AVATAR_GENERICO)
    ? `<img src="${escaparHTML(url)}" alt="" loading="lazy" decoding="async" onerror="this.remove()">` : '';
  return `<span class="fx-avatar asistente" data-tema="${tema}" title="${escaparHTML(name)}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONOS_ASISTENTE[tema]}</svg>${foto}</span>`;
}

/* Texto secundario del asistente, sin repetir el nombre. */
function subtituloAsistente(asistente) {
  const limpio = t => String(t || '').trim();
  const descripcion = limpio(asistente?.description);
  return descripcion && descripcion.toLowerCase() !== limpio(asistente?.name).toLowerCase() ? descripcion : 'Asistente de IA';
}

/* Convierte el Markdown de la IA en HTML. Todo el texto se escapa antes. */
function formatearRespuesta(texto) {
  const lineas = String(texto ?? '').replace(/\r/g, '')
    .replace(/&gt;/g, '>').replace(/&lt;/g, '<').replace(/&amp;/g, '&')
    .replace(/<br\s*\/?>/gi, ' ').split('\n');

  const enLinea = crudo => crudo.split(/(`[^`]+`)/).map(parte => {
    if (/^`[^`]+`$/.test(parte)) return `<code>${escaparHTML(parte.slice(1, -1))}</code>`;
    return escaparHTML(parte)
      .replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>')
      .replace(/(^|[\s(])(https?:\/\/[^\s<)]+[^\s<).,;:])/g, '$1<a href="$2" target="_blank" rel="noopener noreferrer">$2</a>')
      .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
      .replace(/(^|[^\w*])\*(?!\s)([^*]+?)\*(?!\w)/g, '$1<em>$2</em>')
      .replace(/\*\*/g, '');
  }).join('');

  const celdas = fila => fila.trim().replace(/^\||\|$/g, '').split('|').map(c => c.trim());
  const esSeparador = l => /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(l || '') && l.includes('|');
  const sinNegrita = t => t.replace(/\*\*/g, '');
  const ITEM = /^(\s*)([-*+•]|\d+[.)])\s+(.*)$/;

  const salida = [];
  let parrafo = [];
  const cerrarParrafo = () => {
    if (parrafo.length) salida.push(`<p>${parrafo.map(enLinea).join('<br>')}</p>`);
    parrafo = [];
  };

  for (let i = 0; i < lineas.length; i++) {
    const linea = lineas[i];

    if (/^\s*```/.test(linea)) {
      cerrarParrafo();
      const codigo = [];
      while (++i < lineas.length && !/^\s*```/.test(lineas[i])) codigo.push(lineas[i]);
      salida.push(`<pre>${escaparHTML(codigo.join('\n'))}</pre>`);
    } else if (!linea.trim() || /^\s*([-*_])(\s*\1){2,}\s*$/.test(linea)) {
      cerrarParrafo();
    } else if (/^\s*#{1,6}\s+/.test(linea)) {
      cerrarParrafo();
      salida.push(`<h4>${enLinea(sinNegrita(linea.replace(/^\s*#{1,6}\s+/, '').replace(/\s+#+\s*$/, '')))}</h4>`);
    } else if (linea.includes('|') && esSeparador(lineas[i + 1])) {
      cerrarParrafo();
      const titulos = celdas(linea);
      const filas = [];
      for (i += 2; i < lineas.length && lineas[i].includes('|'); i++) filas.push(celdas(lineas[i]));
      i--;
      salida.push(`<div class="tabla-ia" tabindex="0" role="region" aria-label="Tabla"><table><thead><tr>${titulos.map(t => `<th>${enLinea(sinNegrita(t))}</th>`).join('')}</tr></thead><tbody>${filas.map(f => `<tr>${titulos.map((_, n) => `<td>${enLinea(f[n] || '')}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`);
    } else if (ITEM.test(linea)) {
      cerrarParrafo();
      const [, , marca] = linea.match(ITEM);
      const numerada = /\d/.test(marca);
      const puntos = [];
      for (; i < lineas.length; i++) {
        const punto = lineas[i].match(ITEM);
        if (punto) {
          const sangria = punto[1].length >= 2 && puntos.length > 0;
          if (!sangria && /\d/.test(punto[2]) !== numerada) break;
          if (sangria) puntos[puntos.length - 1].sub.push(enLinea(punto[3]));
          else puntos.push({ texto: enLinea(punto[3]), sub: [] });
        } else if (/^\s{2,}\S/.test(lineas[i])) {
          puntos[puntos.length - 1].texto += `<br>${enLinea(lineas[i].trim())}`;
        } else if (lineas[i].trim() || !ITEM.test(lineas[i + 1] || '')) {
          break;
        }
      }
      i--;
      const tipo = numerada ? 'ol' : 'ul';
      const inicio = numerada ? ` start="${parseInt(marca, 10)}"` : '';
      salida.push(`<${tipo}${inicio}>${puntos.map(p => `<li>${p.texto}${p.sub.length ? `<ul>${p.sub.map(s => `<li>${s}</li>`).join('')}</ul>` : ''}</li>`).join('')}</${tipo}>`);
    } else if (/^\s*>/.test(linea)) {
      cerrarParrafo();
      const cita = [];
      for (; i < lineas.length && /^\s*>/.test(lineas[i]); i++) cita.push(lineas[i].replace(/^\s*>\s?/, ''));
      i--;
      salida.push(`<blockquote>${formatearRespuesta(cita.join('\n'))}</blockquote>`);
    } else {
      parrafo.push(linea.trim());
    }
  }
  cerrarParrafo();
  return salida.join('');
}
