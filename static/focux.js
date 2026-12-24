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
