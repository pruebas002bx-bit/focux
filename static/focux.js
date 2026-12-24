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
