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
