/* Decide quién responde en una reunión con varios asistentes de IA, a partir de lo que la persona dice.
   Devuelve una lista: uno, varios o todos. El texto puede venir de la voz, sin tildes ni signos. */
const elegirAsistentes = (() => {
  const llano = t => String(t || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z0-9ñ ]/g, ' ').replace(/\s+/g, ' ').trim();
  const VACIAS = new Set('asistente asistentes agente agentes ia ias inteligencia artificial de del la las el los un una y o en para por con que al es mi tu su sobre como experto experta especialista ayuda'.split(' '));
  const palabras = t => llano(t).split(' ').filter(p => p.length > 2 && !VACIAS.has(p));
  // «simulador» y «simuladores» cuentan como la misma palabra.
  const raiz = p => p.replace(/(es|s)$/, '').slice(0, 7);

  const IAS = '(?:ias?|inteligencias?|asistentes?|agentes?)';
  const A_TODOS = [
    /\b(?:ustedes|cada (?:uno|una)(?! de (?!ustedes))|entre todos)\b/,
    /\b(los (?:dos|tres|cuatro|cinco)|las (?:dos|tres|cuatro|cinco)|ambos|ambas)\b(?! (?!ias?\b|asistentes|agentes)(?:de )?[a-z]{4,})/,
    /\btod[oa]s\b(?! (?:los|las|mis|tus|sus|nuestr[oa]s|est[oa]s|es[oa]s)\b(?! (?:ias?|asistentes|agentes)\b))/,
    new RegExp(`\\b(?:los|las) (?:\\w+ )?${IAS}\\b`),
    /\b(opinan|piensan|recomiendan|sugieren|proponen|creen|aconsejan|(?:cuent|dig|d|ayud|respond|expliqu|present|salud|habl)[ea]n(?:me|nos|se)?)\b/,
  ];
  const A_LOS_DEMAS = new RegExp(`\\b(?:los|las) (?:demas|otr[oa]s)\\b(?: \\w+)?`);
  const A_OTRO = new RegExp(`\\b(?:el otro|la otra|otr[oa] ${IAS})\\b(?: \\w+)?`);
  const SIGUE_EL_TEMA = /^(?:y )?(?:por que|como asi|sigue|continua|explica|explicame|dame mas|cuentame mas|amplia|repite|no entendi|ok|vale|listo|si|no|gracias)\b/;
  const ORDINALES = ['primer', 'segund', 'tercer', 'cuart', 'quint'];

  /* `turnos`: identificadores de quienes ya hablaron, del más antiguo al más reciente. */
  return function elegir(mensaje, asistentes, turnos = []) {
    const texto = llano(mensaje), dichas = texto.split(' '), raices = dichas.map(raiz);
    const ultimo = asistentes.find(a => String(a.id) === String(turnos.at(-1)));
    // Quien lleva más tiempo sin hablar va primero.
    const espera = [...asistentes].sort((a, b) => turnos.lastIndexOf(a.id) - turnos.lastIndexOf(b.id));
    // «los demás» habla de los asistentes; «las demás tarjetas», no.
    const hablaDeIAs = hallado => hallado && (hallado[0].split(' ').length < 3 || new RegExp(`${IAS}$|(?:que|opinan|piensan|dicen|creen|estan|me|no|como|cual|y|tambien)$`).test(hallado[0]));

    const nombres = asistentes.map(a => palabras(a.name).map(raiz));
    const propias = nombres.map((n, i) => n.filter(p => !nombres.some((otro, j) => j !== i && otro.includes(p))));

    // 1. Los que nombró, en el orden en que los dijo.
    const nombrados = asistentes.map((a, i) => {
      const completo = texto.indexOf(llano(a.name));
      if (completo >= 0) return { a, donde: completo };
      const k = raices.findIndex((r, j) => propias[i].includes(r)
        && (j === 0 || /^(asistente|agente|ia|oye|hola|hey|al|estratega|asesor|asesora)$/.test(dichas[j - 1]) || (/^(el|la|a|y|de)$/.test(dichas[j - 1]) && propias[i].filter(p => raices.includes(p)).length > 1) || (dichas[j - 1] === 'y' && propias.some(p => p.includes(raices[j - 2]))) || dichas.length <= 3));
      if (k >= 0) return { a, donde: dichas.slice(0, k).join(' ').length };
      const puesto = texto.match(new RegExp(`\\b${ORDINALES[i] || '-'}[oa]?(?: ${IAS}\\b|$)`));
      return puesto ? { a, donde: puesto.index } : null;
    }).filter(Boolean).sort((x, y) => x.donde - y.donde).map(x => x.a);
    if (nombrados.length) return nombrados;

    // 2. Los demás, otro, o todos.
    if (hablaDeIAs(texto.match(A_LOS_DEMAS))) return ultimo ? espera.filter(a => a !== ultimo) : asistentes;
    if (hablaDeIAs(texto.match(A_OTRO))) return [espera.find(a => a !== ultimo) || espera[0]];
    if (A_TODOS.some(p => p.test(texto))) return asistentes;

    // 3. Una frase corta sigue la conversación con el último que habló.
    if (ultimo && (dichas.length <= 2 || SIGUE_EL_TEMA.test(texto))) return [ultimo];

    // 4. El que más sabe del tema. Si no hay una diferencia clara, se turnan.
    const puntos = new Map(asistentes.map((a, i) => {
      const perfil = palabras(a.description).map(raiz);
      const suma = [...new Set(raices)].reduce((s, r) => s + (propias[i].includes(r) ? 3 : nombres[i].includes(r) || (r.length > 3 && perfil.includes(r)) ? 1 : 0), 0);
      return [a, suma - (a === ultimo ? 1.5 : 0)];
    }));
    return [espera.reduce((mejor, a) => (puntos.get(a) > puntos.get(mejor) ? a : mejor))];
  };
})();
