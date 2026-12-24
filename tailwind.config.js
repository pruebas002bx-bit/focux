// Regenerar: npx tailwindcss@3.4.17 -i estilos/tailwind.css -o static/tailwind.css --minify
const tonos = 'slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose';
module.exports = {
  content: ['./templates/Index.html', './templates/Tablero.html', './app.py', './ia.py'],
  // Los colores de columnas y etiquetas se guardan en la base de datos y no aparecen en el código.
  safelist: [{ pattern: new RegExp(`^(bg|text|border)-(${tonos})-(50|100|200|300|400|500|600|700|800)$`) }],
};
