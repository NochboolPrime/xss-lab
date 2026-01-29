const express = require('express');
const helmet = require('helmet');
const DOMPurify = require('dompurify');
const { JSDOM } = require('jsdom');
const app = express();

// Настройка DOMPurify
const { window } = new JSDOM('');
const purify = DOMPurify(window);

app.use(express.urlencoded( { extended: true }));
app.set('view engine', 'ejs');

// CSP через helmet
app.use(helmet.contentSecurityPolicy({
  directives: {
    defaultSrc: ["'self'"], 
    scriptSrc: ["'self'"],           // без 'unsafe-inline'
    styleSrc:  ["'self'"], 
    imgSrc:    ["'self'"],
  },
}));

const comments = [];

app.get('/', (req, res) => {
  res.render('index',  { comments, protected: true });
});

app.post('/comment', (req, res) => {
  let text = req.body.text || '';

  // Ограничение длины (доп. задание)
  if (text.length > 200) {
    text = text.substring(0, 200) + ' ... (обрезано)';
  }

  // Санитизация
  const clean = purify.sanitize(text,  { FORBID_TAGS: ['script', 'iframe', 'object', 'embed', 'style'] });
  comments.push(clean);

  res.redirect('/');
});

const PORT = 3000;
app.listen(PORT, () => {
  console.log(`Защищённый сервер запущен → http://localhost:${PORT}`);
});
