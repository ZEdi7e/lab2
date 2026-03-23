const express = require('express');
const helmet = require('helmet');
const DOMPurify = require('dompurify');
const { JSDOM } = require('jsdom');

const app = express();

const { window } = new JSDOM('');
const purify = DOMPurify(window);

app.use(express.urlencoded({ extended: true }));
app.use(express.json());


app.use(
  helmet.contentSecurityPolicy({
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'"],
      imgSrc: ["'self'", 'data:'],
      'script-src-attr': ["'none'"],
      'script-src-elem': ["'self'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
      frameAncestors: ["'self'"],
    },
  })
);

app.set('view engine', 'ejs');


const comments = [];

app.get('/', (req, res) => {
  res.render('index', { comments });
});

app.post('/comment', (req, res) => {
  let text = req.body.text?.trim() || '';

  if (text.length > 200) {
    text = text.substring(0, 200) + '…';
  }

  const cleanText = purify.sanitize(text, {
    ALLOWED_TAGS: ['b', 'i', 'em', 'strong', 'a', 'p', 'br', 'ul', 'ol', 'li', 'code', 'pre'],
    ALLOWED_ATTR: ['href', 'target', 'rel'],
    FORBID_TAGS: ['script', 'style', 'iframe', 'object', 'embed', 'svg'],
    FORBID_ATTR: ['on*'],
  });

  comments.push(cleanText);

  res.redirect('/');
});


const PORT = 3000;
app.listen(PORT, () => {
  console.log(`Сервер запущен → http://localhost:${PORT}`);
});