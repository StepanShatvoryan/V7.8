'use strict';
// Пароль на панель для работы онлайн. Включается переменной APP_PASSWORD (логин — любой).
// Без неё (локальный запуск) доступ открыт, как раньше.
const crypto = require('crypto');

function createAuth(password = process.env.APP_PASSWORD || '') {
  const hash = v => crypto.createHash('sha256').update(v).digest();
  const token = password ? crypto.createHmac('sha256', password).update('session').digest('hex') : '';
  const same = (a, b) => crypto.timingSafeEqual(hash(a), hash(b));

  function allowed(req) {
    if (!password) return true;
    const cookie = /(?:^|;\s*)scanner_auth=([a-f0-9]+)/.exec(req.headers.cookie || '');
    if (cookie && same(cookie[1], token)) return true;
    const basic = /^Basic (.+)$/i.exec(req.headers.authorization || '');
    if (!basic) return false;
    const pair = Buffer.from(basic[1], 'base64').toString('utf8');
    return same(pair.slice(pair.indexOf(':') + 1), password);
  }

  function middleware(req, res, next) {
    if (!allowed(req)) {
      res.setHeader('WWW-Authenticate', 'Basic realm="Crypto AI Scanner", charset="UTF-8"');
      return res.status(401).send('Нужен пароль.');
    }
    // Кука нужна для WebSocket: не все браузеры передают в нём Basic-заголовок.
    if (password) res.setHeader('Set-Cookie', `scanner_auth=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=2592000${req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : ''}`);
    next();
  }

  return { allowed, middleware };
}

module.exports = { createAuth };
