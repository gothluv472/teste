'use strict';
// Countdown · servidor do site (Node puro, sem dependências).
// Guarda contas, pedidos e acessos em data/ e escreve os registros em arquivos de texto:
//   data/logins.txt        todo login, falha de login e conta criada
//   data/solicitacoes.txt  toda solicitação (pedido) recebida e mudanças de status
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');

const PORT = Number(process.env.PORT) || 3000;
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
const UP = path.join(DATA, 'uploads');
fs.mkdirSync(UP, { recursive: true });
const DBF = path.join(DATA, 'db.json'), DEVF = path.join(DATA, 'dev.json');
const LOGF = path.join(DATA, 'logins.txt'), SOLF = path.join(DATA, 'solicitacoes.txt');
const INDEX = path.join(__dirname, 'public', 'index.html');

// ---------- dados ----------
let DB = { docs: {} };
try { DB = JSON.parse(fs.readFileSync(DBF, 'utf8')); if (!DB.docs) DB = { docs: {} }; } catch (e) { /* primeiro uso */ }
let saveT = null;
function save() {
  clearTimeout(saveT);
  saveT = setTimeout(() => { const tmp = DBF + '.tmp'; fs.writeFileSync(tmp, JSON.stringify(DB)); fs.renameSync(tmp, DBF); }, 120);
}
const stamp = (t = Date.now()) => new Date(t).toLocaleString('pt-BR', { timeZone: 'America/Sao_Paulo' });
const brl = (v) => Number(v || 0).toLocaleString('pt-BR', { style: 'currency', currency: 'BRL' });
const one = (s) => String(s == null ? '' : s).replace(/[\r\n]+/g, ' ').slice(0, 300);
const append = (f, txt) => fs.appendFileSync(f, txt + '\n');
const rid = (n = 12) => crypto.randomBytes(n).toString('base64url');

function logAccess(tipo, quem, ip) {
  const e = { id: rid(9), t: Date.now(), tipo, quem: one(quem) };
  append(LOGF, `${stamp(e.t)} · ${tipo} · ${e.quem}${ip ? ' · IP ' + ip : ''}`);
  DB.docs['logins/' + e.id] = e;
  const keys = Object.keys(DB.docs).filter((k) => k.startsWith('logins/'));
  if (keys.length > 3000) keys.sort((a, b) => DB.docs[a].t - DB.docs[b].t).slice(0, keys.length - 3000).forEach((k) => delete DB.docs[k]);
  save();
}
function orderText(o) {
  const c = o.cliente || {}, L = [];
  L.push(`${o.num || o.id} · ${stamp(o.criado || Date.now())} · ${o.status || 'novo'}`);
  L.push('Cliente: ' + [c.nome, c.empresa, c.cidade, c.whats ? 'WhatsApp ' + c.whats : '', c.email].filter(Boolean).map(one).join(' · '));
  (o.itens || []).forEach((i) => { L.push('• ' + one(i.nome) + ' · ' + brl(i.preco) + (i.mensal ? '/mês' : '')); (i.addons || []).forEach((a) => L.push('   + ' + one(a.nome) + ' · ' + brl(a.preco))); if (i.obs) L.push('   Obs.: ' + one(i.obs)); });
  if (o.obs) L.push('Observações: ' + one(o.obs));
  L.push('Total: ' + brl(o.total));
  return L.join('\n');
}

// ---------- senha do dev "goth" (scrypt, nunca sai do servidor) ----------
const scrypt = (pw, salt) => crypto.scryptSync(String(pw), salt, 64).toString('hex');
let DEV;
try { DEV = JSON.parse(fs.readFileSync(DEVF, 'utf8')); } catch (e) {
  const fixed = process.env.GOTH_SENHA, pw = fixed || ('foguete-' + rid(5));
  const salt = rid(16); DEV = { salt, hash: scrypt(pw, salt), temp: !fixed };
  fs.writeFileSync(DEVF, JSON.stringify(DEV));
  if (!fixed) { fs.writeFileSync(path.join(DATA, 'SENHA_GOTH.txt'), 'Login: goth\nSenha temporária: ' + pw + '\n(troque no primeiro acesso)\n'); console.log('\n>>> Login do dev: goth  |  senha temporária: ' + pw + '\n'); }
}
const eqHex = (a, b) => { const x = Buffer.from(String(a), 'hex'), y = Buffer.from(String(b), 'hex'); return x.length === y.length && x.length > 0 && crypto.timingSafeEqual(x, y); };

// ---------- sessões e limite de tentativas ----------
const SESS = new Map();
function getSess(req) {
  const m = /(?:^|;\s*)cd_sid=([A-Za-z0-9_-]{20,})/.exec(req.headers.cookie || '');
  const s = m && SESS.get(m[1]);
  if (s && s.exp > Date.now()) return s;
  if (m) SESS.delete(m[1]);
  return null;
}
function newSess(req, res, data) {
  let s = getSess(req);
  if (!s) { s = { tok: rid(24) }; SESS.set(s.tok, s); }
  Object.assign(s, data, { exp: Date.now() + 12 * 3600e3 });
  const secure = (req.headers['x-forwarded-proto'] || '').includes('https') ? '; Secure' : '';
  res.setHeader('Set-Cookie', `cd_sid=${s.tok}; HttpOnly; SameSite=Lax; Path=/; Max-Age=43200${secure}`);
  return s;
}
const FAIL = new Map();
const ipOf = (req) => String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
function blocked(ip) { const f = FAIL.get(ip); return f && f.n >= 8 && f.until > Date.now(); }
function failed(ip) { const f = FAIL.get(ip) || { n: 0, until: 0 }; if (f.until < Date.now()) f.n = 0; f.n++; f.until = Date.now() + 10 * 60e3; FAIL.set(ip, f); }

// ---------- utilidades HTTP ----------
const CSP = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data: blob:; font-src data:; media-src 'self' blob:; connect-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'; frame-ancestors 'none'";
function send(res, code, body, type = 'application/json; charset=utf-8', extra = {}) {
  res.writeHead(code, Object.assign({ 'Content-Type': type, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'same-origin', 'X-Frame-Options': 'DENY', 'Cache-Control': 'no-store' }, extra));
  res.end(type.startsWith('application/json') ? JSON.stringify(body) : body);
}
function readBody(req, limit) {
  return new Promise((ok, bad) => {
    let n = 0; const parts = [];
    req.on('data', (c) => { n += c.length; if (n > limit) { bad(new Error('grande')); req.destroy(); } else parts.push(c); });
    req.on('end', () => ok(Buffer.concat(parts))); req.on('error', bad);
  });
}
const readJson = async (req, limit) => { const b = await readBody(req, limit); return b.length ? JSON.parse(b.toString('utf8')) : {}; };
const strip = (c) => { if (!c) return c; const { salt, hash, ...rest } = c; return rest; };
const PATH_RE = /^(app|orders|clients|logins)\/[A-Za-z0-9_\-.]{1,80}$/;

// ---------- regras de acesso aos dados ----------
function canRead(p, s) {
  const [col, id] = p.split('/'), d = DB.docs[p];
  if (col === 'app') return id !== 'devauth' && id !== 'gothauth';
  if (s && s.dev) return true;
  if (col === 'orders') return !!(s && s.client && d && d.clienteId === s.client);
  if (col === 'clients') return !!(s && s.client === id);
  return false;
}

async function api(req, res, url) {
  const s = getSess(req), ip = ipOf(req), q = url.searchParams;
  const P = req.method + ' ' + url.pathname;

  if (P === 'GET /api/me') return send(res, 200, { dev: !!(s && s.dev), client: s && s.client ? s.client : null });
  if (P === 'POST /api/logout') { if (s) SESS.delete(s.tok); return send(res, 200, { ok: true }, undefined, { 'Set-Cookie': 'cd_sid=; Path=/; Max-Age=0' }); }

  if (P === 'POST /api/login') {
    if (blocked(ip)) return send(res, 429, { erro: 'Muitas tentativas' });
    const b = await readJson(req, 4096), email = String(b.email || '').trim().toLowerCase().slice(0, 160);
    const key = Object.keys(DB.docs).find((k) => k.startsWith('clients/') && DB.docs[k].email === email);
    const c = key && DB.docs[key];
    const h = c ? crypto.createHash('sha256').update(String(c.salt) + String(b.pin || '')).digest('hex') : '';
    if (!c || !eqHex(h, c.hash)) { failed(ip); logAccess('falha de login', email || '(vazio)', ip); return send(res, 401, { erro: 'E-mail ou senha não conferem' }); }
    newSess(req, res, { client: c.id });
    logAccess('login', `${c.nome || 'Cliente'} <${c.email}>`, ip);
    return send(res, 200, { client: strip(c) });
  }
  if (P === 'POST /api/dev-login') {
    if (blocked(ip)) return send(res, 429, { erro: 'Muitas tentativas' });
    const b = await readJson(req, 4096);
    if (String(b.user || '').toLowerCase() !== 'goth' || !eqHex(scrypt(b.pass || '', DEV.salt), DEV.hash)) { failed(ip); logAccess('falha de login', 'goth (dev)', ip); return send(res, 401, { erro: 'Usuário ou senha não conferem' }); }
    newSess(req, res, { dev: true });
    logAccess('login', 'goth (dev)', ip);
    return send(res, 200, { temp: !!DEV.temp });
  }
  if (P === 'POST /api/dev-pass') {
    if (!s || !s.dev) return send(res, 401, { erro: 'Entre como dev' });
    const b = await readJson(req, 4096), pw = String(b.pass || '');
    if (pw.length < 8) return send(res, 400, { erro: 'Mínimo de 8 caracteres' });
    const salt = rid(16); DEV = { salt, hash: scrypt(pw, salt), temp: false }; fs.writeFileSync(DEVF, JSON.stringify(DEV));
    try { fs.unlinkSync(path.join(DATA, 'SENHA_GOTH.txt')); } catch (e) { }
    logAccess('senha do dev alterada', 'goth (dev)', ip);
    return send(res, 200, { ok: true });
  }

  if (url.pathname === '/api/doc') {
    const p = String(q.get('p') || '');
    if (!PATH_RE.test(p)) return send(res, 400, { erro: 'Caminho inválido' });
    const [col, id] = p.split('/'), cur = DB.docs[p];
    if (req.method === 'GET') { if (!cur) return send(res, 200, { data: null }); if (!canRead(p, s)) return send(res, 404, { erro: 'Não encontrado' }); return send(res, 200, { data: s && s.dev ? cur : strip(cur) }); }
    if (req.method === 'DELETE') { if (!s || !s.dev) return send(res, 403, { erro: 'Só o dev' }); delete DB.docs[p]; save(); return send(res, 200, { ok: true }); }
    if (req.method !== 'PUT') return send(res, 405, { erro: 'Método' });
    const body = await readJson(req, col === 'app' ? 30e6 : 12e6);
    if (!body || typeof body !== 'object' || Array.isArray(body)) return send(res, 400, { erro: 'Dados inválidos' });
    if (col === 'logins') return send(res, 200, { ok: true });            // o servidor registra os acessos sozinho
    if (col === 'app') {
      if (!s || !s.dev || id === 'devauth' || id === 'gothauth') return send(res, 403, { erro: 'Só o dev' });
      DB.docs[p] = body; save(); return send(res, 200, { ok: true });
    }
    if (col === 'clients') {
      body.id = id; body.email = String(body.email || '').trim().toLowerCase().slice(0, 160);
      if (!cur) {
        if (!body.email || !body.hash || !body.salt) return send(res, 400, { erro: 'Conta incompleta' });
        if (Object.keys(DB.docs).some((k) => k.startsWith('clients/') && DB.docs[k].email === body.email)) return send(res, 409, { erro: 'E-mail já cadastrado' });
        DB.docs[p] = body; save(); newSess(req, res, { client: id });
        logAccess('conta criada', `${body.nome || 'Cliente'} <${body.email}>`, ip);
        return send(res, 200, { ok: true });
      }
      if (!s || !(s.dev || s.client === id)) return send(res, 403, { erro: 'Sem permissão' });
      if (!s.dev) body.email = cur.email;
      if (!body.hash || !body.salt) { body.hash = cur.hash; body.salt = cur.salt; }
      DB.docs[p] = body; save(); return send(res, 200, { ok: true });
    }
    if (col === 'orders') {
      body.id = id;
      if (!cur) {
        if (!s || !(s.dev || (s.client && s.client === body.clienteId))) return send(res, 403, { erro: 'Entre na sua conta' });
        body.criado = body.criado || Date.now(); DB.docs[p] = body; save();
        append(SOLF, '\n=== NOVA SOLICITAÇÃO · ' + stamp() + ' ===\n' + orderText(body));
        return send(res, 200, { ok: true });
      }
      if (!s || !(s.dev || (s.client && s.client === cur.clienteId))) return send(res, 403, { erro: 'Sem permissão' });
      if (!s.dev) ['clienteId', 'cliente', 'itens', 'total', 'status', 'num', 'criado', 'host'].forEach((k) => { body[k] = cur[k]; });
      if (s.dev && body.status && body.status !== cur.status) append(SOLF, `${stamp()} · ${cur.num || id} · status: ${cur.status || 'novo'} → ${body.status}`);
      DB.docs[p] = body; save(); return send(res, 200, { ok: true });
    }
    return send(res, 400, { erro: 'Coleção inválida' });
  }

  if (P === 'GET /api/col') {
    const c = String(q.get('c') || '');
    if (!['orders', 'clients', 'logins'].includes(c)) return send(res, 200, { docs: [] });
    const all = Object.keys(DB.docs).filter((k) => k.startsWith(c + '/')).map((k) => DB.docs[k]);
    if (s && s.dev) return send(res, 200, { docs: c === 'clients' ? all.map(strip) : all });
    if (c === 'orders' && s && s.client) return send(res, 200, { docs: all.filter((o) => o.clienteId === s.client) });
    return send(res, 200, { docs: [] });
  }

  if (P === 'POST /api/upload') {
    if (!s || !(s.dev || s.client)) return send(res, 401, { erro: 'Entre na sua conta' });
    const ext = (/\.([A-Za-z0-9]{1,8})$/.exec(String(q.get('name') || '')) || [, 'bin'])[1].toLowerCase();
    const buf = await readBody(req, 12e6), id = rid(15) + '.' + ext;
    fs.writeFileSync(path.join(UP, id), buf);
    return send(res, 200, { id });
  }

  if (P === 'GET /api/registro.txt') {
    if (!s || !s.dev) return send(res, 401, 'Entre como dev.', 'text/plain; charset=utf-8');
    const rd = (f) => { try { return fs.readFileSync(f, 'utf8'); } catch (e) { return '(vazio)\n'; } };
    const cl = Object.keys(DB.docs).filter((k) => k.startsWith('clients/')).map((k) => DB.docs[k]);
    const txt = ['COUNTDOWN · REGISTRO', 'Gerado em ' + stamp(), '', '==================== LOGINS ====================', rd(LOGF),
      '================= SOLICITAÇÕES =================', rd(SOLF), '', '=================== CLIENTES ===================',
      ...cl.map((c) => [c.nome, c.empresa, c.cidade, c.whats, c.email].filter(Boolean).map(one).join(' · ')), ''].join('\n');
    return send(res, 200, txt, 'text/plain; charset=utf-8', { 'Content-Disposition': `attachment; filename="countdown-registro-${new Date().toISOString().slice(0, 10)}.txt"` });
  }
  return send(res, 404, { erro: 'Rota não encontrada' });
}

const MIME = { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', webp: 'image/webp', gif: 'image/gif', pdf: 'application/pdf', mp4: 'video/mp4', mp3: 'audio/mpeg', txt: 'text/plain; charset=utf-8', zip: 'application/zip' };
let PAGE = null;
function page() {
  if (!PAGE) PAGE = fs.readFileSync(INDEX, 'utf8').replace('<head>', '<head><script>window.__CD_SERVER__=true</script>');
  return PAGE;
}

http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    const blob = /^\/_blob\/([A-Za-z0-9_-]+\.[a-z0-9]{1,8})$/.exec(url.pathname);
    if (blob && req.method === 'GET') {
      const f = path.join(UP, blob[1]);
      if (!fs.existsSync(f)) return send(res, 404, 'Não encontrado', 'text/plain; charset=utf-8');
      const ext = blob[1].split('.').pop(), type = MIME[ext] || 'application/octet-stream', img = type.startsWith('image/');
      return send(res, 200, fs.readFileSync(f), type, img ? { 'Cache-Control': 'private, max-age=86400' } : { 'Content-Disposition': 'attachment' });
    }
    if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) return send(res, 200, page(), 'text/html; charset=utf-8', { 'Content-Security-Policy': CSP });
    if (url.pathname === '/healthz') return send(res, 200, 'ok', 'text/plain');
    return send(res, 404, 'Página não encontrada', 'text/plain; charset=utf-8');
  } catch (e) {
    if (!res.headersSent) send(res, e.message === 'grande' ? 413 : 400, { erro: e.message === 'grande' ? 'Arquivo grande demais' : 'Requisição inválida' });
  }
}).listen(PORT, () => console.log(`Countdown no ar: http://localhost:${PORT}`));
