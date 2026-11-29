// Countdown · servidor do site para Cloudflare Workers (plano grátis).
// Dados no banco D1 (contas, pedidos, acessos, sessões) e arquivos enviados no KV.
// O Cloudflare cria o banco e o KV sozinho no primeiro deploy.
import PAGE_RAW from '../public/index.html';

const PAGE = PAGE_RAW.replace('<head>', '<head><script>window.__CD_SERVER__=true</script>');
const enc = new TextEncoder();
const CHUNK = 500000; // caracteres por pedaço (linha do D1 tem limite de 2 MB)

// ---------- utilidades ----------
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const sha = async (s) => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
const rid = (n = 12) => { const a = crypto.getRandomValues(new Uint8Array(n)); return btoa(String.fromCharCode(...a)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
const randCode = () => String(crypto.getRandomValues(new Uint32Array(1))[0] % 1e6).padStart(6, '0');
function eqHex(a, b) { a = String(a || ''); b = String(b || ''); if (!a || a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; }
async function pbkdf2(pw, salt) {
  const k = await crypto.subtle.importKey('raw', enc.encode(String(pw)), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations: 60000 }, k, 256));
}
const stamp = (t = Date.now()) => new Date(t).toLocaleString('pt-BR', { timeZone: 'America/Sao_Paulo' });
const brl = (v) => Number(v || 0).toLocaleString('pt-BR', { style: 'currency', currency: 'BRL' });
const one = (s) => String(s == null ? '' : s).replace(/[\r\n]+/g, ' ').slice(0, 300);
const strip = (c) => { if (!c) return c; const { salt, hash, ...rest } = c; return rest; };
const PATH_RE = /^(app|orders|clients|logins)\/[A-Za-z0-9_\-.]{1,80}$/;
const CSP = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data: blob:; font-src data:; media-src 'self' blob:; connect-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'; frame-ancestors 'none'";
const BASE = { 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'same-origin', 'X-Frame-Options': 'DENY', 'Cache-Control': 'no-store' };
function send(code, body, type = 'application/json; charset=utf-8', extra = {}) {
  return new Response(type.startsWith('application/json') ? JSON.stringify(body) : body, { status: code, headers: { 'Content-Type': type, ...BASE, ...extra } });
}
class Big extends Error { }
async function readBody(req, limit) {
  const n = Number(req.headers.get('content-length') || 0);
  if (n > limit) throw new Big();
  const b = await req.arrayBuffer();
  if (b.byteLength > limit) throw new Big();
  return b;
}
const readJson = async (req, limit) => { const b = await readBody(req, limit); return b.byteLength ? JSON.parse(new TextDecoder().decode(b)) : {}; };

// ---------- banco ----------
const SCHEMA = [
  'CREATE TABLE IF NOT EXISTS docs (p TEXT PRIMARY KEY, col TEXT NOT NULL, email TEXT, owner TEXT, t INTEGER, np INTEGER NOT NULL DEFAULT 1)',
  'CREATE INDEX IF NOT EXISTS docs_col ON docs(col, t)',
  'CREATE INDEX IF NOT EXISTS docs_email ON docs(col, email)',
  'CREATE TABLE IF NOT EXISTS parts (p TEXT NOT NULL, n INTEGER NOT NULL, s TEXT NOT NULL, PRIMARY KEY (p, n))',
  'CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL, exp INTEGER NOT NULL)',
  'CREATE TABLE IF NOT EXISTS logs (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, t INTEGER NOT NULL, txt TEXT NOT NULL)',
];
let ready = null;
const init = (db) => (ready = ready || db.batch(SCHEMA.map((s) => db.prepare(s))).catch((e) => { ready = null; throw e; }));

function putDoc(db, p, obj) {
  const col = p.split('/')[0], s = JSON.stringify(obj), np = Math.max(1, Math.ceil(s.length / CHUNK));
  const st = [db.prepare('DELETE FROM parts WHERE p=?').bind(p)];
  for (let i = 0; i < np; i++) st.push(db.prepare('INSERT INTO parts (p,n,s) VALUES (?,?,?)').bind(p, i, s.slice(i * CHUNK, (i + 1) * CHUNK)));
  st.push(db.prepare('INSERT OR REPLACE INTO docs (p,col,email,owner,t,np) VALUES (?,?,?,?,?,?)').bind(p, col, obj.email || null, obj.clienteId || null, Number(obj.t || obj.criado || Date.now()), np));
  return st;
}
async function getDoc(db, p) {
  const r = await db.prepare('SELECT s FROM parts WHERE p=? ORDER BY n').bind(p).all();
  return r.results.length ? JSON.parse(r.results.map((x) => x.s).join('')) : null;
}
async function listDocs(db, col, owner) {
  const q = owner
    ? db.prepare('SELECT parts.p, parts.s FROM parts JOIN docs ON docs.p=parts.p WHERE docs.col=? AND docs.owner=? ORDER BY docs.t, parts.p, parts.n').bind(col, owner)
    : db.prepare('SELECT parts.p, parts.s FROM parts JOIN docs ON docs.p=parts.p WHERE docs.col=? ORDER BY docs.t, parts.p, parts.n').bind(col);
  const r = await q.all(), m = new Map();
  for (const x of r.results) m.set(x.p, (m.get(x.p) || '') + x.s);
  return [...m.values()].map((s) => JSON.parse(s));
}
async function clientByEmail(db, email) {
  const r = await db.prepare("SELECT p FROM docs WHERE col='clients' AND email=? LIMIT 1").bind(email).first();
  return r ? getDoc(db, r.p) : null;
}
async function kvGet(db, k) { const r = await db.prepare('SELECT v, exp FROM kv WHERE k=?').bind(k).first(); return r && r.exp > Date.now() ? JSON.parse(r.v) : null; }
const kvSet = (db, k, v, ms) => db.prepare('INSERT OR REPLACE INTO kv (k,v,exp) VALUES (?,?,?)').bind(k, JSON.stringify(v), Date.now() + ms);
const kvDel = (db, k) => db.prepare('DELETE FROM kv WHERE k=?').bind(k);

function logAccess(db, tipo, quem, ip) {
  const e = { id: rid(9), t: Date.now(), tipo, quem: one(quem) };
  const st = [db.prepare('INSERT INTO logs (kind,t,txt) VALUES (?,?,?)').bind('login', e.t, `${stamp(e.t)} · ${tipo} · ${e.quem}${ip ? ' · IP ' + ip : ''}`), ...putDoc(db, 'logins/' + e.id, e)];
  if (Math.random() < 0.03) {
    st.push(db.prepare("DELETE FROM parts WHERE p IN (SELECT p FROM docs WHERE col='logins' ORDER BY t DESC LIMIT -1 OFFSET 3000)"));
    st.push(db.prepare("DELETE FROM docs WHERE p IN (SELECT p FROM docs WHERE col='logins' ORDER BY t DESC LIMIT -1 OFFSET 3000)"));
    st.push(db.prepare('DELETE FROM kv WHERE exp < ?').bind(Date.now()));
  }
  return st;
}
const logSol = (db, txt) => db.prepare('INSERT INTO logs (kind,t,txt) VALUES (?,?,?)').bind('sol', Date.now(), txt);
function orderText(o) {
  const c = o.cliente || {}, L = [];
  L.push(`${o.num || o.id} · ${stamp(o.criado || Date.now())} · ${o.status || 'novo'}`);
  L.push('Cliente: ' + [c.nome, c.empresa, c.cidade, c.whats ? 'WhatsApp ' + c.whats : '', c.email].filter(Boolean).map(one).join(' · '));
  (o.itens || []).forEach((i) => { L.push('• ' + one(i.nome) + ' · ' + brl(i.preco) + (i.mensal ? '/mês' : '')); (i.addons || []).forEach((a) => L.push('   + ' + one(a.nome) + ' · ' + brl(a.preco))); if (i.obs) L.push('   Obs.: ' + one(i.obs)); });
  if (o.obs) L.push('Observações: ' + one(o.obs));
  L.push('Total: ' + brl(o.total));
  return L.join('\n');
}

// ---------- sessões e limites ----------
async function getSess(db, req) {
  const m = /(?:^|;\s*)cd_sid=([A-Za-z0-9_-]{20,})/.exec(req.headers.get('cookie') || '');
  if (!m) return null;
  const s = await kvGet(db, 'sess:' + m[1]);
  return s ? { ...s, tok: m[1] } : null;
}
function newSess(db, req, s, data) {
  const tok = (s && s.tok) || rid(24), v = { ...(s || {}), ...data }; delete v.tok;
  const secure = new URL(req.url).protocol === 'https:' ? '; Secure' : '';
  return { st: kvSet(db, 'sess:' + tok, v, 12 * 3600e3), cookie: `cd_sid=${tok}; HttpOnly; SameSite=Lax; Path=/; Max-Age=43200${secure}` };
}
async function count(db, k, ms) { const f = (await kvGet(db, k)) || { n: 0 }; f.n++; await kvSet(db, k, f, ms).run(); return f.n; }
const blocked = async (db, ip) => { const f = await kvGet(db, 'fail:' + ip); return !!(f && f.n >= 8); };
async function failed(db, ip) { const k = 'fail:' + ip, f = (await kvGet(db, k)) || { n: 0 }; f.n++; await kvSet(db, k, f, 10 * 60e3).run(); }

const mailOn = (env) => !!(env.MAIL_FROM && (env.BREVO_API_KEY || env.RESEND_API_KEY));
async function sendMail(env, to, code) {
  const html = `<div style="font-family:Arial,sans-serif;max-width:480px"><h2 style="color:#FF4D1A">countdown</h2><p>Seu código para criar uma senha nova:</p><p style="font-size:34px;font-weight:bold;letter-spacing:6px">${code}</p><p>Ele vale por 20 minutos. Se não foi você que pediu, ignore este e-mail.</p></div>`;
  const subject = 'Seu código da Countdown: ' + code, text = 'Seu código da Countdown: ' + code + ' (vale por 20 minutos).';
  const m = /^\s*(.*?)\s*<([^>]+)>\s*$/.exec(env.MAIL_FROM), fromEmail = m ? m[2] : env.MAIL_FROM.trim(), fromName = (m && m[1]) || env.MAIL_NOME || 'Countdown';
  const r = env.BREVO_API_KEY
    ? await fetch('https://api.brevo.com/v3/smtp/email', { method: 'POST', headers: { 'api-key': env.BREVO_API_KEY, 'Content-Type': 'application/json', accept: 'application/json' }, body: JSON.stringify({ sender: { name: fromName, email: fromEmail }, to: [{ email: to }], subject, htmlContent: html, textContent: text }) })
    : await fetch('https://api.resend.com/emails', { method: 'POST', headers: { Authorization: 'Bearer ' + env.RESEND_API_KEY, 'Content-Type': 'application/json' }, body: JSON.stringify({ from: fromName + ' <' + fromEmail + '>', to: [to], subject, html, text }) });
  if (!r.ok) console.log('E-mail não enviado:', r.status, (await r.text()).slice(0, 200));
}

// senha do dev "goth": vem do segredo GOTH_SENHA; trocada pelo painel, fica no banco (PBKDF2)
async function devAuth(db, env) {
  const r = await db.prepare("SELECT v FROM kv WHERE k='devauth'").first();
  if (r) return JSON.parse(r.v);
  if (!env.GOTH_SENHA) return null;
  const salt = rid(16), d = { salt, hash: await pbkdf2(env.GOTH_SENHA, salt), temp: false, from: await sha('env:' + env.GOTH_SENHA) };
  await db.prepare("INSERT OR REPLACE INTO kv (k,v,exp) VALUES ('devauth',?,?)").bind(JSON.stringify(d), 9e15).run();
  return d;
}

function canRead(col, id, d, s) {
  if (col === 'app') return id !== 'devauth' && id !== 'gothauth';
  if (s && s.dev) return true;
  if (col === 'orders') return !!(s && s.client && d && d.clienteId === s.client);
  if (col === 'clients') return !!(s && s.client === id);
  return false;
}

// ---------- rotas ----------
async function api(req, env, ctx, url) {
  const db = env.DB; await init(db);
  const s = await getSess(db, req), ip = req.headers.get('cf-connecting-ip') || '', q = url.searchParams;
  const P = req.method + ' ' + url.pathname;
  const MAIL = mailOn(env);

  if (P === 'GET /api/me') return send(200, { dev: !!(s && s.dev), client: s && s.client ? s.client : null });
  if (P === 'POST /api/logout') { if (s) await kvDel(db, 'sess:' + s.tok).run(); return send(200, { ok: true }, undefined, { 'Set-Cookie': 'cd_sid=; Path=/; Max-Age=0' }); }

  if (P === 'POST /api/login') {
    if (await blocked(db, ip)) return send(429, { erro: 'Muitas tentativas' });
    const b = await readJson(req, 4096), email = String(b.email || '').trim().toLowerCase().slice(0, 160);
    const c = email && await clientByEmail(db, email);
    const h = c ? await sha(String(c.salt) + String(b.pin || '')) : '';
    if (!c || !eqHex(h, c.hash)) { await failed(db, ip); await db.batch(logAccess(db, 'falha de login', email || '(vazio)', ip)); return send(401, { erro: 'E-mail ou senha não conferem' }); }
    const ns = newSess(db, req, s, { client: c.id, dev: false });
    await db.batch([ns.st, ...logAccess(db, 'login', `${c.nome || 'Cliente'} <${c.email}>`, ip)]);
    return send(200, { client: strip(c) }, undefined, { 'Set-Cookie': ns.cookie });
  }
  if (P === 'POST /api/dev-login') {
    if (await blocked(db, ip)) return send(429, { erro: 'Muitas tentativas' });
    const b = await readJson(req, 4096), D = await devAuth(db, env);
    if (!D) return send(503, { erro: 'Falta configurar o segredo GOTH_SENHA no Cloudflare' });
    if (String(b.user || '').toLowerCase() !== 'goth' || !eqHex(await pbkdf2(b.pass || '', D.salt), D.hash)) { await failed(db, ip); await db.batch(logAccess(db, 'falha de login', 'goth (dev)', ip)); return send(401, { erro: 'Usuário ou senha não conferem' }); }
    const ns = newSess(db, req, s, { dev: true });
    await db.batch([ns.st, ...logAccess(db, 'login', 'goth (dev)', ip)]);
    return send(200, { temp: !!D.temp }, undefined, { 'Set-Cookie': ns.cookie });
  }
  if (P === 'POST /api/dev-pass') {
    if (!s || !s.dev) return send(401, { erro: 'Entre como dev' });
    const b = await readJson(req, 4096), pw = String(b.pass || '');
    if (pw.length < 8) return send(400, { erro: 'Mínimo de 8 caracteres' });
    const salt = rid(16), d = { salt, hash: await pbkdf2(pw, salt), temp: false };
    await db.batch([db.prepare("INSERT OR REPLACE INTO kv (k,v,exp) VALUES ('devauth',?,?)").bind(JSON.stringify(d), 9e15), ...logAccess(db, 'senha do dev alterada', 'goth (dev)', ip)]);
    return send(200, { ok: true });
  }

  // ---------- recuperação de senha do cliente ----------
  if (P === 'POST /api/recover/start') {
    if ((await count(db, 'rec:' + ip, 10 * 60e3)) > 12) return send(429, { erro: 'Muitas tentativas' });
    const b = await readJson(req, 4096), email = String(b.email || '').trim().toLowerCase().slice(0, 160);
    const c = email && await clientByEmail(db, email);
    if (c) {
      const code = randCode(), salt = rid(8);
      const r = { id: c.id, salt, hash: await sha(salt + code), exp: Date.now() + 20 * 60e3, tries: 0, code: MAIL ? null : code, nome: c.nome || '', whats: c.whats || '', t: Date.now() };
      await db.batch([kvSet(db, 'recov:' + email, r, 20 * 60e3), ...logAccess(db, 'pedido de recuperação de senha', `${c.nome || 'Cliente'} <${c.email}>`, ip)]);
      if (MAIL) ctx.waitUntil(sendMail(env, email, code));
    } else await db.batch(logAccess(db, 'recuperação para e-mail sem conta', email || '(vazio)', ip));
    return send(200, { ok: true, via: MAIL ? 'email' : 'whats' });
  }
  if (P === 'POST /api/recover/finish') {
    if ((await count(db, 'rec:' + ip, 10 * 60e3)) > 12) return send(429, { erro: 'Muitas tentativas' });
    const b = await readJson(req, 4096), email = String(b.email || '').trim().toLowerCase(), code = String(b.code || '').replace(/\D/g, ''), pin = String(b.pin || '');
    if (!/^\d{4}$/.test(pin)) return send(400, { erro: 'A nova senha precisa ter 4 números' });
    const r = await kvGet(db, 'recov:' + email);
    if (!r || r.tries >= 5) { await kvDel(db, 'recov:' + email).run(); return send(400, { erro: 'Código vencido. Peça um novo.' }); }
    if (!eqHex(await sha(r.salt + code), r.hash)) { r.tries++; await db.prepare('UPDATE kv SET v=? WHERE k=?').bind(JSON.stringify(r), 'recov:' + email).run(); await failed(db, ip); return send(400, { erro: 'Código errado. Confira e tente de novo.' }); }
    const c = await getDoc(db, 'clients/' + r.id);
    if (!c) { await kvDel(db, 'recov:' + email).run(); return send(400, { erro: 'Conta não encontrada' }); }
    c.salt = rid(12); c.hash = await sha(c.salt + pin); c.temp = false;
    await db.batch([kvDel(db, 'recov:' + email), ...putDoc(db, 'clients/' + c.id, c), ...logAccess(db, 'senha redefinida', `${c.nome || 'Cliente'} <${c.email}>`, ip)]);
    return send(200, { ok: true });
  }
  if (P === 'GET /api/recover/pending') {
    if (!s || !s.dev) return send(401, { erro: 'Entre como dev' });
    const r = await db.prepare("SELECT k, v FROM kv WHERE k LIKE 'recov:%' AND exp > ?").bind(Date.now()).all();
    const L = r.results.map((x) => { const v = JSON.parse(x.v); return { email: x.k.slice(6), nome: v.nome, whats: v.whats, code: v.code, exp: v.exp, t: v.t }; });
    return send(200, { docs: L, via: MAIL ? 'email' : 'whats' });
  }

  if (url.pathname === '/api/doc') {
    const p = String(q.get('p') || '');
    if (!PATH_RE.test(p)) return send(400, { erro: 'Caminho inválido' });
    const [col, id] = p.split('/'), cur = await getDoc(db, p);
    if (req.method === 'GET') { if (!cur) return send(200, { data: null }); if (!canRead(col, id, cur, s)) return send(404, { erro: 'Não encontrado' }); return send(200, { data: s && s.dev ? cur : strip(cur) }); }
    if (req.method === 'DELETE') { if (!s || !s.dev) return send(403, { erro: 'Só o dev' }); await db.batch([db.prepare('DELETE FROM parts WHERE p=?').bind(p), db.prepare('DELETE FROM docs WHERE p=?').bind(p)]); return send(200, { ok: true }); }
    if (req.method !== 'PUT') return send(405, { erro: 'Método' });
    const body = await readJson(req, col === 'app' ? 30e6 : 12e6);
    if (!body || typeof body !== 'object' || Array.isArray(body)) return send(400, { erro: 'Dados inválidos' });
    if (col === 'logins') return send(200, { ok: true });
    if (col === 'app') {
      if (!s || !s.dev || id === 'devauth' || id === 'gothauth') return send(403, { erro: 'Só o dev' });
      await db.batch(putDoc(db, p, body)); return send(200, { ok: true });
    }
    if (col === 'clients') {
      body.id = id; body.email = String(body.email || '').trim().toLowerCase().slice(0, 160);
      if (!cur) {
        if (!body.email || !body.hash || !body.salt) return send(400, { erro: 'Conta incompleta' });
        if (await clientByEmail(db, body.email)) return send(409, { erro: 'E-mail já cadastrado' });
        const ns = newSess(db, req, s, { client: id });
        await db.batch([...putDoc(db, p, body), ns.st, ...logAccess(db, 'conta criada', `${body.nome || 'Cliente'} <${body.email}>`, ip)]);
        return send(200, { ok: true }, undefined, { 'Set-Cookie': ns.cookie });
      }
      if (!s || !(s.dev || s.client === id)) return send(403, { erro: 'Sem permissão' });
      if (!s.dev) body.email = cur.email;
      if (!body.hash || !body.salt) { body.hash = cur.hash; body.salt = cur.salt; }
      await db.batch(putDoc(db, p, body)); return send(200, { ok: true });
    }
    if (col === 'orders') {
      body.id = id;
      if (!cur) {
        if (!s || !(s.dev || (s.client && s.client === body.clienteId))) return send(403, { erro: 'Entre na sua conta' });
        body.criado = body.criado || Date.now(); if (!s.dev) { delete body.pay; delete body.cobranca; }
        await db.batch([...putDoc(db, p, body), logSol(db, '\n=== NOVA SOLICITAÇÃO · ' + stamp() + ' ===\n' + orderText(body))]);
        return send(200, { ok: true });
      }
      if (!s || !(s.dev || (s.client && s.client === cur.clienteId))) return send(403, { erro: 'Sem permissão' });
      if (!s.dev) ['clienteId', 'cliente', 'itens', 'total', 'status', 'num', 'criado', 'host', 'pay', 'cobranca'].forEach((k) => { body[k] = cur[k]; });
      if (s.dev && cur.pay && (!body.pay || (Number(cur.pay.t) || 0) > (Number(body.pay.t) || 0))) body.pay = cur.pay;
      if (s.dev && !body.cobranca && cur.cobranca) body.cobranca = cur.cobranca;
      const st = putDoc(db, p, body);
      if (s.dev && body.pay && cur.pay && body.pay.status !== cur.pay.status) st.push(logSol(db, `${stamp()} · ${cur.num || id} · pagamento: ${PAYST[cur.pay.status] || cur.pay.status} → ${PAYST[body.pay.status] || body.pay.status}`));
      if (s.dev && body.status && body.status !== cur.status) st.push(logSol(db, `${stamp()} · ${cur.num || id} · status: ${cur.status || 'novo'} → ${body.status}`));
      await db.batch(st); return send(200, { ok: true });
    }
    return send(400, { erro: 'Coleção inválida' });
  }

  if (url.pathname.startsWith('/api/pay/') || P === 'POST /api/mp/webhook') return pay(req, env, ctx, url, db, s, ip);
  if (P === 'POST /api/builder') return builder(req, env, db, ip);

  if (P === 'GET /api/col') {
    const c = String(q.get('c') || '');
    if (!['orders', 'clients', 'logins'].includes(c)) return send(200, { docs: [] });
    if (s && s.dev) { const all = await listDocs(db, c); return send(200, { docs: c === 'clients' ? all.map(strip) : all }); }
    if (c === 'orders' && s && s.client) return send(200, { docs: await listDocs(db, 'orders', s.client) });
    return send(200, { docs: [] });
  }

  if (P === 'POST /api/upload') {
    if (!s || !(s.dev || s.client)) return send(401, { erro: 'Entre na sua conta' });
    const ext = (/\.([A-Za-z0-9]{1,8})$/.exec(String(q.get('name') || '')) || [, 'bin'])[1].toLowerCase();
    const buf = await readBody(req, 12e6), id = rid(15) + '.' + ext;
    await env.FILES.put(id, buf);
    return send(200, { id });
  }

  if (P === 'GET /api/registro.txt') {
    if (!s || !s.dev) return send(401, 'Entre como dev.', 'text/plain; charset=utf-8');
    const lg = await db.prepare('SELECT kind, txt FROM logs ORDER BY id').all();
    const pick = (k) => lg.results.filter((x) => x.kind === k).map((x) => x.txt).join('\n') || '(vazio)';
    const cl = await listDocs(db, 'clients');
    const txt = ['COUNTDOWN · REGISTRO', 'Gerado em ' + stamp(), '', '==================== LOGINS ====================', pick('login'), '',
      '================= SOLICITAÇÕES =================', pick('sol'), '', '=================== CLIENTES ===================',
      ...cl.map((c) => [c.nome, c.empresa, c.cidade, c.whats, c.email].filter(Boolean).map(one).join(' · ')), ''].join('\n');
    return send(200, txt, 'text/plain; charset=utf-8', { 'Content-Disposition': `attachment; filename="countdown-registro-${new Date().toISOString().slice(0, 10)}.txt"` });
  }
  return send(404, { erro: 'Rota não encontrada' });
}

// ---------- pagamento ----------
const PAYST = { pendente: 'aguardando pagamento', informado: 'cliente informou que pagou', pago: 'pago', recusado: 'não recebido', aguardando_link: 'aguardando link do cartão' };
const onlyD = (t) => String(t || '').replace(/\D/g, '');
function docOk(d) {
  d = onlyD(d);
  const calc = (s, w) => { let t = 0; for (let i = 0; i < w.length; i++) t += Number(s[i]) * w[i]; const r = t % 11; return r < 2 ? 0 : 11 - r; };
  if (d.length === 11 && !/^(\d)\1+$/.test(d)) { const a = [...Array(9)].map((_, i) => 10 - i), b = [...Array(10)].map((_, i) => 11 - i); const c1 = (() => { let t = 0; for (let i = 0; i < 9; i++) t += Number(d[i]) * a[i]; const r = (t * 10) % 11; return r === 10 ? 0 : r; })(); const c2 = (() => { let t = 0; for (let i = 0; i < 10; i++) t += Number(d[i]) * b[i]; const r = (t * 10) % 11; return r === 10 ? 0 : r; })(); return c1 === Number(d[9]) && c2 === Number(d[10]) ? 'CPF' : null; }
  if (d.length === 14 && !/^(\d)\1+$/.test(d)) { const w1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2], w2 = [6, ...w1]; return calc(d, w1) === Number(d[12]) && calc(d, w2) === Number(d[13]) ? 'CNPJ' : null; }
  return null;
}
const mp = (env, path, body, key) => fetch('https://api.mercadopago.com' + path, { method: body ? 'POST' : 'GET', headers: { Authorization: 'Bearer ' + env.MP_ACCESS_TOKEN, 'Content-Type': 'application/json', ...(key ? { 'X-Idempotency-Key': key } : {}) }, body: body ? JSON.stringify(body) : undefined });
function cleanCob(b) {
  const t = (v, n) => String(v == null ? '' : v).replace(/[\r\n<>]+/g, ' ').trim().slice(0, n);
  return { nome: t(b.nome, 100), doc: onlyD(b.doc).slice(0, 14), email: t(b.email, 160).toLowerCase(), fone: onlyD(b.fone).slice(0, 13), cep: onlyD(b.cep).slice(0, 8), rua: t(b.rua, 120), numero: t(b.numero, 12), compl: t(b.compl, 60), bairro: t(b.bairro, 60), cidade: t(b.cidade, 60), uf: t(b.uf, 2).toUpperCase() };
}
async function pay(req, env, ctx, url, db, s, ip) {
  const MP = !!env.MP_ACCESS_TOKEN, P = req.method + ' ' + url.pathname, origin = url.origin;
  if (P === 'GET /api/pay/config') return send(200, { mp: MP });
  if (P === 'POST /api/mp/webhook') {
    if (!MP) return send(200, { ok: true });
    let b = {}; try { b = await readJson(req, 65536); } catch (e) { }
    const pid = String((b.data && b.data.id) || url.searchParams.get('data.id') || (url.searchParams.get('topic') === 'payment' && url.searchParams.get('id')) || '').replace(/\D/g, '');
    if (!pid) return send(200, { ok: true });
    const r = await mp(env, '/v1/payments/' + pid); if (!r.ok) return send(200, { ok: true });
    const pm = await r.json(), oid = String(pm.external_reference || '');
    if (!/^[A-Za-z0-9_\-.]{1,80}$/.test(oid)) return send(200, { ok: true });
    const o = await getDoc(db, 'orders/' + oid); if (!o) return send(200, { ok: true });
    const st = pm.status === 'approved' ? 'pago' : (pm.status === 'rejected' || pm.status === 'cancelled') ? 'recusado' : null;
    if (st && (!o.pay || o.pay.status !== st)) {
      const old = o.pay ? o.pay.status : 'pendente';
      o.pay = { ...(o.pay || {}), status: st, mpId: pid, mpTipo: pm.payment_type_id || '', parcelas: pm.installments || (o.pay && o.pay.parcelas) || 1, valorPago: pm.transaction_details ? pm.transaction_details.total_paid_amount : pm.transaction_amount, t: Date.now(), auto: true };
      await db.batch([...putDoc(db, 'orders/' + oid, o), logSol(db, `${stamp()} · ${o.num || oid} · pagamento (Mercado Pago): ${PAYST[old] || old} → ${PAYST[st]}`)]);
    }
    return send(200, { ok: true });
  }
  const oid = String(url.searchParams.get('o') || '');
  if (!/^[A-Za-z0-9_\-.]{1,80}$/.test(oid)) return send(400, { erro: 'Pedido inválido' });
  const o = await getDoc(db, 'orders/' + oid);
  if (!o || !s || !(s.dev || (s.client && s.client === o.clienteId))) return send(404, { erro: 'Pedido não encontrado' });
  if (P === 'GET /api/pay/status') return send(200, { pay: o.pay || null });
  if (o.pay && o.pay.status === 'pago') return send(409, { erro: 'Este pedido já está pago' });

  if (P === 'POST /api/pay/start') {
    const b = await readJson(req, 16384), c = cleanCob(b.cobranca || {}), metodo = b.metodo === 'cartao' ? 'cartao' : 'pix';
    const tipo = docOk(c.doc);
    if (c.nome.length < 5 || !tipo) return send(400, { erro: 'Confira o nome completo e o CPF ou CNPJ.' });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(c.email)) return send(400, { erro: 'Confira o e-mail de cobrança.' });
    if (metodo === 'cartao' && (c.cep.length !== 8 || !c.rua || !c.numero || !c.cidade || c.uf.length !== 2)) return send(400, { erro: 'Para cartão, preencha o endereço de cobrança.' });
    const parcelas = metodo === 'cartao' ? Math.min(12, Math.max(1, parseInt(b.parcelas, 10) || 1)) : 1;
    const total = Math.round(Number(o.total || 0) * 100) / 100;
    if (!(total > 0)) return send(400, { erro: 'Pedido sem valor' });
    const simulado = metodo === 'cartao' ? Math.round(Number(b.simulado || total) * 100) / 100 : total;
    o.cobranca = c;
    o.pay = { metodo, parcelas, valor: total, simulado, status: metodo === 'cartao' && !MP ? 'aguardando_link' : 'pendente', t: Date.now(), mp: MP };
    const out = { ok: true, mp: MP, status: o.pay.status };
    if (MP) {
      const [first, ...rest] = c.nome.split(/\s+/), notif = origin + '/api/mp/webhook';
      if (metodo === 'pix') {
        const r = await mp(env, '/v1/payments', { transaction_amount: total, description: 'Countdown · pedido ' + (o.num || oid), payment_method_id: 'pix', external_reference: oid, notification_url: notif, payer: { email: c.email, first_name: first, last_name: rest.join(' ') || first, identification: { type: tipo, number: c.doc } } }, 'pix-' + oid + '-' + o.pay.t);
        const j = await r.json().catch(() => ({}));
        if (!r.ok || !j.point_of_interaction) { console.log('MP pix', r.status, JSON.stringify(j).slice(0, 300)); return send(502, { erro: 'O Mercado Pago não gerou o Pix agora. Tente de novo em instantes.' }); }
        const td = j.point_of_interaction.transaction_data || {};
        o.pay.mpId = String(j.id); out.qr = td.qr_code; out.qr64 = td.qr_code_base64;
      } else {
        const r = await mp(env, '/checkout/preferences', { items: [{ id: oid, title: 'Countdown · pedido ' + (o.num || oid), quantity: 1, unit_price: total, currency_id: 'BRL' }], payer: { name: first, surname: rest.join(' '), email: c.email, identification: { type: tipo, number: c.doc } }, external_reference: oid, notification_url: notif, payment_methods: { installments: 12, default_installments: parcelas, excluded_payment_types: [{ id: 'ticket' }, { id: 'atm' }] }, back_urls: { success: origin + '/?pagamento=ok&o=' + oid, pending: origin + '/?pagamento=pendente&o=' + oid, failure: origin + '/?pagamento=falhou&o=' + oid }, auto_return: 'approved', statement_descriptor: 'COUNTDOWN' });
        const j = await r.json().catch(() => ({}));
        if (!r.ok || !j.init_point) { console.log('MP pref', r.status, JSON.stringify(j).slice(0, 300)); return send(502, { erro: 'O Mercado Pago não abriu o pagamento agora. Tente de novo em instantes.' }); }
        out.url = j.init_point;
      }
    }
    await db.batch([...putDoc(db, 'orders/' + oid, o), logSol(db, `${stamp()} · ${o.num || oid} · pagamento escolhido: ${metodo === 'pix' ? 'Pix' : 'cartão em ' + parcelas + 'x'} · ${brl(simulado)}${MP ? ' · Mercado Pago' : ''} · cobrança: ${c.nome} (${tipo})`)]);
    return send(200, out);
  }
  if (P === 'POST /api/pay/informar') {
    if (!o.pay || o.pay.metodo !== 'pix') return send(400, { erro: 'Escolha o Pix primeiro' });
    if (o.pay.status !== 'informado') { o.pay = { ...o.pay, status: 'informado', informado: Date.now(), t: Date.now() }; await db.batch([...putDoc(db, 'orders/' + oid, o), logSol(db, `${stamp()} · ${o.num || oid} · cliente informou que pagou o Pix · conferir no banco`)]); }
    return send(200, { ok: true, pay: o.pay });
  }
  return send(404, { erro: 'Rota não encontrada' });
}

// ---------- construtor de site com o CountBot (IA grátis do Cloudflare) ----------
const BSYS = `Você é o CountBot, o assistente da Countdown que monta sites para pequenos negócios brasileiros. Responda sempre em português do Brasil, curto e simpático.
Você recebe o site atual em JSON e o pedido da pessoa. Devolva SOMENTE um JSON: {"resposta":"o que você fez, 1 ou 2 frases","ops":[...]}.
Estrutura do site: {"nome","ramo","slogan","estilo":"claro|escuro","fonte":"moderna|classica|divertida","cores":{"pri":"#hex","fundo":"#hex","texto":"#hex"},"hero":{"titulo","sub","botao"},"whats","insta","endereco","horario","secoes":[{"tipo":"servicos|produtos|sobre|depoimentos|galeria|faq|contato|texto","titulo","texto","itens":[{"emoji","titulo","texto","preco"}]}]}.
Operações permitidas em "ops":
{"op":"set","k":"caminho","v":"valor"} caminhos: nome, ramo, slogan, estilo, fonte, cores.pri, cores.fundo, cores.texto, hero.titulo, hero.sub, hero.botao, whats, insta, endereco, horario, secoes.N.titulo, secoes.N.texto, secoes.N.itens.M.emoji|titulo|texto|preco
{"op":"add_secao","secao":{...},"pos":N} {"op":"del_secao","i":N} {"op":"move_secao","i":N,"para":M}
{"op":"add_item","i":N,"item":{...}} {"op":"del_item","i":N,"j":M}
{"op":"novo","site":{...site completo...}} use só quando a pessoa descrever o negócio pela primeira vez ou pedir um site novo.
Regras: textos de venda reais e específicos para o ramo, sem inventar endereço, telefone ou preço que a pessoa não deu (deixe "" ou use "Consulte"). Cores em #hex com bom contraste. Itens de depoimentos usam "titulo" como nome da pessoa e "texto" como o depoimento; deixe claro que são exemplos para trocar. Faq usa "titulo" como pergunta e "texto" como resposta. Contato não precisa de itens.`;
function slim(spec) { return JSON.stringify(spec, (k, v) => (typeof v === 'string' && v.startsWith('data:') ? '[imagem]' : v)).slice(0, 12000); }
function grabJson(t) {
  if (t && typeof t === 'object') return t;
  t = String(t || ''); const a = t.indexOf('{'), z = t.lastIndexOf('}');
  if (a < 0 || z <= a) return null;
  try { return JSON.parse(t.slice(a, z + 1)); } catch (e) { return null; }
}
async function builder(req, env, db, ip) {
  const b = await readJson(req, 200000), msg = String(b.msg || '').slice(0, 1200).trim();
  if (!msg) return send(400, { erro: 'Escreva o que você quer no site' });
  if (!env.AI) return send(503, { erro: 'sem-ia' });
  const day = new Date().toISOString().slice(0, 10), lim = Number(env.AI_LIMITE_DIA || 60);
  if ((await count(db, 'aiip:' + ip, 3600e3)) > 25) return send(429, { erro: 'limite' });
  if ((await count(db, 'aiday:' + day, 864e5)) > lim) return send(429, { erro: 'limite-dia' });
  const hist = (Array.isArray(b.hist) ? b.hist : []).slice(-6).map((m) => ({ role: m.de === 'bot' ? 'assistant' : 'user', content: String(m.t || '').slice(0, 400) }));
  const messages = [{ role: 'system', content: BSYS }, ...hist, { role: 'user', content: 'SITE ATUAL:\n' + slim(b.spec || {}) + '\n\nPEDIDO: ' + msg }];
  const model = env.AI_MODEL || '@cf/meta/llama-3.3-70b-instruct-fp8-fast';
  let out = null;
  for (const fmt of [{ type: 'json_object' }, null]) {
    try {
      const r = await env.AI.run(model, { messages, max_tokens: 2500, temperature: 0.4, ...(fmt ? { response_format: fmt } : {}) });
      out = grabJson(r && (r.response !== undefined ? r.response : r.result || r));
      if (out && Array.isArray(out.ops)) break;
    } catch (e) { console.log('IA', String(e).slice(0, 200)); }
  }
  if (!out || !Array.isArray(out.ops)) return send(502, { erro: 'sem-resposta' });
  return send(200, { resposta: String(out.resposta || 'Pronto!').slice(0, 600), ops: out.ops.slice(0, 40) });
}

const MIME = { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', webp: 'image/webp', gif: 'image/gif', pdf: 'application/pdf', mp4: 'video/mp4', mp3: 'audio/mpeg', txt: 'text/plain; charset=utf-8', zip: 'application/zip' };

export default {
  async fetch(req, env, ctx) {
    try {
      const url = new URL(req.url);
      if (url.pathname.startsWith('/api/')) return await api(req, env, ctx, url);
      const blob = /^\/_blob\/([A-Za-z0-9_-]+\.[a-z0-9]{1,8})$/.exec(url.pathname);
      if (blob && req.method === 'GET') {
        const f = await env.FILES.get(blob[1], 'stream');
        if (!f) return send(404, 'Não encontrado', 'text/plain; charset=utf-8');
        const type = MIME[blob[1].split('.').pop()] || 'application/octet-stream', img = type.startsWith('image/');
        return new Response(f, { headers: { 'Content-Type': type, ...BASE, ...(img ? { 'Cache-Control': 'private, max-age=86400' } : { 'Content-Disposition': 'attachment' }) } });
      }
      if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) return send(200, PAGE, 'text/html; charset=utf-8', { 'Content-Security-Policy': CSP });
      if (url.pathname === '/healthz') return send(200, 'ok', 'text/plain');
      return send(404, 'Página não encontrada', 'text/plain; charset=utf-8');
    } catch (e) {
      if (e instanceof Big) return send(413, { erro: 'Arquivo grande demais' });
      console.log('erro', e && e.stack);
      return send(400, { erro: 'Requisição inválida' });
    }
  },
};
