// invistatop01 0.3.0 — site InvistaTop + API + Admin de Configuracoes
// no MESMO Worker (nome sem -api), padrao Renato 27/12/2026.
// (padrao Renato). Framework-renato embutido (api/neon.cjs +
// api/configurar.cjs, versao atual: valores da Configurar criptografados
// com a propria DATABASE_URL quando nao ha CHAVE_INTERNA) + rotas do site
// (imoveis, auth, investimentos, dividendos, transacoes, admin) lendo o
// Neon invista-top. Secrets do Worker: DATABASE_URL e ADMIN_TOKEN
// (gravados pelo Aplicar nas plataformas quando o token Cloudflare D
// estiver salvo na Configurar). Sem DATABASE_URL: health responde
// "sem DATABASE_URL" e as rotas do site respondem 503 explicando o
// passo que falta; o site continua abrindo, nada quebra.
// Valor de chave nunca volta na tela, nunca vai para o chat.
'use strict';

// Cliente Neon Postgres via endpoint SQL HTTP — sem dependências.
// Mesmo código no Node local e no Cloudflare Worker.
// A connection string vem só do ambiente/secret (DATABASE_URL):
// nunca no código, nunca no chat, nunca em log.
'use strict';

async function sqlNeon(env, query, params) {
  if (!env || !env.DATABASE_URL) {
    throw Object.assign(new Error('DATABASE_URL não configurada no servidor'), { status: 503 });
  }
  const u = new URL(env.DATABASE_URL);
  const r = await fetch('https://' + u.host + '/sql', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Neon-Connection-String': env.DATABASE_URL },
    body: JSON.stringify({ query, params: params || [] }),
  });
  const texto = await r.text();
  let dados = null;
  try { dados = JSON.parse(texto); } catch { /* resposta não-JSON */ }
  if (!r.ok) {
    const msg = (dados && (dados.message || dados.error)) || ('Neon HTTP ' + r.status);
    throw Object.assign(new Error(msg), { status: 502 });
  }
  return (dados && dados.rows) || [];
}

if (typeof module !== 'undefined' && module.exports) module.exports = { sqlNeon };

// Admin de Configurações — padrão Renato.
// Ele coloca cada chave na tela, uma por vez; o sistema guarda na tabela
// `configurar` do projeto Neon DESTE projeto (criptografada AES-256-GCM
// quando há CHAVE_INTERNA no servidor) e usa internamente: gravar secrets
// no Cloudflare, conectar no Neon etc. Valor nunca volta para a tela,
// nunca vai para o chat, nunca aparece em cartão de aprovação.
//
// Rotas:
//   GET  /api/configurar          -> catálogo + estado (só configurada/não)
//   POST /api/configurar          -> { nome, valor } salva UMA chave
//   POST /api/configurar/aplicar  -> grava DATABASE_URL/ADMIN_TOKEN como
//                                    secrets do Worker via API Cloudflare
//
// Acesso: exige token Admin quando ADMIN_TOKEN existe no servidor ou já
// foi salvo na configurar. Sem nenhum token ainda (primeira vez), entra
// em modo inicial: permite salvar as primeiras chaves e depois trava.
'use strict';

const CATALOGO = [
  { letra: 'A', nome: 'ADMIN_TOKEN', segredo: true,
    rotulo: 'Token do Admin — a senha que libera gravar dados neste projeto',
    ondePegar: 'Você inventa um token forte (só você sabe) e cola aqui',
    link: null },
  { letra: 'B', nome: 'DATABASE_URL', segredo: true,
    rotulo: 'Endereço do banco de dados Neon deste projeto',
    ondePegar: 'Neon → projeto deste sistema → Connect → copiar a connection string',
    link: 'https://console.neon.tech' },
  { letra: 'C', nome: 'NEON_API_KEY', segredo: true,
    rotulo: 'Chave da conta Neon — serve para criar/alterar bancos e tabelas',
    ondePegar: 'Neon → Account settings → API keys → Create new API key',
    link: 'https://console.neon.tech' },
  { letra: 'D', nome: 'CLOUDFLARE_API_TOKEN', segredo: true,
    rotulo: 'Chave da conta Cloudflare — serve para publicar o site e gravar os segredos automaticamente',
    ondePegar: 'Cloudflare → My Profile → API Tokens → Create Token → permissão Workers Scripts: Edit',
    link: 'https://dash.cloudflare.com/profile/api-tokens' },
  { letra: 'E', nome: 'CLOUDFLARE_ACCOUNT_ID', segredo: false,
    rotulo: 'Número da conta Cloudflare — não é senha, só identifica a conta',
    ondePegar: 'Cloudflare → Workers & Pages → coluna da direita mostra o Account ID',
    link: 'https://dash.cloudflare.com' },
  { letra: 'F', nome: 'PASTA_BACKUP', segredo: false,
    rotulo: 'Pasta de backup na sua máquina',
    ondePegar: 'Caminho da pasta, ex.: C:\\Dados\\...\\_Bak',
    link: null },
];

function json(status, corpo) {
  return new Response(JSON.stringify(corpo), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Admin-Token',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS' },
  });
}
const erro = (status, msg) => Object.assign(new Error(msg), { status });

// ---- criptografia AES-256-GCM (WebCrypto: Node 20+ e Worker) ----
// Material da chave: CHAVE_INTERNA do servidor quando existe; senão a
// própria DATABASE_URL (que já é secret do Worker/ambiente e é quem
// dá acesso à tabela). Assim projeto novo nasce com os valores
// criptografados sem ninguém precisar inventar/cadastrar outra chave:
// quem tem a connection string (Renato no Neon, o Worker no secret)
// consegue abrir; quem só lê a tabela por outro caminho, não.
async function chaveCrypto(env) {
  const segredo = (env && (env.CHAVE_INTERNA || env.CONFIG_SECRET)) ||
    (env && env.DATABASE_URL);
  if (!segredo) return null;
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(segredo));
  return crypto.subtle.importKey('raw', hash, 'AES-GCM', false, ['encrypt', 'decrypt']);
}
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const deB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
async function criptografar(env, texto) {
  const k = await chaveCrypto(env);
  if (!k) return texto;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cifrado = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, new TextEncoder().encode(texto));
  return 'enc:v1:' + b64(iv) + ':' + b64(cifrado);
}
async function descriptografar(env, guardado) {
  if (!guardado || !String(guardado).startsWith('enc:v1:')) return guardado;
  const k = await chaveCrypto(env);
  if (!k) throw erro(503, 'Chave guardada criptografada, mas CHAVE_INTERNA/DATABASE_URL não está no servidor');
  const [, , ivB64, dadosB64] = String(guardado).split(':');
  const claro = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: deB64(ivB64) }, k, deB64(dadosB64));
  return new TextDecoder().decode(claro);
}

// ---- loja SQL na tabela configurar (adapta às colunas existentes) ----
function lojaSql(sql) {
  let colunas = null;
  async function detectar(env) {
    if (colunas) return colunas;
    await sql(env, 'create table if not exists configurar (chave text primary key, valor text, atualizado_em timestamptz default now())', []);
    const rows = await sql(env,
      "select column_name from information_schema.columns where table_schema='public' and table_name='configurar'", []);
    const nomes = rows.map((r) => r.column_name);
    const chave = ['chave', 'nome', 'key', 'item'].find((c) => nomes.includes(c));
    const valor = ['valor', 'value', 'conteudo'].find((c) => nomes.includes(c));
    if (!chave || !valor) throw erro(502, 'Tabela configurar sem colunas de chave/valor reconhecidas: ' + nomes.join(', '));
    colunas = { chave, valor };
    return colunas;
  }
  return {
    async listar(env) {
      const c = await detectar(env);
      const rows = await sql(env, `select ${c.chave} as k, ${c.valor} as v from configurar`, []);
      return new Map(rows.map((r) => [r.k, r.v]));
    },
    async salvar(env, nome, valor) {
      const c = await detectar(env);
      const existe = await sql(env, `select 1 as ok from configurar where ${c.chave} = $1`, [nome]);
      if (existe.length) await sql(env, `update configurar set ${c.valor} = $2 where ${c.chave} = $1`, [nome, valor]);
      else await sql(env, `insert into configurar (${c.chave}, ${c.valor}) values ($1, $2)`, [nome, valor]);
    },
  };
}

function criarConfigurar(opcoes) {
  const loja = opcoes.loja; // { listar(env)->Map, salvar(env,nome,valor) }
  const fetchImpl = opcoes.fetchImpl || fetch;
  const workerNome = opcoes.workerNome || null;
  const catalogo = opcoes.catalogo || CATALOGO;

  async function valores(env) { // uso INTERNO apenas; nunca devolver na tela
    const bruto = await loja.listar(env);
    const saida = {};
    for (const [k, v] of bruto) if (v) saida[k] = await descriptografar(env, v);
    return saida;
  }

  async function exigirAcesso(req, env) {
    const guardados = await valores(env).catch(() => ({}));
    const token = env.ADMIN_TOKEN || guardados.ADMIN_TOKEN;
    if (!token) return 'inicial'; // primeira vez: ainda sem token, libera e depois trava
    const cab = req.headers.get('x-admin-token') ||
      (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '');
    if (cab !== token) throw erro(401, 'Token Admin ausente ou inválido');
    return 'admin';
  }

  async function aplicar(env) {
    const v = await valores(env);
    const faltando = ['CLOUDFLARE_API_TOKEN', 'CLOUDFLARE_ACCOUNT_ID', 'DATABASE_URL', 'ADMIN_TOKEN']
      .filter((n) => !v[n]);
    if (faltando.length) throw erro(400, 'Faltam chaves na Configurar para aplicar: ' + faltando.join(', '));
    if (!workerNome) throw erro(400, 'Nome do Worker não definido neste projeto');
    const feitos = [];
    for (const nome of ['DATABASE_URL', 'ADMIN_TOKEN']) {
      const r = await fetchImpl(
        `https://api.cloudflare.com/client/v4/accounts/${v.CLOUDFLARE_ACCOUNT_ID}/workers/scripts/${workerNome}/secrets`,
        { method: 'PUT',
          headers: { Authorization: 'Bearer ' + v.CLOUDFLARE_API_TOKEN, 'Content-Type': 'application/json' },
          body: JSON.stringify({ name: nome, text: v[nome], type: 'secret_text' }) });
      const dados = await r.json().catch(() => ({}));
      if (!r.ok || dados.success === false) {
        const msg = (dados.errors && dados.errors[0] && dados.errors[0].message) || ('Cloudflare HTTP ' + r.status);
        throw erro(502, 'Cloudflare recusou gravar ' + nome + ': ' + msg +
          ' (confira se o token D está válido e com permissão Workers Scripts: Edit)');
      }
      feitos.push(nome);
    }
    return feitos;
  }

  async function tratar(req, env) {
    const caminho = new URL(req.url).pathname.replace(/\/+$/, '') || '/';
    if (!caminho.startsWith('/api/configurar')) return null;
    try {
      if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Admin-Token',
        'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS' } });
      const modo = await exigirAcesso(req, env);
      if (req.method === 'GET' && caminho === '/api/configurar') {
        const bruto = await loja.listar(env);
        return json(200, { modo, worker: workerNome, chaves: catalogo.map((c) => ({
          letra: c.letra, nome: c.nome, rotulo: c.rotulo, ondePegar: c.ondePegar,
          link: c.link, segredo: c.segredo, configurada: Boolean(bruto.get(c.nome)),
        })) });
      }
      if (req.method === 'POST' && caminho === '/api/configurar') {
        const corpo = await req.json().catch(() => ({}));
        const def = catalogo.find((c) => c.nome === corpo.nome);
        if (!def) return json(400, { erro: 'Chave desconhecida: ' + corpo.nome });
        const valor = String(corpo.valor || '').trim();
        if (!valor) return json(400, { erro: 'Cole o valor da chave ' + def.letra + ') ' + def.nome + ' antes de salvar' });
        await loja.salvar(env, def.nome, def.segredo ? await criptografar(env, valor) : valor);
        return json(200, { ok: true, nome: def.nome, configurada: true,
          mensagem: def.letra + ') ' + def.nome + ' salva na tabela Configurar deste projeto.' });
      }
      if (req.method === 'POST' && caminho === '/api/configurar/aplicar') {
        const feitos = await aplicar(env);
        return json(200, { ok: true, aplicados: feitos,
          mensagem: 'Segredos gravados no Cloudflare (' + feitos.join(', ') + '). A API já usa os valores novos.' });
      }
      return json(404, { erro: 'Rota não encontrada: ' + caminho });
    } catch (e) {
      return json(e.status || 500, { erro: e.message || 'Erro interno' });
    }
  }

  return { tratar, aplicar, valores, CATALOGO: catalogo };
}

if (typeof module !== 'undefined' && module.exports)
  module.exports = { criarConfigurar, lojaSql, CATALOGO, criptografar, descriptografar };


// ---- API do site InvistaTop (0.2.0) ----
// Porte das rotas do backend Express (backend/routes/*) para o Worker,
// lendo/gravando direto no Neon invista-top via sqlNeon + DATABASE_URL
// secret. Sem o secret, responde 503 explicando o passo que falta —
// o site continua abrindo (lista de imoveis vazia), nada quebra.
// Senha de usuario: PBKDF2 (WebCrypto). Token de sessao: HMAC-SHA256
// com chave derivada do ADMIN_TOKEN (ou da DATABASE_URL) do secret —
// nenhum segredo no codigo.
const VERSAO = '0.3.0';
const num = (v) => (v === null || v === undefined ? v : Number(v));
function resp(status, corpo) {
  const c = corpo && corpo.erro && !corpo.error ? { ...corpo, error: corpo.erro } : corpo;
  return json(status, c);
}
const q = (env, sql, params) => sqlNeon(env, sql, params || []);
const um = async (env, sql, params) => (await q(env, sql, params))[0] || null;
const uuid = () => crypto.randomUUID();
const b64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const deB64url = (s) => Uint8Array.from(
  atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

async function chaveHmac(env) {
  const segredo = env.ADMIN_TOKEN || env.DATABASE_URL;
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('invistatop-sessao:' + segredo));
  return crypto.subtle.importKey('raw', hash, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}
async function emitirToken(env, userId) {
  const payload = b64url(new TextEncoder().encode(JSON.stringify(
    { userId, exp: Math.floor(Date.now() / 1000) + 7 * 24 * 3600 })));
  const sig = await crypto.subtle.sign('HMAC', await chaveHmac(env), new TextEncoder().encode(payload));
  return payload + '.' + b64url(sig);
}
async function verificarToken(env, token) {
  try {
    const [payload, sig] = String(token || '').split('.');
    if (!payload || !sig) return null;
    const ok = await crypto.subtle.verify('HMAC', await chaveHmac(env), deB64url(sig), new TextEncoder().encode(payload));
    if (!ok) return null;
    const dados = JSON.parse(new TextDecoder().decode(deB64url(payload)));
    if (!dados.userId || dados.exp < Math.floor(Date.now() / 1000)) return null;
    return dados.userId;
  } catch { return null; }
}
async function hashSenha(senha) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(senha), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, material, 256);
  return 'pbkdf2$100000$' + b64(salt) + '$' + b64(bits);
}
async function conferirSenha(senha, guardado) {
  const partes = String(guardado || '').split('$');
  if (partes[0] !== 'pbkdf2') return false;
  const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(senha), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: deB64(partes[2]), iterations: Number(partes[1]), hash: 'SHA-256' }, material, 256);
  return b64(bits) === partes[3];
}
const bearer = (req) => (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '');
async function usuarioLogado(req, env) {
  const id = await verificarToken(env, bearer(req));
  if (!id) throw erro(401, 'Token inválido ou expirado');
  const user = await um(env, 'select * from users where id = $1', [id]);
  if (!user) throw erro(401, 'Usuário não encontrado');
  return user;
}
async function exigirAdmin(req, env) {
  if (env.ADMIN_TOKEN && bearer(req) === env.ADMIN_TOKEN) return { id: 'admin-token', is_admin: 1 };
  const user = await usuarioLogado(req, env);
  if (!user.is_admin) throw erro(403, 'Acesso negado');
  return user;
}
const publicoUser = (u) => ({ id: u.id, name: u.name, email: u.email, phone: u.phone || '',
  balance: num(u.balance), is_admin: u.is_admin, status: u.status,
  created_at: u.created_at, last_login: u.last_login });
const comTokens = (p) => ({ ...p,
  total_value: num(p.total_value), token_price: num(p.token_price),
  yield_annual: num(p.yield_annual), appreciation: num(p.appreciation),
  tokens_available: p.total_tokens - p.tokens_sold,
  progress_pct: p.total_tokens ? Math.round((p.tokens_sold / p.total_tokens) * 100) : 0 });
function paginacao(url) {
  const page = Math.max(1, Number(url.searchParams.get('page') || 1));
  const limit = Math.min(100, Math.max(1, Number(url.searchParams.get('limit') || 20)));
  return { page, limit, offset: (page - 1) * limit };
}

async function tratarNegocio(req, env, url, caminho) {
  const metodo = req.method;
  const corpo = (metodo === 'POST' || metodo === 'PUT')
    ? await req.json().catch(() => ({})) : {};
  const seg = caminho.split('/').filter(Boolean); // ['api', ...]
  const rota = seg.slice(1).join('/');
  const idRota = seg[2] ? decodeURIComponent(seg[2]) : null;

  // ---- imoveis (publico) ----
  if (rota === 'properties' && metodo === 'GET') {
    let sql = 'select * from properties where 1=1'; const params = [];
    const add = (cond, v) => { params.push(v); sql += ` and ${cond} $${params.length}`; };
    if (url.searchParams.get('type')) add('type =', url.searchParams.get('type'));
    add('status =', url.searchParams.get('status') || 'active');
    if (url.searchParams.get('min_price')) add('token_price >=', Number(url.searchParams.get('min_price')));
    if (url.searchParams.get('max_price')) add('token_price <=', Number(url.searchParams.get('max_price')));
    const sort = url.searchParams.get('sort');
    sql += sort === 'yield' ? ' order by yield_annual desc'
      : sort === 'price_asc' ? ' order by token_price asc'
      : sort === 'price_desc' ? ' order by token_price desc'
      : ' order by created_at desc';
    return resp(200, (await q(env, sql, params)).map(comTokens));
  }
  if (seg[1] === 'properties' && idRota && metodo === 'GET') {
    const p = await um(env, 'select * from properties where id = $1', [idRota]);
    if (!p) return resp(404, { erro: 'Imóvel não encontrado' });
    const inv = await um(env,
      'select count(distinct user_id)::int as count, coalesce(sum(tokens),0)::int as total_tokens from investments where property_id = $1', [idRota]);
    return resp(200, { ...comTokens(p), investors_count: inv.count, investors_tokens: inv.total_tokens });
  }
  if (rota === 'properties' && metodo === 'POST') {
    await exigirAdmin(req, env);
    const b = corpo;
    if (!b.title || !b.location || !b.type || !b.total_value || !b.token_price || !b.total_tokens || !b.yield_annual || !b.term_months)
      return resp(400, { erro: 'Campos obrigatórios faltando' });
    const id = uuid();
    await q(env, `insert into properties (id,title,location,type,description,image_url,total_value,token_price,total_tokens,yield_annual,appreciation,term_months,status)
      values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
      [id, b.title, b.location, b.type, b.description || '', b.image_url || '', b.total_value,
       b.token_price, b.total_tokens, b.yield_annual, b.appreciation || 0, b.term_months, b.status || 'active']);
    return resp(201, comTokens(await um(env, 'select * from properties where id = $1', [id])));
  }
  if (seg[1] === 'properties' && idRota && metodo === 'PUT') {
    await exigirAdmin(req, env);
    const campos = ['title','location','type','description','image_url','status','yield_annual','appreciation'];
    const sets = []; const params = [];
    for (const c of campos) if (corpo[c] !== undefined) { params.push(corpo[c]); sets.push(`${c} = $${params.length}`); }
    if (!sets.length) return resp(400, { erro: 'Nada para atualizar' });
    params.push(idRota);
    const rows = await q(env, `update properties set ${sets.join(', ')} where id = $${params.length} returning *`, params);
    if (!rows.length) return resp(404, { erro: 'Imóvel não encontrado' });
    return resp(200, comTokens(rows[0]));
  }

  // ---- auth ----
  if (rota === 'auth/register' && metodo === 'POST') {
    const { name, email, password, phone } = corpo;
    if (!name || !email || !password) return resp(400, { erro: 'Nome, email e senha são obrigatórios' });
    if (String(password).length < 6) return resp(400, { erro: 'Senha deve ter no mínimo 6 caracteres' });
    if (await um(env, 'select id from users where email = $1', [email]))
      return resp(409, { erro: 'Email já cadastrado' });
    const id = uuid();
    await q(env, 'insert into users (id,name,email,password,phone,balance) values ($1,$2,$3,$4,$5,10000)',
      [id, name, email, await hashSenha(String(password)), phone || '']);
    return resp(201, { token: await emitirToken(env, id),
      user: { id, name, email, phone: phone || '', balance: 10000, is_admin: 0 } });
  }
  if (rota === 'auth/login' && metodo === 'POST') {
    const { email, password } = corpo;
    if (!email || !password) return resp(400, { erro: 'Email e senha são obrigatórios' });
    const user = await um(env, 'select * from users where email = $1', [email]);
    if (!user || !(await conferirSenha(String(password), user.password)))
      return resp(401, { erro: 'Email ou senha incorretos' });
    await q(env, 'update users set last_login = now() where id = $1', [user.id]);
    return resp(200, { token: await emitirToken(env, user.id), user: publicoUser(user) });
  }
  if (rota === 'auth/me' && metodo === 'GET') {
    const user = await usuarioLogado(req, env);
    const investments = await q(env, `select i.*, p.title, p.yield_annual, p.token_price, p.location
      from investments i join properties p on i.property_id = p.id
      where i.user_id = $1 order by i.created_at desc`, [user.id]);
    const totalInvested = investments.reduce((s, i) => s + num(i.total_paid), 0);
    const portfolioValue = investments.reduce((s, i) =>
      s + i.tokens * num(i.token_price) * (1 + num(i.yield_annual) / 100), 0);
    return resp(200, { ...publicoUser(user), investments,
      stats: { total_invested: totalInvested, portfolio_value: portfolioValue,
        returns: portfolioValue - totalInvested,
        properties_count: new Set(investments.map((i) => i.property_id)).size } });
  }
  if (rota === 'auth/me' && metodo === 'PUT') {
    const user = await usuarioLogado(req, env);
    if (corpo.name) await q(env, 'update users set name = $1 where id = $2', [corpo.name, user.id]);
    if (corpo.phone !== undefined) await q(env, 'update users set phone = $1 where id = $2', [corpo.phone, user.id]);
    return resp(200, publicoUser(await um(env, 'select * from users where id = $1', [user.id])));
  }
  if (rota === 'auth/change-password' && metodo === 'PUT') {
    const user = await usuarioLogado(req, env);
    if (!corpo.current_password || !corpo.new_password)
      return resp(400, { erro: 'Senha atual e nova senha são obrigatórias' });
    if (String(corpo.new_password).length < 6)
      return resp(400, { erro: 'Nova senha deve ter no mínimo 6 caracteres' });
    if (!(await conferirSenha(String(corpo.current_password), user.password)))
      return resp(401, { erro: 'Senha atual incorreta' });
    await q(env, 'update users set password = $1 where id = $2',
      [await hashSenha(String(corpo.new_password)), user.id]);
    return resp(200, { success: true, message: 'Senha alterada com sucesso' });
  }
  if (rota === 'auth/me' && metodo === 'DELETE') {
    const user = await usuarioLogado(req, env);
    await q(env, "update users set status = 'inactive' where id = $1", [user.id]);
    return resp(200, { success: true, message: 'Conta desativada' });
  }

  // ---- investimentos ----
  if (rota === 'investments/buy' && metodo === 'POST') {
    const user = await usuarioLogado(req, env);
    const tokens = Number(corpo.tokens);
    if (!corpo.property_id || !tokens || tokens <= 0)
      return resp(400, { erro: 'property_id e tokens são obrigatórios' });
    const p = await um(env, "select * from properties where id = $1 and status = 'active'", [corpo.property_id]);
    if (!p) return resp(404, { erro: 'Imóvel não encontrado ou inativo' });
    const available = p.total_tokens - p.tokens_sold;
    if (tokens > available) return resp(400, { erro: `Apenas ${available} tokens disponíveis` });
    const totalPaid = tokens * num(p.token_price);
    if (num(user.balance) < totalPaid)
      return resp(400, { erro: `Saldo insuficiente. Necessário: R$ ${totalPaid.toFixed(2)}, disponível: R$ ${num(user.balance).toFixed(2)}` });
    await q(env, 'update users set balance = balance - $1 where id = $2', [totalPaid, user.id]);
    await q(env, 'update properties set tokens_sold = tokens_sold + $1 where id = $2', [tokens, p.id]);
    const existing = await um(env, 'select * from investments where user_id = $1 and property_id = $2', [user.id, p.id]);
    if (existing) await q(env, 'update investments set tokens = tokens + $1, total_paid = total_paid + $2 where id = $3',
      [tokens, totalPaid, existing.id]);
    else await q(env, 'insert into investments (id,user_id,property_id,tokens,total_paid) values ($1,$2,$3,$4,$5)',
      [uuid(), user.id, p.id, tokens, totalPaid]);
    await q(env, 'insert into transactions (id,user_id,type,amount,description) values ($1,$2,$3,$4,$5)',
      [uuid(), user.id, 'purchase', -totalPaid, `Compra de ${tokens} tokens de ${p.title}`]);
    const u2 = await um(env, 'select balance from users where id = $1', [user.id]);
    const p2 = await um(env, 'select total_tokens, tokens_sold from properties where id = $1', [p.id]);
    return resp(200, { success: true, message: `${tokens} tokens comprados com sucesso!`,
      investment: { property_title: p.title, tokens, total_paid: totalPaid, token_price: num(p.token_price) },
      balance: num(u2.balance), tokens_available: p2.total_tokens - p2.tokens_sold });
  }
  if (rota === 'investments' && metodo === 'GET') {
    const user = await usuarioLogado(req, env);
    const rows = await q(env, `select i.*, p.title, p.location, p.type, p.yield_annual, p.token_price, p.total_value, p.image_url
      from investments i join properties p on i.property_id = p.id
      where i.user_id = $1 order by i.created_at desc`, [user.id]);
    const result = rows.map((inv) => ({ ...inv, total_paid: num(inv.total_paid),
      current_value: inv.tokens * num(inv.token_price) * (1 + num(inv.yield_annual) / 100),
      monthly_dividend: (inv.tokens * num(inv.token_price) * num(inv.yield_annual) / 100) / 12,
      return_pct: num(inv.yield_annual) }));
    const totalInvested = result.reduce((s, i) => s + i.total_paid, 0);
    const totalValue = result.reduce((s, i) => s + i.current_value, 0);
    return resp(200, { investments: result, summary: { total_invested: totalInvested,
      current_value: totalValue, total_return: totalValue - totalInvested,
      monthly_income: result.reduce((s, i) => s + i.monthly_dividend, 0) } });
  }
  if (rota === 'investments/portfolio' && metodo === 'GET') {
    const user = await usuarioLogado(req, env);
    const rows = await q(env, `select i.property_id, p.title, p.location, p.type, p.yield_annual, p.token_price,
        sum(i.tokens)::int as total_tokens, sum(i.total_paid) as total_invested
      from investments i join properties p on i.property_id = p.id
      where i.user_id = $1 group by i.property_id, p.title, p.location, p.type, p.yield_annual, p.token_price`, [user.id]);
    const portfolio = rows.map((inv) => ({ property_id: inv.property_id, title: inv.title,
      location: inv.location, type: inv.type, tokens: inv.total_tokens, invested: num(inv.total_invested),
      current_value: inv.total_tokens * num(inv.token_price) * (1 + num(inv.yield_annual) / 100),
      monthly_dividend: (inv.total_tokens * num(inv.token_price) * num(inv.yield_annual) / 100) / 12 }));
    const ti = portfolio.reduce((s, i) => s + i.invested, 0);
    const tv = portfolio.reduce((s, i) => s + i.current_value, 0);
    return resp(200, { portfolio, total_invested: ti, total_value: tv, total_return: tv - ti,
      monthly_income: portfolio.reduce((s, i) => s + i.monthly_dividend, 0) });
  }

  // ---- dividendos / transacoes ----
  if (rota === 'dividends' && metodo === 'GET') {
    const user = await usuarioLogado(req, env);
    const dividends = await q(env, `select d.*, p.title, p.location from dividends d
      join properties p on d.property_id = p.id where d.user_id = $1 order by d.created_at desc`, [user.id]);
    return resp(200, { dividends, summary: {
      total_received: dividends.filter((d) => d.paid).reduce((s, d) => s + num(d.amount), 0),
      total_pending: dividends.filter((d) => !d.paid).reduce((s, d) => s + num(d.amount), 0),
      count: dividends.length } });
  }
  if ((rota === 'dividends/generate' || rota === 'admin/dividends/generate') && metodo === 'POST') {
    await exigirAdmin(req, env);
    const now = new Date();
    const month = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
    if (await um(env, 'select id from dividends where month = $1', [month]))
      return resp(400, { erro: 'Dividendos já gerados para este mês' });
    const investments = await q(env, `select i.user_id, i.property_id, i.tokens, p.token_price, p.yield_annual
      from investments i join properties p on i.property_id = p.id`);
    let count = 0;
    for (const inv of investments) {
      const amt = inv.tokens * num(inv.token_price) * (num(inv.yield_annual) / 12 / 100);
      if (amt > 0) {
        await q(env, 'insert into dividends (id,user_id,property_id,amount,month,paid) values ($1,$2,$3,$4,$5,1)',
          [uuid(), inv.user_id, inv.property_id, amt, month]);
        await q(env, 'update users set balance = balance + $1 where id = $2', [amt, inv.user_id]);
        await q(env, 'insert into transactions (id,user_id,type,amount,description) values ($1,$2,$3,$4,$5)',
          [uuid(), inv.user_id, 'dividend', amt, `Dividendo mensal - ${month}`]);
        count++;
      }
    }
    return resp(200, { success: true, message: `${count} dividendos gerados para ${month}`, month });
  }
  if (rota === 'transactions' && metodo === 'GET') {
    const user = await usuarioLogado(req, env);
    const params = [user.id]; let sql = 'select * from transactions where user_id = $1';
    if (url.searchParams.get('type')) { params.push(url.searchParams.get('type')); sql += ` and type = $${params.length}`; }
    const transactions = await q(env, sql + ' order by created_at desc limit 50', params);
    return resp(200, { transactions, balance: num(user.balance) });
  }
  if ((rota === 'transactions/deposit' || rota === 'transactions/withdraw') && metodo === 'POST') {
    const user = await usuarioLogado(req, env);
    const amount = Number(corpo.amount);
    if (!amount || amount <= 0) return resp(400, { erro: 'Valor inválido' });
    if (rota.endsWith('deposit')) {
      await q(env, 'update users set balance = balance + $1 where id = $2', [amount, user.id]);
      await q(env, 'insert into transactions (id,user_id,type,amount,description) values ($1,$2,$3,$4,$5)',
        [uuid(), user.id, 'deposit', amount, `Depósito de R$ ${amount.toFixed(2)}`]);
    } else {
      if (num(user.balance) < amount) return resp(400, { erro: 'Saldo insuficiente' });
      await q(env, 'update users set balance = balance - $1 where id = $2', [amount, user.id]);
      await q(env, "insert into transactions (id,user_id,type,amount,description,status) values ($1,$2,$3,$4,$5,'pending')",
        [uuid(), user.id, 'withdrawal', -amount, `Saque de R$ ${amount.toFixed(2)}`]);
    }
    const u2 = await um(env, 'select balance from users where id = $1', [user.id]);
    return resp(200, { success: true, balance: num(u2.balance),
      message: rota.endsWith('deposit') ? `R$ ${amount.toFixed(2)} depositados com sucesso`
        : `Saque de R$ ${amount.toFixed(2)} solicitado. Aguardando aprovação.` });
  }
  if (rota === 'deploy' && metodo === 'POST') {
    await exigirAdmin(req, env);
    return resp(501, { erro: 'Deploy agora é pelo GitHub/Cloudflare (push publica o site); esta rota não executa comandos na máquina.' });
  }

  // ---- admin ----
  if (seg[1] === 'admin') {
    await exigirAdmin(req, env);
    const sub = seg.slice(2).join('/');
    const subId = seg[3] ? decodeURIComponent(seg[3]) : null;
    const { page, limit, offset } = paginacao(url);
    if (sub === 'dashboard' && metodo === 'GET') {
      const t = async (sql) => num((await um(env, sql)).t);
      return resp(200, {
        total_users: await t('select count(*)::int as t from users'),
        active_users: await t("select count(*)::int as t from users where status='active'"),
        total_properties: await t('select count(*)::int as t from properties'),
        active_properties: await t("select count(*)::int as t from properties where status='active'"),
        total_invested: await t('select coalesce(sum(total_paid),0) as t from investments'),
        total_tokens_sold: await t('select coalesce(sum(tokens_sold),0)::int as t from properties'),
        total_balance: await t('select coalesce(sum(balance),0) as t from users'),
        total_dividends: await t('select coalesce(sum(amount),0) as t from dividends'),
        total_deposits: await t("select coalesce(sum(amount),0) as t from transactions where type='deposit'"),
        total_withdrawals: await t("select coalesce(sum(amount),0) as t from transactions where type='withdrawal'"),
        recent_users: await q(env, 'select id,name,email,created_at,last_login from users order by created_at desc limit 5'),
        recent_investments: await q(env, `select i.*, u.name as user_name, p.title as property_title
          from investments i join users u on i.user_id=u.id join properties p on i.property_id=p.id
          order by i.created_at desc limit 5`),
        monthly_data: await q(env, `select to_char(created_at,'YYYY-MM') as month, sum(amount) as total, type
          from transactions where created_at >= current_date - interval '6 months' group by month, type order by month`),
        property_performance: await q(env, `select p.title, p.tokens_sold, p.total_tokens, p.yield_annual,
            coalesce(sum(i.total_paid),0) as total_invested from properties p
          left join investments i on p.id=i.property_id where p.status='active'
          group by p.id order by total_invested desc limit 5`),
      });
    }
    if (sub === 'users' && metodo === 'GET') {
      const params = []; let where = 'where 1=1';
      if (url.searchParams.get('search')) { params.push('%' + url.searchParams.get('search') + '%'); where += ` and (name ilike $${params.length} or email ilike $${params.length})`; }
      if (url.searchParams.get('status')) { params.push(url.searchParams.get('status')); where += ` and status = $${params.length}`; }
      const total = num((await um(env, `select count(*)::int as t from users ${where}`, params)).t);
      const users = await q(env, `select id,name,email,phone,balance,is_admin,status,created_at,last_login
        from users ${where} order by created_at desc limit $${params.length + 1} offset $${params.length + 2}`,
        [...params, limit, offset]);
      return resp(200, { users: users.map(publicoUser), total, page, pages: Math.ceil(total / limit) });
    }
    if (seg[2] === 'users' && subId && metodo === 'GET') {
      const user = await um(env, 'select * from users where id = $1', [subId]);
      if (!user) return resp(404, { erro: 'Não encontrado' });
      return resp(200, { ...publicoUser(user),
        investments: await q(env, 'select i.*, p.title from investments i join properties p on i.property_id=p.id where i.user_id=$1', [subId]),
        transactions: await q(env, 'select * from transactions where user_id=$1 order by created_at desc limit 20', [subId]) });
    }
    if (sub === 'users' && metodo === 'POST') {
      const b = corpo;
      if (!b.name || !b.email || !b.password) return resp(400, { erro: 'Nome, email e senha obrigatórios' });
      if (await um(env, 'select id from users where email=$1', [b.email])) return resp(409, { erro: 'Email já existe' });
      const id = uuid();
      await q(env, 'insert into users (id,name,email,phone,password,balance,is_admin) values ($1,$2,$3,$4,$5,$6,$7)',
        [id, b.name, b.email, b.phone || '', await hashSenha(String(b.password)), b.balance || 0, b.is_admin ? 1 : 0]);
      return resp(201, publicoUser(await um(env, 'select * from users where id=$1', [id])));
    }
    if (seg[2] === 'users' && subId && metodo === 'PUT') {
      const sets = []; const params = [];
      for (const c of ['name','email','phone','balance','status'])
        if (corpo[c] !== undefined) { params.push(corpo[c]); sets.push(`${c} = $${params.length}`); }
      if (corpo.is_admin !== undefined) { params.push(corpo.is_admin ? 1 : 0); sets.push(`is_admin = $${params.length}`); }
      if (corpo.password) { params.push(await hashSenha(String(corpo.password))); sets.push(`password = $${params.length}`); }
      if (!sets.length) return resp(400, { erro: 'Nada para atualizar' });
      params.push(subId);
      const rows = await q(env, `update users set ${sets.join(', ')} where id = $${params.length} returning *`, params);
      if (!rows.length) return resp(404, { erro: 'Não encontrado' });
      return resp(200, publicoUser(rows[0]));
    }
    if (seg[2] === 'users' && subId && metodo === 'DELETE') {
      await q(env, "update users set status='inactive' where id=$1", [subId]);
      return resp(200, { success: true, message: 'Usuário desativado' });
    }
    if (sub === 'properties' && metodo === 'GET') {
      const params = []; let where = 'where 1=1';
      if (url.searchParams.get('type')) { params.push(url.searchParams.get('type')); where += ` and type=$${params.length}`; }
      if (url.searchParams.get('status')) { params.push(url.searchParams.get('status')); where += ` and status=$${params.length}`; }
      if (url.searchParams.get('search')) { params.push('%' + url.searchParams.get('search') + '%'); where += ` and (title ilike $${params.length} or location ilike $${params.length})`; }
      const total = num((await um(env, `select count(*)::int as t from properties ${where}`, params)).t);
      const properties = await q(env, `select * from properties ${where} order by created_at desc
        limit $${params.length + 1} offset $${params.length + 2}`, [...params, limit, offset]);
      return resp(200, { properties: properties.map(comTokens), total, page, pages: Math.ceil(total / limit) });
    }
    if (seg[2] === 'properties' && subId && metodo === 'GET') {
      const p = await um(env, 'select * from properties where id=$1', [subId]);
      if (!p) return resp(404, { erro: 'Não encontrado' });
      const inv = await um(env, 'select count(distinct user_id)::int as count, coalesce(sum(tokens),0)::int as total_tokens from investments where property_id=$1', [subId]);
      return resp(200, { ...comTokens(p), investors_count: inv.count, investors_tokens: inv.total_tokens,
        investments: await q(env, 'select i.*, u.name, u.email from investments i join users u on i.user_id=u.id where i.property_id=$1', [subId]) });
    }
    if (sub === 'properties' && metodo === 'POST') {
      const b = corpo;
      if (!b.title || !b.location || !b.type || !b.total_value || !b.token_price || !b.total_tokens || !b.yield_annual || !b.term_months)
        return resp(400, { erro: 'Campos obrigatórios faltando' });
      const id = uuid();
      await q(env, `insert into properties (id,title,location,type,description,image_url,total_value,token_price,total_tokens,yield_annual,appreciation,term_months,status)
        values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
        [id, b.title, b.location, b.type, b.description || '', b.image_url || '', b.total_value,
         b.token_price, b.total_tokens, b.yield_annual, b.appreciation || 0, b.term_months, b.status || 'active']);
      return resp(201, comTokens(await um(env, 'select * from properties where id=$1', [id])));
    }
    if (seg[2] === 'properties' && subId && metodo === 'PUT') {
      const sets = []; const params = [];
      for (const c of ['title','location','type','description','image_url','total_value','token_price',
                       'total_tokens','tokens_sold','yield_annual','appreciation','term_months','status'])
        if (corpo[c] !== undefined) { params.push(corpo[c]); sets.push(`${c} = $${params.length}`); }
      if (!sets.length) return resp(400, { erro: 'Nada para atualizar' });
      params.push(subId);
      const rows = await q(env, `update properties set ${sets.join(', ')} where id = $${params.length} returning *`, params);
      if (!rows.length) return resp(404, { erro: 'Não encontrado' });
      return resp(200, comTokens(rows[0]));
    }
    if (seg[2] === 'properties' && subId && metodo === 'DELETE') {
      await q(env, "update properties set status='inactive' where id=$1", [subId]);
      return resp(200, { success: true, message: 'Imóvel desativado' });
    }
    const listagens = {
      investments: { chave: 'investments', sql: `select i.*, u.name as user_name, u.email as user_email,
        p.title as property_title, p.token_price from investments i
        join users u on i.user_id=u.id join properties p on i.property_id=p.id`, ordem: 'i.created_at' },
      dividends: { chave: 'dividends', sql: `select d.*, u.name as user_name, p.title as property_title
        from dividends d join users u on d.user_id=u.id join properties p on d.property_id=p.id`, ordem: 'd.created_at' },
      transactions: { chave: 'transactions', sql: `select t.*, u.name as user_name
        from transactions t join users u on t.user_id=u.id`, ordem: 't.created_at' },
      withdrawals: { chave: 'withdrawals', sql: `select t.*, u.name as user_name, u.email as user_email
        from transactions t join users u on t.user_id=u.id where t.type='withdrawal'`, ordem: 't.created_at' },
    };
    if (listagens[sub] && metodo === 'GET') {
      const L = listagens[sub]; const params = []; let sql = L.sql;
      const filtro = (coluna, valor) => { if (valor) { params.push(valor);
        sql += (sql.includes(' where ') ? ' and ' : ' where ') + `${coluna}=$${params.length}`; } };
      if (sub === 'investments') { filtro('i.user_id', url.searchParams.get('user_id')); filtro('i.property_id', url.searchParams.get('property_id')); }
      if (sub === 'dividends') filtro('d.month', url.searchParams.get('month'));
      if (sub === 'transactions') { filtro('t.user_id', url.searchParams.get('user_id')); filtro('t.type', url.searchParams.get('type')); }
      if (sub === 'withdrawals') filtro('t.status', url.searchParams.get('status'));
      const total = num((await um(env, `select count(*)::int as t from (${sql}) x`, params)).t);
      const rows = await q(env, `${sql} order by ${L.ordem} desc limit $${params.length + 1} offset $${params.length + 2}`,
        [...params, limit, offset]);
      return resp(200, { [L.chave]: rows, total, page, pages: Math.ceil(total / limit) });
    }
    if (seg[2] === 'withdrawals' && subId && metodo === 'PUT') {
      if (!['approved', 'rejected'].includes(corpo.status)) return resp(400, { erro: 'Status inválido' });
      const tx = await um(env, "select * from transactions where id=$1 and type='withdrawal'", [subId]);
      if (!tx) return resp(404, { erro: 'Saque não encontrado' });
      if (tx.status !== 'pending') return resp(400, { erro: 'Saque já processado' });
      if (corpo.status === 'rejected')
        await q(env, 'update users set balance = balance + $1 where id=$2', [Math.abs(num(tx.amount)), tx.user_id]);
      await q(env, 'update transactions set status=$1 where id=$2', [corpo.status, subId]);
      return resp(200, { success: true });
    }
    if (sub === 'settings' && metodo === 'GET') {
      const rows = await q(env, 'select * from settings');
      const settings = {}; for (const r of rows) settings[r.key] = r.value;
      return resp(200, settings);
    }
    if (sub === 'settings' && metodo === 'PUT') {
      for (const [key, value] of Object.entries(corpo))
        await q(env, `insert into settings (key,value) values ($1,$2)
          on conflict (key) do update set value = excluded.value`, [key, String(value)]);
      return resp(200, { success: true });
    }
    if (seg[2] === 'export' && subId && metodo === 'GET') {
      const consultas = {
        users: ['select id,name,email,phone,balance,is_admin,status,created_at,last_login from users order by created_at desc', 'usuarios.csv'],
        investments: [`select u.name,u.email,p.title as property,i.tokens,p.token_price,i.total_paid,i.created_at
          from investments i join users u on i.user_id=u.id join properties p on i.property_id=p.id order by i.created_at desc`, 'investimentos.csv'],
        transactions: [`select u.name,u.email,t.type,t.amount,t.description,t.created_at
          from transactions t join users u on t.user_id=u.id order by t.created_at desc`, 'transacoes.csv'],
        dividends: [`select u.name,u.email,p.title as property,d.amount,d.month,d.paid,d.created_at
          from dividends d join users u on d.user_id=u.id join properties p on d.property_id=p.id order by d.created_at desc`, 'dividendos.csv'],
      };
      if (!consultas[subId]) return resp(400, { erro: 'Tipo inválido' });
      const rows = await q(env, consultas[subId][0]);
      const headers = rows.length ? Object.keys(rows[0]) : [];
      const csv = rows.length ? '\uFEFF' + [headers.join(','),
        ...rows.map((r) => headers.map((h) => `"${String(r[h] ?? '').replace(/"/g, '""')}"`).join(','))].join('\n') : '';
      return new Response(csv, { status: 200, headers: {
        'Content-Type': 'text/csv; charset=utf-8',
        'Access-Control-Allow-Origin': '*',
        'Content-Disposition': `attachment; filename="${consultas[subId][1]}"` } });
    }
  }
  return resp(404, { erro: 'Rota não encontrada: ' + caminho });
}


// Site embutido (index/admin/admin-configuracoes do repo InvistaTop01),
// gzip/base64: a raiz deste Worker serve o site, /api/* continua a API.
// Publicado como invistatop01 (site+API). O antigo invistatop01-api
// recebe o mesmo codigo como alias enquanto algo depender dele
// (ex.: Dinka02 le /api/properties de la); desligar so sem dependencias.
const PAGINAS_DADOS = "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";
let paginasCache = null;
async function paginasSite() {
  if (!paginasCache) {
    const bytes = Uint8Array.from(atob(PAGINAS_DADOS), (c) => c.charCodeAt(0));
    const fluxo = new Response(bytes).body.pipeThrough(new DecompressionStream('gzip'));
    paginasCache = JSON.parse(await new Response(fluxo).text());
  }
  return paginasCache;
}
const ROTAS_SITE = { '/': 'index.html', '/index.html': 'index.html', '/admin': 'admin.html',
  '/admin.html': 'admin.html', '/admin-configuracoes.html': 'admin-configuracoes.html' };

const configurar = criarConfigurar({ loja: lojaSql(sqlNeon), workerNome: 'invistatop01' });
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const caminho = url.pathname.replace(/\/+$/, '') || '/';
    try {
      if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Admin-Token',
        'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS' } });
      if (caminho === '/api/versao')
        return json(200, { servico: 'invistatop01', versao: VERSAO, site: 'https://invistatop01.linkportal.workers.dev/' });
      if (ROTAS_SITE[caminho] && (req.method === 'GET' || req.method === 'HEAD')) {
        const html = (await paginasSite())[ROTAS_SITE[caminho]];
        if (html) return new Response(req.method === 'HEAD' ? null : html, { headers: {
          'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' } });
      }
      if (caminho === '/api/health') {
        if (!env.DATABASE_URL) return json(200, { ok: true, servico: 'invistatop01',
          versao: VERSAO, database: 'sem DATABASE_URL' });
        try {
          await sqlNeon(env, 'select 1 as ok', []);
          return json(200, { ok: true, servico: 'invistatop01', versao: VERSAO, database: 'neon conectado' });
        } catch (e) {
          return json(503, { ok: false, servico: 'invistatop01', versao: VERSAO,
            database: 'erro ao conectar', erro: e.message });
        }
      }
      if (caminho.startsWith('/api/configurar')) {
        const r = await configurar.tratar(req, env);
        if (r) return r;
      }
      if (!caminho.startsWith('/api/')) return resp(404, { erro: 'Rota não encontrada: ' + caminho });
      if (!env.DATABASE_URL) return resp(503, {
        erro: 'Banco de dados ainda não ligado: falta aplicar o secret DATABASE_URL neste Worker ' +
          '(salvar o token Cloudflare na letra D da Configurar e clicar Aplicar nas plataformas).' });
      return await tratarNegocio(req, env, url, caminho);
    } catch (e) {
      return resp(e.status || 500, { erro: e.message || 'Erro interno' });
    }
  },
};
