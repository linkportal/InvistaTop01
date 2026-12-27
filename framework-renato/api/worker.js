// invistatop01 0.6.0 — site InvistaTop + API genérica (framework-renato) + negócio, no MESMO Worker (sem -api).
// Gerado por framework-renato/api/gerar-worker.cjs. Não edite aqui:
// edite negocio.cjs/objetos.cjs/páginas e gere de novo.
// Secrets: DATABASE_URL e ADMIN_TOKEN (Aplicar nas plataformas).
const __neon = (() => {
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


return { sqlNeon };
})();
const __configurar = (() => {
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
// Acesso: o GET devolve SÓ o estado (configurada/não, catálogo público
// A–F) e por isso abre sem token — a tela mostra o que já está salvo em
// vez de pedir tudo de novo (27/12/2026). Valor nunca sai. Salvar e
// Aplicar exigem token Admin quando ADMIN_TOKEN existe no servidor ou já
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
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS' },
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

  async function estadoAcesso(req, env) {
    const guardados = await valores(env).catch(() => ({}));
    const token = env.ADMIN_TOKEN || guardados.ADMIN_TOKEN;
    const cab = req.headers.get('x-admin-token') ||
      (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '');
    if (!token) return { modo: 'inicial', tokenExiste: false, tokenValido: false };
    const tokenValido = cab !== '' && cab === token;
    return { modo: tokenValido ? 'admin' : 'estado', tokenExiste: true, tokenValido };
  }

  async function exigirAcesso(req, env) {
    const acesso = await estadoAcesso(req, env);
    if (acesso.modo === 'estado')
      throw erro(401, 'Token Admin ausente ou inválido — o estado das chaves já está na tela; o token só é preciso para salvar ou aplicar');
    return acesso.modo;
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
      if (req.method === 'OPTIONS') return json(204, {});
      if (req.method === 'GET' && caminho === '/api/configurar') {
        // Só estado, sem valor: seguro abrir sem token (modo 'estado').
        const acesso = await estadoAcesso(req, env);
        const bruto = await loja.listar(env);
        return json(200, { modo: acesso.modo, tokenExiste: acesso.tokenExiste,
          tokenValido: acesso.tokenValido,
          exigeTokenParaSalvar: acesso.tokenExiste && !acesso.tokenValido,
          worker: workerNome, chaves: catalogo.map((c) => ({
          letra: c.letra, nome: c.nome, rotulo: c.rotulo, ondePegar: c.ondePegar,
          link: c.link, segredo: c.segredo, configurada: Boolean(bruto.get(c.nome)),
        })) });
      }
      await exigirAcesso(req, env);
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

  return { tratar, aplicar, valores, estadoAcesso, CATALOGO: catalogo };
}


return { criarConfigurar, lojaSql, json, erro, b64, deB64 };
})();
const __nucleo = (() => {
// Núcleo de API comum a todos os projetos — sem dependências.
// Mesmo código no Node local e no Cloudflare Worker; banco Neon Postgres
// via endpoint SQL HTTP (api/neon.cjs). Segredos só do ambiente/secret:
// DATABASE_URL e ADMIN_TOKEN. Nunca no código, nunca no chat.
//
// Uso:
//   const { criarApi } = require('./nucleo.cjs');
//   const api = criarApi({ servico: 'meu-projeto-api', versao: '0.1.0',
//     tabelas: ['produtos','categorias','settings'],
//     publicas: ['produtos','categorias','settings'] });
//   // local: servidor.cjs  |  nuvem: montarWorker() em servidor.cjs
//
// Regras fixas do padrão Renato:
// - leitura pública só das tabelas em `publicas`; resto exige token Admin
// - escrita só com token Admin; sem ADMIN_TOKEN no servidor, escrita desligada
// - tabelas de chaves (configurar/configuracoes) bloqueadas com 403
// - campos desconhecidos caem em `dados` JSONB, quando a coluna existe
// - settings público nunca devolve chave com cara de segredo
'use strict';

function criarApi(config) {
  const VERSAO = config.versao || '0.1.0';
  const SERVICO = config.servico || 'api';
  const TABELAS = new Set(config.tabelas || []);
  const PUBLICAS = new Set(config.publicas || []);
  const BLOQUEADAS = new Set(config.bloqueadas || ['configurar', 'configuracoes']);

  const IDENT = /^[a-z_][a-z0-9_]*$/;
  const cacheColunas = new Map();

  function json(status, corpo) {
    return new Response(JSON.stringify(corpo), {
      status,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Admin-Token',
        'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      },
    });
  }


  async function colunas(env, tabela) {
    if (cacheColunas.has(tabela)) return cacheColunas.get(tabela);
    const rows = await sql(env,
      'select column_name from information_schema.columns where table_schema = $1 and table_name = $2',
      ['public', tabela]);
    const cols = new Set(rows.map((r) => r.column_name));
    if (cols.size) cacheColunas.set(tabela, cols);
    return cols;
  }

  function ehAdmin(req, env) {
    if (!env.ADMIN_TOKEN) return false;
    const cab = req.headers.get('x-admin-token') ||
      (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '');
    return cab !== '' && cab === env.ADMIN_TOKEN;
  }

  function exigirAdmin(req, env) {
    if (!env.ADMIN_TOKEN) throw Object.assign(new Error('ADMIN_TOKEN não configurado no servidor; escrita desligada'), { status: 503 });
    if (!ehAdmin(req, env)) throw Object.assign(new Error('Token Admin ausente ou inválido'), { status: 401 });
  }

  function validarTabela(tabela) {
    if (BLOQUEADAS.has(tabela)) throw Object.assign(new Error('Tabela bloqueada'), { status: 403 });
    if (!TABELAS.has(tabela)) throw Object.assign(new Error('Tabela não encontrada: ' + tabela), { status: 404 });
  }

  function validarColuna(cols, col) {
    if (!IDENT.test(col) || !cols.has(col)) {
      throw Object.assign(new Error('Coluna inválida: ' + col), { status: 400 });
    }
  }

  // Separa campos conhecidos (colunas) dos dinâmicos (vão para `dados` JSONB).
  function separar(cols, dados) {
    const conhecidos = {};
    const extras = {};
    for (const [k, v] of Object.entries(dados || {})) {
      if (k === 'dados' && v && typeof v === 'object') Object.assign(extras, v);
      else if (cols.has(k)) conhecidos[k] = v;
      else extras[k] = v;
    }
    if (Object.keys(extras).length && cols.has('dados')) conhecidos.dados = JSON.stringify(extras);
    return conhecidos;
  }

  async function consultar(env, tabela, op) {
    const cols = await colunas(env, tabela);
    if (!cols.size) throw Object.assign(new Error('Tabela sem colunas no banco: ' + tabela), { status: 502 });
    let selecao = '*';
    if (op.columns && op.columns !== '*') {
      const lista = String(op.columns).split(',').map((c) => c.trim()).filter(Boolean);
      lista.forEach((c) => validarColuna(cols, c));
      selecao = lista.join(', ');
    }
    const onde = [];
    const params = [];
    const add = (trecho, valor) => { params.push(valor); onde.push(trecho.replace('?', '$' + params.length)); };
    for (const [col, val] of Object.entries(op.eq || {})) {
      validarColuna(cols, col);
      if (val === null) onde.push(col + ' is null');
      else add(col + ' = ?', val);
    }
    if (op.ilike) {
      validarColuna(cols, op.ilike.column);
      add(op.ilike.column + ' ilike ?', op.ilike.value);
    }
    if (op.in && Array.isArray(op.in.values) && op.in.values.length) {
      validarColuna(cols, op.in.column);
      const marcas = op.in.values.map((v) => { params.push(v); return '$' + params.length; });
      onde.push(op.in.column + ' in (' + marcas.join(', ') + ')');
    }
    // settings público nunca vaza chave com cara de segredo.
    if (tabela === 'settings' && !op.admin) {
      onde.push("key !~* '(secret|token|senha|password|api[_-]?key|chave)'");
    }
    let query = 'select ' + selecao + ' from ' + tabela;
    if (onde.length) query += ' where ' + onde.join(' and ');
    if (op.order) {
      validarColuna(cols, op.order);
      query += ' order by ' + op.order + (op.ascending === false ? ' desc' : ' asc');
    }
    const limite = Math.min(Math.max(parseInt(op.limit, 10) || 1000, 1), 5000);
    query += ' limit ' + limite;
    return sql(env, query, params);
  }

  async function inserir(env, tabela, dados) {
    const cols = await colunas(env, tabela);
    const linhas = Array.isArray(dados) ? dados : [dados];
    const saida = [];
    for (const linha of linhas) {
      const campos = separar(cols, linha);
      const nomes = Object.keys(campos);
      if (!nomes.length) throw Object.assign(new Error('Nada para inserir'), { status: 400 });
      const marcas = nomes.map((_, i) => '$' + (i + 1));
      const rows = await sql(env,
        'insert into ' + tabela + ' (' + nomes.join(', ') + ') values (' + marcas.join(', ') + ') returning *',
        nomes.map((n) => campos[n]));
      saida.push(rows[0]);
    }
    return saida;
  }

  async function atualizar(env, tabela, dados, match) {
    const cols = await colunas(env, tabela);
    const campos = separar(cols, dados);
    const nomes = Object.keys(campos);
    const chaves = Object.keys(match || {});
    if (!nomes.length) throw Object.assign(new Error('Nada para atualizar'), { status: 400 });
    if (!chaves.length) throw Object.assign(new Error('Atualização sem filtro é proibida'), { status: 400 });
    chaves.forEach((c) => validarColuna(cols, c));
    const params = nomes.map((n) => campos[n]);
    const sets = nomes.map((n, i) => n + ' = $' + (i + 1));
    if (cols.has('updated_at') && !nomes.includes('updated_at')) sets.push('updated_at = now()');
    const onde = chaves.map((c) => { params.push(match[c]); return c + ' = $' + params.length; });
    return sql(env,
      'update ' + tabela + ' set ' + sets.join(', ') + ' where ' + onde.join(' and ') + ' returning *',
      params);
  }

  async function excluir(env, tabela, match) {
    const cols = await colunas(env, tabela);
    const chaves = Object.keys(match || {});
    if (!chaves.length) throw Object.assign(new Error('Exclusão sem filtro é proibida'), { status: 400 });
    chaves.forEach((c) => validarColuna(cols, c));
    const params = [];
    const onde = chaves.map((c) => { params.push(match[c]); return c + ' = $' + params.length; });
    return sql(env, 'delete from ' + tabela + ' where ' + onde.join(' and ') + ' returning *', params);
  }

  async function tratar(req, env) {
    const url = new URL(req.url);
    const caminho = url.pathname.replace(/\/+$/, '') || '/';
    try {
      if (req.method === 'OPTIONS') return json(204, {});
      if (caminho === '/api/versao') return json(200, { versao: VERSAO, servico: SERVICO });
      if (caminho === '/api/health') {
        let banco = 'sem DATABASE_URL';
        if (env.DATABASE_URL) {
          try { await sql(env, 'select 1 as ok', []); banco = 'neon conectado'; }
          catch (e) { banco = 'erro: ' + e.message; }
        }
        return json(200, { ok: true, servico: SERVICO, versao: VERSAO, database: banco, escrita: env.ADMIN_TOKEN ? 'com token Admin' : 'desligada (sem ADMIN_TOKEN)' });
      }

      const mDados = caminho.match(/^\/api\/dados\/([a-z_][a-z0-9_]*)$/);
      const mInvoke = caminho.match(/^\/api\/invoke\/([a-z0-9-]+)$/);

      if (mInvoke) {
        // Edge Functions do Supabase viram rotas aqui uma a uma (ver MIGRACAO-NEON.md).
        return json(501, { erro: 'Função ainda não migrada para a API Neon: ' + mInvoke[1] });
      }
      if (!mDados) return json(404, { erro: 'Rota não encontrada: ' + caminho });

      const tabela = mDados[1];
      validarTabela(tabela);
      const corpo = req.method === 'GET' ? {} : await req.json().catch(() => ({}));

      if (req.method === 'GET' || corpo.acao === 'select') {
        const admin = ehAdmin(req, env);
        if (!PUBLICAS.has(tabela) && !admin) {
          throw Object.assign(new Error('Leitura desta tabela exige token Admin'), { status: 401 });
        }
        const op = Object.assign({}, corpo, { admin });
        if (req.method === 'GET') {
          op.eq = {};
          for (const [k, v] of url.searchParams.entries()) {
            if (k === 'ordem') op.order = v;
            else if (k === 'limite') op.limit = v;
            else if (k === 'colunas') op.columns = v;
            else op.eq[k] = v;
          }
        }
        const rows = await consultar(env, tabela, op);
        return json(200, corpo.maybeSingle ? (rows[0] || null) : rows);
      }

      exigirAdmin(req, env);
      if (corpo.acao === 'insert') return json(200, await inserir(env, tabela, corpo.dados));
      if (corpo.acao === 'update') return json(200, await atualizar(env, tabela, corpo.dados, corpo.match));
      if (corpo.acao === 'delete') return json(200, await excluir(env, tabela, corpo.match));
      return json(400, { erro: 'Ação inválida. Use select, insert, update ou delete.' });
    } catch (e) {
      return json(e.status || 500, { erro: e.message || 'Erro interno' });
    }
  }

  async function sql(env, query, params) {
    if (config.sqlImpl) return config.sqlImpl(env, query, params);
    if (!env.DATABASE_URL) throw Object.assign(new Error('DATABASE_URL não configurada no servidor'), { status: 503 });
    const u = new URL(env.DATABASE_URL);
    const r = await fetch('https://' + u.host + '/sql', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Neon-Connection-String': env.DATABASE_URL },
      body: JSON.stringify({ query, params: params || [] }),
    });
    const texto = await r.text();
    let dados = null;
    try { dados = JSON.parse(texto); } catch { /* não-JSON */ }
    if (!r.ok) {
      const msg = (dados && (dados.message || dados.error)) || ('Neon HTTP ' + r.status);
      throw Object.assign(new Error(msg), { status: 502 });
    }
    return (dados && dados.rows) || [];
  }

  return { tratar, VERSAO, TABELAS, PUBLICAS };
}


return { criarApi };
})();
const __generica = (() => {
// API genérica reutilizável — núcleo comum de todos os projetos.
// Um lugar só: health, versão, dados, configurar A–F e OBJETOS com
// métodos próprios (padrão Visual FoxPro/dBASE do Renato: cada objeto
// tem seus métodos e chama a API por eles, sem rota solta por tela).
// Mesmo código no Node local e no Cloudflare Worker, sem dependências;
// banco Neon Postgres via endpoint SQL HTTP (api/neon.cjs).
//
// Uso:
//   const { criarApiGenerica } = require('./generica.cjs');
//   const api = criarApiGenerica({
//     servico: 'logzz02', versao: '0.2.0',
//     tabelas: ['produtos','vendas'], publicas: ['produtos'],
//     objetos: {
//       Produtos: {
//         listar: { publico: true, descricao: 'Produtos ativos',
//           executar: async ({ sql, args }) =>
//             sql('select * from produtos where ativo limit $1',
//                 [Number(args.limite) || 100]) },
//       },
//       Vendas: {
//         resumo: async ({ sql }) =>   // função solta = só Admin
//           (await sql('select count(*)::int as total from vendas', []))[0],
//       },
//     },
//   });
//   // local: servidor.cjs (criarServidor) | nuvem: montarWorker()
//
// Rotas:
//   GET  /api/health                 -> { ok, servico, versao, database }
//   GET  /api/versao                 -> { servico, versao }
//   GET|POST /api/dados/:tabela      -> leitura pública só de `publicas`;
//                                       escrita só com token Admin
//   GET  /api/configurar             -> só estado A–F, sem valor (abre
//                                       sem token; ver configurar.cjs)
//   POST /api/configurar[/aplicar]   -> salvar/aplicar: token Admin
//   GET  /api/objetos                -> registro: objetos e métodos
//   GET|POST /api/objeto/:nome/:metodo
//        -> chama o método do objeto; corpo JSON (ou query no GET) são
//           os argumentos; método `publico:true` abre, o resto exige
//           token Admin. Resposta: { ok:true, objeto, metodo, resultado }
//           (método pode devolver Response pronta, que passa direto).
//
// Contexto do método: { env, req, args, admin, sql(query, params) }.
// Segredos só do ambiente/secret: DATABASE_URL e ADMIN_TOKEN. Nunca no
// código, nunca no chat, nunca devolvidos numa resposta.
'use strict';

function dependenciasPadrao() {
  // No Worker os módulos vêm embutidos e são passados em `deps`;
  // no Node local o require resolve os irmãos desta pasta.
  if (typeof require !== 'function') return {};
  try { return {
    criarApi: require('./nucleo.cjs').criarApi,
    criarConfigurar: require('./configurar.cjs').criarConfigurar,
    lojaSql: require('./configurar.cjs').lojaSql,
    sqlNeon: require('./neon.cjs').sqlNeon,
  }; } catch { return {}; } // Worker embutido: deps vêm de fora
}

function criarApiGenerica(config, deps) {
  const d = Object.assign({}, dependenciasPadrao(), deps || {});
  if (!d.criarApi || !d.criarConfigurar || !d.lojaSql || !d.sqlNeon)
    throw new Error('api/generica.cjs: dependências do framework não ' +
      'carregadas (nucleo/configurar/neon) — no Worker passe deps');
  const sql = config.sqlImpl || d.sqlNeon;
  const nucleo = d.criarApi(Object.assign({}, config, { sqlImpl: sql }));
  const configurar = d.criarConfigurar({
    loja: config.lojaConfigurar || d.lojaSql(sql),
    workerNome: config.workerNome || config.servico,
    catalogo: config.catalogo,
    fetchImpl: config.fetchImpl,
  });

  // Registro de objetos: nome -> { metodo -> função | {publico, executar} }
  const NOMES = /^[A-Za-z][A-Za-z0-9_]*$/;
  const objetos = new Map();
  for (const [nome, metodos] of Object.entries(config.objetos || {})) {
    if (!NOMES.test(nome)) throw new Error('Nome de objeto inválido: ' + nome);
    const mapa = new Map();
    for (const [metodo, def] of Object.entries(metodos || {})) {
      if (!NOMES.test(metodo))
        throw new Error('Nome de método inválido: ' + nome + '.' + metodo);
      const normal = typeof def === 'function'
        ? { publico: false, descricao: '', executar: def } : def;
      if (!normal || typeof normal.executar !== 'function')
        throw new Error('Método sem executar: ' + nome + '.' + metodo);
      mapa.set(metodo, { publico: Boolean(normal.publico),
        descricao: normal.descricao || '', executar: normal.executar });
    }
    objetos.set(nome, mapa);
  }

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

  function registro() {
    return [...objetos.entries()].map(([nome, metodos]) => ({
      nome,
      metodos: [...metodos.entries()].map(([metodo, def]) => ({
        nome: metodo, publico: def.publico, descricao: def.descricao,
        rota: '/api/objeto/' + nome + '/' + metodo,
      })),
    }));
  }

  async function chamarObjeto(req, env, nome, metodo) {
    const metodos = objetos.get(nome);
    if (!metodos) throw erro(404, 'Objeto não encontrado: ' + nome +
      '. Objetos: ' + ([...objetos.keys()].join(', ') || '(nenhum)'));
    const def = metodos.get(metodo);
    if (!def) throw erro(404, 'Método não encontrado: ' + nome + '.' + metodo +
      '. Métodos: ' + [...metodos.keys()].join(', '));
    const acesso = await configurar.estadoAcesso(req, env)
      .catch(() => ({ modo: 'estado', tokenExiste: true, tokenValido: false }));
    const admin = acesso.tokenValido;
    if (!def.publico && !admin) {
      if (!acesso.tokenExiste)
        throw erro(503, nome + '.' + metodo + ' exige token Admin, mas ' +
          'nenhum ADMIN_TOKEN foi configurado ainda (letra A)');
      throw erro(401, 'Token Admin ausente ou inválido para ' +
        nome + '.' + metodo);
    }
    let args = {};
    if (req.method === 'GET') {
      args = Object.fromEntries(new URL(req.url).searchParams.entries());
    } else {
      const corpo = await req.json().catch(() => ({}));
      args = (corpo && typeof corpo === 'object' && !Array.isArray(corpo))
        ? (corpo.args && typeof corpo.args === 'object' ? corpo.args : corpo)
        : {};
    }
    const resultado = await def.executar({
      env, req, args, admin,
      sql: (query, params) => sql(env, query, params || []),
    });
    if (resultado instanceof Response) return resultado;
    return json(200, { ok: true, objeto: nome, metodo,
      resultado: resultado === undefined ? null : resultado });
  }

  async function tratar(req, env) {
    const caminho = new URL(req.url).pathname.replace(/\/+$/, '') || '/';
    try {
      if (req.method === 'OPTIONS' && caminho.startsWith('/api/'))
        return json(204, {});
      const rCfg = await configurar.tratar(req, env);
      if (rCfg) return rCfg;
      if (caminho === '/api/objetos' && req.method === 'GET')
        return json(200, { servico: config.servico || 'api',
          versao: config.versao || '0.1.0', objetos: registro() });
      const m = caminho.match(
        /^\/api\/objeto\/([A-Za-z][A-Za-z0-9_]*)\/([A-Za-z][A-Za-z0-9_]*)$/);
      if (m) {
        if (!['GET', 'POST'].includes(req.method))
          return json(405, { erro: 'Use GET ou POST em /api/objeto/:nome/:metodo' });
        return await chamarObjeto(req, env, m[1], m[2]);
      }
      if (caminho.startsWith('/api/objeto'))
        return json(404, { erro: 'Rota de objeto inválida: ' + caminho +
          ' — use /api/objeto/:nome/:metodo (registro em /api/objetos)' });
      return nucleo.tratar(req, env); // health, versão, dados, invoke
    } catch (e) {
      return json(e.status || 500, { erro: e.message || 'Erro interno' });
    }
  }

  return { tratar, registro, configurar, nucleo };
}

// Site + API no mesmo endereço (padrão nomeNN, sem Worker -api separado):
// páginas embutidas por rota, /api/* na API genérica e, opcionalmente,
// páginas não embutidas buscadas numa base de reserva (GitHub Pages).
// config.paginas: { index:'<html>', admin:'<html>', vendas:'<html>' }
// config.rotas:   { '/': 'index', '/vendas': 'vendas', ... }
// config.paginaReservaBase: 'https://...github.io/projeto' (opcional)
function criarManipuladorSite(config, deps) {
  const api = criarApiGenerica(config, deps);
  const paginas = config.paginas || {};
  const rotas = config.rotas || {};
  return async function tratar(req, env) {
    const caminho = new URL(req.url).pathname;
    if (caminho.startsWith('/api/')) return api.tratar(req, env);
    const chave = rotas[caminho] ||
      (caminho.startsWith('/admin') ? 'admin' : null) ||
      (caminho === '/' || caminho === '/index.html' ? 'index' : null);
    const html = chave ? paginas[chave] : null;
    if (html && (req.method === 'GET' || req.method === 'HEAD'))
      return new Response(req.method === 'HEAD' ? null : html, {
        headers: { 'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-cache' } });
    if (config.paginaReservaBase && req.method === 'GET' &&
        /\.(html|css|js|png|jpg|jpeg|svg|ico)$/.test(caminho)) {
      const r = await fetch(config.paginaReservaBase + caminho)
        .catch(() => null);
      if (r && r.ok) return new Response(r.body, { status: 200, headers: {
        'Content-Type': r.headers.get('Content-Type') ||
          'text/html; charset=utf-8', 'Cache-Control': 'no-cache' } });
    }
    return new Response('Não encontrado: ' + caminho + '\n' +
      (config.servico || 'site') + (config.urlSite ? ': ' + config.urlSite : ''),
      { status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
  };
}


return { criarApiGenerica };
})();
const __objetos = (() => {
// Objetos do InvistaTop01 na API genérica do framework-renato: cada
// objeto tem seus métodos próprios, chamados por
// /api/objeto/:nome/:metodo (registro em /api/objetos). Método recebe
// { sql, args, env, admin }. Funções autossuficientes (só o contexto)
// porque o gerar-worker.cjs as embute no Worker pelo código-fonte.
// As rotas do site (/api/properties, /api/auth/*, /api/admin/*...)
// continuam em negocio.cjs, sem mudança; usuários/senhas/saldos
// nunca entram aqui.
'use strict';

const objetos = {
  Imoveis: {
    listar: {
      publico: true,
      descricao: 'Imóveis ativos (filtros: status, type, sort=yield|price_asc|price_desc, limite) — mesmo cálculo de /api/properties',
      executar: async ({ sql, args }) => {
        const num = (v) => (v === null || v === undefined ? v : Number(v));
        let consulta = 'select * from properties where status = $1';
        const params = [String(args.status || 'active')];
        if (args.type) { params.push(String(args.type)); consulta += ' and type = $' + params.length; }
        consulta += args.sort === 'yield' ? ' order by yield_annual desc'
          : args.sort === 'price_asc' ? ' order by token_price asc'
          : args.sort === 'price_desc' ? ' order by token_price desc'
          : ' order by created_at desc';
        params.push(Math.min(Math.max(Number(args.limite) || 100, 1), 1000));
        consulta += ' limit $' + params.length;
        const linhas = await sql(consulta, params);
        return linhas.map((p) => ({ ...p,
          exemplo: /\(exemplo\)\s*$/i.test(p.title || '') ||
            /^exemplo fict/i.test(p.description || ''),
          total_value: num(p.total_value), token_price: num(p.token_price),
          yield_annual: num(p.yield_annual), appreciation: num(p.appreciation),
          tokens_available: p.total_tokens - p.tokens_sold,
          progress_pct: p.total_tokens
            ? Math.round((p.tokens_sold / p.total_tokens) * 100) : 0 }));
      },
    },
    detalhe: {
      publico: true,
      descricao: 'Um imóvel por id, com contagem de investidores (args: id)',
      executar: async ({ sql, args }) => {
        if (!args.id) throw Object.assign(
          new Error('Informe o id do imóvel'), { status: 400 });
        const linhas = await sql(
          'select * from properties where id = $1', [String(args.id)]);
        if (!linhas.length) throw Object.assign(
          new Error('Imóvel não encontrado'), { status: 404 });
        const p = linhas[0];
        const inv = (await sql(
          'select count(distinct user_id)::int as count,' +
          ' coalesce(sum(tokens),0)::int as total_tokens' +
          ' from investments where property_id = $1', [String(args.id)]))[0];
        const num = (v) => (v === null || v === undefined ? v : Number(v));
        return { ...p,
          exemplo: /\(exemplo\)\s*$/i.test(p.title || '') ||
            /^exemplo fict/i.test(p.description || ''),
          total_value: num(p.total_value), token_price: num(p.token_price),
          yield_annual: num(p.yield_annual), appreciation: num(p.appreciation),
          tokens_available: p.total_tokens - p.tokens_sold,
          progress_pct: p.total_tokens
            ? Math.round((p.tokens_sold / p.total_tokens) * 100) : 0,
          investors_count: inv.count, investors_tokens: inv.total_tokens };
      },
    },
  },
  Resumo: {
    geral: {
      publico: false,
      descricao: 'Contagens gerais: imóveis, usuários, investimentos (só Admin, sem dado pessoal)',
      executar: async ({ sql }) => (await sql(`
          select
            (select count(*)::int from properties) as imoveis,
            (select count(*)::int from properties where status = 'active') as imoveis_ativos,
            (select count(*)::int from users) as usuarios,
            (select count(*)::int from investments) as investimentos,
            (select coalesce(sum(total_paid),0) from investments) as total_investido`,
        []))[0] || {},
    },
  },
};


return { objetos };
})();
const __negocio = (() => {
// InvistaTop01 — rotas de negócio do site (imóveis, auth,
// investimentos, dividendos, transações, admin), extraídas do
// worker.js monolítico na migração p/ API genérica (v0.5.0) SEM
// mudar nenhuma rota: health/versão/configurar A–F/dados/objetos
// vêm de api/generica.cjs; o resto continua aqui, lendo/gravando
// direto no Neon invista-top via sqlNeon + DATABASE_URL secret.
// Dependências vêm de fora (deps) p/ o mesmo código rodar no Node
// (teste) e embutido no Worker (gerar-worker.cjs).
'use strict';

function criarNegocio(deps) {
  const { sqlNeon, json, erro, b64, deB64 } = deps;
  // ---- API do site InvistaTop (negócio, sem mudança de rota) ----
  // Porte das rotas do backend Express (backend/routes/*) para o Worker,
  // lendo/gravando direto no Neon invista-top via sqlNeon + DATABASE_URL
  // secret. Sem o secret, responde 503 explicando o passo que falta —
  // o site continua abrindo (lista de imoveis vazia), nada quebra.
  // Senha de usuario: PBKDF2 (WebCrypto). Token de sessao: HMAC-SHA256
  // com chave derivada do ADMIN_TOKEN (ou da DATABASE_URL) do secret —
  // nenhum segredo no codigo.
  const VERSAO = '0.6.0';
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
  const ehExemplo = (p) => /\(exemplo\)\s*$/i.test(p.title || '') ||
    /^exemplo fict/i.test(p.description || '');
  const comTokens = (p) => ({ ...p, exemplo: ehExemplo(p),
    total_value: num(p.total_value), token_price: num(p.token_price),
    yield_annual: num(p.yield_annual), appreciation: num(p.appreciation),
    tokens_available: p.total_tokens - p.tokens_sold,
    progress_pct: p.total_tokens ? Math.round((p.tokens_sold / p.total_tokens) * 100) : 0 });
  function paginacao(url) {
    const page = Math.max(1, Number(url.searchParams.get('page') || 1));
    const limit = Math.min(100, Math.max(1, Number(url.searchParams.get('limit') || 20)));
    return { page, limit, offset: (page - 1) * limit };
  }

  // ---- imoveis: validacao + CRUD (Admin) ----
  // Escrita so com token do Admin (exigirAdmin). Exemplo ficticio e marcado
  // no titulo com "(exemplo)" e volta como campo exemplo:true na API.
  const TIPOS_IMOVEL = ['residential', 'commercial', 'logistics', 'premium'];
  function validarImovel(b) {
    const erros = [];
    const texto = (v) => (typeof v === 'string' ? v.trim() : '');
    const numero = (v) => (v === '' || v === null || v === undefined ? NaN : Number(v));
    const d = {
      title: texto(b.title), location: texto(b.location), type: texto(b.type),
      description: texto(b.description), image_url: texto(b.image_url),
      total_value: numero(b.total_value), token_price: numero(b.token_price),
      total_tokens: numero(b.total_tokens),
      tokens_sold: b.tokens_sold === undefined ? 0 : numero(b.tokens_sold),
      yield_annual: numero(b.yield_annual),
      appreciation: b.appreciation === undefined ? 0 : numero(b.appreciation),
      term_months: numero(b.term_months), status: texto(b.status) || 'active',
    };
    if (d.title.length < 3 || d.title.length > 160) erros.push('título (3 a 160 letras)');
    if (d.location.length < 2 || d.location.length > 160) erros.push('localização (2 a 160 letras)');
    if (!TIPOS_IMOVEL.includes(d.type)) erros.push('tipo (residencial, comercial, logística ou alta renda)');
    if (d.description.length > 4000) erros.push('descrição (máximo 4000 letras)');
    if (d.image_url && !/^https?:\/\/[^\s]+$/i.test(d.image_url)) erros.push('foto (endereço http/https ou vazio)');
    if (!(d.total_value > 0) || d.total_value > 1e12) erros.push('valor total (maior que zero)');
    if (!(d.token_price > 0)) erros.push('preço por token (maior que zero)');
    if (!Number.isInteger(d.total_tokens) || d.total_tokens < 1 || d.total_tokens > 10000000)
      erros.push('total de tokens (número inteiro maior que zero)');
    if (!Number.isInteger(d.tokens_sold) || d.tokens_sold < 0 ||
        (Number.isInteger(d.total_tokens) && d.tokens_sold > d.total_tokens))
      erros.push('tokens vendidos (de zero até o total de tokens)');
    if (!(d.yield_annual >= 0) || d.yield_annual > 100) erros.push('yield anual % (de 0 a 100)');
    if (!(d.appreciation >= -50) || d.appreciation > 200) erros.push('valorização % (de -50 a 200)');
    if (!Number.isInteger(d.term_months) || d.term_months < 1 || d.term_months > 600)
      erros.push('prazo em meses (de 1 a 600)');
    if (!['active', 'inactive'].includes(d.status)) erros.push('status (ativo ou inativo)');
    if (erros.length) throw erro(400, 'Confira estes campos: ' + erros.join('; ') + '.');
    return d;
  }
  async function criarImovel(env, corpo) {
    const d = validarImovel(corpo || {});
    const id = uuid();
    await q(env, `insert into properties (id,title,location,type,description,image_url,total_value,token_price,total_tokens,tokens_sold,yield_annual,appreciation,term_months,status)
      values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
      [id, d.title, d.location, d.type, d.description, d.image_url, d.total_value, d.token_price,
       d.total_tokens, d.tokens_sold, d.yield_annual, d.appreciation, d.term_months, d.status]);
    return comTokens(await um(env, 'select * from properties where id = $1', [id]));
  }
  async function atualizarImovel(env, id, corpo) {
    const atual = await um(env, 'select * from properties where id = $1', [id]);
    if (!atual) throw erro(404, 'Imóvel não encontrado');
    const campos = ['title','location','type','description','image_url','total_value','token_price',
      'total_tokens','tokens_sold','yield_annual','appreciation','term_months','status'];
    const junto = { ...atual };
    let mudou = false;
    for (const c of campos) if (corpo && corpo[c] !== undefined) { junto[c] = corpo[c]; mudou = true; }
    if (!mudou) throw erro(400, 'Nada para atualizar');
    const d = validarImovel(junto);
    const rows = await q(env, `update properties set title=$1, location=$2, type=$3, description=$4,
      image_url=$5, total_value=$6, token_price=$7, total_tokens=$8, tokens_sold=$9,
      yield_annual=$10, appreciation=$11, term_months=$12, status=$13 where id=$14 returning *`,
      [d.title, d.location, d.type, d.description, d.image_url, d.total_value, d.token_price,
       d.total_tokens, d.tokens_sold, d.yield_annual, d.appreciation, d.term_months, d.status, id]);
    return comTokens(rows[0]);
  }
  async function excluirImovel(env, id, definitivo) {
    const atual = await um(env, 'select id, title from properties where id = $1', [id]);
    if (!atual) throw erro(404, 'Imóvel não encontrado');
    if (!definitivo) {
      await q(env, "update properties set status='inactive' where id=$1", [id]);
      return { success: true, excluido: false, message: 'Imóvel desativado (saiu do site; continua no Admin)' };
    }
    const uso = await um(env, `select
      (select count(*)::int from investments where property_id=$1) as investimentos,
      (select count(*)::int from dividends where property_id=$1) as dividendos`, [id]);
    if (uso.investimentos > 0 || uso.dividendos > 0)
      throw erro(409, 'Não dá para excluir de vez: este imóvel tem ' + uso.investimentos +
        ' investimento(s) e ' + uso.dividendos + ' dividendo(s). Desative em vez de excluir.');
    await q(env, 'delete from properties where id=$1', [id]);
    return { success: true, excluido: true, message: 'Imóvel excluído de vez' };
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
      return resp(201, await criarImovel(env, corpo));
    }
    if (seg[1] === 'properties' && idRota && metodo === 'PUT') {
      await exigirAdmin(req, env);
      return resp(200, await atualizarImovel(env, idRota, corpo));
    }
    if (seg[1] === 'properties' && idRota && metodo === 'DELETE') {
      await exigirAdmin(req, env);
      return resp(200, await excluirImovel(env, idRota,
        url.searchParams.get('definitivo') === '1'));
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
      if (sub === 'verificar' && metodo === 'GET')
        return resp(200, { ok: true, admin: true, versao: VERSAO });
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
        if (url.searchParams.get('exemplo') === '1') where += " and (title ilike '%(exemplo)%' or description ilike 'exemplo fict%')";
        if (url.searchParams.get('exemplo') === '0') where += " and title not ilike '%(exemplo)%' and description not ilike 'exemplo fict%'";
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
      if (sub === 'properties' && metodo === 'POST')
        return resp(201, await criarImovel(env, corpo));
      if (seg[2] === 'properties' && subId && metodo === 'PUT')
        return resp(200, await atualizarImovel(env, subId, corpo));
      if (seg[2] === 'properties' && subId && metodo === 'DELETE')
        return resp(200, await excluirImovel(env, subId,
          url.searchParams.get('definitivo') === '1'));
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

  return { tratarNegocio, VERSAO };
}


return { criarNegocio };
})();
const __sqlNeon = __neon.sqlNeon;
const __json = __configurar.json;
const __neg = __negocio.criarNegocio({ sqlNeon: __sqlNeon, json: __json, erro: __configurar.erro, b64: __configurar.b64, deB64: __configurar.deB64 });
const __VERSAO = __neg.VERSAO;
const __api = __generica.criarApiGenerica({
  servico: 'invistatop01', versao: __VERSAO,
  tabelas: ['properties'], publicas: ['properties'],
  objetos: __objetos.objetos,
}, { criarApi: __nucleo.criarApi, criarConfigurar: __configurar.criarConfigurar, lojaSql: __configurar.lojaSql, sqlNeon: __sqlNeon });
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
const ROTAS_SITE = { '/': 'index.html', '/index.html': 'index.html', '/admin': 'admin.html', '/admin.html': 'admin.html', '/admin-configuracoes.html': 'admin-configuracoes.html' };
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
        return __json(200, { servico: 'invistatop01', versao: __VERSAO, site: 'https://invistatop01.linkportal.workers.dev/' });
      if (ROTAS_SITE[caminho] && (req.method === 'GET' || req.method === 'HEAD')) {
        const html = (await paginasSite())[ROTAS_SITE[caminho]];
        if (html) return new Response(req.method === 'HEAD' ? null : html, { headers: {
          'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' } });
      }
      if (caminho === '/api/health') {
        if (!env.DATABASE_URL) return __json(200, { ok: true, servico: 'invistatop01', versao: __VERSAO, database: 'sem DATABASE_URL' });
        try {
          await __sqlNeon(env, 'select 1 as ok', []);
          return __json(200, { ok: true, servico: 'invistatop01', versao: __VERSAO, database: 'neon conectado' });
        } catch (e) {
          return __json(503, { ok: false, servico: 'invistatop01', versao: __VERSAO, database: 'erro ao conectar', erro: e.message });
        }
      }
      if (caminho.startsWith('/api/configurar') ||
          caminho === '/api/objetos' ||
          caminho.startsWith('/api/objeto/') ||
          caminho.startsWith('/api/dados/'))
        return await __api.tratar(req, env);
      if (!caminho.startsWith('/api/'))
        return __json(404, { erro: 'Rota não encontrada: ' + caminho, error: 'Rota não encontrada: ' + caminho });
      if (!env.DATABASE_URL) return __json(503, {
        erro: 'Banco de dados ainda não ligado: falta aplicar o secret DATABASE_URL neste Worker ' +
          '(salvar o token Cloudflare na letra D da Configurar e clicar Aplicar nas plataformas).',
        error: 'Banco de dados ainda não ligado: falta aplicar o secret DATABASE_URL neste Worker ' +
          '(salvar o token Cloudflare na letra D da Configurar e clicar Aplicar nas plataformas).' });
      return await __neg.tratarNegocio(req, env, url, caminho);
    } catch (e) {
      return __json(e.status || 500, { erro: e.message || 'Erro interno', error: e.message || 'Erro interno' });
    }
  },
};
