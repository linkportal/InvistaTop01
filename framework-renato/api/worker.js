// invistatop01 0.8.0 — site InvistaTop + API genérica (framework-renato) + negócio, no MESMO Worker (sem -api).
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
const __backup = (() => {
// Backup do banco + código — padrão Renato (Motos03, 27/12/2026),
// igual em todos os projetos:
//
// - Exporta TODAS as tabelas de dados do Neon deste projeto, menos
//   `configurar`/`configuracoes` (chaves A–F nunca vão no arquivo;
//   recadastrar em Admin → Configurações) e menos credenciais:
//   colunas de senha/token (password, senha_hash etc.) ficam fora,
//   tabelas de sessão ficam fora e, na `settings`, chave com cara de
//   segredo fica fora.
// - Restaura por id (chave primária) SEM apagar nada: registro que já
//   existe é atualizado nos campos do arquivo (senha atual nunca é
//   sobrescrita), registro novo entra; usuário novo restaurado nasce
//   sem senha utilizável e precisa redefinir a senha.
// - A tela avisa quando o último backup passou de 7 dias (ou nunca
//   foi feito): a data fica em settings/backup_last_export.
// - "Baixar código (.zip)" aponta para o zip do repositório GitHub
//   (versão publicada), como no Motos03.
// - Acesso: quem chama decide em `autorizar(req, env)` — token Admin
//   de verdade OU acesso direto de desenvolvimento; em produção o
//   acesso direto não vale e só o token (ou login Admin) entra.
//
// Rotas (criarBackup(...).tratar):
//   POST /api/backup {action:'status'|'diagnose'} -> contagens,
//        último backup, vencido (>=7 dias), zip do código
//   POST /api/backup {action:'export'}  -> payload completo + resumo
//   POST /api/backup {action:'import', payload} -> restaura por id
//   GET  /api/backup/codigo -> redireciona para o zip do GitHub
// Uma consulta só por ação de leitura, para não estourar o limite de
// subrequests do Worker.
'use strict';

const TABELAS_FORA = ['configurar', 'configuracoes', 'sessoes', 'sessions'];
const COLUNA_CREDENCIAL =
  /^(password|senha|senha_hash|password_hash|token|access_token|refresh_token|secret|api_key|chave_secreta)$/i;
const CHAVE_SECRETA_SETTINGS =
  '(secret|token|senha|password|api[_-]?key|chave)';
const IDENT = /^[a-z_][a-z0-9_]*$/;
const SENHA_RESTAURADA = 'backup-sem-senha-redefinir';

function criarBackup(config) {
  const servico = config.servico || 'projeto';
  const sql = config.sql; // (env, query, params) -> rows
  const autorizar = config.autorizar;
  const tabelasFora = new Set([...TABELAS_FORA, ...(config.tabelasFora || [])]);
  const codigoZip = config.codigoZip || null;

  const erro = (status, msg) => Object.assign(new Error(msg), { status });
  function json(status, corpo) {
    return new Response(JSON.stringify(corpo), {
      status,
      headers: { 'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Headers':
          'Content-Type, Authorization, X-Admin-Token, X-Acesso-Desenvolvimento, X-Acesso-Direto',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS' },
    });
  }

  // Estrutura atual do banco: tabelas de dados, colunas, chave
  // primária e dependências (FK) para restaurar na ordem certa.
  async function estrutura(env) {
    const colunas = await sql(env,
      'select table_name, column_name, data_type, is_nullable, ' +
      'column_default from information_schema.columns ' +
      "where table_schema = 'public' order by table_name, ordinal_position",
      []);
    const pks = await sql(env,
      'select tc.table_name, kcu.column_name from ' +
      'information_schema.table_constraints tc join ' +
      'information_schema.key_column_usage kcu on ' +
      'kcu.constraint_name = tc.constraint_name and ' +
      'kcu.table_schema = tc.table_schema where ' +
      "tc.constraint_type = 'PRIMARY KEY' and tc.table_schema = 'public' " +
      'order by tc.table_name, kcu.ordinal_position', []);
    const fks = await sql(env,
      'select tc.table_name as tabela, ccu.table_name as depende_de from ' +
      'information_schema.table_constraints tc join ' +
      'information_schema.constraint_column_usage ccu on ' +
      'ccu.constraint_name = tc.constraint_name and ' +
      'ccu.table_schema = tc.table_schema where ' +
      "tc.constraint_type = 'FOREIGN KEY' and tc.table_schema = 'public'",
      []).catch(() => []);
    const tabelas = new Map();
    for (const c of colunas) {
      if (!IDENT.test(c.table_name) || tabelasFora.has(c.table_name)) continue;
      if (!tabelas.has(c.table_name))
        tabelas.set(c.table_name, { nome: c.table_name, colunas: [], pk: [],
          dependeDe: new Set() });
      tabelas.get(c.table_name).colunas.push(c);
    }
    for (const p of pks)
      if (tabelas.has(p.table_name)) tabelas.get(p.table_name).pk.push(p.column_name);
    for (const f of fks)
      if (tabelas.has(f.tabela) && tabelas.has(f.depende_de) &&
          f.tabela !== f.depende_de)
        tabelas.get(f.tabela).dependeDe.add(f.depende_de);
    return tabelas;
  }

  const colunasExportaveis = (t) => t.colunas
    .map((c) => c.column_name)
    .filter((c) => IDENT.test(c) && !COLUNA_CREDENCIAL.test(c));
  const filtroSettings = (t) =>
    (t.nome === 'settings' && t.colunas.some((c) => c.column_name === 'key'))
      ? " where key !~* '" + CHAVE_SECRETA_SETTINGS + "'" : '';

  async function contagens(env, tabelas) {
    const lista = [...tabelas.values()];
    if (!lista.length) return [];
    const partes = lista.map((t) =>
      "select '" + t.nome + "' as tabela, count(*)::int as n from " +
      t.nome + filtroSettings(t));
    const rows = await sql(env, partes.join(' union all '), []);
    const mapa = new Map(rows.map((r) => [r.tabela, r.n]));
    return lista.map((t) => ({ table: t.nome, count: mapa.get(t.nome) || 0 }));
  }

  async function ultimoBackup(env, tabelas) {
    const t = tabelas.get('settings');
    if (!t || !t.colunas.some((c) => c.column_name === 'key') ||
        !t.colunas.some((c) => c.column_name === 'value')) return null;
    try {
      const rows = await sql(env,
        "select value from settings where key = 'backup_last_export'", []);
      if (!rows.length) return null;
      const v = typeof rows[0].value === 'string'
        ? JSON.parse(rows[0].value) : rows[0].value;
      return v && v.at ? { at: String(v.at), rows: Number(v.rows || 0),
        tables: Number(v.tables || 0) } : null;
    } catch { return null; }
  }

  async function registrarExportacao(env, tabelas, info) {
    const t = tabelas.get('settings');
    if (!t || !t.colunas.some((c) => c.column_name === 'key') ||
        !t.colunas.some((c) => c.column_name === 'value')) return;
    const tipo = t.colunas.find((c) => c.column_name === 'value').data_type;
    const cast = tipo === 'jsonb' || tipo === 'json' ? '::' + tipo : '';
    try {
      await sql(env,
        'insert into settings (key, value) values ' +
        "('backup_last_export', $1" + cast + ') on conflict (key) ' +
        'do update set value = excluded.value',
        [JSON.stringify(info)]);
    } catch { /* informativo: não impede o backup */ }
  }

  function situacao(ultimo) {
    const dias = ultimo
      ? Math.floor((Date.now() - new Date(ultimo.at).getTime()) / 86400000)
      : null;
    return { ultimo_backup: ultimo, dias_desde_ultimo: dias,
      vencido: dias === null || dias >= 7, aviso_dias: 7 };
  }

  async function diagnosticar(env) {
    const tabelas = await estrutura(env);
    const counts = await contagens(env, tabelas);
    return { ok: true, servico, versao: config.versao || null,
      tables: counts,
      total_rows: counts.reduce((s, t) => s + t.count, 0),
      total_tables: counts.length,
      fora_do_arquivo: [...tabelasFora],
      codigo_zip: codigoZip,
      ...situacao(await ultimoBackup(env, tabelas)) };
  }

  async function exportar(env) {
    const tabelas = await estrutura(env);
    const lista = [...tabelas.values()];
    if (!lista.length)
      throw erro(502, 'Nenhuma tabela de dados encontrada para backup.');
    const partes = lista.map((t) =>
      "select '" + t.nome + "' as tabela, coalesce(json_agg(row_to_json(x))," +
      "'[]'::json) as linhas from (select " +
      colunasExportaveis(t).join(', ') + ' from ' + t.nome +
      filtroSettings(t) + ') x');
    const rows = await sql(env, partes.join(' union all '), []);
    const tables = {};
    const summary = {};
    for (const r of rows) {
      tables[r.tabela] = r.linhas || [];
      summary[r.tabela] = tables[r.tabela].length;
    }
    const total = Object.values(summary).reduce((s, n) => s + n, 0);
    const payload = {
      app: servico + '-backup', version: 2,
      created_at: new Date().toISOString(),
      servico, versao_sistema: config.versao || null,
      origem: 'Neon do projeto ' + servico + ' (banco atual do site)',
      fora_do_arquivo: [
        'configurar/configuracoes (chaves A–F: recadastrar em Admin → Configurações)',
        'credenciais: colunas de senha/token e tabelas de sessão',
        'settings: chaves com cara de segredo',
      ],
      summary, tables,
    };
    await registrarExportacao(env, tabelas,
      { at: payload.created_at, rows: total, tables: lista.length });
    return { ok: true, payload, summary, errors: {}, total_rows: total,
      readable_tables: lista.length, total_tables: lista.length,
      codigo_zip: codigoZip };
  }

  // Ordem de restauração: quem é referenciado entra primeiro.
  function ordemRestauracao(tabelas, presentes) {
    const ordem = [];
    const feito = new Set();
    const visitar = (nome, pilha) => {
      if (feito.has(nome) || pilha.has(nome)) return;
      pilha.add(nome);
      const t = tabelas.get(nome);
      if (t) for (const dep of t.dependeDe)
        if (presentes.has(dep)) visitar(dep, pilha);
      pilha.delete(nome);
      feito.add(nome);
      ordem.push(nome);
    };
    for (const nome of [...presentes].sort()) visitar(nome, new Set());
    return ordem;
  }

  function prepararLinhas(t, linhas) {
    const cols = new Set(t.colunas.map((c) => c.column_name));
    const preparadas = [];
    let puladas = 0;
    for (const linhaBruta of linhas) {
      if (!linhaBruta || typeof linhaBruta !== 'object') { puladas++; continue; }
      const { dados, ...resto } = linhaBruta;
      const junto = { ...(dados && typeof dados === 'object' ? dados : {}),
        ...resto };
      if (t.nome === 'settings' && junto.key &&
          new RegExp(CHAVE_SECRETA_SETTINGS, 'i').test(String(junto.key))) {
        puladas++; continue;
      }
      const saida = {};
      const extras = {};
      for (const [k, v] of Object.entries(junto)) {
        if (COLUNA_CREDENCIAL.test(k)) continue; // senha nunca volta
        if (cols.has(k)) saida[k] = v;
        else extras[k] = v;
      }
      if (Object.keys(extras).length && cols.has('dados'))
        saida.dados = { ...(saida.dados && typeof saida.dados === 'object'
          ? saida.dados : {}), ...extras };
      if (t.pk.length && t.pk.some((c) => saida[c] === undefined ||
          saida[c] === null)) { puladas++; continue; }
      preparadas.push(saida);
    }
    return { preparadas, puladas };
  }

  async function restaurarTabela(env, t, linhas) {
    const { preparadas, puladas } = prepararLinhas(t, linhas);
    if (!preparadas.length)
      return { inserted: 0, updated: 0, skipped: puladas };
    const cols = new Map(t.colunas.map((c) => [c.column_name, c]));
    // Coluna de credencial obrigatória fora do arquivo: registro novo
    // nasce com senha inutilizável (redefinir depois); o update abaixo
    // nunca toca nela, então senha atual fica intacta.
    const paraInserir = preparadas.map((l) => {
      const copia = { ...l };
      for (const c of t.colunas)
        if (COLUNA_CREDENCIAL.test(c.column_name) &&
            c.is_nullable === 'NO' && !c.column_default &&
            copia[c.column_name] === undefined)
          copia[c.column_name] = SENHA_RESTAURADA;
      return copia;
    });
    let inserted = 0;
    if (t.pk.length) {
      const rows = await sql(env,
        'insert into ' + t.nome + ' select * from ' +
        'jsonb_populate_recordset(null::' + t.nome + ', $1::jsonb) ' +
        'on conflict (' + t.pk.join(', ') + ') do nothing returning ' +
        t.pk[0], [JSON.stringify(paraInserir)]);
      inserted = rows.length;
      const comuns = Object.keys(preparadas[0]).filter((c) =>
        !t.pk.includes(c) && cols.has(c) &&
        preparadas.every((l) => c in l));
      let updated = 0;
      if (comuns.length) {
        const sets = comuns.map((c) => c + ' = r.' + c).join(', ');
        const onde = t.pk.map((c) => t.nome + '.' + c + ' = r.' + c)
          .join(' and ');
        const rowsUp = await sql(env,
          'update ' + t.nome + ' set ' + sets + ' from ' +
          'jsonb_populate_recordset(null::' + t.nome + ', $1::jsonb) r ' +
          'where ' + onde + ' returning ' + t.nome + '.' + t.pk[0],
          [JSON.stringify(preparadas)]);
        updated = rowsUp.length;
      }
      return { inserted, updated, skipped: puladas };
    }
    const rows = await sql(env,
      'insert into ' + t.nome + ' select * from ' +
      'jsonb_populate_recordset(null::' + t.nome + ', $1::jsonb) ' +
      'returning *', [JSON.stringify(paraInserir)]);
    return { inserted: rows.length, updated: 0, skipped: puladas };
  }

  async function importar(env, payload) {
    const entrada = payload && payload.tables;
    if (!entrada || typeof entrada !== 'object')
      throw erro(400, 'Arquivo inválido: não parece um backup deste ' +
        'sistema (falta o bloco "tables").');
    const tabelas = await estrutura(env);
    const presentes = new Set(Object.keys(entrada)
      .filter((nome) => tabelas.has(nome) && Array.isArray(entrada[nome])));
    const ignoradas = Object.keys(entrada).filter((nome) => !presentes.has(nome));
    const results = {};
    let pendentes = ordemRestauracao(tabelas, presentes)
      .filter((nome) => entrada[nome].length);
    // Duas passadas: FK que faltava na primeira entra na segunda.
    for (let passada = 0; passada < 2 && pendentes.length; passada++) {
      const falharam = [];
      for (const nome of pendentes) {
        try {
          results[nome] = await restaurarTabela(env, tabelas.get(nome),
            entrada[nome]);
        } catch (e) {
          results[nome] = { inserted: 0, updated: 0, error: e.message };
          falharam.push(nome);
        }
      }
      pendentes = falharam;
    }
    return { ok: true, results, ignoradas,
      aviso: 'Restauração por id, sem apagar nada. Senhas não voltam: ' +
        'usuário novo restaurado precisa redefinir a senha e as chaves ' +
        'A–F se recadastram em Admin → Configurações.' };
  }

  async function tratar(req, env) {
    const caminho = new URL(req.url).pathname.replace(/\/+$/, '') || '/';
    if (caminho !== '/api/backup' && caminho !== '/api/backup/codigo' &&
        caminho !== '/api/backup/status') return null;
    try {
      if (req.method === 'OPTIONS') return json(204, {});
      if (caminho === '/api/backup/codigo') {
        if (!codigoZip) return json(404,
          { erro: 'Zip do código não configurado neste projeto.' });
        return new Response(null,
          { status: 302, headers: { Location: codigoZip } });
      }
      const autorizado = await autorizar(req, env);
      if (!autorizado)
        throw erro(401, 'Backup exige Admin: em desenvolvimento a tela ' +
          'abre sozinha com acesso direto; em produção, entre com o ' +
          'token do Admin (letra A) ou login de administrador.');
      if (caminho === '/api/backup/status' && req.method === 'GET')
        return json(200, await diagnosticar(env));
      if (req.method !== 'POST')
        return json(405, { erro: 'Use POST em /api/backup ' +
          '{action: status|diagnose|export|import}' });
      const corpo = await req.json().catch(() => ({}));
      if (corpo.action === 'status' || corpo.action === 'diagnose')
        return json(200, await diagnosticar(env));
      if (corpo.action === 'export') return json(200, await exportar(env));
      if (corpo.action === 'import')
        return json(200, await importar(env, corpo.payload));
      return json(400, { erro: 'Ação de backup inválida: use ' +
        'status, diagnose, export ou import.' });
    } catch (e) {
      return json(e.status || 500, { erro: e.message || 'Erro interno' });
    }
  }

  return { tratar, diagnosticar, exportar, importar };
}


return { criarBackup };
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
  const { sqlNeon, json, erro, b64, deB64, criarBackup } = deps;
  // ---- API do site InvistaTop (negócio, sem mudança de rota) ----
  // Porte das rotas do backend Express (backend/routes/*) para o Worker,
  // lendo/gravando direto no Neon invista-top via sqlNeon + DATABASE_URL
  // secret. Sem o secret, responde 503 explicando o passo que falta —
  // o site continua abrindo (lista de imoveis vazia), nada quebra.
  // Senha de usuario: PBKDF2 (WebCrypto). Token de sessao: HMAC-SHA256
  // com chave derivada do ADMIN_TOKEN (ou da DATABASE_URL) do secret —
  // nenhum segredo no codigo.
  const VERSAO = '0.8.0';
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
  // Modo producao (interruptor do Admin, guardado na tabela settings):
  // em desenvolvimento existe o botao de acesso direto sem senha; ao
  // ligar "desenvolvimento acabou / producao", o acesso direto some e
  // volta a exigir token/senha. So quem entra com o token do Admin (ou
  // usuario admin) mexe no interruptor, nos usuarios e nas configuracoes;
  // a tela Configurar (chaves) nunca aceita acesso direto.
  async function modoProducao(env) {
    await q(env, 'create table if not exists settings (key text primary key, value text)', []);
    const r = await um(env, "select value from settings where key = 'modo_producao'", []);
    return !!(r && r.value === '1');
  }
  async function exigirAdmin(req, env) {
    if (env.ADMIN_TOKEN && bearer(req) === env.ADMIN_TOKEN)
      return { id: 'admin-token', is_admin: 1, via: 'token' };
    if (req.headers.get('x-acesso-direto') === '1') {
      if (await modoProducao(env))
        throw erro(403, 'Produção ligada: o acesso direto acabou, entre com o token do Admin ou email e senha.');
      return { id: 'acesso-direto', is_admin: 1, via: 'direto' };
    }
    const user = await usuarioLogado(req, env);
    if (!user.is_admin) throw erro(403, 'Acesso negado');
    return { ...user, via: 'usuario' };
  }
  // Backup padrao Motos03 (api/backup.cjs): todas as tabelas de
  // dados menos configurar/credenciais (users sem password),
  // restaurar por id sem apagar, aviso de 7 dias, zip do codigo.
  // Acesso: exigirAdmin (token Admin, acesso direto em
  // desenvolvimento ou login de administrador; producao sem direto).
  const backup = criarBackup ? criarBackup({
    servico: 'invistatop01', versao: VERSAO,
    codigoZip: 'https://github.com/linkportal/InvistaTop01/archive/refs/heads/main.zip',
    sql: (env, query, params) => sqlNeon(env, query, params || []),
    autorizar: async (req, env) => {
      try { await exigirAdmin(req, env); return true; }
      catch { return false; }
    },
  }) : null;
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
    const seg = caminho.split('/').filter(Boolean); // ['api', ...]
    const rota = seg.slice(1).join('/');
    const idRota = seg[2] ? decodeURIComponent(seg[2]) : null;

    // ---- backup (Admin; ver api/backup.cjs) ----
    // Antes de ler o corpo: o backup lê o JSON dele mesmo.
    if (backup && (caminho === '/api/backup' ||
        caminho === '/api/backup/codigo' ||
        caminho === '/api/backup/status'))
      return backup.tratar(req, env);

    const corpo = (metodo === 'POST' || metodo === 'PUT')
      ? await req.json().catch(() => ({})) : {};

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

    // ---- modo desenvolvimento/producao ----
    if (rota === 'admin/modo' && metodo === 'GET') {
      const producao = await modoProducao(env);
      return resp(200, { producao, acesso_direto: !producao, versao: VERSAO });
    }
    if (rota === 'admin/acesso-direto' && metodo === 'POST') {
      if (await modoProducao(env))
        return resp(403, { erro: 'Produção ligada: o acesso direto acabou, entre com o token do Admin ou email e senha.' });
      return resp(200, { ok: true, via: 'direto', versao: VERSAO });
    }

    // ---- admin ----
    if (seg[1] === 'admin') {
      const quem = await exigirAdmin(req, env);
      const sub = seg.slice(2).join('/');
      const subId = seg[3] ? decodeURIComponent(seg[3]) : null;
      const { page, limit, offset } = paginacao(url);
      if (sub === 'verificar' && metodo === 'GET')
        return resp(200, { ok: true, admin: true, via: quem.via,
          producao: await modoProducao(env), versao: VERSAO });
      if (sub === 'modo' && metodo === 'PUT') {
        if (quem.via === 'direto')
          return resp(403, { erro: 'Para mexer no interruptor de produção, entre com o token do Admin (letra A da tela Configurar).' });
        const producao = !!(corpo && corpo.producao);
        await q(env, `insert into settings (key,value) values ('modo_producao',$1)
          on conflict (key) do update set value = excluded.value`,
          [producao ? '1' : '0']);
        return resp(200, { ok: true, producao, acesso_direto: !producao,
          message: producao
            ? 'Produção ligada: acesso direto desligado, agora exige token/senha.'
            : 'Desenvolvimento: botão de acesso direto ligado de novo.' });
      }
      if (quem.via === 'direto' && metodo !== 'GET' &&
          (seg[2] === 'users' || sub === 'settings'))
        return resp(403, { erro: 'No acesso direto (desenvolvimento) não dá para mexer em usuários nem configurações. Entre com o token do Admin.' });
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
const __neg = __negocio.criarNegocio({ sqlNeon: __sqlNeon, json: __json, erro: __configurar.erro, b64: __configurar.b64, deB64: __configurar.deB64, criarBackup: __backup.criarBackup });
const __VERSAO = __neg.VERSAO;
const __api = __generica.criarApiGenerica({
  servico: 'invistatop01', versao: __VERSAO,
  tabelas: ['properties'], publicas: ['properties'],
  objetos: __objetos.objetos,
}, { criarApi: __nucleo.criarApi, criarConfigurar: __configurar.criarConfigurar, lojaSql: __configurar.lojaSql, sqlNeon: __sqlNeon });
const PAGINAS_DADOS = "H4sIAAAAAAAAA+y9a2/sRpYg+FfCur7OzHImxXwqlSnJpftw1e2+D/WV7JqCZdiRZGQmy0ySJpl6WCWgFovpnd3Fone6G9tdtY/qmkbPoBsoYDA1g13sh/0w95/4D2z9hMU5EUFG8JVMSXbVNrofvkqScSLixIkTJ87zZsfxbHZlLOOVuzPZOXjv2ZunZz89eU7gwdG5dwD/Epd6i8PznSDuPHl7voOPGbXh3xWLKbGWNIxYfHi+88nZx50x/wLfeHTFDs93Lhx2GfhhfL5DLN+LmQffXjp2vDy02YVjsQ7+aBPHc2KHup3Ioi477BomhxU7scuOXngXThTTMz8g3/7ir4n4SdiKvFi9+90FcyJy5n/FPOcbavvRwS5vlRmKzSIrdILY8T1tNAo0R0KLU2jE8leEknQIBjm2WBT5hMI/7357wVzy7u8IDUJmOfTdf3j39z5xVv7McZ13vwkdShixnQvHZh5Asxmh7nqxZq7BZ+g63lckZC5gOWSW73nMAnQtQzY/PN9ZxnEQTXZ3574XR8bC9xcuo4ETGZa/uguAKKaxY/HWxAr9KPJDZ+F4CaQa/e5aUdT7aE5Xjnt9+MKLWTi5XCzjH/ZNczowzenQNKcj05zumeZ0bJrTfdP8wHaiwKXXh9ElDc53xHij+Npl0ZKxmE8Ffx+dez9o/2AymbG5HzL4i85jFt7M/KtO5HzjeIvJzA9tFnZm/tV0RcOF403MaUBtG96Zt+feJPT9+ObcI6TT8ejFdWffNCePzD3T7s6m4tEYH1ndUW8sH+3Bo26/1+1b8tEIH1m9+XAgHw3hUW9vYI7mU97FwnftzgAes7E12KNT8Qi/tAd0PJjJRwhvNh7THhONL5dOzCaP5ntzOoduFyG97vThM2pSZpnyEcIf0/0RnclHCH802xuN9+VIQsa8yaP+fLY/hJYhsyeP5uNhd7APv6jtrKNJdxBcTTudaElt/3Jikp4ZXJER/CdczGjTbMP/GoNha9rprOjV5aTbM83ganru3Z57wBVuIiv0XbczY0t64fjhJFr5fry8Pfdmvn19AyTT4dQxaSB5NNodGgQu60TXUcxW7Yh6USdioTOfzqj11SL01549uaBhM12v1tTyXT8UTxFLranreKyzZM5iGU+6xmjqX7Bw7vqXnavJ0rFt5k07l2z2lRN3cBB8XEAV1APu4tCI2bfnHr3hsB1vyUInnsbsKu7YzPJDCuxh4vkeuz33nNXiZkWvOIuadE3z8VSQ8WTm+tZXt+eeAXyEOh4LlS/5kAF1rYQ+CV3HfkqkpDcIrm7PvYhZ0ONN4EcOdh0yl8bOBUs+7QLuCVD1stte9trLfns5uNER0R1Ocb6X/AHsOZfFMQs7UUAtgNIxzB5bAZCeIfrsIJfkqxU537CJ5dJV0OyNg6v24OKyPRgEV3L8nZkfx/4KSQdmLUFE69mNukySeFvTLNjuMLhqd43RxWW7O+aAJbpGA6AuDVFIjtARbhpYHr0bseFauAIMSOwG15C6zsKb8CfwbhZ7N3LJHA+RNnfZ1RS/6zgxW0Xi6+mCBpNxcJXifRBcEUDGVHAbsXuGMFgV28Dp0tnCPKfWOoz8cBL4DoLmAJCqpnFIPbHURm8YTZGwcZnYxPMvQxqIceMkb5TtAaOnIaDYdpgXN7v9oc0W7QxG1N8j02zp2yjZXGonkyVsoxsc2dwPVxP8y6Ux+2mz04O1QtYr2UW3F1yRfsIuet1euzsat/eGbWOQwPXXMYxXHT9CDWjIvFhipGsMgysS+a5jC2DDYVv+v9EdF/GATA9i8GKNColE5TG8l36v3d0ftbu9XtswxwnIaHWT7jpY/WSp+dL2OU0i3oDR1lgdwYrbj3p03Ov35YQezedzCSpkdZZZcPH2I2u/P+wPs4BiurgroY+CK9IdFdN5Jea6rWQdM6uoftUb6quYLouO2dyeynAwwxyyFefUKaWug4CFFo1Yhk/1erhU5x5IqyxM2evcuWL2NPaDCXQwjyfmNMQezek3HRSIgeGm0gTwKmJqu7Yf3Uq4Bj8I9QVEFOy1u/12b69t7Pc4/dmhH3TmjgvC0sxdh83ugO8sIclw9lqxG8xRKx1VTxwJhkcvknUvW/CfraPYmV93hMg7QWbTmbH4kjE40g3XX/gboQDZdPUNAVjWlm2/4uDBXjorGn51w9l+H2hOHGH9PP3t6+R3V+63LXLE40KmqU49ewrsm3I9OiBGR7Xw2QcEuk4Ud1DylXJHCoVQ5XxGuU3tE+Ts4tNXO2WiDEjBMotZK3xnxbQeOQhpQLQhsMSOd7cR60dmHmrloPG2xTqxv1i4LBk6nrcKCfHfyllcIGAqKzzKHeTIUYx1xMLOinlrvaMyHHFOlLYyoqV/qaE3eU0vaEzDettjaD7+49weigyaIYT8EuOsZ9SlnqUKongcVJwZ6SGRAAH2avuXiiBNZ5HvrmOGzB7EyYTRF1859lBSKD7PNKmklVkJnFvCmWGlVo4nRNse8gmNTpRjppsbvk4cySVD+4bQdubBbB3Hvqc3myqXFkU0hjNvqgk5OHx9RmNd7BlkVyPZtJWbS5eBdY40Ve+I4hZWMFG+6YunKwW/DRJK2bXh3DOWLPRvYK3kPco0L5Ybd0R6P8B7GRln5SRqgx4r2YmWE1ouIzQmY/Mx6ZmP2zmxudtrtRXpmAzNx612OZyu+RhgcTj9/fZo0O52uyB956Hk+MLYTPlCsnPV32PkC/JiLa7VtwJdnUXo2AmhwY8p/KcTs1UAFwYQwNcrL4I76Twkxv6cc0Hcf3lkSrBk2c3dQ/uD4Ko9vLhsQ9vsPVTcnmVjotwTc5sHvwkMl1E71wls13bXGMOtdB+6KaZzvXMYmXJ9HQ7MdDAdihfjzPEvD8sp/OrAJW8C/8nAHYwVOKCnK4CCV+UMFEGRHWB0fWU3w+9KiZLffKAnYnjrlYKdfla8GWcPbvUGziG4dMbcSi4u1FgJPmGAUlDns7ZoWH0ZGmXJd6+QfGvwcXOcZeQ9lZEjBpR7L++C/2hNc+qaW3UGUnd5I0/N853znWn+ZHK8iOGBVD6M7gYpmOMjz/kyvGBkPm4lqrEVjb7KQXpkmiYxidmSmnHQrubYR/KVBqxj+SucHZtc+eE084hdWe7aZlNxEnTYBfPiKJF1lxbQgU7plTeWIqZcePsD0DNqLzTRopcjSsa8nFyx8RRAppb0YvuxkNrGqdBWpDp6nBc+xAA0FQv870AqWEb9dnc8bI/NttFriQ5BMylPrT0z1xE/0zfrFHq0b49m7Udd2tsb7OWYrJlMMKsq7I4z/AFU/XrrFDuub23FFuRleJxACP3LqNapMw9Jd54K3uUTCv3LvOigsYd+Ts4z1X3ZU0ER4yt1ht2iGQ7xXlamvihSdqjwL1T4o3Lk4xmgD+0CD8dy/enS6gShn9DTuEjtk1VEFKiKMhJDBvXpWkJfoAhxb1Kxq/Iqs2/WuskUDEmROXF3EmMYqaPgJ9YWnKeSjwgq5qdZHK6jONEmclGx5OIxTi8em4/s4VYqoyEuMI6l43hgpLibrojioLnKokAA8YFq4+uJsZfpjkQB1fQBwwLKLdTzFcphHLVB6AeRUKVVL15Wc5URt/IzQXPC0gmShduXWuA6ulEN9YO6l8lN5pOcbhR1KFWXKzkLeXuCvw2QSy/YhutSL6Gu4tt3KQ/ha1L3chCygNG42W9352ELl6cn+MP3Kf/t5Rj8uICN5TS/OMZKk8lIUexyjOVR3W+VCpeyD/WQ5wbYvJGw4JommxIjWN4oSoCa3LZENEggg6GhWMeCQgfq1LPih64RH5coxBFtmlGiV2F8S0/arOhWYgPabKnop7Oc04uqWXJNEv4plHUDRVmXV6hkBL8t8HFX/ZzOH3QOnMwSrfUS41Joxje1RbY6cvIwx3pHSlc50XJ/o2jZVduDi882Z7hm3zVrH7yjbW01G4ZMjNW9pcY8wIsq5ftIFxPV9Z6Dv8y9rmAJqCB0NGVuzkhUqUpIQZBoRV23+uomqVAFP1Bub6mXBoAFs8YGm2Mx76hL5HkFt5iOvwhZFElmPnpQCVsYA4lKYLLH70fOznerKeK2k6tLdwEX/qLAdeJtr4IV2keE17lwojV1C5xwKjQzg9p63z3zMekX6n2HeS1NVpapK8ooeuz+WCwKejF2+ECkKIC4kBQxKhJtH96uhEK27YTcaWjCl2iL00x3DcIbSD0DVEapMqpwWlFxRYyZs1C1oSM00yoeV/kW0SrLy+vf9cdspTLmgbp6AQ2zeuBN15z8nSYFJchgoBgXB3njIpe8KlnUsO795o4SjK5rgknMGY07YCy/yVjMNd2HmfmYuE6JLl412aWCQL3TPdvFxKVR3LGWDrhsaYCkmhO/dixfLkBPWYC8nNvtbnS+6ZW51TwIwjkRRcvQ8b5Cl1plustBVhmVsY9klyDISiUVipMoZkEtXZ+4RA6US6R0ToxZ8Ie9RGpGhEJbAYyxAzaXO+3HB3UFrDLbjxXr9Zb0VKzMhXlnCGgvR0Dqt9vQjkVdCxmf4os7HuecS2sYVL4HA9OgysB0K2dT296qiDuDcnEHYTpesI4joms/udPApjtfgTW0mzUVDrlbRq4roQx0fRpP8AJdw8VjLw8L//ksvg7YYUi9BftcVXJIqxQNAkZDcCvhJ4QqeW+pyeu2ptLVVD1sMoboyhFOJnJckevgbXO5Xs1uygYrXUdSltAr0oQ8iJyW81Qus0LpPp0pgYYsWrtxuf/jIMcgR3kr6+a9NMr2mLk8l2sotja5aJ2oF+p+1uhVepOV/AYlC9IzFRoJM85fdbUV3W21FTrbVPsH1NXCFVJjBk2mDqnSLpW9UQsfO8mM5YEf0vg+quORPC1CGv+RHPs93fgkFMc4wkrN8bCW5jiBpciTQ0UBOcwrIAs1st+XPNkblFpicRq6PNDLW2q62tf1JIJS+QPwtmJx6Fh32Id854228LEZZW052VEU7sZh4lmjfig2m6IXrfBum1E0+NU9Iwo3hKbxeXAV6W0yym23vyL04wlSHPvDQRe5NwkPs56MdEJVe20dpQY45/VU7i2Zu+LDJYl+nZVY9/IS6634EvbdH47F5bcxPqqymPW4wV2O3fADiJqpw+CgydeacYKgR/b9/ISK7CLFYVziVMGRW35Wn13MKfMsX5s4SaCl3D/0Yxqz5gB2YjJvitQguLlZheD0O2L0hxFhINgoQYbqLPRhaH30TdW3hbcj0iCEX5NgY5yfMC2BeBDTTsSsm1ra0aH5GP5/s1dsVjsqw9igt5l/pe6gUf7Ol2MR3+EtUBeVqy6BqJGU/qNiImTZywdlgp9q3wB32P64PCxTQihbrIyeRvTrscuoA9RYoCgzNVfXQQFi89rGBB6/Cd3AF5NuziteD7Qsc7KooWPs5SP8kuvHsDCMOMOu1ftdwQQmc99aR5UhhkWtJoFLLbb0XTsTt6KbNMD0pp/TWQuARNQedzhX7kx1zmTcwr5fX8TuGkOuTCA5pYJOP9L2g9DpzF/HRYSXDfVLTxEZXJfSV7+ngox8y6FuAVH2ch8RKqNmFAfMft4Ds7vZcWf4EBrUYeYCwJ1ytAHn4xeqvG00jodwLN8ly2GVvbfAcD7eyi4hLsRJd2s3q3rXXrvOTaa7rrJQ8AWtRx4lmEMIBXFg2i7EL3n/N6rQ3ttSaN/Geql7wyUGhmJjfu42cO4ZIbtg1L2RfnQi3jR7PexjIISCHPE9Mfb4yd9OmiWPbhPohuMlHXSn+iX/9tz74Vfseh7SFYsIquhuzMdtUKkV31TN1u2w7F0HNlnrFhcDIVHPWfG8CvibDPjQOg4GcRPHm0PyF8ZRsfJt6nZgjV16nY3bTRzmMztYpKzYayXRVT1TcQMoi88r2ceF3jgQrXubHV9xLB9+8j2J6blotLyOWTm+8Tf/e998XOBPpsiE+xAMleTXuJ7IewhHgOX6EStzkRqlLlIZX4fKEMwiftArDhzEQeiCUoGWQUi//GMjWs+4r9EWR1Sir5A2SD9cdWAuQZbV5T54KP16Vqkm1OtKRyhutNUnEXOZFauKcS1yvCDav1tX2HpIWassCjA7Ny6AFcywpmSG7VgY+vq5ETJbG54SMKCY4bFxdOnE1vJGeZsqOzcpogqVEwrU7KmYnv85so99Cl7lOlNUpHmx6/oZKec7iXLFDDYJv+3n+W3C9dHo8UlAjL64oCoC3yhxVaFRXBL9Kt6tLci3VaA9UAJkpC8HNOALXqBsGIzb4257r6993llFiyo1ThJsrhyUYmI389BfbTq8e3goxn75GczPP5tGy05APeYWJ63gK9wZjFNWPtB8ejCIdXOkAXfU3WC+TGKVwedc025IXUPmgNAMO7fadLjuR8Rg668I//t7O1N6hWeKMp5lv1oh3VNnp0dq3iM6aZABunWAUi+zRTVo312MktLFRRZv25jLVK7LYYrkWFV44p9kXAqKwkwy53WhM6kIMuGgs8rW7ZegQGFq3leFqQ2v43hzX+hX9Bc5r+oCZ2C9BaTyqhnfpLS6oK6aeQt3aO4LYtCVv/biTTFspQd4BlpO517lNMobl4dlF+xuqZ3/4YrZDm2mx9U+cN0WJhZMw+Hb3Im0rThslO7/RJVyizDSsJm2agettH300PbB23Nnqdqfq8aWGo0yg02VSJvZWz9plU+IIy6chJSkbZHnvmisJJbJQLgtWKGRmaxQklpPU59VIb5didDuPKyNiNuURPjxoPinyRcY65SJviBEcWJK3o2Sd0LVrcUVpmATdEHaOz3JRyalR182UcSN9LbAcXvuGb679MVYclfFnJiWfCzUvvnbRydU/R0LsnkmYHACOUEgTJx44KQAD5gSMzpEu2+RmyTDlhLsFnj9HuzKHKUHuzITLoTRHAG+DnhWMOLYkEAV/8a8poQc2M4FsVwaRYfnO0nKSOLRC/EBIQdUpl59BJlZxbeQNOt85+gAfKe0h5hJ63zn6MXZwS68PFIy1B7sUgl07Satkp2YdEnIgescKR3DtmBh7DD4RqbWBWgHu65T1mjpX57vHD31Vz6Zrz3L8T26qQnQOLShrrV2qe2HG1vM6dfnO0cfH/9Z5sOD3bUr/1RxLLaCOlX1dZKN6XyHrxY8eIW/kwaE6FhXkxXJZnyRn8iHR2/fJ6ZYDwVMrmee6Ent+1g+8T3LdayvDs93OFt8JrLeNFtisW3nohK2TJOjQn+WPFOaisZIz5A7uCwp0J3inUbBVaazTHfZs18XVeTg5WRe0xWgt5OdfjHYDRJMFvjzFXXcYugFT3j2IWWd4F7zjEbLmU9DG5fpFVuTE9jh7sEu/7wGiJPQnzsuewXKqhQKC+fONlCeMWSbKRTxgIZbAPmJEy/tkF6mUE6pVRsCcKd1DM2SVclqXRCiUwRQR3jmF1U5oJNQOP54Enva7oF58PE38D3+3YCen3txCJOhRYBnsUdkXlQJP2QLJ4pZWNGF/CTt5Wno0BBzqVCtK4GubH9CLZaQJgtc/zrbIX966sQMsYsy/uH5zjN8TAIaUvIjJ/7xena+c/Ttr39H+IsclrNj0MQwOQL+8Ew8O/r2b/9jBk66NvIvfiKykJ+F8mYmewGZp/o0TCTq9ExUP+RCkx9cq0xd49AxXcBQ/+YvyIlLYwpyAYWE60Vp3TNc+mDZPSpKBE8BrbETAhi9syTjFGf7Q1My/oPdZTeFG6Q0y6jND8ogZGQeQqr4/8IibYAXkBPbsWCAbRIyi81ocfJ4smJeRJ2IMOKurZCJLPUX1PVD5xuRhd72SUDj0Fm9+8+e42Pq/IityGwd+lZILYcaB7tB8QGp5rLSz8RiaaFkAx09vwpcP6RhOsVv//wv1Q2hQURRonxv5IWMEkaRmwkK4fo81G/gNUhZmgSxXsm9AK/P/Ji6yQkPvWlf45X0fOfoRMF3Sm2iQdXZXWMIJ3BpOd85quo/qYcA4rnvQXUCkODu3v3RfnvwmFADaKW017cs9kPPJ6t3/2g7hbNVf2l/53c4DW1ugkyFrNB/SkO7TJjjGaQqJDeZByonSPPUTfBYyNBPaRiyBfVs3zCMvCCHjeuKGkNF1IApnEBVBhAydMZTQbmY5wlHV/UNHgNqR2f8QVaeybZzfUtt9RJ+bmoDiZjKtxH/IEtGcEs5c6yvWExW737rOSu/gJIuiHriIrogCDwdUSX1lnf8TDLPMhK+UPv8qcOQa92vz0+BCQPz5TzP3dSrZC336/UkpN8UYlbrioWrsp6qVx5iu7Pdqtmc9KXzFx/js6PCjopgSFbC95iy74OY2r6ycTIfvGJ4y0veFvKZVEIRUgkXUdRxYNaiavlESWyUSijY67d/+6/J009fETjbXYd6sbbJxTe//k/kpfP12rHZN/z0dgu++v2v//ovydN1FL/7ne3A2b9w4sIPv/3lr8kTUL1YS+p4JGKLdegXAvyr/4OcrqEGDyO9we6e8k2KFv6vIrUhfjV1QAViuGY6xcmyl54raq0Jwj1RzneO3sB41p5jU5tFIHDZLIrp12t2sLvsSTBBDkq0nqUwkqPOWgMcP6IrGAc3DYOAgEIUyEX2GkrwuM6CeRZKSoELCTMYWbAoBkEpgLtXFEEjV5GJtOmqaaeSQaR4ij7GN6WyKSRhIjwJ0/kOsWlMBazD8x2KW+XMLxBLczByjUMWAYeD8iZ4EuMvcDHbHpTlr1YstDikp774e3s4cOGKYscCsnnpL979Fn7Q7eEEIVs5KIQcuzElIfNsHUqpJJHqd7U1+hG/XGxkDOmPUppHnX/xRUXNKZGSayH3U3MIlJ+rM2eRyIEAO3NglIl0q2STuAQUnYuQuhtZvpRu8v7SG91m+nlz1xjVQN/++V8RPIgd24fNjrOGm8BfVRwMSvqDcsykH53vHP3+1//0y4ID8B7f/GF63WZkteTqPA0WXZv/9l8nRdTyRcxy1+USFq8ofTJZx0FE8UPy9ZoRx7tgEVyqgTlzYvhIYfzI+otUR4VRB/nwcdBgAs9ILmB8OnO48voeJWt5v+fbwgmRKFeOu6Qhv49bfkwjcfg6kUE+9a13/0QW1FtS4kdkxaIV3MadkDkxv5avV3CIBKHDYsCXr9+sFS18khVBJ2rQdqtLJtNFwML86jcpXRwdLAdHov6czVZwj4/FFXM5ODoIkG3zQ44E/tryDXLKVoSBzstGZQhkIEc1wNzxKBwUcGr6ZEY9Kx25FNsUhfyGQf76P2UGmcg6IQO2w0f3FpL/2pREbB1JNgD3RvAwsH0w2a09G4dBvl7DNYx8vXYiFt5tUL//9f+aRd1ZGlDCCEvEJoE7QBGOirz7R8J1eiGMixG6th0QRCUtXLz7J+Kjei+kMXyQSPtlQ1UtFTXPHyHlorz/oOKXIBK2IgMS0CjyIxI5IBVFW8hfz3xiUZtGcegTCjKUs8K9lOir2iRe2z4BC6AUZMuEK7S7lh2SmAci6Tb3qsP1FF2B8+UAdK+MRGsq1a/p6kZxyDoR4/vdW8eivCOSI8qQhJE5ffcfKOjShC5O6NIY4WIWiKzKGt9jxL10xM8jy3eBuaR3Rj5orj9jxNcE5kRNSIWE69I1H3wQ+j9jQrEoBd3oYYbbVxDMdZjKLpbjlTrUC4eSE+eK+GsSUTfdN0BtgNyIwQ3Z8znvpEId+vc+couHGe8gHe/brCZVDvcYtKnv/hH1qLru1KJAI3hN49cKj3KSoiEcGTQ3xu02tbCAPuiuPnVWaxdXhYRcIbfFbua2WNwZ4NDAFwKZcOwjSHFo89Mi8G2G8rhgzQVbOvFj2CACJ14z5VKeklwja8FEtYHQuIgR2j5RdAR0Fb+UWsr3ydAwFT09b6zBw14I5u4438HsHVLy5i5M5zvAOA7Pd4amCX/Tq8PzHagYhj+B+pJ3F9RdM/7LLB42qpsI9eCewFWn6siv4a0c+357+Phu477mOi0x7FE66EE6YNPoKgPeN4bF4z1h4bvf+jp+rxkNIznKIaFecofddpwAKBlnNx3nMB2nOkp9jJXyupLRo8gCrmnRFP098tI4Ud+Xtks0bDHcy96shUVozxgPuxuaykQaOc20pruMpLVHU4Hlul/5Xrx0r3nvA7NAI3aPEcDcNg0A5//MueAj6Bn9veEDDOJH1Fv6xH33W5An/eoRLCiahYsvD1Bn4Xzn6MMNY6tzwarD4tGvjC2uH5rNP0fA7/5x4dCIG31j2JOBcBWozfFfwRjgHiOPNLjRXLAwkqIFmhstP7T9VEjyZz9jsXPhR+WSnPSmKxfnIItH2fEdFknveITDveF5FL/7jSIepTpAoa3ifyaCeURc31ugZOR4X68d1/H8iBwfH/PjO981T7VRSIdvncgqJb+jJ9S58jWK2g46PwtYFLCQllP50V5nX1rj1K6qZKV62P72V/+LKkCzyOJHvcT0KyeK1yElDLE4k7dJ1MnlhCe2wtsTSqFw+7wKqBe9+3v/wbH+Shgc74x2ablE1lXaTdfsdPvfDd5//+tf/SJFPOo5P1VxmaN0jlvmMSkxr8MZ9WAN9DsCbN5w5sQhXbDVgyP+2I0fAu2BH2vK6gLUDx9/WI342lw5UadSxYRTwpYVV+liJa+aBKZ4lRXrPf+4pgvBqT+ThomCyd5zDFv5EGjuMg8xkqPu4KsPq3qWEnzIHqrHDcg+o1fIxyxpcst2W+ek586pD3rIn7BwsfZACzkP2ddraL+NbuZsjaozRi74rTtklhNREtEZCwkFYKjQEHrYsrNcJicqO8llWpmSBcAUPmDsw5G8+8eMPlZVL3+UUUmLRDkgrZVzGUxMA50GR+/+e8Kv95HQ1Sg6XlB1ps5WQqdLmlxv0TKIovULWRCyiHkxRaUEqIFR9Q6qQvvdb6TGl1DuhlWkONDUf6WnQ03M/RncDH3egXSe4CKfXLr7Iu5Y8W/jXmxSU8NQJcWECiDR1n69Zqi3D8Cpi61QBVio+rzv3NHXC13gQD+8jlDU4DJJdN9Zv4lUrzqkGStkXMMbVWp9pBqL6z8SQwaquSwaPigGTnzQ8l+gloWjQKyB2MBwQ6Xf+PdFxqmzMsibQh18wMKVEzMC9goaalp7CoThIjWsfFyVB537sRLOIJTxEClwb0Zx6qzaBLwa8ObD8KYAfqIoNHEnSrBIhCu4/lBw6uAKVtT/+6EDO89mAawJtyAkBwfiQ1ydSlCxpYoQHFvSw4Tn1Ko8Z4olFZkUqrYVUFgHlv7PWN7sd3QS+qgBBC5k+V4Uh2sHSUP1Nc2a8zIqebIIabx20AfD4r2lLE3zv1VEEN2kVuJHLbzItnfSToeEDqobXZ21deM5nLZemSSQrPSATTIrlfngPlyokFiojOe0ovSNSheGPEstkWCz8wnlFkqamvaU0z5jHK3gFSLrD8xqOVSGdrC7HB4drN2jreKXtohbqh+vhGa9+nN4DoaTqHQCXPwPGfHe/a504KBtcP1FxWt0YwWNzl2H+ZIt0GhbNkjwIxSG78ivGMhJ6FxQC5lr1XAV1zmLlY+59DKgJH3K8rej//qPpGf2RgrNGwRdrYhqwgexL7wQbCbvpyRvJmIjROuf8WaUhHBNjgzykjlgvgtCPwqYBTJigZRd6LqU8pSEjZx7B+91OuTVm2fHL09Jp3OUcVbUkhBpYTDI24oOiZXyoigEJEnqo3FPfFIcRvPub7JcctlLYmsKLyoi/w6c7sAe1PNAZUjJVYTn0kum9rEfrsoZpcwMAwTM7Q4Y1iWNELrhgfGILwW4iAEjSs4+vFutf4jfGhZQFoGrmBMyu3on5YdyyrwlLR4KGEQv/dDWRnNCoyg3mG9/8e8K/2+bcWFOFH3i/Em2paAPMchoPVuBt1vZcSv17UrIb3VVCIjf5b5hkmKyMUq5ofNkOec7R69BXI+56BaDQEhrEOx0m2AtnedA75mNmrjLbtyUWl/fzb7MT6dwa2pz3LA/n9aVyQp3qxzQthv2tb9KvHP94t3C462SbnhYaGaf/IkPBHLquBf0Hlu2LvcI2eKPhneEbFHIOV4JzcEI7rHUilmIIVtyRGBydZm3iJfcQLwdFwEE/IF5iEba9RnJn7z7TS0+ktlg0zqhpQ/IQmbr6++Qe0joFYxDKHvOpKNPJe9IxgyaZiUSSVMwyrW+b4KjYndjbellV1sk3ckVI0puVaVOqQWu0Cj9snf/AYwcIeeZmpGjLBC+MAmOgldcBiU4qsCG/QefOCeVTAzi5rkrszy+oI5LZ+6DT/KuUzplwpNty4mkuSGqQ5S0E3S2vt728PwzUNNyLZbNEqe8olPDW69mLMxSlO56I51suhsOrjsQmZaJcquKNvkMXgUxn5V+40ia2XiqfNu75DDT8Kna+epGe+ZP1tn6+vs9WVHy8+ZOuKJSx5/ThN3rKLOV7BTfzXGm9lB+pClJMTbdVG0HNEOM733y7u80c0Ch+CuGsO0G5j6Mzbfvt+psW9HJse6U2FVd+kxtI3MHxbK9XJegQuSg95HVyvKR3JOyLtWUJd8NaWldlNOWSJWyga7estgJISrRW3KnebqZsOQAvlvKkr1sQ1o1T4la9doKufwp7r5UnnAnVey+rJRgdoqFeZvqjb804r94/N/+6u/IKcS3RoQu1jS06YrQIPQv0kwd1F45ngg4Ce+2PUO2Lbs/9V3HctC2x6Nvt9iToKE8efvm5Pnbs5+SZ8/Pjl+85BrLugpL0NY/YzF13E27NplTmuhvODKV8/8u+znTfcmOhtFkRvuUY7EkkDSLn49fvHy+NV6STFDfDStTeyjnZGoCqg3s7EcsBD8upkbSBGACQp/hAl4mRnAXFdFmzZAALrRD37UGSPQmtUC2E8G9xU5oViZ8NuqoVjJjOGMum/te6ZyzgzhZ+l5eI9bsdltkH/6nA//5A2pqTql7QcPEV7mM22T4rgJGLW/AH2xXDUcltmW/iLMXqBUGPJ4UotLRCwIVcst+CkmhaxpFGaKuq+MjNF7TEoLLavrg99N1GCIbKqPwWvvpgsoJ1e33NbusrzysT1xpBrRtDrDMomSVfxpJbWLWz45Pf/zkzfHbZ+Tk+PXzInadZktN5HAaLU/4Aw46w43TxOZ5ZqwnDcyw4INlX8sjKMgtP5xskq4qzwj8A/ICVGYNnBaMrlRsr85nV9ZhJsNgUY/5lIPKAuawoCf4Kn5flDXnlKt0ci5DF+oCZ+XESsfUyu4SB9dNXfIPQZ67d59KSNOmXk/8MJ77ruM/QLc8YEMmuqnu95UauZTrtXLduRsOui0MYMNERDPVc/f5RIhLUQuvI/QJK1cZZes18XPgNfOW4F6qxkNSB1OT5J2+No343a/c2AFnMwxMF16qBYPmr5OtftdRUxLLfsC7fPvxKhFhGFTr2IU4lp/dC8N2mrurGL0Z/n325vj0rIBrY32PNEYNf2TcpJISINpnr6JFmhtO6SyyQieIj8693V3yyduXcHk/PnlBOtwtNEIHWW/uLNYYJQOh0OAtB+EQ6JsMTZof0cA5bIHjqOtb1D2NfQjUOPfQpY6sQ/cEmkTkkHjsEpqcMhpaS/60eel4tn9pQFNYHCPCl62pbE8D5+PQX30SuuQwBWYsWNxs0MBp5L4U/ZNDbTjQ4EXMVs2Gwx00Yj/4ggbOF+vQRRi7uwTSkRKGCMBMDtHKJz/xw68YBuSKRmaXNE2jb5itKXzFs5SSE7qACzG0RVBwujveGiUSyLoAPiIcFDiogn574WtAOzRwiEch/8IKnLrXEbia0a/XjiHnd3zy4ouT42dvj9+QQ5LD29KPYo+uGDk8PCQNnDo8apCf/5xUf9vt7RmmYRrdBmeMFQ0M2Ahw4jUbxiVOJzJsdtFotaDpR7l2fugsHI98SBq7sFbw0YQ0lnEcRJPdXXX+BuTzhqgf6qqQsdlUwQA5VCni5z8nzcyyf/ABeU9/ZDie5a5tFqlrzzHeaJGPsnQzId7adVsAO8X4FHaLM096+yR0WwRz82tEFlUQWVsZOBAc5qV3WSwc9svIFd8ihcK3FpeUP4GdeYgDFS9Sf0FySD77XP+cJ/Qih6RBXbeBc+EIna9iAEMOj0jj7fukQT4kUEToJYyEncah4y2ajSDuPHnbaBMoS+us1quPQ869n0EAQjQh5m26B+er+MRKYAKsj6HiT7PbMkKGV7lmw2i0SaPdaAFZPOajodG1Z6HvIjoN08BpBjRegn9zDBO6uRXY5r3w5Lz4gjSEDqNzdh2wxoQ0aBC4Dqe/3Z9Fvtcgt1NoCquHyGzJ9p81jtfxEgMe4OvG54ChJ4yGLERU4NfTtNsQkUsvqROTOYutZRMI8kPCh3pDDMOA8bYl/Al/Jn615Xv5gNwSxJwEDxnDEvghiwwYfbOVDP49eOZ/1SLxMvQvkZmiUaUJDXmNKCDaBjwEb3+810QOHpANDiZk8Tr0sCdJgQnSoWLVGZwVzVW0aOMlB/AhilU1tAWAFbZ9aw0iA5Dqc5fBn0+uX9hAsTSKRYfVH72KFo2WAfoOsYjkkKyiBbaMDTzRXiObIvx7HCNfmuuA4WcRi8+cFYM03c0W0FxRu0ab9PF8zs459X9w7Ba5KR2uY7c42JdOFBvUtpsNGEqjNSW3CjhFMbUNvJCt/AumgTz3kqYQmHB9ikXi/PDYdZsNvXJjowUl2J5Ta9lcAQJwmVYwyOcXzIuhBwixbDbw1tJoE4ZfIUkxI6bhgsV4EKxaZFU1KkRfa6ohMJvZv2LODTV9f0OdPweizT8BsmkayeaQUzFwEaK42TCS0giNVusOw8ogID/5iMUv/cWC2U2AITeIxqHhBSfnmky+YsvI5PCNloFSqCFM1UDmUAukUd1cyf1+RwiyskSjbDNsbM1rQ+T2PLwyUL6wljQ8jptmy4j9T6Bc11MaseYGyGpphXLY9WCg7rMYCKpKEco6sGnMxF0aF98Q1TTyLEb/diaopHQcWhmO3Djmq7g524SN9Jpf3v62mJDfQLWDIjoWkkZKx8kDjaD5lnkgmr4fPd+FlvM7vkA4cX1qA1YkopD7CMGCn68cUeE1f194vIOE09il63i5CzQ75R+mDAU+lk+hQ0WhhE9viUWh4OZNZu2QeeKod3fJ8SdnP1ZYaSHuQcPbaBWwWa7dBKkVp59yW2YEEH/lxc/YnK7duKnKMCwMn7tVwkHqqS1mjS0yZCoWrzYKEShIqFJbumLx0rcnpHHy5vSs0ZaPobzRhPzJ6ZvXUCrL8RbO/Lp5Q3BjTzaNWTAGtBW3iVQnb2oGXqyyFblt8ZHcpktbdHngO6eN0zU4ZRUSCB5w8lWpu7homUh3jSdQfM7BrHYgSiWQkEuCUP5eQyeyJoNzvWihmLFiUUQXjNMdPx837tjvm+akX+8DUpycyp2JLrUqANYrqEj4hieUlzbcRLbSn7ugaQ3qFR7YsrFs+32RcNZTOUfFTzHaxgodatP3IOC7a0JGNNBKcQcnx3MgHYdxP2JW2D6vBVTAcpVRnbIIY7AhPXcIOrNEnt/dlS4GL56fyusyPPnixavjHz0/hcssv6IlSbAn5DM+7VRjsgI9k7H24JiLluCPvxss/djvdIeDYb83GHTHHcvq0v6cdk3LND+6PByZ5gfLw4FpfjB34kMr9ANJm3XADsajgTnqDkb7vVHHGvX26H6P2l06uzfkYa+3Z477vf5w3+zYvYE9m41mZm+0d/8xj8x+d28w6O3vdzsms3rmfn9/r9sdF0MGwJ+3OT+RWcO3Qv1gf68/GvW6o+Fg3OnvDXsjc8/s7e9Zf8zYHw3Mbn9vf3+/u9+hs5Fpmr29+dwa3R/y3t5gfzg0x+Zg3JmN+sPx3v64vzfvbsJ+kmt9O7of9gfdvrm31+num7bdN4fjve79MT8cj4a9cbc76ne7HWqPbbtvjftd07435JHZHY4H3e6wu7/XMQfMskyb9rv2/el+ON7r7ffHw95eb9TZMy17NhxZvfGoZE1TzIvs9FvhfdTtD/bNwX5/uDfq7M1tNupTyx53S5Z5KwSZw/3RcNAbd4ed+ZzaA6s77O/T/QeBPB52h4P+wOzM2Kg76tLhiJoPQC7d3n53b29vYI5N8EzpzrvWwNobljBgRP25d6sfMQuGhZFeQDfNoE0c+0q5YwQG9g+6ZHnRIMozRSByVgtQVCqHy2eBARqzz0E/qDw2lMNGab+k0RJMDIHh2KhRhPsVZOtvwl8hs9cWazZpm1iocaPkQ2Lhzf2pbzO8vbeJqSkcYUSfNRHuh6Tp2FcA1my1yGN8ZXC3i88rblwniX5b3rsUWU1TfquyWvoiESF4qlcVnHjBL+o/ZqHfTJt9Zn6uvz8F63zuEpbVvie3sGQO+W5VfSpkTqiSYJOSDw1V8OXVJRi0zCj6D4Wqn3ykDm2i/DB442YAK8ipA5tpgHhnMDgDa8X8+OzVS9AiiH6NFQ2aSKitRFJPNMTXAcNcqqik14SahlLZo9HWDt1GUqqj0VbPg0Zae6PRTtlVIy2mIbX8yh4gh/kdlVIB0uWXmdydob0xxW9oy1JW6vNgqXj7KLFg69BtNt6/cVaL20ZLJM/atUBzSzy/w2tUp7WF9Doi0BVPZfL+TYJOdSfzP2+FVff9m8BgV1DB2ScfkUYZsGSUUMlgQtexL4oRD7GWcTr0R3vW0EpiRB7N52yfjiEy8F89f3Xy8o3otQEGvcZtHklzKAis+Mrg9c2IYj+AFaELNLk0W9N46USqIH6Ye3B42Pj2l//Q+Kjx7S9/05jg3+CH/Mvf5H06ilYL7l9VCZlDm9cPg/pC/xMBLErz5W2lExpHqfAahWb4d402K6ZV8819tCryQcGkmsXOJ0fv33CzWzMwMEXyF9SDRMyt2yIE1esuk7ixpNvAoAEmZOPoenz3/ipKfnHcsnD1BWYFjm5Xxd1sRjxU5wpZFGUHoL2UJcB01z0Yg/zii8CKbx+XVASr6lfW2DxI9isPbvsi8l37FtNjOWnhpNxXVAYS3haGI24cBuTk0BzQE1dU4axSumRiFjxQE6mtKUb1BT5t3R5EK+q6R2p8KD4ooIU8X+LpoXI1hIWPOvBPkERu0b37U8i2z2LqLpkowJmNf9PZQS5C8Ut+dLeMn/mOBwJNesYVWNr4aaCY2OBAOyKOb/gzSLPCmsxtlSn9uSyhqokDTUVcYQQQpQ9zCnzBZTY3f+lbucYN5HCg80t53GZIGKBbaEnQaWAzJORhRZAKeFcNBEFsYum4Yup+gYqrOpAY6iNzmE55DmhFwSGIRRvMCqI6ZgE0lXug50NStcb26wAVhQgTUwfypWLINcCJYoRVy8rZEvkB0ZcZUWHx5nWwAVUNa6ySwHBMG+pFhIX+i0JBzswsq7Z1mw2DFxxNkJWKNeSQfCmEMgG9XDD7smRfizuA5hABU4HVSAVseU+K2iRA+TjCjadMOj+NLAKTcr2FGERQNSBgptw8SaZD5devakBK4t87D0ZJ3FtzOHjx1W5jFVNNCsoV05sKJsshpIr24xcvz56/rbBhKAUSC00Yee8ETiBYNBF0zDkvBXjTULx84HfxMVFwPvHGyelkQa9WgUWTl2tstMT1cekEWRO+/GKqGH8TvzFsAPr6iMXi5iiu9wWXaaE5390lTz75acbZ5onI0YGr8cIuMKHekJKkJFOJE7hcS7QGOuXMHc9uXgESrkB3ARda0dF02zNYzftxt2NYy3Bx7wNUzSRRNJ6MjLgRWJWLgGL7/0h6NnCNTb0ZpxbPQ9Kt32RFr+42lwSCJFG+6ESu/l0AOBZLB8NXSPX9ELkRhCZIIdk0C41kK7U6znMSjF5qtDMdAtSsb0kyFv1EwsQlh+TD+sulHL0SAfVaa2irge3yQwQH/QOS7IiNGPy+jckylcUdjMkJVd6BljXl1p3XtsKs7aSxJLuz9TUYtrMW7TL/CcGAr79w7ImYZFuO8baVmopTOymafoW1tcj6q22iVPkqvaiwueJxhc1TnpWwrEOifqm40xSof6u8bLa0Ge/ukmfPT96cvjgju+QnL85+/Ozt8U8qqFhJs/EglFzHiyFWonB2xQC2WXNeQ2xSQYFaXg/FBSalhwdc1PLEKbVob/Pip+2TJW+TBhOcoI73i5rz4g+zzHIED7vOepaN73OhM2lMvu+V1gRbPe5Ul2IzBKm5jBeEkG7wEM2k/LiLAKeMLY9DeRVKYogL7XEKDrdzg/xsxdoQ+fSMxrRN4iv+r+3gg88T8j0J/ZUTMYO6bvOzjLdkO39kpQ9Vik+fygA8OA5xsUW0QPMmeTP57PN2tF6taHg9ueHXQ6jZ4Fwwe2Le3rZaiSUwdWFaJXRV6Y4rQ2AL10rgwhB9i5upI5rUgp8Eu9bqQBCHqh7bAF8EtdaCLkr3feF4kA6f7xTFLOddVItXmbDWZFcDecmulHUXuoJW6oWHPWjmyqJmYLl0gAC+zIeJQk2HrIkgedFxvLlf/ja1BzmaPajk82g9kx+juHQrxab/+n8SeJqxRFXCusiXoJCFPoXO3sksfdHYZDWhD2UTuZ5yn7Rud1fv/kmraSQU6xmVOvBV5kasamkaDxyz3JA961QXX20mujONbyhUx1mUofKVPNVBD9rMilpFrmOxptkm4xYSYPydEmBs2IyH9yoEVE2GEFL2jMasGRtWyGjM7C9o3EoCAp+h7lMNCmzdQj+gY1xH3OsA6ok43gI8DxpAxTVyW2GNKF6FJGNUvhfRZzqFgfJX5OiQmDA+tZomdskfhMxuNW4FDjNNPhRD47tDvtYtrXW3Q45m7rwbcrHwJfvAdmpw32fpUansAnFAG8lxCYG2uYf5jYFdarPMN0r2xYjvC/s73Rc2Z8zo2JTkAGjU2yA2Z4e3nD/bCX/mXlIPS7DZWq+c5Ox7kVx+Ne7OgQtyGihkp3hH5XyhUF7Oyo/VAg7kpcmHnQEgMde8XJ8LzNS63LY/qUgXXSY+3T9+fvzs+Vty+vTtm5cvzz0RAF9wubNC3wWvJi53boj/Kg6PRBDMbrQJ//On5Ij0zVaidHj15smLl88rrqBYuIadIbxK60WzlTFfQHR+pHKOrMHNoxcd/EiuB/ydi8oqfArHBmTbxTMD+Sv+yoGxouiMXaGCTUvSi5crx/cmdBb57jpmU/BpgKR6wrOJp7512VUHiqQgRUws312vPNXfidO9Ry+uO2Oge5ndV03LpWbv5o8qs3R1W1OoN9bB8U8gwnK6oAEm5mpIQ0mVdSdBKqGKkYcma0PrLeGdF5GzfkHTyDV+glbng0OyPzZbJYss1J9qvPDuLnn7/NPnxy9l4IPji3QgL8DwKhKzvOEuFWGTeXGIvpRHRPyZ+l+owctOlDb3FqijS+1rGqdwcNM6vrH2EscN8SlsZnLbAp1IvAxZBLnmJsQ0uj2ycYFqu4dw4+Lxn1WDkxXlFIBYYC4JdI7ZKrdoWGeu7m6WpABsDK5GADBFlSjyFWmctdoAWTRkREEp71RJ6z141MoOI8vbM5T09Pjl009eHp+9eZtkfuFCWoVgQ4VyKklUce1WKuKvuatK+jmjYVTZAD5oaNYZKLWl22SOQWXPhyLjCH8Kj65dW/5+jb8BWM4kswKf7GPyA/JTsku6ptmCf3rKBzFMCT54ReOlEfiXzS75UH7dJq9bpEOOq60zdBWjm2nhVf94g/kPkVbaHJx8froJAky8GMJr8Bx/jadFFy8X1PPxsIA/JMOqOPnKNRirjakqYuo+cy6KLVZ2ndZv1nmXIMQopLLYBGFBgXtlbUwfgh9XOoLbc+8zTlltoO02p9jPM4yJuRWGRqBX3J2ccKd61JpMjJvTBma89TTDft4EVuqgv4t+aYqx/o/Fk9zGeVW6IVUsXi7XbqOlyd9fStFcSxO65Imee0Wyx0B30xbOTMkoy92ZMrlAezzrcN1SCCC4jPMJRYtLFyTJyDSPc72pWdexPQtcgpMC2ii4IhwrGqKGpo4oFM9G/XZ3PGyPzbbR7bWm+ZvWNJMZW827PTJN4Y6sajyE4wzwpOPYueBM6YVH8e/sHDLYXvaKKjX0cmgeIZZVJ3OtJmn9CiCDHGhBBkXO70GtLvq1uphCDs2OoOuusSemo6io8A59ylaEPxPZxNM86UZDH1IRpYIb7xT+04khEILGrMMF/WjSnYekOw+5AG6WoUGhtftU9zHV6j4lztUFCXu7panYgfl3UMkDaWAna0iNYlFIxSpy4mNdUixdXeJ+X9DdOEPfULNH8QofCKLLO2vmgxyKnM///4C8fF2j+yCvOHV/BUpVD/p/LihFL29CvTW9JykWMOdiVJaHvvwzQGdBJM4D7u3iCJ5/BmhTAooeFF1qIBKPCPhng7Iko3OYn9QDYI5b7Pww+sKCa8qGHVohlm5zcG9RzStT0qVIANPwsbn0miQZNchL2HczsV73AlwdF7aBMKWkvrQwTC1rmxCPHyYoTrZGGqSus/BkdYVtytGgcjehKr1/JaamkpwqEstvl7W/bkGWqeb8rkW0vZCFaT1w+JBSHI9t0xLUfynumor3Tr6fO/kzpTf9j9GAkL3bJxVWVGcfxccosfdVXYNlHRPFN1z1+sLkU2hGq3GlTqqUlADD1EhbQcNyIyXQAninQLvN+FDpNWg2Oi0rBWO+Nz9A6TtVmK7qk4fLVlWwzmraKUDk5tbaWsjWucRTOeIR/oJJrkdSsIjiG/yx0fOpKq1ktqu7pL1MYFSmvdSyXvEiRry+CtatvuuW3+CsKou/PDSB5mjSWlJvwToyIdn9CVS6ONVIcaaUnikgVo9d1gXyml1uJNdtRpEa0Ta0UzpW22gJybAeD9aWsSmoSEm0hoTO96Qc7uP+8s1Pc/pgmwWufw259HXjBxyyVa4n2AyTeSomDZ5AnrrC8DuLPXUP4YeZZ4CHb//id+QZwqOe7RuG0Ui+TGpaHZI4RPNKXRbKB1jgO70pwIF7mmBrkZTO9tWFeK+hKrx9lxmuv2jKFiEDkS5iE5FNr2DVcovOM4D7YikmGPJdtJ68IVgmqevC1WRCHC+KwzUv3oG1HgQQssIbffk4+fsJYVfMWsdMNDNmNE4IDYQz100wnV84dbWn6UfKms2pGzF5CEu55cXrF2fnXpqXdcp/ZII88NM37tLxlj5Z+VCeMNz1rbULNQPZisQ+LAtdBVjZAqswkWZA7ZD65C3zaOy3DDUfoLOgoQAXNUPqfCNWAv+GNZek3iqwm6LN5bNcaarPJ54fNz+Dde747tL/vKXYVZuOF6iWXMdLYzLhY6D8bkOzXVyGNFA3HffqE/sOImYp2sXhMz1tOsDrwGMJDzoLKDCp174NJRUiFsZP2NwPWRO+A5/uQIKiAbgBPl06ro2D1saU4QOZIXGJN6FNpBGRiV68muLD/GhnsXyXy3rwb/+bhgoP3b8OSeOVTgSidcTi4zgOndk6hsDZ0KEddIqFqgWiBdQ6kZQjio5pIxaXArDXtoS/gidzLCl/or+kPPjAfgADR/NB8nSaHHu5eVXAwRkDnN//+pf/pjHFT+e+tY4wQbCAmVupWeyp9vZzTydxeHiwmxSMOdiFkxj/WMYr9+jc22nvYOVPA37vTHYO3nv25unZT0+eE/HBAfxLXOotgOjBgRTv1Afg8wT/Qvg/AVEoYvHh+c4nZx93xvwLfAOSEqSEcdglFAqBwmsiQ5C4qh3a7MKxGC+rCQTpgJmwE4Hv6mHXMDksXH64dUGBjjM/IMcw6INd/vzcOwCvFrIM2RzuvyL1G1xQI2Ph+wuX0cCJMPebFUW9j+Z05bjXh+iIMrlcLOMfDkxzOjTN6cg0p6ANGZvmB0IPcRhd0gBLzrlQQA7umdGSsZiPDH8fnXs/aP9gMpnh3oK/6Dxm4c3Mv4IbMiiChI5o5kstxcRMlETm7bk3CX0/vul0ZovJI3Pe7Xb3pp0OGEpnNJw86o66415v2ulA7pXJo67VZT027XSEP9OjHu3ZfXgAt+HJIza2BntU/OxNHtkDOh7Mpp3O5dKJ2eTR3Jz35sMpv6hPHo0hQ+VI/OxNHg3pqLs3ngoN7uRRfz7bH5pT9LKdPJqPh93BPnTurtnk0XBMR/P5tNMJ1mHgssmjmTW28IHieHV77gHl3aDOgGN/0kD0N9oR9aJOxEJnnvfsmi10ex+OvzVdOV5iljLNiyWAR0ZzY63DyA8nge+kOgrRH9Q6Dp349txDRt6OkLe3YYPSkNGb4m8NDGfvBHTBbjTFFOpC0I0mkhqRsjKUmdFqBk5qA7kv4F/gpZYTWi4jNCZ98zEZmI/bXOXY77W7+6N2t9drG+a41UZtIOftZGg+brUTfKVjnvlXNzmMAgG18n5wojk+zio0e6pCcwA/uJKlP+YmOVkTd998rHVOlt0bxUKatzEOkDCUBka0nt1kFUmbDJVjDmW+uMmYuUfyBcGzIFm+metbX21SX2UrKY8yKlNgFmV62anL4piFHdBVAs4Mc8hWYiic9uAvQX/wZ0KDivYq0SB3i03l4yJ3xswy1txOGfyK4ono+6iOeoLHkTJ25YGcAX90I4aata0hcaIgq60yOO9n10NXR2t7SKzrLPZuEiSZwRUpcLzIKrqBvWd0xgKH6OiJa8n9Uo1eJDrBkasbCZBDw3TPdvtDmy3ayjSVv3stiXLJ1ovWOPFaSFZB7XyyBKcQfposqe1fTkwyEBMmef7Qb8nG0SrB0J6kIh3PSTfA6fPcQpjwknSCc/l9yOz817iO+W8FPanfK+xrExHnNmYGbIKcYorL2XeT9nB85ecww/g6bcVkA37A5Zvw5wWNXHrtr+OE7yCJFRxd4jsDLoPaGQPvhAggOENvkHGQ4SMQH6WMm8MvwajqJE3M1BV7DlW/0A/bnEp/nykgd+76l51rzDupDIkA4/YTAjM5OfYyNJbdgWPTnCayEOfTJcPMOy3lOidwGbopXGH5nUcvCN14cicOJnmGUnkc9YtOBY2J8EPCZpYfork24araADkRt/WHBvdSys8v5yGliwejPAKI4Vi+J4kIppWz5+SQu45v8l76CV1gJlJTOOubmr2TlBfFLt/a2TOgCLMZ4U7BAm4tlZMrTFaZKQy6RCbMzl2ylSymB+P2uNve6+fwbAiHeH7xTE+mkWTUI31jFNFWr9zWm5MpumyVPdpgOCvqeFIQwjXiLAMIf9JNtz4sU9/kW0qTbZE88ZEkP01skt93eMzLzRa22oJtl5HkBul4BHyy7KkiZNa5b4/PWW1giMDNmyJHSFwvSAR3U8P5jDtgNgft7jxsJTEgJWMGqChbP4jELbYE/tD5tdYXMTitbXAi2IKoQFDNC76ZTlF1rS5LVjYeF7hVtTJAQNLfIIL3sr5DGRDA0jozZ3Ezd30aT5AVKTsMLgZTH2YWX0+MvgqrI4DFoKJEldl3sGzy5JwsHdtmnt4fwT9VeT8VYFwaRGwi/8i2W95kGZoqRZJuhs08BEHUO6+zrNJsw/8avVZ2BvZN5YhToXxDj1m44cSFMsoWKMagFx2IPHf1Fsjl8ePKI1WI1NRWOKXjoXssv03KGfVhQvl7CPo1Z1algHljB3lZPOcFPSzygk4BZITz7MGVbQ5Hr9J75raTx0au+0SqRgBZuRoBjMft7mgkIuwy7VHkTtvnxWyE0AUQA7MYhBDBVRzS6zyIPoAY4UgKkCjuFuIA6VjMdfOniGCH6kdE6J4kDQyLaaBgY9a/v6sXpvx21gWjkvHd6aLEK3t34AZSJ7JAHhZJK6nvUJ5w3UGCrfH3qd7oF6g3soO94bJS5pUYNVzfBNOWxzEv7Dpb3GQuUmBuAdG4hC+OWtNvOo5nQ1+maU61W2J95SJAB6eHDs/wOZm567DZC65a6tCKr5b49kEOPmThiZgyTjSEw15GQ9i7uMSf4gY8Hl4sszfM9D4aMhcCMlgyVrLs32Sulnm/wnTe6NxVcIeR2dPF5SUbnJO7S1TdAPkVMbf9+HALdJIDZYDwvhMqC1M3EqKnAUF1TGZ5k/2ZpRqMqGaerUpDEmtYdjlLxWo4iBKZvR3VCDXSBj9Zfm+Um6KX2xT6Pk5GrBM3P46p56z4dXtObfbCI0Y/ShtwDWQBIxQn4Q+/YtfzkK5YRHjzm3nor26kLCmu+Cg54V+wUj9twnxat7GffNdVvkNmI+4qjodDKzxbSm0ISuL/UXJNEpCyBxAGV/UKD6CHOnHyWsTccOT9Ma9UVI4bqRStUhjnIG84yVDJvAri65u806pmxthkaQBAYNqMOyLIWlcIfAfXu5LzNDOIDB8cFCi583CKhR0OeUbDqFxHlvAMyVSk/nKg7GBOmqY6XhAahN5Bg12c1aFEKzfIQCRGqg1V700CtcBG4P9Noivi+pGqee0VAe3kLtOFNFLQMHshzjdEii8Q+JHZ97Y+AARZ4Jf9LVrnILArsMpvI97x1YPr0wT+w6WkGFI5dGBbfBcX6RobRBvCA2yPVPzlcGue0j0TFH3qOb1Z65UottOuSI4S+2WUqLbi0qsmV+cPge9HrlZkvr5p5ieo2BMr2bjMdPldq9YKNHuIu3upN3MTIAbku1LuFwVvCToX31QYLQVHLGzLI8o3KdY0vVqvEBxPS5CVtqui/VCBL11biJQps2DLlLN8H597RuLEdpO7B0xzmujkY0H7edOqMIUN+EYo8MZJwKA5OXdX4M2BOgBXQzAnFMl+HfDBqL5EFDimcMSqd6dBNuj6Fv23hI/Rwa70uhJuXOeengcycVU53yGOLZ+c4AMMSCn4fOanUVIHy67qZFWdBxDiYIQblihmtexKOEHSCc/CdgJyiws+mgsWYu4HTAKZxoYfAEaVMYMfe1k9vzlGPCGPPMKAkoNd/uMAqYAID02MJ9EQ8Vw8CdnXaydkdlUZOrUT9Mcu7iR1A9UQDvXKanWDVxF9kPxJtpGIfhLdcm9+8KYrjIY6eu6By2MmFulgF5Asf2gRjpttdWJnAxsgpi70jbU4u1IsvlljYiiGbtQ+D6qDEHikIdJ0WRxSckxsSmLmUvLU9+bOYh3SsCVRn3SxeQkwj/75DgGNguWvApfF8K0/n5/vkMClFoOUUSw8PN956rssGQ/9eu1sQj7/VYB8cQIWRqPpdRVxeZ76Kxxms5WsGOJGBLVn1k6piQYYxqlS9EV/5oQs9p/APs7FUCp8KFleSJbHkqs5iqbq9XKcFeoz61sTGaVxeQWY4DNAPHz7q9+QY5wWsfEpadosYt6F717wzLFtErEVd+BtZbCkJb3Y5hDkUzx99zvCvK/XFPLTsih+9xvCU1uo3Rvkz9YQocCdyQnUrI9ZGK6D2A/Jt7/43zKfE2rRmb8mu5Anx15jRPi3v/jfiUejlMSF677cDG2CUYUzP4Z0GpG/YoSRCx+y3VDCrpyFIzIf7CIWDIWNJmQi/5L/Zo8KdDlJtoz4xVtSMGmnDJzbt9MzInOE+DwcEs4MXv3wzA/EiSC9dBXS9aiyraj02H10voNxEnh2idSbmPVRoSuuTZCVGJPHYATkqVD+B9lrkjPyYJcWsyXNVH++c/QjWOxspH758CA8LCofyb/9BzmST6L1u9+EDoQM0xpw08RK5cD/4t9J4C8w6NSpCVtJpF0O/C//YwJcSdVcs4ckN2zFGv2bZI1kItKawNWczBXw/0cJ/0zm1v0vLKpNBh9jIDJzwtqUIMVb6lYt2b+XozqlX69ZJOQq3Hki9fITMFqVsu8NfnZFtsbkzhxckb2844nqIAJHJB55QoqriaxTCC1c0bqYEre/UjR9+6tf/r//119IRGU4Yz0aATytgwrq/n8k+Cf4ZQr1YDflS9k4c+4OpB1a/BE/rv78fyan1NFFrYNdZKH8b3DISevoUsdDTir6eq/TSWs2kE6niMfC7IjkfoJqwOFFYZLFK6a4xQBSlr0jhTMue1ViKTrJyN6go1P+oKoN12WVpg7rZtMx6NVqdQ1nNm/Dsn/0Fuo6xDQiF5HcR80Rz+bROthd9isq4SY6TjkjfCIKJOQmtakq8caRwtVJMmfMUqQy0zsN9UQ7GLbNwZFdoLKZpZ4R0Av+OjqI8cp5EIfw59G7X7mxs/Ijsk5Ptnh5dLAL73flt3A7TUnnE3la7uIL+JeDrsLyNmNx9LNq03he6Cdh5ajypYi1rfvJ6fO3pxXbVtuvUmqouVcV2QH2qpZ8PD0HK5JiEO4BnqvSDOshEkNAinLy2r/wE/ZVBlBcbYpgch3y09NPedx8hAkyfv/rv/oH8hzf0JA8Pf007WFTAfjU6A4T5Fc9xCJAP8WXuTvck3Vk0RA3mwfisr8meP03DAPHilCQc/N40wjnfsCN+gp0TBHIZ4cx7vkmPs97hyr/w/Od852jMx+lGP4i90EitmKewfLvHC/5UuQhVL7d5QOtwlqNDfPaXzG+PeKlVJyIX2fMZXPfS1+fUhfSsYhfMtpOvEMsJT+fUptGcah8LQ/tqp2IpPLEt68378HMPhG2QLm3ENAJXWQ4Y8FuFUlRXzyvvWU1gbzmvk3F8ofdtnAGlG/bO28qmOLmTRW/+228dn3YV5BrsnBfYYng/L6CDs6uA5bfVUqDbXeVklH2fOdIyShb2iLNM3u+c5TkmS39PMk+e75zlGafLf1c5KSFbZ7kpC3Yvlm8lPGbe2Dmj4jfnHGiSfgCFqRJWY4TpK94SsddofkSDzEpYfLr0yT7VjEbqsV1sBL0Q3AdBFSL67x4/enz07NXz1+f1WY7+l29Lt/RpaDtmU+9I16r33a/g74GCUkhKFnlFzJfqqQiTKeW0hFdpN9CxZpqcnC8i4cgBse7qEUKz158+uLZ89fPahOCqlKpe8VTFCt3OIDAUauIAhaQRYjGLCk0hNzpRwx01klRGdRg8kJjDyJOKgUA//CUhjk9k1+vcJZ3ozrbeRCqs516VHf29vj16fHTsxdvXtcmvIy6rSbt6Uq374oD6cUiH/KuoR7P8VWx0HJ2dbdzOViH1pLn7Hzqr4KwXJYQlUfPd46eseDd7yIHlAYl36b6R9DIgVakHKzYTABXbtiHPvFzm0g75PUd9CzNGF52pG/eSvHVQ+yk+KrWRpJVoY9f1t5Hun645jYS2i1ZXy/aqKwrJWLZfZmc+ZN0eHekaq6+BqUfdsvsI2XYZSJqEIT+BQNKPIa/aLWk/zOEi2L+z0ADaNeUVDUMQCK8avVlnixk21rEcfr87OzF6x/VpgxFH16TLHI68U1UobjEKVrZMhdt4dGh6OOWfdikm4yZGYVm4RhC/zLxA+A4WPm2/1JYEp7SMGQLtKlCki8oTgepEr/9xb/PGv4JETAqq10UuNzp3jdZna3mTmAtmfUVOsWkIz2B2VrUz9mzue1E3VartU1BveY34yWkHAJoLINZQk4S9KEZ2aakCUZtqhq+22jqZaqlN/GEyOlO65u98VyJsFfIPpYzroMHgrA820wfUWp4J57w0rAZOnVQmxrkpYSZEseE+BkzdoQ2dnD1SFwdUicQqbYjIpebQcAk//WarbCNv9Z8R1bsiskEvKkN3tAKTtTeHxnCP3FpTMFdhm5L36hmAy+WQAGhuQ4hWUXQA7yFfGjnOwm/S92vilT9GztHtR7mwluDPMQKuz5dB/BSukPJrkWTHzp8CLEfQMasPNe8K05V8+qWOE0kIbJ691vPWfmk+fb9VuHkXjmyrvv5jtzT3no1w8zPcqpdrAqzPXrVcfzmqnoc9GrzOIYm/M+dhoJSQi10yFO+chx3GsOTd//ZW0fEEhrg8lGcOgtvHTzxPZRCKlbljsg4o1fqhiPNx8XjkJvuY8YKxhHFLDg83zGNrjKonjHctAW2yUyenhjiZhPRC3YqhAEUwk6pe4GeYJnjvtAfTJFAnhw//dNPTurKH4mxvKb0IU3m2wkd2B/v6ol/leMIT6hn4TFjg1RHPiTWu9/ZziLHHwIVECQaVU/iTW7yeOPy5ix0uITx7v9GuyHh0FDKCIqP0px00TVzARCa61y2sNZ9aWNGnSsactQjbTzBB2LocG7OEINN42eR7+W94YjmLyHzIi6ceLmeYTZESJuI92Z3Nz14zO4uXCicC7YbsnmETsfRLrguGN84web7e7qzpHOgHLdYXtIEQC3lmk7VBShbjkwMXDb+oGjh37IopuBDKlEmMEW+/cVfCzEEzBuOzZ0KaUAXmDLHplMugUTEA+EFne9Wk/tRSl4uLRZEFVo/Dr9eOxd+ilFItQ5urZbFAjC84HTaNAhch5cA24UHNYmwdL0UEgwlBhUqTLBaQHA5FCmzgTyodMFAB3QnL02xv0pXoYboK9REkDiYRoRGkIeDuTRKmFCbrJjnR0R1QCZNa0kvWESOv/3FX33cktJptGuFjNudnMggP1rT0AZPYsoXDWTkgEYxCslyx1ISrSkID1+vHY9Kr+ePWwZ5nvM0VeRkXxfEp+CXmkrZ7VSW5vcE6BEl6lJhWD0/DnBv676icKC8evMsUXVoXF6GlasmWDRNFkUZrJQXeVJUIrVLC3Mk4FHb9+5vskfhsp8ZxpmoGw8mUpLqpJIzRb/w8fQs6lxe2MXervNE6ijzcecm9rzgseZSflGZ+U3RDLy9lNX12IYCBeeWA04N/wWdYk2HzaMuCo8QAHggRN5RXzc0P2POFSMX9BvH5+nLV1Rwx3vPD/0YSuXS9RPqwpWkQiY1N89feEcI8JpPCb4qUKwB1NeoPClRe3XRw3JVpuiqwIgyd6FNLRqY1AhusB9vYT6u1slpgxQZC2pJEnVYwlNYQ1c5ju4vkfOk9Ik0nrEonG92sM/yyEC6b3w3PDIBv4FHJt9pPDKxddVikbzgbxmLVHiLtP/nN14gu7/H1kZ3grTIXkEnL0VZ1M1bmNspCjaKcF355+KAUp95aOYZgRiZ5FegBj6BMDf/Ehr3iotwqQk1v7dQZFidb9jkAny3LMoPSjn4+5AcL9uKVVVLz5TgUywpkztRNpGg6gJTDvwECo+WA7+HIICTioU7RdGOxVfbz+ssWzyvAPYp58s1zuC7T1ApcUoeF44Cv9igFto0W63yZ0k/x0EQ1tU+PcjUsa4maUpf+aLFZRBumxvSyvG4LEJW9OrwfGdk1hCHKsSOoKbYQZoUMs9YDAriRLDDtxBESHPuQwmcXMs7cMGP/dhXyjSTJhg3eflhmxIHSsqv2iTw4fbIUMWBUmwxkrECfU74lVoZdKmsNar7W7+qLV7B8ytIbFFm7ZKRZ2hmYPxT0pw7Vvzut5YD4ZnvfierEK2gekzId0Oh8ao8GBqkDBELnQwDxL6OyD0P/LwKYfcXMnWZ6jsQMsHN815CJqazSrwY+I8j5duk8Auv4nN88uKLJ8enz6HGzSVoQy+TyvHG0o9iXpEPKtOgky88akBRpOpvu709wzRMo9vgq1DRwABnLjBHNBvGpR9+xcLIsNlFo4WF1z4ijV0aOAhmQhpyY6TmKLNrpApLFQA2m0JRLNjyHx6fvADG8RP8gKjtFUyQwxQfH0LPcFWD2j0ui4WB8ZA7O5/Gfgj5kBcsfhGzVbOBn+K5hhWEoIFStZAcEm/tuvoLyMFADsnNLRa1SgpSQU1xD2q4hSxehx5pvH0fC3+9Rg7c9KC2IMq57BTr5jUbWIKHFzSjV85qvfo45L5Qz5yFE0cT0oNSQFBpS+3kGY1Z01Y6sslHUCyPiBdJN/Bb76oFa9Fp5ECeLv2QD/5cFBf1yNEhQRuOabZkR01vVz4yYv9jyCnX7LY+bLziZZK0dtlGeos/5S3EJ17yzkyqd2aK2kEJuIBCVSE/iCPEvlbcjts38AVpiBpNHZD3GxPSyKpUG6IGEwwYqaMl23/WOF7HSzz14evG51Cm6gmjIQtxLfFrbMvciCGAErJSovkbLbG5Gko//6rDI+M74pvPlephfEohi5IKeHMWW8smUPqHhKPhhhiGAbhoS5gT/kz8asv38gG5lXXyCirshSxC7bMoGAnzeg+e+V+1SLyELD9AYMjCeWk9ZO9YWA8eiuJbkh5pTOUyJguIHK25ihZtwsJQW7u4qiwhthPw40wFLhaG5COyihaw6QlpWq4DdlQ8r+YMou1aUIVrFS1Ec+TjBo89QknmUNT8Eu+RF8uiZtgzVvWDlW/yzhqE1+6DjZSMKl9urAhUY6qQ3XuIhIjFZ86KQQDqppZtMoBdxPHK8cYiC7qMsKXY6BH56CMYmREyFE2au599cHB0vtP4fHfRJk0LvoUxNG9I4wPYGx/QVTCF0moH+MuN8ccR/ljwH+c7+OvrtY+/z3ca5zvw4FF/f9ogt59Zn7daOitMa/M6yKjKVtexW3y64NIFhU6bDcR3hukpB/k28EK28i+YBlKpuJqvCaiXWVAK/9Gk6B8tqMaKa99oK2VYSwuxKtVEt+j+CgBfFUyMS8uNlgROs8iUH9ToHKzESp8B9BnU6LOiPOqCdWDn0KRIIjzKLXhmjBgyQxesmWmmFMbLEFvSAr9LjzCMtUbGm0RXN1r4dRI6LZYl4eVpExH9SJSIwbJP08Ay8b2I+Cn7Xou6wAZKFGt5M8WBnk8i9d4va6J7VxPp8lz2ueLgKr7WfErLmknvR9Em9X8oa8DtZ+JzaYrcWLU7SSX1ICWRq7t5zuuzZgtZNmqU+05OakUahTrLCLe4ujLUsNVO8ToCzIZ6zNz3rqJscppEKym9TGpUW05yYiVlj9NCy0a8ZF4zBNSHQpqQuxoIIJUbqmQKtcV7+Bi2ouFEX6Cknm/aEBmGwLgdgjcXJfilA5dV2w9hWwqY8iaAYFNRjuhXg6jgatDmbVtT/VPOFIskvnwBdNkvTEcpV/wS0/U0i2pB34VGkyrDaq3ojCydzVjFafIeO6KGGJcm8pKEY8Shs1Llzfiuc25oWb9qZSEzGlMhrSKeCjZ1WCh7N3YvoLilY9EQ723qptVvDhP93pBK3wnXSIVvsVkMXHwhCTZvbrXd815YLIynkjj/E2VyRDT3dqGQacPPbYH4+6X8GyweOyENsTQcZqNN5L6ekG5SGPe73xawKf6lHPW/lKP+l3LU25Sjzh0kYtc88WPqy7R/nBrzMlIJO4WIjEaV5FC62zP5EhstcbsXinSgKYN/84WIeICLMWABEnFJTEqVhcZnEs0a6v4Exyg8RPVZP6RQWXb+8Cl1+JS47lATJL/PY0bP7WjLSJTcYcPRWH5+6CrYimNJPWjaqFCrddpo/nZ/mFOnaKuUUJbFQ6h44NH3t5/U2KhGSwY7kUPy3nu2EYgXdYBgKFgOFykMycI+Io3jhR/SCSRzefbJu//u3X/7hjTzcVK4Z8WXz56fPn/96ZuXn76AJAxvMkvL46/8VkPfzYVYTmO75LhU1YF4RD74gLyHzvvhqtl4iUlCqeKs+RF5Ux5fxWOkpDQKDLkk5WejBQSmL3t98RQ042LddW7wCdwqS26HyQRvWynD4CraUBItbvFXSQif8026tfWtwdslxN4mcQh1d/nIs9Mq3AhZZbG6F+uw1hOuvMoeAAqnL2+P3TTK9JDQtkhlhNvjhEfMZrUktxn11EKZh8YSOfC6XHEb+bsEy3fF4/Y4zOhei+WHUiRuZHqc6BWF1UcReiMciiDmD1xn5cSHygHBZU1IzVl1TVVTeDbUc9E2uKfQETGB5BFQHk+8jCAIjvg+ywERhNgXQjNWAigl3AwXw1tLkmUyh9EMqdbEo6If3cTgk/yRjZbheB4Lf3z26iU5JF9Krp5LPYnVArIeLbLcZ5JjN+eFIlOTKqnzct9ccO+so/dvBG6/QLXtbcGnPHU9fMj1zeJLIrMlbcotUWsikM+3dCJpLrEa80h1yrUmo3z+sDOCJMKlM+JuZiJXke1XTgyM43JyXAEO5bkq58Y/5l5sX0S+a98KlzbF/+xBJgmZjEsnmebgIZAapnr51Fkm+vqKaXKPds5ZkiycE6IDmnG/9gQM/vfLqYwXrNyqn3AzhrZVbQO8sbyYbwFjRYPmGiTFL3nmD/voAOI/vcXR+zdrLGByC1Ur8MnBLDyqKCRRUE0M0bI2UBt9m6Qlhk4gDciXLeNnvuM1G/UYzwvVclI8J8W4YrjMW8RL8lHxW5i3UzJvB7W0X+iTl7lJIa79johwDLFTr79ArcMtxq7Bc07Zt4nTZjmiQBoWI06draBCGjiAM2+5XmlJVFMYjYRkdneJSJhLMCWtejas4EUk3VvgedM2VvzrL9DS8fOfk88+T9VQK0UFJe6QHMZnK97u8xbJPMArmkiNE02I2SbKST4hZnIn4/BWil5DtGrkYBoSHjkkK3HSlgFJeyuAowyFHJJXNF4adBY1BUxJp5lbNrb9U3YNTd7MIMuJ8RW7jpoceMuIwL+mZUSuY7FmZ5RpTK9wOWR3K3rV7KL/RgIWqfUrwHTyhRj3V+nM2yR9psyitfnup+ZQzuysdAjJdioYVfHxn2RALs9TnJRck/yTuyLlJyfZXzkcxU9PVNx5/6YA0K5Ed+sHXdO8fZz3S+cVLjfFrm/uUVmDzZ0qJZdkKacaI0gyuL9/85WgrmHrdjf91WsPsphTf2X5iubByZlKdooYCVBaXzCJhT2Fahs0OaQ15iNSYBdwH0zFKLUFnFEGLMQ8AJ7FOOvJ7h2Alt86CAkJVLgyZGSPenviRLHta9uCg0+2RKa3h94OudHfbTNkwewK7JXvBJFIqC4ZEjzVDs933r8JuF79Ficifkh8HZFuD5AmnnJKNdvdXuvDhmEYoPCRzf9ISHcLlYe8pGE+8cILGvcn4f4QpFt2SeOZwKouq2kO7UbrI2GNB52NbvPhF+ONcPCrKjj6pfHLXZQeP+KjPHz/hv9x+4G4h79/w/+4/QALOrx/A//cymu5+eXG7ZfklM5JekVia0Ig1eIrykKxrYmkyqMAYmRx6p0Gf6PC5VL52lDkcaWtVCmDWlOvWcGVDqKUPS/ppZZaa3Cf3Hx/RVCgJ7mgIMkI5ynoVHQAZxeC5L9DZjduhRAuVkQVLnPzQx/itbDC2V/QuJUbWDYJJNalV1zzlUSPtoMq+WYDMWTfovP9c9uJC1zv02Y2gwpf+YbPWASXW825PhlaTkyGZSyRk4nlu4CDw/OdcSo1r9OEh4rEzI1EEClyQheCLE/ootGGM4ouWCT/aKd7e0sl6W3OdzJN67/epP/UA+Vzavc1kAbHeBI9j+ShxdNv0O/xOPrE4+eQrD8yHFvhEeUtwSSrN8RggzpNNeck3pYnFKvTGMPd9cbp7t7YWPVv2qz+lJHneneCTYA/rrmhPbKDDHoTdrK5ueTdanvBJGC2gkcgkNQxVw27LlHPJtsXnW6TQ0qcB+ui82D3/RvHvv2yNc2R8XTL/ZAZSxrHXXJcOvamIy6lYF0nDAlID9MbLDcd1qPoxAlvk7edTsxJMyTJqmYaGacuf5y0JuTD2jT5/7V3fc1tJMf9q4x1Oi9ggUtAPEl3IEiWpGPOKsuWSqIcJ8IVNdgdkBsCu3u7C5IyjKr7Dn5LXR6u/OByqvKUSuU9/Cb3SVLdPX/3HwBKch5yT6IW8396erp7uvun65qnz5bKDkHqqkRTbcN1KVFqys5qwzNY60bZZ8+yv0O9Lu6Vr1wbQArneW4VAjptIslN38bgo/UmhkZ617pBQ6m4IWLmDJZMsuiMFzf/mUWcAhFiYLTqbtF2LuYY4MnbuPqYv9kY5XtCQ04F53HPg+i0BFPM5At8NnIcr21P5w86rtYVrpkHLp5+TNWXOeEjqgU6gsdQ+fRpOM5Gm/r18fPjk2N0gFCzVZ3gw6Uzw+3leYM4UivUk9P3hwv1BsOjTRiXvkOtraDz8AcpBgbWYhvFwDxGVLUD9HC7u4R/tlYVzMzRwwCNiFbqhiHzrNQNHuZRkokZhuAiKv/2QE6T6RiGzDPpGLwek4kXwN1AJ17wNANrXaZ6VcUshWUbaNZXRB50pOLbNVoLqM8qNBcCkGr0AjslsNHhP3sUPAg0svdn06n4ioO8e/yH49++fP7C1j88W5mhYaiAT0vPadZrJspkobfnLXmjfQsEI+f1PqVpNWsfaKG4EPFpCqkRHA0r9d9DSP8pjyHqf/W585P9SLRLH8zb0Yp14FOaJWeZyPPTNChWkFJyI3Urva261VgRg+Kxioxx95rWZDtFCwOQPeh4S0XLrdhjUz7LRbd9Epp740ReCfmf1dadIZ/FXG7BbBF9Is0u0vAPzYqdAoFpUuyQv3+wYmeAn9J1ip2b3aei2KWWYidj+I1epz60Kw6U+8fSG9JN1bpUjcmqSW60m1RWqXzc+orfbNY/3m1O93AjQlXrSljXCiS9cVsJBYXZbzoOzA9TGgiynvJl2dwEZoEpN6F54GargXyubhjywXyTRiBvS80wiKtCC2vUUEq54rZgs+yNBgHpVNwmAGBABJEmjXWjgOwnpWmIbH4qnzU3WoiyOp02qtPNjWB+kNLRgk+ni2yzlZB5O0qemOmREgXWH+1Wf2PLEGClxmgxBCDjrjUEpI3yn2sNsHnfR7AGUMINO44c/JKPZ+sEWrksFJyINTb0yG63MLjMVOlUkH4iQrS9tqoON5VxUSaAezzOfzUed+S+j8dd+HB3N+oxz3VR24KWfvlLOa6uGt+9A+Yx1UnXlfDLJhJk9UNZU5sHFANvMRBUWL+crG4DuHhbfZvv60oW026ra3P7cr/6bLY14JzpysgN228zrbg3hlVbc/zW2s5lUeqb2HVrdfeicHsnRt9a3b4idGWbx7fWdu4HXd3m763V7avBjNzw9vaJW7fC5vasdL09a8pngGN9YN6l4Siincp58hyxva4s7KeL/LzjSRhO5wj/AitqzcutMLNzJLrVZIeW5AF+qqX6lybhXX1tI3TU1E6tlHbNnUt5o6Y+ObmF0rU/d5ow/UtpY8T6cElWvh+ySl+VbhwPQdbhxc3fmPSx69YN3JFRDg+qI39vks3VTtwSLyD3TXXhIGGbmBO8udOCLEckUmNSxIDVjKOFLKdYRLBZsHuqB1KJeszrQvCH7zReNoZWruUPsYjaxksr/8FtLZgNmboc02UEaY48la7MCklAVVp+DrLIDkAqZ2NwhY7a29+K2bmVzVPKST0WimkUR6DgW/bPyseyWVTqwWQUVZnqvj5mvz/+5yN2PBMUVqJjnIVKjeez14KBYJq5EOo9DDkJZoscglRu/sYyESxyACkS7DIJbv6dEt5BmrdQ6fR+yQbryEL1AShV8joyUz0YNBpqzQ1UDT3Bpbj5D2O7tXdyqxgUZs+mPp5mAyHWLo5G/QPWaB9RmQyROG2NobTf1A5lBakzrzh0IAmAR2rTe2zOcxhREcULzvh3iwhypVG2eMcyU9MOwiDQE4Ukocq2fxT2sdT3LE62GnC0Zg3kCZczqaeGrY35FpBvrTXfzsiyzqZftn9bTsZHt3R+kVi2FXtys/+ya0p1/Je3c1UeaFdlbKLquF3uqeTRbNlltVez9Q2MvJEKcuBR2C39iP4nUZP/yS1NgQ82cY0u2QMJB7jJGmjRxy0pUOMH18fw6OQ+21KfDju4Le1JRNsK7emGN6c8mxSayYRIgs+TRVx03UooVm3qGRX5QFCb2OZNydfRnKymIFK78QmflCIfGooMDYBrCzkSQHATOWpy+QhPtzXo0HXvt01w0SSZ1T/j1oeuasLaVV23yJHecmW/8GqJQV4KdlKs7c+kja5ceyxPrteex3Uvs4RFvM17qp3F68h5QN3+vVQhF9OLaJrBq6d0jAfBTCHieXZExpB5iE8HReXyQlm1815JI4YOn8g4S6dDcwrtPu2zWuqVfkoXWTordW6cKcu9k6xh+g+SeQpieVjpSoZ6uq31mAK0rZRX4LXOTGp7N8tt9/4UnsJInrU7VxC7btcKS9ftV4PmbvAoTWjKFS5uExMy8qKBkRdlRr6eAeudf1uYt19P8lzzMGz9SH82vn+6AguMiW4JVNOBfdvxGsjHTSyF6rZc5Z5876Z7p3DvnfISWJbF+gJS/D9i7+qXxCLHt6o0LYsiLv5ejtSiHbdoUXLcfdfkMGyuq+KTXVecFQoY/i/tNxYCcTddWCfXtxSbLNzuWg5th5GvdcZZ6wDjYm5vw7RrQtO383MpM7K/B7v69FzJhvCu8CZrzezYTfszcKyr5ggbVVTF/KpCpWJRPE3KsHr27zEBfN1dXjlM0I2BKdUJRUEwXroWqU7sf/6bmYN5VTqYmzfpsqJSOE5beA4xOB2erAMarxTrqwkmWsvLrlp4WRnjMaPYGxUDa/M5p5mrEp8z44H524YWSadgJnjXuHrykivtcwuKJxwc/CufO9n95QEwnAX8V660lw0dijr4xLbeMhHW9UXHqqkredLq+ypv4ju65/Q52S50SmknOSITC8g4jek07ZAoh92ro9fC9C3erHldSxqVD9RjqtvW4IkqN5BMZDjf9U6odmjnbc1hnuKsnjSKGR9dWHOumK1Ubdzl+bC1qZBZw9IogrPXhr1g9JKUi+zmRxYKBLmELEEJyzGfQWj8ncs2xU+0kuo2ql/JTF9QH2Mpd3fZ6+OTk2e/+6ZeAjH5j6VvgpsAqV4SKanEJqXyugvVgZ63/E1yP5U/nOqAG4MK7K1t1oaVd5rN6YdTE4pTDzW/vgsD7u50MI/iU6keQvODfn99Sxqe3W2JX9stET77JsNS9FEZlyJWam79IhqkdHcN8fvpBH6Qc9xgYBbeef1GTwXu833/wYdzTxfJvNGbnQrYviEO2bW8rdcSrnmat6msrZU6OtWtWKTU1kaVEE0LhoRaW6gQoDMGRTZrBlEmO7MaFr20LkaV3nqVfZmKjbbFojLX76GWT23Ks1WFyiOQp5Mz3/z15r9EDlfJJc+3zTenOPSTx09/8+alztf726RI8v5etyYDGZ9rOOwgydLE8Sj7/4IqY3LVy9z8dQZYBSxD21a7vXIFN8GZachCuhnyDOYhdWBoOt6vT05e4mpCbZIMug2wNDW3toIhWPvK4lDMkpGWMWQe9VhJv/rdgsdhQnHrsyKaJ6e0wupY2shNbgmfF02IUejtwToeu2fE/XJtQPLEYpmAaJcMXAFgdcrlCj6ZCSop4dO7nmoVcuWSGsAjCIVZd0VRkyfiGqjTVu5Vg95ocnjzr9i/RFEfjnYnhzgwCBKh1YLpdUL/EiJ5wsRMEYJfIF/SaFL7lAlWv/GdQ1mNQgaTBbgcPWJhxHPI0hwv4oCzaRKxKaRF7w7ZhANe9WKOr9M+jMYzPQ5lj5AQIuL+enGMJgWcgp+Rp53jXaJaDuWyGwtsQV9gH8jDp/AD1M6lpgZmBNh3vZI4LnKqom2lN9XqtsPg7RJqw01Lct9ZJ9AJ8pnMeJ4zwF+EdPkVNrwVLZQ8bOn40ESNw430zqgeUNgjfeZuf0TFNYgKlSM6mSUTyMgprtiTWTLpvC0xNVBh3wOP6GHWzh673/1WX6tL6bJadxu43fCWLOcmXTj3zzMxZQfszavnshTlk3rz6nkHRmoKhslVDMOixJMGF2+Hlh6xdzRzAVby7PULyUe6OucKG/TJdwzHrNtGe4R2tYGxZOIyubDGQgMtXeK05rRfYTLcjDKtQ+EQqKFMn32z4FkoWAwOK3nBAdKB0B3+wXecvSw0me2khoqCnBccDoJLdHIns+8W0WWrSzdtwWMqCDn7o5nI3/a/NXecbETD5MkVPM6DZAZxxLoX3BnQqalNxmNwBgyFGaOv4qhM65YGLwuRCk9tHLFjsOawNMnAq11obzqW5Nb2hHoQPZaLOeMpP0N4qpCDuxmyB8SYQFeiea2ub58AeYzYAYkNKc9y0ZHiJPWDfMLkqt70YEdzPNg93UPp6GUiX8wTk5oNcrdHIu9AXsB8MSvyLjLiztuix7JvFUQa0jUx5HsoV0iUAxEibcJ9Ie/UzF+kIVc/GNfE3KLuTiaFFbjFjl+9eiFr0kdEk9O8/k+sHLattpGgiAP1lMh9JfHA/ExfoR+dxUnGQ25Z0j32TH1UJ9OUsjxJaSwf41ChKH78h5cvXp1YcXDEhp++/n0HI0KJRiTKKMSJdN7dXT5++Wy1SwV35Wv3EUrJ8PYN/4KZyDudzHh8YcJWIEr78TfPfvcYXvCtHo2ZEhwzpWVSpozvsamNe4k/shG9GrXizNlvF14ZTgYCP86L+cyEk0yTDBFpWARPUvssgk6wt30W3bunL1Ssde+AvStbju8uIxT45bhhQy0fQzS8Gzty5+5yGlP2o27n7jJaUTxnZAI03xlnyE1nCUPbt33onp2MYxf3BLaiIfe0pRbhVD8KrA5m015pDCor7/0St5PQDJzU/qRjqazc+6aurZCon5G0bquVbTXNsuY2hDY++dQAjVgDC492QanDP2CrD8fxnd4dTBayoyXDIBG5D7/eGd4Z/SJMAvR3kcVHSLwzHp8Big2oKhCtDLM8HM1FwTHfXy4KQH8upjtf4tsM/QKkCql0I3EFhx5fn1FcVKjLB6G4jAKxg/8BdJkIIjx3ctCODgbUErqWUXItFI/LNgX4Zoyg/cFol2oAujIoFIfjGFZgie6QUz6PZu+H+fu8EPOdRdTLeZzv5LCB+3N+TQMZPnrYT69l3sbh/S/Sawbo0PspD/Eltc8GD9NrFYE/GAxW49gPeFbwZDlJslBkw0F6zfJkFoXssyAI9unrTsbDaJEPB9C6agybkl0NoKs+tAY3Q5jQmK8oz93Dfn/lJxdL1e3eo729vZWPQQPq42Tv/sOBWI1jhB5a0mwwQZ7uzprZl9Db/iS5Bi9R+FEOc5Jcr8YxsZSlXZENAL/cBStfjePP5vnZ8uo8KsROnvJADNNMIK7QfnU1vvrqq9JqfGkvxv30Wufyg3Tp+2VAcZDq1Gz7kwePQlwujWS0RHsdCBCZmIFvsdDNTWZJcOEUZk2rJF83v4DRNC2Pr/CITJd8kiezRSH2qTpsLCT9fND/fB/9K8ACN8S/ZrwQ/9TZedD/vGvnZ8QZyzXDv92ltj16H1qr9kV6vQ8p6ndURkRk5pBqAsh/tEtnVbGB88FWh+l8AJXSQ4RjCyDGIDjnlyi15wvOAtAKmGASpTdOGEGlQ+AE7zHwLQGB9FL80R/H6pEJmCU7A+mfhwm0RCoBG00ODZwb2hBQQo4DxKEpBGTk/BeA4RDjeDQ5JL2fA2JVIEB4Ju/3mJDhsD7MBz3oIRaC7jD20/c/aM4X8p++/zewIfz0/Q+xlMKsX/zRbkrTH2EyzMOTEhodetrzSUbBHRKSDmzLUQ7qTJpFcwHBPpfij93hOB4hxSk0+AsRQ3bNMj4YMhvlZHYwvpNMp5itk0YAMy9nYVCvUQhV/xhGY6VcwAnAYzD2Os/PdOpP83UGG26lBHUznCJnQ6a/d/gYFWLQF3K0PnNM45qPds/3FJ3MGcQvAJHk7HGPPemxr5lgx9L425M6CwGsnGX8EhWUXJxlAjxO42QcP50li3A645nAtZhzSOUCEozADaUQF9wuDDPMORImoXaBIsNmNz8CGcxv/pKoLawsGqeZ0Jo1zUqvolwXfa3+DDP3M8zczzBz28DMSTNLGn1DjB9MZw2idxqdGqslroau/ITnQtr13rx6Tjm1XvKMz/OOirD1KS9VFxrExjyUmOE9we4dUKCs//sRqN+hyDuu3Q3rsyNn4EO0GaKfpVRx4bnlzavnqh8zlvMkL/CtHlcW5wufPCjWUGhw/5Hf9/v+wNis6wr74BEPr4sdz79KsgvInxuKS6/bNc8QBI13XhRpPtzdteflz6L4AoRyPnNr70Mub4gcuwfqTZywf8RfmV2Z9D65G90mXDd3F3tq95ztBCuQ3FTEwUujXauOLhnwiT4AnU1e7dCUC+oXKjoEuNTyQFrYGLZEs2U8xA6cGLCZUYY9x3Y4b7MazvMzhd9UhQRCodTbB3AD50BiZ9ryp/vMRXESzQWoeoob1DRKOENs1WMP+/0+9b27i5GxJHpNo+sEHwNmIoiS+ObHSzHrUdRgkKQRvhQEyQylOBKq2iDtXDtqGeKQp5GjFQd80ik/Jm6KZmhhGUoDq9ocD94SyQDWMViGmXoyVPmv2vOroBRUcWAlSYZsiUHXclOtF5K0a9753uHdZeCjRXvVZfB3nKDLKYpKslSKhbIEsgasSFRRvxjvPVQGsQVLPIXjnVzgAUcdUHqcV8o8tf770w9/1pFRtqjrlbo+HE0OX8ShYClsMD3nQdNJHIqX8GmF/wUegm7ynMG7Adqz6CsYrgqenaFZgCx64zssEzNwxE3AIIhJ2TnJqvzwncpXZ43CkpVRlNrRS2ikZvgkRUeYq7m5hvIGXDXI0+Y5UDlSBOI8mYUiOxjfQV0H1YZEaiyhYFbvZowVqRKFXExxLUujj6fUiSx6KHl7SvyfEnKOKxeuo9tu7Tu4HBCMxTmnJJ228C1ac3xvgrr7a494g2uBPPJtHgZL7KJHaz2koWle/H/KK+yhkEWYvig50ghXuvnQn4sY7OZzbTg3nLJ2i7QmsoaPyitypk2Na1a8FF13i0VUc4J1RLd9NTU4X+uWERefJly1JztLos2V0lhpTJWr/wVOCrzyhgoCAA==";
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
        'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Admin-Token, X-Acesso-Direto',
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
