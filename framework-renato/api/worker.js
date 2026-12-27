// invistatop01 0.7.0 — site InvistaTop + API genérica (framework-renato) + negócio, no MESMO Worker (sem -api).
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
  const VERSAO = '0.7.0';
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
