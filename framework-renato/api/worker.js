// invistatop01 0.8.1 — site InvistaTop + API genérica (framework-renato) + negócio, no MESMO Worker (sem -api).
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
          title: String(p.title || '').replace(/\s*\(exemplo\)\s*$/i, ''),
          description: String(p.description || '')
            .replace(/^exemplo fict[^.]*(?:\.\s*|$)/i, ''),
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
          title: String(p.title || '').replace(/\s*\(exemplo\)\s*$/i, ''),
          description: String(p.description || '')
            .replace(/^exemplo fict[^.]*(?:\.\s*|$)/i, ''),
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
  const VERSAO = '0.8.1';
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
  // Vitrine pública sem aviso de exemplo: a marca interna continua no
  // banco/Admin (comTokens), mas título/descrição públicos vão limpos.
  const comTokensPublico = (p) => {
    const { exemplo, ...limpo } = comTokens(p);
    return { ...limpo,
      title: String(p.title || '').replace(/\s*\(exemplo\)\s*$/i, ''),
      description: String(p.description || '')
        .replace(/^exemplo fict[^.]*(?:\.\s*|$)/i, '') };
  };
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
      return resp(200, (await q(env, sql, params)).map(comTokensPublico));
    }
    if (seg[1] === 'properties' && idRota && metodo === 'GET') {
      const p = await um(env, 'select * from properties where id = $1', [idRota]);
      if (!p) return resp(404, { erro: 'Imóvel não encontrado' });
      const inv = await um(env,
        'select count(distinct user_id)::int as count, coalesce(sum(tokens),0)::int as total_tokens from investments where property_id = $1', [idRota]);
      return resp(200, { ...comTokensPublico(p), investors_count: inv.count, investors_tokens: inv.total_tokens });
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
          investments: (await q(env, 'select i.*, p.title from investments i join properties p on i.property_id=p.id where i.user_id=$1', [subId])).map((i) => ({ ...i, title: String(i.title || '').replace(/\s*\(exemplo\)\s*$/i, '') })),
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
  tabelas: ['properties'], publicas: [],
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
