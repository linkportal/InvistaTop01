// Testes da migração p/ API genérica (v0.5.0) + CRUD de imóveis
// do Admin (v0.6.0): objetos Imoveis/Resumo,
// dados só properties, configurar A–F sem valor e rotas de negócio
// intactas (/api/properties, detalhe, auth). SQL/loja falsos —
// nenhum banco/Worker real é tocado.
// Rodar: node test/teste-generica.cjs
'use strict';
const assert = require('assert');
const path = require('path');
const API = path.join(__dirname, '..', 'framework-renato', 'api');
const { criarApiGenerica } = require(path.join(API, 'generica.cjs'));
const { objetos } = require(path.join(API, 'objetos.cjs'));
const { criarNegocio } = require(path.join(API, 'negocio.cjs'));
const { VERSAO } = require(path.join(API, 'gerar-worker.cjs'));

let passou = 0;
async function ok(nome, fn) { await fn(); passou++; console.log('ok -', nome); }

const imovel = { id: 'abc', title: 'Galpão Logístico (exemplo)',
  location: 'SP', type: 'logistics', description: 'Exemplo fictício',
  total_value: '1000000', token_price: '100', total_tokens: 10000,
  tokens_sold: 2500, yield_annual: '12.5', appreciation: '5',
  status: 'active', created_at: '2026-12-27' };

const sqlFalso = async (env, query) => {
  if (/select 1/.test(query)) return [{ ok: 1 }];
  if (/information_schema\.columns/.test(query))
    return Object.keys(imovel).map((c) => ({ column_name: c }));
  if (/count\(\*\)::int from properties/.test(query))
    return [{ imoveis: 8, imoveis_ativos: 8, usuarios: 0,
      investimentos: 0, total_investido: 0 }];
  if (/from investments where property_id/.test(query))
    return [{ count: 0, total_tokens: 0 }];
  if (/from properties/.test(query)) return [imovel];
  throw new Error('SQL inesperado no teste: ' + query);
};
const mapa = new Map([['ADMIN_TOKEN', 'enc:v1:nao-importa']]);
const loja = { listar: async () => new Map(mapa),
  salvar: async (env, nome, valor) => { mapa.set(nome, valor); } };
const env = { DATABASE_URL: 'postgres://falso', ADMIN_TOKEN: 'token-teste' };
const req = (metodo, caminho, corpo, token) => new Request(
  'http://localhost' + caminho, { method: metodo,
    headers: { 'Content-Type': 'application/json',
      ...(token ? { 'X-Admin-Token': token } : {}) },
    body: corpo ? JSON.stringify(corpo) : undefined });

(async () => {
  const api = criarApiGenerica({
    servico: 'invistatop01', versao: VERSAO,
    tabelas: ['properties'], publicas: [],
    objetos, sqlImpl: sqlFalso, lojaConfigurar: loja });

  await ok('versão única 0.8.1 (gerador = negócio)', () => {
    const json = (status, corpo) => new Response(JSON.stringify(corpo),
      { status, headers: { 'Content-Type': 'application/json' } });
    const neg = criarNegocio({ sqlNeon: sqlFalso, json,
      erro: (status, msg) => Object.assign(new Error(msg), { status }),
      b64: (buf) => Buffer.from(buf).toString('base64'),
      deB64: (s) => Uint8Array.from(Buffer.from(s, 'base64')) });
    assert.strictEqual(VERSAO, '0.8.1');
    assert.strictEqual(neg.VERSAO, VERSAO);
  });

  await ok('registro /api/objetos: Imoveis + Resumo', async () => {
    const r = await api.tratar(req('GET', '/api/objetos'), env);
    const d = await r.json();
    assert.deepStrictEqual(d.objetos.map((o) => o.nome), ['Imoveis', 'Resumo']);
    assert.strictEqual(d.versao, '0.8.1');
  });

  await ok('Imoveis.listar público sem aviso de exemplo, tokens calculados', async () => {
    const r = await api.tratar(req('GET', '/api/objeto/Imoveis/listar'), env);
    const d = await r.json();
    assert.strictEqual(r.status, 200);
    assert.strictEqual(d.resultado[0].exemplo, undefined);
    assert.strictEqual(d.resultado[0].title, 'Galpão Logístico');
    assert.strictEqual(d.resultado[0].description, '');
    assert.strictEqual(d.resultado[0].tokens_available, 7500);
    assert.strictEqual(d.resultado[0].progress_pct, 25);
    assert.strictEqual(d.resultado[0].token_price, 100);
  });

  await ok('Imoveis.detalhe público; sem id 400', async () => {
    let r = await api.tratar(req('GET', '/api/objeto/Imoveis/detalhe?id=abc'), env);
    let d = await r.json();
    assert.strictEqual(r.status, 200);
    assert.strictEqual(d.resultado.investors_count, 0);
    r = await api.tratar(req('GET', '/api/objeto/Imoveis/detalhe'), env);
    assert.strictEqual(r.status, 400);
  });

  await ok('Resumo.geral só Admin: sem token 401, com token 200', async () => {
    let r = await api.tratar(req('GET', '/api/objeto/Resumo/geral'), env);
    assert.strictEqual(r.status, 401);
    r = await api.tratar(req('GET', '/api/objeto/Resumo/geral', null, 'token-teste'), env);
    const d = await r.json();
    assert.strictEqual(r.status, 200);
    assert.strictEqual(d.resultado.imoveis, 8);
  });

  await ok('dados: properties só Admin; users/configurar fora da porta', async () => {
    let r = await api.tratar(req('GET', '/api/dados/properties'), env);
    assert.strictEqual(r.status, 401, 'marca interna não vaza pela porta genérica');
    r = await api.tratar(req('GET', '/api/dados/properties', null, 'token-teste'), env);
    assert.strictEqual(r.status, 200);
    r = await api.tratar(req('GET', '/api/dados/users'), env);
    assert.strictEqual(r.status, 404);
    r = await api.tratar(req('GET', '/api/dados/configurar'), env);
    assert.strictEqual(r.status, 403);
    r = await api.tratar(req('POST', '/api/dados/properties',
      { acao: 'insert', dados: { title: 'X' } }), env);
    assert.strictEqual(r.status, 401);
  });

  await ok('configurar: estado A–F abre sem token e sem valor', async () => {
    const r = await api.tratar(req('GET', '/api/configurar'), env);
    const d = await r.json();
    assert.strictEqual(r.status, 200);
    assert.strictEqual(d.modo, 'estado');
    assert.strictEqual(d.chaves.length, 6);
    assert.ok(!JSON.stringify(d).includes('enc:v1'), 'valor nunca volta');
  });

  await ok('negócio intacto: /api/properties, detalhe e auth/me 401', async () => {
    const json = (status, corpo) => new Response(JSON.stringify(corpo),
      { status, headers: { 'Content-Type': 'application/json' } });
    const neg = criarNegocio({ sqlNeon: sqlFalso, json,
      erro: (status, msg) => Object.assign(new Error(msg), { status }),
      b64: (buf) => Buffer.from(buf).toString('base64'),
      deB64: (s) => Uint8Array.from(Buffer.from(s, 'base64')) });
    let url = new URL('http://x/api/properties');
    let r = await neg.tratarNegocio(req('GET', '/api/properties'), env, url, '/api/properties');
    let d = await r.json();
    assert.strictEqual(r.status, 200);
    assert.strictEqual(d[0].exemplo, undefined);
    assert.strictEqual(d[0].title, 'Galpão Logístico');
    url = new URL('http://x/api/properties/abc');
    r = await neg.tratarNegocio(req('GET', '/api/properties/abc'), env, url, '/api/properties/abc');
    assert.strictEqual(r.status, 200);
    url = new URL('http://x/api/auth/me');
    r = await neg.tratarNegocio(req('GET', '/api/auth/me'), env, url, '/api/auth/me')
      .catch((e) => ({ status: e.status }));
    assert.strictEqual(r.status, 401);
    url = new URL('http://x/api/nada');
    r = await neg.tratarNegocio(req('GET', '/api/nada'), env, url, '/api/nada');
    assert.strictEqual(r.status, 404);
  });


  await ok('CRUD imóveis Admin: criar/editar/excluir, validação, token', async () => {
    const props = new Map();
    const sqlCrud = async (env2, query, params) => {
      const q = query.toLowerCase();
      if (q.startsWith('insert into properties')) {
        const cols = ['id','title','location','type','description','image_url',
          'total_value','token_price','total_tokens','tokens_sold',
          'yield_annual','appreciation','term_months','status'];
        const p = {}; cols.forEach((c, i) => { p[c] = params[i]; });
        props.set(p.id, p); return [];
      }
      if (q.startsWith('select') && q.includes('from properties where id')) {
        const p = props.get(params[0]); return p ? [p] : [];
      }
      if (q.startsWith('update properties set title')) {
        const p = props.get(params[13]); if (!p) return [];
        const cols = ['title','location','type','description','image_url',
          'total_value','token_price','total_tokens','tokens_sold',
          'yield_annual','appreciation','term_months','status'];
        cols.forEach((c, i) => { p[c] = params[i]; }); return [p];
      }
      if (q.includes('as investimentos'))
        return [{ investimentos: 0, dividendos: 0 }];
      if (q.startsWith('delete from properties')) {
        props.delete(params[0]); return [];
      }
      if (q.startsWith('create table if not exists settings')) return [];
      if (q.includes("from settings where key = 'modo_producao'")) return [];
      if (q.includes('from users')) return [];
      throw new Error('SQL inesperado no CRUD: ' + query);
    };
    const json = (status, corpo) => new Response(JSON.stringify(corpo),
      { status, headers: { 'Content-Type': 'application/json' } });
    const neg = criarNegocio({ sqlNeon: sqlCrud, json,
      erro: (status, msg) => Object.assign(new Error(msg), { status }),
      b64: (buf) => Buffer.from(buf).toString('base64'),
      deB64: (s) => Uint8Array.from(Buffer.from(s, 'base64')) });
    const envAdmin = { DATABASE_URL: env.DATABASE_URL, ADMIN_TOKEN: 'token-teste' };
    const chamar = async (metodo, caminho, corpo, token) => {
      const r = await neg.tratarNegocio(
        new Request('http://x' + caminho, { method: metodo,
          headers: { 'Content-Type': 'application/json',
            ...(token ? { Authorization: 'Bearer ' + token } : {}) },
          body: corpo ? JSON.stringify(corpo) : undefined }),
        envAdmin, new URL('http://x' + caminho), caminho.split('?')[0])
        .catch((e) => ({ status: e.status, json: async () => ({ erro: e.message }) }));
      return { status: r.status, d: await r.json() };
    };
    const bom = { title: 'Imóvel Teste (exemplo)', location: 'São Paulo, SP',
      type: 'residential', description: 'teste', image_url: '',
      total_value: 1000000, token_price: 1000, total_tokens: 1000,
      tokens_sold: 0, yield_annual: 10, appreciation: 5, term_months: 36,
      status: 'active' };
    let r = await chamar('POST', '/api/admin/properties', bom);
    assert.strictEqual(r.status, 401, 'sem token não cria');
    r = await chamar('POST', '/api/admin/properties',
      { ...bom, total_value: -5, type: 'x' }, 'token-teste');
    assert.strictEqual(r.status, 400, 'inválido recusado');
    r = await chamar('POST', '/api/admin/properties', bom, 'token-teste');
    assert.strictEqual(r.status, 201); assert.strictEqual(r.d.exemplo, true);
    const id = r.d.id;
    r = await chamar('PUT', '/api/admin/properties/' + id,
      { tokens_sold: 99999 }, 'token-teste');
    assert.strictEqual(r.status, 400, 'vendidos > total recusado');
    r = await chamar('PUT', '/api/admin/properties/' + id,
      { yield_annual: 11 }, 'token-teste');
    assert.strictEqual(r.status, 200); assert.strictEqual(r.d.yield_annual, 11);
    r = await chamar('GET', '/api/admin/verificar', null, 'token-teste');
    assert.strictEqual(r.status, 200); assert.strictEqual(r.d.versao, '0.8.1');
    r = await chamar('DELETE',
      '/api/admin/properties/' + id + '?definitivo=1', null, 'token-teste');
    assert.strictEqual(r.status, 200); assert.strictEqual(r.d.excluido, true);
    assert.strictEqual(props.size, 0, 'sem lixo');
    r = await chamar('DELETE',
      '/api/admin/properties/' + id + '?definitivo=1', null, 'token-teste');
    assert.strictEqual(r.status, 404);
  });


  await ok('modo dev/produção: acesso direto, interruptor só com token', async () => {
    const settings = new Map();
    const sqlModo = async (env2, query, params) => {
      const q = query.toLowerCase();
      if (q.startsWith('create table if not exists settings')) return [];
      if (q.includes("from settings where key = 'modo_producao'"))
        return settings.has('modo_producao')
          ? [{ value: settings.get('modo_producao') }] : [];
      if (q.startsWith('insert into settings')) {
        settings.set('modo_producao', params[0]); return [];
      }
      if (q.includes('from users')) return [];
      throw new Error('SQL inesperado no modo: ' + query);
    };
    const json = (status, corpo) => new Response(JSON.stringify(corpo),
      { status, headers: { 'Content-Type': 'application/json' } });
    const neg = criarNegocio({ sqlNeon: sqlModo, json,
      erro: (status, msg) => Object.assign(new Error(msg), { status }),
      b64: (buf) => Buffer.from(buf).toString('base64'),
      deB64: (s) => Uint8Array.from(Buffer.from(s, 'base64')) });
    const envAdmin = { DATABASE_URL: env.DATABASE_URL, ADMIN_TOKEN: 'token-teste' };
    const chamar = async (metodo, caminho, corpo, cab) => {
      const r = await neg.tratarNegocio(
        new Request('http://x' + caminho, { method: metodo,
          headers: { 'Content-Type': 'application/json', ...(cab || {}) },
          body: corpo ? JSON.stringify(corpo) : undefined }),
        envAdmin, new URL('http://x' + caminho), caminho.split('?')[0])
        .catch((e) => ({ status: e.status, json: async () => ({ erro: e.message }) }));
      return { status: r.status, d: await r.json() };
    };
    const direto = { 'X-Acesso-Direto': '1' };
    const comToken = { Authorization: 'Bearer token-teste' };
    let r = await chamar('GET', '/api/admin/modo');
    assert.strictEqual(r.d.acesso_direto, true, 'dev: direto ligado');
    r = await chamar('POST', '/api/admin/acesso-direto');
    assert.strictEqual(r.status, 200);
    r = await chamar('GET', '/api/admin/verificar', null, direto);
    assert.strictEqual(r.status, 200); assert.strictEqual(r.d.via, 'direto');
    r = await chamar('PUT', '/api/admin/modo', { producao: true }, direto);
    assert.strictEqual(r.status, 403, 'direto não mexe no interruptor');
    r = await chamar('POST', '/api/admin/users',
      { name: 'X', email: 'x@x', password: '123456' }, direto);
    assert.strictEqual(r.status, 403, 'direto não cria usuário');
    r = await chamar('PUT', '/api/admin/modo', { producao: true }, comToken);
    assert.strictEqual(r.status, 200); assert.strictEqual(r.d.producao, true);
    r = await chamar('POST', '/api/admin/acesso-direto');
    assert.strictEqual(r.status, 403, 'produção: direto acabou');
    r = await chamar('GET', '/api/admin/verificar', null, direto);
    assert.strictEqual(r.status, 403);
    r = await chamar('GET', '/api/admin/verificar', null, comToken);
    assert.strictEqual(r.status, 200, 'token continua entrando');
    r = await chamar('PUT', '/api/admin/modo', { producao: false }, comToken);
    assert.strictEqual(r.d.acesso_direto, true, 'voltou p/ dev');
  });

  console.log('\n' + passou + ' testes passaram.');
})().catch((e) => { console.error('FALHOU:', e); process.exit(1); });
