// Testes do backup padrão Motos03 no InvistaTop01 (api/backup.cjs
// ligado no negocio.cjs): exporta todas as tabelas de dados menos
// configurar/credenciais (users sem password), restaura por id sem
// apagar, aviso de 7 dias, acesso direto em desenvolvimento e só
// token/login Admin em produção. SQL falso — banco real intacto.
// Rodar: node test/teste-backup.cjs
'use strict';
const assert = require('assert');
const path = require('path');
const API = path.join(__dirname, '..', 'framework-renato', 'api');
const { criarNegocio } = require(path.join(API, 'negocio.cjs'));
const { criarBackup } = require(path.join(API, 'backup.cjs'));

let passou = 0;
async function ok(nome, fn) { await fn(); passou++; console.log('ok -', nome); }

const COLUNAS = [
  ['configurar', 'chave', 'text', 'NO'], ['configurar', 'valor', 'text', 'YES'],
  ['properties', 'id', 'text', 'NO'], ['properties', 'title', 'text', 'NO'],
  ['settings', 'key', 'text', 'NO'], ['settings', 'value', 'text', 'NO'],
  ['users', 'id', 'text', 'NO'], ['users', 'name', 'text', 'NO'],
  ['users', 'email', 'text', 'NO'], ['users', 'password', 'text', 'NO'],
].map(([table_name, column_name, data_type, is_nullable]) =>
  ({ table_name, column_name, data_type, is_nullable, column_default: null }));

function montar(producao) {
  const registro = [];
  const sql = async (env, query, params) => {
    registro.push({ query, params });
    if (query.startsWith('create table if not exists settings')) return [];
    if (query.includes("from settings where key = 'modo_producao'"))
      return producao ? [{ value: '1' }] : [];
    if (query.includes('information_schema.columns')) return COLUNAS;
    if (query.includes("'PRIMARY KEY'"))
      return ['configurar:chave', 'properties:id', 'settings:key', 'users:id']
        .map((s) => { const [table_name, column_name] = s.split(':');
          return { table_name, column_name }; });
    if (query.includes("'FOREIGN KEY'")) return [];
    if (query.includes('json_agg')) {
      assert.ok(!/select id, name, email, password/.test(query), 'senha fora do export');
      assert.ok(!query.includes('from configurar'), 'configurar fora');
      return [
        { tabela: 'properties', linhas: [{ id: 'i1', title: 'Galpão (exemplo)' }] },
        { tabela: 'settings', linhas: [{ key: 'modo_producao', value: '0' }] },
        { tabela: 'users', linhas: [] },
      ];
    }
    if (query.includes('count(*)::int as n'))
      return [{ tabela: 'properties', n: 8 }, { tabela: 'settings', n: 1 },
        { tabela: 'users', n: 0 }];
    if (query.includes("key = 'backup_last_export'")) return [];
    if (query.startsWith('insert into settings')) return [];
    if (query.startsWith('insert into ') && query.includes('do nothing'))
      return [{ id: 'novo' }];
    if (query.startsWith('update ')) return [{ id: 'existente' }];
    if (query.includes('from users')) return [];
    throw new Error('SQL inesperado: ' + query);
  };
  const json = (status, corpo) => new Response(JSON.stringify(corpo),
    { status, headers: { 'Content-Type': 'application/json' } });
  const neg = criarNegocio({ sqlNeon: sql, json,
    erro: (status, msg) => Object.assign(new Error(msg), { status }),
    b64: (buf) => Buffer.from(buf).toString('base64'),
    deB64: (s) => Uint8Array.from(Buffer.from(s, 'base64')),
    criarBackup });
  const env = { DATABASE_URL: 'postgres://falso', ADMIN_TOKEN: 'token-teste' };
  const chamar = async (corpo, cab) => {
    const r = await neg.tratarNegocio(
      new Request('http://x/api/backup', { method: 'POST',
        headers: { 'Content-Type': 'application/json', ...(cab || {}) },
        body: JSON.stringify(corpo) }),
      env, new URL('http://x/api/backup'), '/api/backup')
      .catch((e) => ({ status: e.status,
        json: async () => ({ erro: e.message }) }));
    return { status: r.status, d: await r.json() };
  };
  return { chamar, registro };
}

(async () => {
  await ok('desenvolvimento: acesso direto abre, sem nada recusa', async () => {
    const { chamar } = montar(false);
    let r = await chamar({ action: 'status' });
    assert.strictEqual(r.status, 401);
    r = await chamar({ action: 'status' }, { 'X-Acesso-Direto': '1' });
    assert.strictEqual(r.status, 200);
    assert.deepStrictEqual(r.d.tables.map((t) => t.table),
      ['properties', 'settings', 'users']);
    assert.strictEqual(r.d.total_rows, 9);
    assert.strictEqual(r.d.vencido, true, 'nunca feito = vencido');
  });

  await ok('produção: acesso direto não vale, token vale', async () => {
    const { chamar } = montar(true);
    let r = await chamar({ action: 'status' }, { 'X-Acesso-Direto': '1' });
    assert.strictEqual(r.status, 401);
    r = await chamar({ action: 'status' },
      { Authorization: 'Bearer token-teste' });
    assert.strictEqual(r.status, 200);
  });

  await ok('export: sem configurar nem password, registra a data', async () => {
    const { chamar, registro } = montar(false);
    const r = await chamar({ action: 'export' },
      { Authorization: 'Bearer token-teste' });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.d.payload.app, 'invistatop01-backup');
    assert.ok(!('configurar' in r.d.payload.tables));
    assert.ok(!JSON.stringify(r.d.payload).includes('password'));
    assert.ok(registro.some((q) => q.query.startsWith('insert into settings')));
  });

  await ok('import: por id, sem apagar, senha não volta', async () => {
    const { chamar, registro } = montar(false);
    const payload = { app: 'invistatop01-backup', tables: {
      configurar: [{ chave: 'ADMIN_TOKEN', valor: 'x' }],
      users: [{ id: 'u1', name: 'Ana', email: 'a@a', password: 'hash' }],
      properties: [{ id: 'i1', title: 'Galpão 2 (exemplo)' }],
    } };
    const r = await chamar({ action: 'import', payload },
      { Authorization: 'Bearer token-teste' });
    assert.strictEqual(r.status, 200);
    assert.deepStrictEqual(r.d.ignoradas, ['configurar']);
    assert.ok(!registro.some((q) => /delete|truncate/i.test(q.query)));
    const ins = registro.find((q) => q.query.includes('into users'));
    assert.strictEqual(JSON.parse(ins.params[0])[0].password,
      'backup-sem-senha-redefinir');
    const upd = registro.find((q) => q.query.startsWith('update users'));
    assert.ok(!upd.query.includes('password'));
  });

  console.log('\n' + passou + ' testes passaram.');
})().catch((e) => { console.error('FALHOU:', e); process.exit(1); });
