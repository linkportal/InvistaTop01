#!/usr/bin/env node
// Publica o Worker preservando secrets/bindings e reaplicando
// DATABASE_URL/ADMIN_TOKEN lidos por dentro da configurar A–F do
// projeto Neon deste sistema. Nenhum valor é impresso ou gravado.
// Uso: node framework-renato/api/gerar-worker.cjs && node publicar.cjs
'use strict';
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const CONFIG_PUB = {"raiz": __dirname, "configurar": "framework-renato/api/configurar.cjs", "neon": "framework-renato/api/neon.cjs", "neonAjudante": "../framework-renato/ferramentas/neon-conector.py", "neonProjetoId": "nameless-smoke-76332046", "neonProjeto": "invista-top", "neonBanco": "neondb", "worker": "invistatop01", "workerArquivo": "framework-renato/api/worker.js", "versao": "0.8.1", "url": "https://invistatop01.linkportal.workers.dev", "paginasConferir": ["/admin", "/admin-configuracoes.html"]};
const RAIZ = CONFIG_PUB.raiz;
const { descriptografar } = require(path.join(RAIZ, CONFIG_PUB.configurar));
const { sqlNeon } = require(path.join(RAIZ, CONFIG_PUB.neon));
const NEON_AJUDANTE = path.join(RAIZ, CONFIG_PUB.neonAjudante);

function neonApi(metodo, caminho) {
  const r = spawnSync('python3', [NEON_AJUDANTE], {
    input: JSON.stringify({ metodo, caminho }),
    encoding: 'utf8', timeout: 120000, maxBuffer: 8 * 1024 * 1024 });
  let saida = null;
  try { saida = JSON.parse(r.stdout); } catch { /* abaixo */ }
  if (!saida || saida.status >= 400)
    throw new Error('Neon HTTP ' + (saida && saida.status));
  return saida.dados;
}

async function uriDoBanco() {
  const lista = neonApi('GET', '/projects?limit=100');
  const projeto = (lista.projects || []).find((p) =>
    p.id === CONFIG_PUB.neonProjetoId || p.name === CONFIG_PUB.neonProjeto);
  if (!projeto) throw new Error('projeto Neon não encontrado: ' +
    (CONFIG_PUB.neonProjetoId || CONFIG_PUB.neonProjeto));
  const branches = neonApi('GET',
    '/projects/' + projeto.id + '/branches').branches || [];
  const branch = branches.find((b) => b.primary) || branches[0];
  const bancos = neonApi('GET', '/projects/' + projeto.id +
    '/branches/' + branch.id + '/databases').databases || [];
  const banco = bancos.find((b) => b.name === CONFIG_PUB.neonBanco) || bancos[0];
  const q = '?branch_id=' + encodeURIComponent(branch.id) +
    '&database_name=' + encodeURIComponent(banco.name) +
    '&role_name=' + encodeURIComponent(banco.owner_name || 'neondb_owner');
  const d = neonApi('GET', '/projects/' + projeto.id + '/connection_uri' + q);
  if (!d.uri) throw new Error('Neon não devolveu connection string');
  return d.uri;
}

async function lerConfigurar(uri) {
  const rows = await sqlNeon({ DATABASE_URL: uri },
    'select chave, valor from configurar', []);
  const mapa = {};
  for (const r of rows)
    if (r.valor) {
      try { mapa[r.chave] = await descriptografar({ DATABASE_URL: uri }, r.valor); }
      catch { mapa[r.chave] = null; }
    }
  return mapa;
}

async function cf(conta, token, metodo, caminho, corpo, form) {
  const r = await fetch('https://api.cloudflare.com/client/v4/accounts/' +
    conta + caminho, {
      method: metodo,
      headers: Object.assign({ Authorization: 'Bearer ' + token },
        form ? {} : { 'Content-Type': 'application/json' }),
      body: form || (corpo === undefined ? undefined : JSON.stringify(corpo)),
    });
  const d = await r.json().catch(() => ({}));
  if (!r.ok || d.success === false)
    throw new Error('Cloudflare ' + metodo + ' ' + caminho + ': ' +
      ((d.errors && d.errors[0] && d.errors[0].message) || ('HTTP ' + r.status)));
  return d;
}

async function principal() {
  const uri = await uriDoBanco();
  const cfg = await lerConfigurar(uri);
  for (const nome of ['ADMIN_TOKEN', 'DATABASE_URL',
      'CLOUDFLARE_API_TOKEN', 'CLOUDFLARE_ACCOUNT_ID'])
    if (!cfg[nome]) throw new Error('configurar sem ' + nome);
  const conta = cfg.CLOUDFLARE_ACCOUNT_ID;
  const token = cfg.CLOUDFLARE_API_TOKEN;
  const codigo = fs.readFileSync(path.join(RAIZ, CONFIG_PUB.workerArquivo || 'worker.js'), 'utf8');

  const form = new FormData();
  form.append('metadata', new Blob([JSON.stringify({
    main_module: 'worker.js', compatibility_date: '2025-01-01',
    keep_bindings: ['secret_text', 'service'] })],
    { type: 'application/json' }));
  form.append('worker.js', new Blob([codigo],
    { type: 'application/javascript+module' }), 'worker.js');
  await cf(conta, token, 'PUT', '/workers/scripts/' + CONFIG_PUB.worker,
    undefined, form);
  for (const nome of ['DATABASE_URL', 'ADMIN_TOKEN'])
    await cf(conta, token, 'PUT',
      '/workers/scripts/' + CONFIG_PUB.worker + '/secrets',
      { name: nome, text: cfg[nome], type: 'secret_text' });
  await cf(conta, token, 'POST',
    '/workers/scripts/' + CONFIG_PUB.worker + '/subdomain', { enabled: true });
  const url = CONFIG_PUB.url;
  console.log('Worker publicado: ' + url);

  // Verificação ao vivo (sem gravar dado de teste).
  const esperar = async (fn) => {
    let ultimo;
    for (let i = 0; i < 15; i++) {
      try { return await fn(); } catch (e) {
        ultimo = e; await new Promise((res) => setTimeout(res, 3000));
      }
    }
    throw ultimo;
  };
  const health = await esperar(async () => {
    const r = await fetch(url + '/api/health');
    const d = await r.json();
    if (!r.ok || d.database !== 'neon conectado' ||
        d.versao !== CONFIG_PUB.versao)
      throw new Error('health ainda não verde: ' + JSON.stringify(d));
    return d;
  });
  console.log('health ao vivo: ' + JSON.stringify(health));

  const modo = await (await fetch(url + '/api/admin/modo')).json();
  console.log('modo ao vivo: ' + JSON.stringify(modo));
  if (modo.producao !== false || modo.acesso_direto !== true)
    throw new Error('esperado desenvolvimento com acesso direto; veio ' +
      JSON.stringify(modo));

  const imoveis = await (await fetch(url + '/api/properties')).json();
  console.log('imóveis ao vivo: ' + (Array.isArray(imoveis) ? imoveis.length : '?'));
  if (!Array.isArray(imoveis) || imoveis.length !== 8)
    throw new Error('esperado 8 imóveis; veio ' +
      JSON.stringify(imoveis).slice(0, 200));

  // Backup padrão Motos03 ao vivo: status com acesso direto
  // (contagens só) e recusa sem Admin. Export é o pacote completo.
  const semAdmin = await fetch(url + '/api/backup', { method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action: 'status' }) });
  console.log('backup sem Admin (esperado 401): HTTP ' + semAdmin.status);
  if (semAdmin.status !== 401) throw new Error('backup abriu sem Admin!');
  const bk = await fetch(url + '/api/backup', { method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Acesso-Direto': '1' },
    body: JSON.stringify({ action: 'status' }) });
  const bkDados = await bk.json();
  console.log('backup status ao vivo: HTTP ' + bk.status + ' tabelas=' +
    bkDados.total_tables + ' registros=' + bkDados.total_rows +
    ' vencido=' + bkDados.vencido + ' ultimo=' +
    (bkDados.ultimo_backup ? bkDados.ultimo_backup.at : 'nunca'));
  if (!bk.ok || !bkDados.total_tables ||
      bkDados.tables.some((t) => t.table === 'configurar'))
    throw new Error('backup status falhou: ' + JSON.stringify(bkDados));
  const zip = await fetch(url + '/api/backup/codigo',
    { redirect: 'manual' });
  console.log('backup código zip (esperado 302): HTTP ' + zip.status);
  if (zip.status !== 302) throw new Error('zip do código não redirecionou');

  if (imoveis.some((p) => p.exemplo || /\(exemplo\)/i.test(p.title || '') ||
      /^exemplo fict/i.test(p.description || '')))
    throw new Error('vitrine pública ainda mostra aviso de exemplo');
  const paginaInicial = await (await fetch(url + '/')).text();
  if (/deployBtn|deploySite|>\s*EXEMPLO\s*</i.test(paginaInicial))
    throw new Error('área de clientes ainda mostra Deploy/EXEMPLO');
  console.log('área de clientes sem Deploy e imóveis sem aviso exemplo: OK');
  for (const pagina of CONFIG_PUB.paginasConferir) {
    const html = await (await fetch(url + pagina)).text();
    console.log('página ' + pagina + ': backup=' +
      html.includes('page-backup') + ' tamanho=' + html.length);
  }
  console.log('Verificação ao vivo OK — ' + CONFIG_PUB.worker + ' ' +
    CONFIG_PUB.versao);
}

principal().catch((e) => { console.error('ERRO:', e.message); process.exit(1); });
