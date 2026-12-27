// Gera o worker.js do InvistaTop01 (site + API no mesmo Worker
// `invistatop01`, sem "-api"): API genérica do framework-renato
// (health/versão/configurar A–F/dados/objetos — cópias nesta pasta)
// + rotas de negócio (negocio.cjs, sem mudança de rota) + páginas
// do repo embutidas (gzip/base64). Uso: node gerar-worker.cjs
// Secrets do Worker (nunca no código): DATABASE_URL, ADMIN_TOKEN —
// aplicados pelo botão Aplicar a partir da configurar A–F.
'use strict';
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const VERSAO = '0.8.1';
const RAIZ = path.join(__dirname, '..', '..');

function embutir(arquivo, nome, retorno) {
  const codigo = fs.readFileSync(path.join(__dirname, arquivo), 'utf8')
    .replace(/if \(typeof module !== 'undefined'[\s\S]*$/, '');
  return 'const ' + nome + ' = (() => {\n' + codigo +
    '\nreturn ' + retorno + ';\n})();\n';
}

function paginasDados() {
  const paginas = {};
  for (const nome of ['index.html', 'admin.html', 'admin-configuracoes.html'])
    paginas[nome] = fs.readFileSync(path.join(RAIZ, nome), 'utf8');
  return zlib.gzipSync(Buffer.from(JSON.stringify(paginas), 'utf8'))
    .toString('base64');
}

function montarWorker() {
  return '// invistatop01 ' + VERSAO + ' — site InvistaTop + API genérica' +
    ' (framework-renato) + negócio, no MESMO Worker (sem -api).\n' +
    '// Gerado por framework-renato/api/gerar-worker.cjs. Não edite aqui:\n' +
    '// edite negocio.cjs/objetos.cjs/páginas e gere de novo.\n' +
    '// Secrets: DATABASE_URL e ADMIN_TOKEN (Aplicar nas plataformas).\n' +
    embutir('neon.cjs', '__neon', '{ sqlNeon }') +
    embutir('configurar.cjs', '__configurar',
      '{ criarConfigurar, lojaSql, json, erro, b64, deB64 }') +
    embutir('nucleo.cjs', '__nucleo', '{ criarApi }') +
    embutir('generica.cjs', '__generica', '{ criarApiGenerica }') +
    embutir('objetos.cjs', '__objetos', '{ objetos }') +
    embutir('backup.cjs', '__backup', '{ criarBackup }') +
    embutir('negocio.cjs', '__negocio', '{ criarNegocio }') +
    'const __sqlNeon = __neon.sqlNeon;\n' +
    'const __json = __configurar.json;\n' +
    'const __neg = __negocio.criarNegocio({ sqlNeon: __sqlNeon,' +
    ' json: __json, erro: __configurar.erro,' +
    ' b64: __configurar.b64, deB64: __configurar.deB64,' +
    ' criarBackup: __backup.criarBackup });\n' +
    'const __VERSAO = __neg.VERSAO;\n' +
    // Genérica: configurar A–F, dados (properties só Admin, para a
    // marca interna de exemplo não vazar) e objetos Imoveis/Resumo. users/investments/etc. fora de
    // /api/dados de propósito (senha/saldo nunca pela porta genérica).
    'const __api = __generica.criarApiGenerica({\n' +
    "  servico: 'invistatop01', versao: __VERSAO,\n" +
    "  tabelas: ['properties'], publicas: [],\n" +
    '  objetos: __objetos.objetos,\n' +
    '}, { criarApi: __nucleo.criarApi,' +
    ' criarConfigurar: __configurar.criarConfigurar,' +
    ' lojaSql: __configurar.lojaSql, sqlNeon: __sqlNeon });\n' +
    'const PAGINAS_DADOS = ' + JSON.stringify(paginasDados()) + ';\n' +
    'let paginasCache = null;\n' +
    'async function paginasSite() {\n' +
    '  if (!paginasCache) {\n' +
    '    const bytes = Uint8Array.from(atob(PAGINAS_DADOS), (c) => c.charCodeAt(0));\n' +
    "    const fluxo = new Response(bytes).body.pipeThrough(new DecompressionStream('gzip'));\n" +
    '    paginasCache = JSON.parse(await new Response(fluxo).text());\n' +
    '  }\n  return paginasCache;\n}\n' +
    "const ROTAS_SITE = { '/': 'index.html', '/index.html': 'index.html'," +
    " '/admin': 'admin.html', '/admin.html': 'admin.html'," +
    " '/admin-configuracoes.html': 'admin-configuracoes.html' };\n" +
    'export default {\n  async fetch(req, env) {\n' +
    '    const url = new URL(req.url);\n' +
    "    const caminho = url.pathname.replace(/\\/+$/, '') || '/';\n" +
    '    try {\n' +
    "      if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: {\n" +
    "        'Access-Control-Allow-Origin': '*',\n" +
    "        'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Admin-Token, X-Acesso-Direto',\n" +
    "        'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS' } });\n" +
    "      if (caminho === '/api/versao')\n" +
    "        return __json(200, { servico: 'invistatop01', versao: __VERSAO," +
    " site: 'https://invistatop01.linkportal.workers.dev/' });\n" +
    "      if (ROTAS_SITE[caminho] && (req.method === 'GET' || req.method === 'HEAD')) {\n" +
    '        const html = (await paginasSite())[ROTAS_SITE[caminho]];\n' +
    "        if (html) return new Response(req.method === 'HEAD' ? null : html, { headers: {\n" +
    "          'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' } });\n" +
    '      }\n' +
    "      if (caminho === '/api/health') {\n" +
    '        if (!env.DATABASE_URL) return __json(200, { ok: true,' +
    " servico: 'invistatop01', versao: __VERSAO, database: 'sem DATABASE_URL' });\n" +
    '        try {\n' +
    "          await __sqlNeon(env, 'select 1 as ok', []);\n" +
    "          return __json(200, { ok: true, servico: 'invistatop01'," +
    " versao: __VERSAO, database: 'neon conectado' });\n" +
    '        } catch (e) {\n' +
    "          return __json(503, { ok: false, servico: 'invistatop01'," +
    " versao: __VERSAO, database: 'erro ao conectar', erro: e.message });\n" +
    '        }\n      }\n' +
    // Porta genérica (configurar/dados/objetos); resto é negócio.
    "      if (caminho.startsWith('/api/configurar') ||\n" +
    "          caminho === '/api/objetos' ||\n" +
    "          caminho.startsWith('/api/objeto/') ||\n" +
    "          caminho.startsWith('/api/dados/'))\n" +
    '        return await __api.tratar(req, env);\n' +
    "      if (!caminho.startsWith('/api/'))\n" +
    "        return __json(404, { erro: 'Rota não encontrada: ' + caminho," +
    " error: 'Rota não encontrada: ' + caminho });\n" +
    '      if (!env.DATABASE_URL) return __json(503, {\n' +
    "        erro: 'Banco de dados ainda não ligado: falta aplicar o secret DATABASE_URL neste Worker ' +\n" +
    "          '(salvar o token Cloudflare na letra D da Configurar e clicar Aplicar nas plataformas).',\n" +
    "        error: 'Banco de dados ainda não ligado: falta aplicar o secret DATABASE_URL neste Worker ' +\n" +
    "          '(salvar o token Cloudflare na letra D da Configurar e clicar Aplicar nas plataformas).' });\n" +
    '      return await __neg.tratarNegocio(req, env, url, caminho);\n' +
    '    } catch (e) {\n' +
    "      return __json(e.status || 500, { erro: e.message || 'Erro interno'," +
    " error: e.message || 'Erro interno' });\n" +
    '    }\n  },\n};\n';
}

if (require.main === module) {
  const codigo = montarWorker();
  if (codigo.includes('module.exports'))
    throw new Error('worker gerado com module.exports (export sem guarda typeof module)');
  fs.writeFileSync(path.join(__dirname, 'worker.js'), codigo);
  console.log('worker.js gerado:', codigo.length, 'bytes, versão', VERSAO);
}
module.exports = { montarWorker, VERSAO };
