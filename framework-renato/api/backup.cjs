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

if (typeof module !== 'undefined' && module.exports)
  module.exports = { criarBackup };
