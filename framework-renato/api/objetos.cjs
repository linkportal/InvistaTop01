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

if (typeof module !== 'undefined' && module.exports)
  module.exports = { objetos };
