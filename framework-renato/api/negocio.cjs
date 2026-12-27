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

if (typeof module !== 'undefined' && module.exports)
  module.exports = { criarNegocio };
