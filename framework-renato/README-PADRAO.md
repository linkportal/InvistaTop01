# InvistaTop01 no padrao Renato — Admin de Configuracoes

Encaixe feito em 2026-12-23, sem quebrar o que esta no ar (Worker invistatop01 estatico + GitHub Pages).
Nada do site atual foi alterado: so entraram arquivos novos
(`admin-configuracoes.html` na raiz e esta pasta `framework-renato/`),
mais o encaixe local descrito abaixo.

## O que ja esta pronto

- Tabela `configurar` criada no projeto Neon **invista-top** (estrutura
  padrao: `chave`, `valor`, `atualizado_em`), com os 6 itens A-F so
  com os nomes, sem nenhum valor:
  A) ADMIN_TOKEN  B) DATABASE_URL  C) NEON_API_KEY
  D) CLOUDFLARE_API_TOKEN  E) CLOUDFLARE_ACCOUNT_ID  F) PASTA_BACKUP
- Tela `admin-configuracoes.html` (raiz do repo): chaves uma por vez,
  cada uma com seu Salvar e "Onde pegar", mostra so
  configurada/nao configurada, valor nunca aparece de volta, erro
  fixo e copiavel, botao **Aplicar nas plataformas**.
- API `framework-renato/api/worker.js`: Worker `invistatop01-api` com
  `/api/configurar` (GET estados, POST uma chave, POST aplicar).
  Copias do framework em `framework-renato/api/configurar.cjs` e
  `neon.cjs` (fonte: repo Template-padrao, pasta framework-renato).
- Backend local ligado: `backend/routes/configurar.js` montada em
  `/api/configurar` no `backend/server.js` (2 linhas). Rodando o
  backend como sempre (`node backend/server.js`, com `DATABASE_URL`
  no `.env` dele), a tela abre em
  http://localhost:3000/admin-configuracoes.html ja funcionando.
  O Worker estatico atual e o GitHub Pages nao foram tocados; a API
  na nuvem sera o Worker novo `invistatop01-api`.

## Passo de publicacao que falta (1 vez)

A tela precisa da API no ar. O Worker ainda nao foi publicado porque
os tokens Cloudflare guardados estavam invalidos. Com um token
valido (permissao Workers Scripts: Edit), publica assim:

1. `npx wrangler deploy -c framework-renato/wrangler.toml`
   (cria o Worker `invistatop01-api`; nao mexe no site atual)
2. Cadastrar os 3 secrets iniciais do Worker (uma vez so, na tela do
   Cloudflare ou por comando): `DATABASE_URL` (endereco do banco
   Neon invista-top), `ADMIN_TOKEN` (o token que voce inventar) e
   `CHAVE_INTERNA` (outro texto forte, so p/ criptografar).
3. Abrir a tela apontando p/ a API:
   `admin-configuracoes.html?api=https://invistatop01-api.linkportal.workers.dev`
   (ela guarda o endereco; das proximas vezes abre direto).
4. Preencher as chaves A-F, uma por vez, e clicar
   **Aplicar nas plataformas** — dai em diante o sistema grava os
   segredos no Cloudflare sozinho, sem clique manual la.

Chave nunca vai para o chat nem para o codigo. Valor guardado
criptografado (AES-256-GCM) na tabela Configurar deste projeto.

## Atualizacao 2026-12-24 — site ligado a API (0.2.0), falta so o token D

- Front publicado apontando para a API: `index.html`, `admin.html` e
  `admin-configuracoes.html` chamam
  `https://invistatop01-api.linkportal.workers.dev/api` (em localhost
  continua usando o backend local). O dominio invista.top hoje e uma
  vitrine separada (Wix); o site deste repo roda no Worker estatico
  `invistatop01` e no GitHub Pages, os dois republicam do push.
- Worker `invistatop01-api` 0.2.0 publicado (sem nenhum secret ainda):
  alem da Configurar, tem as rotas do site — `/api/properties`,
  `/api/auth/*`, `/api/investments`, `/api/dividends`,
  `/api/transactions`, `/api/admin/*` — lendo/gravando no Neon
  invista-top. Testado local contra o banco real (leitura): health
  "neon conectado", properties `[]` (tabela vazia), dashboard zerado.
- Banco Neon invista-top (`neondb`): 7 tabelas — `configurar` com
  A/B/C/E/F preenchidas criptografadas e D vazio; `users`,
  `properties`, `investments`, `dividends`, `transactions` e
  `settings` vazias (0 linhas). Nada foi apagado nem semeado.
- Sem o secret `DATABASE_URL` no Worker, o health responde
  "sem DATABASE_URL" e as rotas do site respondem 503 explicando —
  o site abre igual a antes (lista de imoveis vazia), nao quebra.
- Durante esta ligacao o secret `DATABASE_URL` foi aplicado no
  `invistatop01-api` (health ao vivo: "neon conectado", `/api/properties`
  responde `[]` do banco real). Falta so o secret `ADMIN_TOKEN` no
  Worker — o Aplicar nas plataformas grava os dois quando o token
  Cloudflare D estiver salvo; sem ele, a tela de Configuracoes usa o
  token guardado na tabela e a sessao do site usa a DATABASE_URL
  como chave de assinatura.

## Atualizacao 2026-12-27 — Worker unico invistatop01 0.3.0 + imoveis de exemplo

- Site e API no MESMO Worker `invistatop01`
  (https://invistatop01.linkportal.workers.dev/): raiz, `/admin.html`,
  `/admin-configuracoes.html` e `/api/*` (health 0.3.0, "neon conectado").
  Secrets `DATABASE_URL`/`ADMIN_TOKEN` gravados nele pelo
  **Aplicar nas plataformas** (workerNome do codigo agora e
  `invistatop01`), valores nunca exibidos.
- Front nao chama mais o `invistatop01-api`: em `*.workers.dev` e
  localhost usa a API da propria origem; no GitHub Pages chama
  `https://invistatop01.linkportal.workers.dev/api`.
- Imoveis recuperados: os 8 imoveis ficticios do backup local de
  05/12/2026 (`_Bak/bak 2026.12.05`, pasta "( imoveis ficticios do IA )",
  mesmos do `backend/seed.js`) foram semeados no Neon invista-top,
  marcados "(exemplo)" no titulo e na descricao. `/api/properties`
  responde os 8. Usuario/saldo do backup NAO foram migrados (users=0).
- `invistatop01-api` NAO foi desligado: recebe o mesmo codigo 0.3.0
  como alias porque o Dinka02 ainda le
  `invistatop01-api.../api/properties`. Desligar so quando nada
  depender dele (atualizar o Dinka02 para o endereco sem -api antes).

## Atualizacao 2026-12-27 — API generica + objetos 0.5.0

- Migrado para a API generica do framework-renato onde coube, sem
  quebrar rota: `framework-renato/api/generica.cjs` (+ copias
  `neon/configurar/nucleo.cjs`) serve `/api/configurar` (A-F, estado
  sem valor abre sem token; salvar/aplicar so com token Admin),
  `/api/dados/properties` (unica tabela na porta generica, leitura
  publica, escrita Admin — `users`/investimentos/saldos fora dela) e
  objetos com metodos proprios em `/api/objeto/:nome/:metodo`
  (registro `/api/objetos`): `Imoveis.listar`/`Imoveis.detalhe`
  publicos e `Resumo.geral` so Admin — ver `api/objetos.cjs`.
- Rotas do site intactas em `api/negocio.cjs` (extraidas do worker
  monolitico, incluindo a marcacao "(exemplo)" da 0.4.0 local):
  `/api/properties`, auth, investimentos, dividendos, transacoes,
  admin. Health/versao/site com o mesmo formato de antes.
- `worker.js` agora e gerado: `node framework-renato/api/gerar-worker.cjs`
  (paginas index/admin/admin-configuracoes embutidas do repo).
  Testes: `node test/teste-generica.cjs` (8, sem banco real).
- Worker `invistatop01` 0.5.0 publicado preservando secrets
  DATABASE_URL/ADMIN_TOKEN (keep_bindings) e verificado ao vivo:
  health neon conectado, 8 imoveis em `/api/properties`,
  `/api/objeto/Imoveis/listar` e `/api/dados/properties`,
  configurar A-F configuradas, Resumo sem token 401.
  `invistatop01-api` continua desligado (script preservado).

## Atualizacao 2026-12-27 — Backup padrao Motos03 0.8.0 + fim do -api e do build Git

- Tela **Backup** no Admin (`/admin`, menu Sistema) + rota
  `POST /api/backup` (`framework-renato/api/backup.cjs`, ligado no
  `negocio.cjs`): exporta todas as tabelas de dados do Neon
  invista-top menos `configurar` (chaves A–F) e credenciais
  (`users.password` fora); restaura por id sem apagar nada (senha
  atual nunca sobrescrita); status com contagens e aviso de backup
  vencido apos 7 dias (`settings/backup_last_export`); botao
  "Baixar codigo (.zip)" do GitHub. Acesso: token Admin, acesso
  direto em desenvolvimento ou login de administrador; producao
  sem acesso direto. Pacote completo na maquina do Renato em
  `InvistaTop01\_Bak\backup-completo-2026-12-27\` (BD, zip,
  schema, COMO-RESTAURAR.md, MANIFESTO.md). Testes:
  `node test/teste-backup.cjs` + `node test/teste-generica.cjs`.
  Publicar: `node framework-renato/api/gerar-worker.cjs &&
  node publicar.cjs` (preserva secrets, verifica ao vivo).
- Build do Cloudflare (Workers Builds, integracao GitHub) falhava
  desde 14/12/2026 em todo push: o clone quebrava em "error
  occurred while updating repository submodules" por causa do
  gitlink `_Bak/bak 2026.12.05` (mode 160000) sem `.gitmodules`;
  alem disso nao havia `wrangler.toml` na raiz e o unico existente
  apontava para o antigo `invistatop01-api`. Correcao: integracao
  Git duplicada desligada (a publicacao e da automacao via API,
  preservando secrets), `wrangler.toml` na raiz documentando o
  Worker oficial `invistatop01` e o de `framework-renato/`
  corrigido para o mesmo nome. O Worker oficial NAO foi eliminado.
- `invistatop01-api` eliminado em 27/12/2026 apos conferir: rota
  (subdomain) ja desligada, nenhuma rota, nenhum service binding
  de outro Worker apontando para ele (o Dinka02 usa
  `API_INVISTATOP01` -> `invistatop01`) e site oficial 200 antes e
  depois. Nao recrie o "-api".
