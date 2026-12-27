# Como restaurar o backup — InvistaTop01

Backup padrão Motos03 (desde a 0.8.0, 27/12/2026). O pacote completo
fica na máquina do Renato em
`InvistaTop01\_Bak\backup-completo-AAAA-MM-DD\` com: arquivo do banco
(`.json`), zip do código, `schema.sql`, este `COMO-RESTAURAR.md` e
`MANIFESTO.md` (contagens + SHA-256).

## O que entra e o que fica fora

- Entra: todas as tabelas de dados do Neon invista-top (properties,
  users, investments, dividends, transactions, settings).
- Fica fora, de propósito: a tabela `configurar` (chaves A–F — elas
  se recadastram em Admin → Configurações), a coluna `password` dos
  usuários e qualquer outra credencial, tabelas de sessão e, na
  `settings`, qualquer chave com cara de segredo.

## Restaurar os dados (caminho normal)

1. Abra o Admin: https://invistatop01.linkportal.workers.dev/admin
   (em desenvolvimento o botão de acesso direto entra sem senha; em
   produção, entre com o token do Admin, letra A, ou email/senha de
   administrador).
2. Na tela **Backup** (menu Sistema), escolha o arquivo `.json` do
   pacote e clique **Restaurar**. Confirme.
3. A restauração entra **por id, sem apagar nada**: registro que já
   existe é atualizado nos campos do arquivo, registro novo entra.
   Senha atual nunca é sobrescrita; usuário novo restaurado nasce
   sem senha utilizável e precisa redefinir a senha.
4. Confira o resumo na tela (novos/atualizados por tabela), as
   contagens da tela Backup e os imóveis no site.

## Restaurar o código

1. Descompacte o zip do código do pacote (ou baixe de novo pelo
   botão "Baixar código (.zip)" do Admin / GitHub
   `linkportal/InvistaTop01`).
2. Gere e publique o Worker oficial `invistatop01` preservando os
   secrets:
   `node framework-renato/api/gerar-worker.cjs && node publicar.cjs`
   (a automação lê a `configurar` A–F e reaplica
   `DATABASE_URL`/`ADMIN_TOKEN` como secrets — nenhum valor no código).
   Não recrie o antigo `invistatop01-api`: ele foi absorvido e
   eliminado em 27/12/2026; site e API vivem no mesmo Worker.
3. Confira https://invistatop01.linkportal.workers.dev/api/health
   (versão + "neon conectado") e a raiz do site.

## Banco novo do zero (só se o Neon se perder)

1. Crie o projeto/banco no Neon e rode o `schema.sql` do pacote
   nele (cria as tabelas, chaves primárias e ligações).
2. Recadastre as chaves A–F em Admin → Configurações (uma por vez,
   cada uma com seu Salvar) e clique **Aplicar nas plataformas**.
3. Restaure o `.json` pela tela Backup, como acima.

## Rotina

A tela Backup avisa quando o último backup passou de **7 dias**
(ou nunca foi feito). Baixe um novo e guarde na pasta da letra F
(`PASTA_BACKUP`), numa subpasta `backup-completo-AAAA-MM-DD`.
