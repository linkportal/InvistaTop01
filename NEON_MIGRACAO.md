# InvistaTop — Migração para Neon (PostgreSQL)

## Visão geral

Este projeto foi migrado de **SQLite (sql.js)** para **Neon PostgreSQL** (@neondatabase/serverless). O Neon é um PostgreSQL serverless com branching, ideal para hospedar o backend do InvistaTop.

---

## 1. Criar projeto no Neon

1. Acesse https://console.neon.tech
2. Crie um novo projeto (ex: `invistatop`)
3. Anote a **connection string** (DATABASE_URL) — algo como:
   ```
   postgresql://neondb_owner:xxxx@ep-xxx.aws.neon.tech/dbname?sslmode=require
   ```

---

## 2. Criar o banco de dados

### Opção A: Via console SQL do Neon (recomendado)

1. No console do Neon, abra o **SQL Editor**
2. Cole o conteúdo de `backend/schema.sql` e execute
3. Isso criará todas as tabelas e índices

### Opção B: Via script de seed

```bash
cd backend
cp .env.example .env   # ou edite .env diretamente
# Edite .env e adicione sua DATABASE_URL do Neon
node seed-neon.js
```

O script `seed-neon.js` cria as tabelas e popula com 8 imóveis + usuário admin (`teste@invistatop.com` / `123456`).

---

## 3. Configurar variáveis de ambiente

Edite `backend/.env`:

```env
PORT=3000
JWT_SECRET=invistatop-secret-key-change-in-production-2026
DATABASE_URL=postgresql://user:senha@ep-xxx.aws.neon.tech/dbname?sslmode=require
```

---

## 4. Rodar localmente

```bash
cd backend
npm install
node server.js
```

O servidor estará em `http://localhost:3000`.

---

## 5. Deploy no Neon Functions (serverless)

O Neon oferece **Functions** (serverless Node.js) que rodam ao lado do banco. Você pode fazer deploy do backend lá.

Ou deploy em qualquer plataforma que suporte Node.js (Render, Railway, Vercel, etc.) configurando a `DATABASE_URL` nas variáveis de ambiente.

---

## 6. Ajustar o frontend

No `index.html`, a API aponta para `window.location.origin + '/api'`. Se o backend estiver em um domínio diferente do frontend, altere:

```javascript
const API = 'https://seu-backend.onrender.com/api'; // ou onde estiver hospedado
```

---

## Estrutura de arquivos alterados/criados

| Arquivo | Descrição |
|---------|-----------|
| `backend/database.js` | Nova camada de acesso a dados usando `@neondatabase/serverless` |
| `backend/schema.sql` | Schema SQL para executar no console do Neon |
| `backend/seed-neon.js` | Script de seed para popular o Neon |
| `backend/.env` | Variáveis de ambiente (inclui DATABASE_URL) |
| `backend/routes/auth.js` | Queries adaptadas (CURRENT_TIMESTAMP → NOW, etc.) |
| `backend/routes/admin.js` | Queries adaptadas (strftime → TO_CHAR, date() → INTERVAL) |

---

## Principais mudanças de SQL (SQLite → PostgreSQL)

| SQLite | PostgreSQL |
|--------|-----------|
| `?` placeholder | `$1, $2, $3...` (convertido automaticamente) |
| `CURRENT_TIMESTAMP` | `NOW()` |
| `date('now', '-6 months')` | `CURRENT_DATE - INTERVAL '6 months'` |
| `strftime('%Y-%m', col)` | `TO_CHAR(col, 'YYYY-MM')` |
| `"string"` (aspas duplas) | `'string'` (aspas simples) |
| `sql.js` | `@neondatabase/serverless` |
