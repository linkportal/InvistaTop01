const { neon } = require('@neondatabase/serverless');

/**
 * Converte placeholders '?' (SQLite) para '$1, $2, $3...' (PostgreSQL)
 * e extrai os parâmetros na ordem correta.
 */
function pgParams(sqlText, params = []) {
  let paramIndex = 1;
  const converted = sqlText.replace(/\?/g, () => `$${paramIndex++}`);
  return { sql: converted, params };
}

// Conecta ao Neon via DATABASE_URL (string de conexão fornecida pelo Neon)
const sql = neon(process.env.DATABASE_URL);

/**
 * Executa uma query SELECT e retorna array de objetos.
 * Aceita placeholders '?' que são convertidos para PostgreSQL.
 */
async function query(sqlText, params = []) {
  const { sql: converted, params: pgParamsArr } = pgParams(sqlText, params);
  const result = await sql(converted, pgParamsArr);
  return result.rows || [];
}

/**
 * Executa uma query e retorna o primeiro registro.
 */
async function getOne(sqlText, params = []) {
  const { sql: converted, params: pgParamsArr } = pgParams(sqlText, params);
  const result = await sql(converted, pgParamsArr);
  return (result.rows && result.rows.length > 0) ? result.rows[0] : undefined;
}

/**
 * Executa INSERT/UPDATE/DELETE.
 */
async function run(sqlText, params = []) {
  const { sql: converted, params: pgParamsArr } = pgParams(sqlText, params);
  await sql(converted, pgParamsArr);
}

/**
 * Executa múltiplas statements em uma transação.
 */
async function runTransaction(fn) {
  await sql`BEGIN`;
  try {
    const tx = {
      query: async (text, params) => {
        const { sql: c, params: p } = pgParams(text, params);
        const r = await sql(c, p);
        return r.rows || [];
      },
      getOne: async (text, params) => {
        const { sql: c, params: p } = pgParams(text, params);
        const r = await sql(c, p);
        return (r.rows && r.rows.length > 0) ? r.rows[0] : undefined;
      },
      run: async (text, params) => {
        const { sql: c, params: p } = pgParams(text, params);
        await sql(c, p);
      }
    };
    await fn(tx);
    await sql`COMMIT`;
  } catch (e) {
    try { await sql`ROLLBACK`; } catch {}
    throw e;
  }
}

async function getDb() {
  await sql`SELECT 1`;
  return { sql };
}

module.exports = { getDb, query, getOne, run, runTransaction, sql };
