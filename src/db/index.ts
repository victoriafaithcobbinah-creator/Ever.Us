import { AsyncLocalStorage } from 'node:async_hooks';
import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool, PoolClient, QueryResult } from 'pg';
import * as schema from './schema.ts';

declare global {
  var _postgresPool: Pool | undefined;
}

export interface RlsContext {
  userId: string | null;
  coupleId: string | null;
  bypass?: boolean;
}

export const rlsContextStorage = new AsyncLocalStorage<RlsContext>();

export function runWithRlsContext<T>(ctx: RlsContext, fn: () => T): T {
  return rlsContextStorage.run(ctx, fn);
}

export function withRlsBypass<T>(fn: () => Promise<T>): Promise<T> {
  return rlsContextStorage.run({ userId: null, coupleId: null, bypass: true }, async () => await fn());
}

const poolTelemetry = {
  totalQueries: 0,
  slowQueries: 0,
  poolErrors: 0,
  totalDurationMs: 0,
};


export const createPool = () => {
  if (!global._postgresPool) {
    const maxConnections = Math.max(
      5,
      Math.min(20, Number(process.env.DB_POOL_MAX || 10))
    );

    const minConnections = Math.max(
      0,
      Math.min(maxConnections, Number(process.env.DB_POOL_MIN || 1))
    );

    global._postgresPool = new Pool({
      host: process.env.SQL_HOST,
      port: Number(process.env.SQL_PORT || 10502),
      user: process.env.SQL_USER,
      password: process.env.SQL_PASSWORD,
      database: process.env.SQL_DB_NAME,
      ssl: {
        ca: process.env.SQL_SSL_CA,
        rejectUnauthorized: true,
      },
      max: maxConnections,
      min: minConnections,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 10000,
      maxUses: 7500,
      statement_timeout: 15000,
    });

    global._postgresPool.on('error', (err) => {
      poolTelemetry.poolErrors += 1;
      console.error('Unexpected error on idle SQL pool client:', err);
    });
  }

  return global._postgresPool;
};


export const pool = createPool();

export function getPoolMetrics() {
  return {
    maxConnections: Number(process.env.DB_POOL_MAX || 25),
    totalCount: pool.totalCount,
    idleCount: pool.idleCount,
    waitingCount: pool.waitingCount,
    totalQueries: poolTelemetry.totalQueries,
    slowQueries: poolTelemetry.slowQueries,
    poolErrors: poolTelemetry.poolErrors,
    avgQueryMs: poolTelemetry.totalQueries > 0 ? Number((poolTelemetry.totalDurationMs / poolTelemetry.totalQueries).toFixed(2)) : 0,
  };
}

async function applyTransactionRlsGucs(client: PoolClient, ctx: RlsContext | undefined) {
  await client.query(
    `SELECT set_config('app.current_user_id', $1, true), set_config('app.current_couple_id', $2, true), set_config('app.rls_bypass', $3, true)`,
    [ctx?.userId || '', ctx?.coupleId || '', ctx?.bypass ? 'on' : 'off']
  );
}

// Fail-closed RLS-enforcing PG executor compatible with drizzle-orm/node-postgres
const rlsAwareExecutor = {
  async query(queryTextOrConfig: any, values?: any): Promise<QueryResult<any>> {
    const start = Date.now();
    const ctx = rlsContextStorage.getStore();
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await applyTransactionRlsGucs(client, ctx);
      const res = values !== undefined ? await client.query(queryTextOrConfig, values) : await client.query(queryTextOrConfig);
      await client.query('COMMIT');
      const elapsed = Date.now() - start;
      poolTelemetry.totalQueries += 1;
      poolTelemetry.totalDurationMs += elapsed;
      if (elapsed > 250) poolTelemetry.slowQueries += 1;
      return res;
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  },
  async connect(): Promise<PoolClient> {
    const ctx = rlsContextStorage.getStore();
    const client = await pool.connect();
    const rawQuery = client.query.bind(client);
    const wrappedClient = Object.create(client) as PoolClient;
    wrappedClient.query = (async (queryTextOrConfig: any, values?: any) => {
      const start = Date.now();
      const sqlStr = typeof queryTextOrConfig === 'string' ? queryTextOrConfig : queryTextOrConfig?.text || '';
      const result = values !== undefined ? await rawQuery(queryTextOrConfig, values) : await rawQuery(queryTextOrConfig);
      const elapsed = Date.now() - start;
      poolTelemetry.totalQueries += 1;
      poolTelemetry.totalDurationMs += elapsed;
      if (elapsed > 250) poolTelemetry.slowQueries += 1;

      if (typeof sqlStr === 'string' && sqlStr.trim().toUpperCase() === 'BEGIN') {
        await applyTransactionRlsGucs(client, ctx);
      }
      return result;
    }) as PoolClient['query'];
    return wrappedClient;
  },
};

export const db = drizzle(rlsAwareExecutor as unknown as Pool, { schema });

export async function ensurePostgresRlsPolicies() {
  const adminUser = process.env.SQL_ADMIN_USER;
  const adminPassword = process.env.SQL_ADMIN_PASSWORD;
  const useAdminPool = Boolean(adminUser && adminPassword && process.env.SQL_HOST && process.env.SQL_DB_NAME);

  const adminPool = useAdminPool
    ? new Pool({
        host: process.env.SQL_HOST,
        user: adminUser,
        password: adminPassword,
        database: process.env.SQL_DB_NAME,
        max: 2,
        connectionTimeoutMillis: 10000,
      })
    : null;

  const client = await (adminPool || pool).connect();
  try {
    const coupleTables = [
      'tasks',
      'task_completions',
      'location_preferences',
      'location_updates',
      'saved_places',
      'message_attachments',
      'encrypted_messages',
      'love_interactions',
      'game_sessions',
      'plans',
      'plan_updates',
      'memory_albums',
      'memories',
      'memory_comments',
      'special_dates',
      'wallpapers',
      'goals',
      'habits',
      'saved_verses',
      'spin_activities',
      'spin_history',
      'bucket_list_items',
    ];

    const allRlsTables = [...coupleTables, 'ai_messages', 'notification_preferences', 'notifications', 'wallpaper_approvals', 'couple_notes'];

    // Check if current connection owns the tables (e.g. SQL_ADMIN_USER) or if RLS is already verified
    const ownerCheck = await client.query<{ current_user: string; unowned_count: string; disabled_count: string; empty_policy_count: string }>(
      `SELECT
        current_user AS current_user,
        (SELECT count(*)::text FROM pg_tables WHERE schemaname = 'public' AND tablename = ANY($1) AND tableowner <> current_user) AS unowned_count,
        (SELECT count(*)::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relname = ANY($1) AND NOT c.relrowsecurity) AS disabled_count,
        (SELECT count(*)::text FROM pg_policies WHERE schemaname = 'public' AND tablename = ANY($1) AND qual IS NULL AND with_check IS NULL) AS empty_policy_count`,
      [allRlsTables]
    );

    const status = ownerCheck.rows[0];
    const isOwner = Number(status?.unowned_count || '0') === 0;
    const allEnabled = Number(status?.disabled_count || '0') === 0;
    const hasEmptyPolicies = Number(status?.empty_policy_count || '0') > 0;

    if (!isOwner) {
      if (allEnabled && !hasEmptyPolicies) {
        console.log(`[EverUs RLS] PostgreSQL ROW LEVEL SECURITY verified across ${allRlsTables.length} tables (role: ${status?.current_user}).`);
        return;
      }
      throw new Error(
        `PostgreSQL RLS is incomplete (disabled=${status?.disabled_count}, emptyPolicies=${status?.empty_policy_count}) and role "${status?.current_user}" is not the table owner. Set SQL_ADMIN_USER/SQL_ADMIN_PASSWORD or apply RLS as table owner.`
      );
    }

    for (const table of coupleTables) {
      await client.query(`ALTER TABLE "${table}" ENABLE ROW LEVEL SECURITY;`);
      await client.query(`ALTER TABLE "${table}" FORCE ROW LEVEL SECURITY;`);
      await client.query(`DROP POLICY IF EXISTS "everus_couple_isolation" ON "${table}";`);
      await client.query(`
        CREATE POLICY "everus_couple_isolation" ON "${table}"
        USING (
          current_setting('app.rls_bypass', true) = 'on'
          OR couple_id = NULLIF(current_setting('app.current_couple_id', true), '')
        )
        WITH CHECK (
          current_setting('app.rls_bypass', true) = 'on'
          OR couple_id = NULLIF(current_setting('app.current_couple_id', true), '')
        );
      `);
    }

    // Personal-only AI messages & notification preferences (strictly user_id isolated)
    for (const table of ['ai_messages', 'notification_preferences']) {
      await client.query(`ALTER TABLE "${table}" ENABLE ROW LEVEL SECURITY;`);
      await client.query(`ALTER TABLE "${table}" FORCE ROW LEVEL SECURITY;`);
      await client.query(`DROP POLICY IF EXISTS "everus_user_isolation" ON "${table}";`);
      await client.query(`
        CREATE POLICY "everus_user_isolation" ON "${table}"
        USING (
          current_setting('app.rls_bypass', true) = 'on'
          OR user_id = NULLIF(current_setting('app.current_user_id', true), '')
        )
        WITH CHECK (
          current_setting('app.rls_bypass', true) = 'on'
          OR user_id = NULLIF(current_setting('app.current_user_id', true), '')
        );
      `);
    }

    // Notifications: recipient only for reads, couple-scoped for writes (no overlapping SELECT policy)
    await client.query(`ALTER TABLE "notifications" ENABLE ROW LEVEL SECURITY;`);
    await client.query(`ALTER TABLE "notifications" FORCE ROW LEVEL SECURITY;`);
    await client.query(`DROP POLICY IF EXISTS "everus_notifications_select" ON "notifications";`);
    await client.query(`DROP POLICY IF EXISTS "everus_notifications_write" ON "notifications";`);
    await client.query(`DROP POLICY IF EXISTS "everus_notifications_insert" ON "notifications";`);
    await client.query(`DROP POLICY IF EXISTS "everus_notifications_update" ON "notifications";`);
    await client.query(`DROP POLICY IF EXISTS "everus_notifications_delete" ON "notifications";`);
    await client.query(`
      CREATE POLICY "everus_notifications_select" ON "notifications"
      FOR SELECT
      USING (
        current_setting('app.rls_bypass', true) = 'on'
        OR (
          couple_id = NULLIF(current_setting('app.current_couple_id', true), '')
          AND user_id = NULLIF(current_setting('app.current_user_id', true), '')
        )
      );
    `);
    await client.query(`
      CREATE POLICY "everus_notifications_insert" ON "notifications"
      FOR INSERT
      WITH CHECK (
        current_setting('app.rls_bypass', true) = 'on'
        OR couple_id = NULLIF(current_setting('app.current_couple_id', true), '')
      );
    `);
    await client.query(`
      CREATE POLICY "everus_notifications_update" ON "notifications"
      FOR UPDATE
      USING (
        current_setting('app.rls_bypass', true) = 'on'
        OR couple_id = NULLIF(current_setting('app.current_couple_id', true), '')
      )
      WITH CHECK (
        current_setting('app.rls_bypass', true) = 'on'
        OR couple_id = NULLIF(current_setting('app.current_couple_id', true), '')
      );
    `);
    await client.query(`
      CREATE POLICY "everus_notifications_delete" ON "notifications"
      FOR DELETE
      USING (
        current_setting('app.rls_bypass', true) = 'on'
        OR couple_id = NULLIF(current_setting('app.current_couple_id', true), '')
      );
    `);

    // Wallpaper approvals: scoped via parent wallpaper couple_id
    await client.query(`ALTER TABLE "wallpaper_approvals" ENABLE ROW LEVEL SECURITY;`);
    await client.query(`ALTER TABLE "wallpaper_approvals" FORCE ROW LEVEL SECURITY;`);
    await client.query(`DROP POLICY IF EXISTS "everus_wallpaper_approvals_isolation" ON "wallpaper_approvals";`);
    await client.query(`
      CREATE POLICY "everus_wallpaper_approvals_isolation" ON "wallpaper_approvals"
      USING (
        current_setting('app.rls_bypass', true) = 'on'
        OR EXISTS (
          SELECT 1 FROM wallpapers w
          WHERE w.id = wallpaper_id
          AND w.couple_id = NULLIF(current_setting('app.current_couple_id', true), '')
        )
      )
      WITH CHECK (
        current_setting('app.rls_bypass', true) = 'on'
        OR EXISTS (
          SELECT 1 FROM wallpapers w
          WHERE w.id = wallpaper_id
          AND w.couple_id = NULLIF(current_setting('app.current_couple_id', true), '')
        )
      );
    `);

    // Our Notes: enforces couple isolation + strict author-only drafts & scheduled release privacy in PostgreSQL itself
    await client.query(`ALTER TABLE "couple_notes" ENABLE ROW LEVEL SECURITY;`);
    await client.query(`ALTER TABLE "couple_notes" FORCE ROW LEVEL SECURITY;`);
    await client.query(`DROP POLICY IF EXISTS "everus_notes_select" ON "couple_notes";`);
    await client.query(`DROP POLICY IF EXISTS "everus_notes_insert" ON "couple_notes";`);
    await client.query(`DROP POLICY IF EXISTS "everus_notes_update" ON "couple_notes";`);
    await client.query(`DROP POLICY IF EXISTS "everus_notes_delete" ON "couple_notes";`);
    await client.query(`
      CREATE POLICY "everus_notes_select" ON "couple_notes"
      FOR SELECT
      USING (
        current_setting('app.rls_bypass', true) = 'on'
        OR (
          couple_id = NULLIF(current_setting('app.current_couple_id', true), '')
          AND (
            author_id = NULLIF(current_setting('app.current_user_id', true), '')
            OR (
              is_draft = 0
              AND (
                scheduled_at IS NULL
                OR scheduled_at <= to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
              )
            )
          )
        )
      );
    `);
    await client.query(`
      CREATE POLICY "everus_notes_insert" ON "couple_notes"
      FOR INSERT
      WITH CHECK (
        current_setting('app.rls_bypass', true) = 'on'
        OR (
          couple_id = NULLIF(current_setting('app.current_couple_id', true), '')
          AND author_id = NULLIF(current_setting('app.current_user_id', true), '')
        )
      );
    `);
    await client.query(`
      CREATE POLICY "everus_notes_update" ON "couple_notes"
      FOR UPDATE
      USING (
        current_setting('app.rls_bypass', true) = 'on'
        OR (
          couple_id = NULLIF(current_setting('app.current_couple_id', true), '')
          AND (
            author_id = NULLIF(current_setting('app.current_user_id', true), '')
            OR (
              is_draft = 0
              AND (
                scheduled_at IS NULL
                OR scheduled_at <= to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
              )
            )
          )
        )
      )
      WITH CHECK (
        current_setting('app.rls_bypass', true) = 'on'
        OR couple_id = NULLIF(current_setting('app.current_couple_id', true), '')
      );
    `);
    await client.query(`
      CREATE POLICY "everus_notes_delete" ON "couple_notes"
      FOR DELETE
      USING (
        current_setting('app.rls_bypass', true) = 'on'
        OR (
          couple_id = NULLIF(current_setting('app.current_couple_id', true), '')
          AND author_id = NULLIF(current_setting('app.current_user_id', true), '')
        )
      );
    `);

    console.log(`[EverUs RLS] PostgreSQL FORCE ROW LEVEL SECURITY verified across ${allRlsTables.length} tables.`);
  } finally {
    client.release();
    if (adminPool) {
      await adminPool.end().catch(() => {});
    }
  }
}
     