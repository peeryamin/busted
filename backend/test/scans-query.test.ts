/* Batch 2 error handling: bad scans queries are a clean 400 (not a 500
   leaking the Zod message), 404/409 behaviour is preserved, and a store
   failure in POST /api/tasks is a sanitised 500. Real MemoryDatabase,
   real session cookie, Fastify inject. */
async function main() {
  const { MemoryDatabase } = await import('../src/db/db.js');
  const { generateSessionToken, hashSessionToken } = await import('../src/auth/session.js');
  const { scanRoutes } = await import('../src/routes/scans.js');
  const { tasksRoutes } = await import('../src/routes/tasks.js');
  const Fastify = (await import('fastify')).default;
  const { createHash, randomUUID } = await import('node:crypto');

  let failures = 0;
  const check = (name: string, ok: boolean, extra?: unknown) => {
    console.log(`${ok ? 'PASS' : 'FAIL'} ${name}`);
    if (!ok) {
      failures++;
      if (extra !== undefined) console.log('     →', extra);
    }
  };

  const db = new MemoryDatabase();
  const user = await db.createUser('owner@example.com', createHash('sha256').update('x').digest('hex'));
  const token = generateSessionToken();
  await db.createSession(user.id, hashSessionToken(token), new Date(Date.now() + 3600_000).toISOString());
  const cookie = `bs_session=${token}`;

  const queued = await db.createScan({
    userId: user.id,
    targetUrl: 'https://example.com',
    mode: 'passive',
    scope: { mode: 'page', includeSubdomains: false, excludedHosts: [], excludedPaths: [], maxRequestsPerSecond: 1 },
    authorizationId: null,
    techStack: [],
  });
  const done = await db.createScan({
    userId: user.id,
    targetUrl: 'https://example.com',
    mode: 'passive',
    scope: { mode: 'page', includeSubdomains: false, excludedHosts: [], excludedPaths: [], maxRequestsPerSecond: 1 },
    authorizationId: null,
    techStack: [],
  });
  await db.updateScan(done.id, { status: 'completed' });

  const app = Fastify();
  await app.register(async (instance) => {
    await scanRoutes(instance, {
      db,
      queue: {},
      provider: {},
      orchestrator: { getProgress: () => ({ events: [], latestSeq: 0 }) },
    } as never);
  });
  await app.ready();

  const badLimit = await app.inject({ method: 'GET', url: '/api/scans?limit=abc', headers: { cookie } });
  check('GET /api/scans?limit=abc is 400, not 500', badLimit.statusCode === 400, badLimit.statusCode);
  check('400 body carries a validation message, not a stack', (badLimit.json() as { error: string }).error.includes('number'), badLimit.body.slice(0, 120));

  const zeroLimit = await app.inject({ method: 'GET', url: '/api/scans?limit=0', headers: { cookie } });
  check('GET /api/scans?limit=0 is 400', zeroLimit.statusCode === 400, zeroLimit.statusCode);

  const goodLimit = await app.inject({ method: 'GET', url: '/api/scans?limit=50', headers: { cookie } });
  check('GET /api/scans?limit=50 is 200', goodLimit.statusCode === 200, goodLimit.statusCode);

  const badSince = await app.inject({ method: 'GET', url: `/api/scans/${queued.id}/progress?since=abc`, headers: { cookie } });
  check('GET /api/scans/:id/progress?since=abc is 400, not 500', badSince.statusCode === 400, badSince.statusCode);

  const goodProgress = await app.inject({ method: 'GET', url: `/api/scans/${queued.id}/progress`, headers: { cookie } });
  check('GET /api/scans/:id/progress is 200', goodProgress.statusCode === 200, goodProgress.statusCode);

  const missing = await app.inject({ method: 'GET', url: '/api/scans/nope', headers: { cookie } });
  check('GET /api/scans/:id still 404s on a missing scan', missing.statusCode === 404, missing.statusCode);

  const conflict = await app.inject({
    method: 'POST',
    url: `/api/scans/${done.id}/findings`,
    headers: { cookie },
    payload: {
      category: 'headers',
      title: 'Missing header',
      description: 'No CSP set.',
      severity: 'medium',
      confidence: 'high',
    },
  });
  check('POST findings to a finished scan still 409s', conflict.statusCode === 409, conflict.statusCode);

  await app.close();

  // --- POST /api/tasks with a failing store: sanitised 500. ---
  const failingDb = new MemoryDatabase();
  const taskUser = await failingDb.createUser('tasker@example.com', createHash('sha256').update('x').digest('hex'));
  const taskToken = generateSessionToken();
  await failingDb.createSession(taskUser.id, hashSessionToken(taskToken), new Date(Date.now() + 3600_000).toISOString());
  (failingDb as unknown as { getAuthorization: () => Promise<never> }).getAuthorization = async () => {
    throw new Error('boom: relation "authorizations" does not exist');
  };

  const taskApp = Fastify();
  await taskApp.register(async (instance) => {
    await tasksRoutes(instance, { db: failingDb, graph: {} } as never);
  });
  await taskApp.ready();

  const failed = await taskApp.inject({
    method: 'POST',
    url: '/api/tasks',
    headers: { cookie: `bs_session=${taskToken}` },
    payload: { goalText: 'Find issues', targetUrl: 'https://example.com', authorizationId: randomUUID() },
  });
  check('POST /api/tasks with a failing store is 500', failed.statusCode === 500, failed.statusCode);
  check(
    '500 body is generic, raw DB detail is not leaked',
    (failed.json() as { error: string }).error === 'Internal server error' && !failed.body.includes('relation'),
    failed.body.slice(0, 120),
  );

  await taskApp.close();
  await db.close();
  await failingDb.close();

  if (failures > 0) {
    console.error(`\n${failures} FAILURE(S)`);
    process.exit(1);
  }
  console.log('\nAll scans-query tests passed.');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
