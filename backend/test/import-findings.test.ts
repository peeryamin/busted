/* Importing an existing scanner report sends no probes, so it must not
   need the Hunter plan and must not charge a scan credit. Free-plan user,
   real MemoryDatabase, real session cookie, Fastify inject. */
async function main() {
  const { MemoryDatabase } = await import('../src/db/db.js');
  const { generateSessionToken, hashSessionToken } = await import('../src/auth/session.js');
  const { monthStartIso } = await import('../src/auth/usage.js');
  const { engineRoutes } = await import('../src/routes/engines.js');
  const Fastify = (await import('fastify')).default;
  const { createHash } = await import('node:crypto');

  let failures = 0;
  const check = (name: string, ok: boolean, extra?: unknown) => {
    console.log(`${ok ? 'PASS' : 'FAIL'} ${name}`);
    if (!ok) {
      failures++;
      if (extra !== undefined) console.log('     →', extra);
    }
  };

  const db = new MemoryDatabase();
  const user = await db.createUser('free@example.com', createHash('sha256').update('x').digest('hex'));
  check('new user is on the free plan', user.plan === 'free', user.plan);

  const app = Fastify();
  await app.register(async (instance) => {
    await engineRoutes(instance, { db, queue: {}, provider: {} } as never);
  });
  await app.ready();

  const token = generateSessionToken();
  await db.createSession(user.id, hashSessionToken(token), new Date(Date.now() + 3600_000).toISOString());
  const cookie = `bs_session=${token}`;

  const res = await app.inject({
    method: 'POST',
    url: '/api/import/findings',
    headers: { cookie },
    payload: {
      format: 'nuclei',
      content:
        '{"template-id":"http/missing-security-headers","info":{"name":"Missing Security Headers","severity":"medium"},"host":"https://example.com","matched-at":"https://example.com/"}',
      targetUrl: 'https://example.com',
      authorization: {
        type: 'ownership',
        statement: 'I own example.com and authorise this import.',
        confirmed: true,
      },
    },
  });
  const body = res.json() as { scanId?: string; imported?: number };
  check('free-plan import succeeds (no Hunter gate)', res.statusCode === 200, `${res.statusCode} ${res.body.slice(0, 120)}`);
  check('import returns a scan id and one finding', typeof body.scanId === 'string' && body.imported === 1, res.body.slice(0, 120));
  const used = await db.sumUsageSince(user.id, 'scan', monthStartIso());
  check('import charges no scan credit', used === 0, used);
  const stored = await db.listFindings(body.scanId as string);
  check('imported finding persisted', stored.length === 1, stored.length);

  await app.close();
  await db.close();

  if (failures > 0) {
    console.error(`\n${failures} FAILURE(S)`);
    process.exit(1);
  }
  console.log('\nAll import-findings tests passed.');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
