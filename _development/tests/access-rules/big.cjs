// 大規模グループ（数千件・深い入れ子）での許可・拒否リストの判定の負荷（#245）。PostgreSQL。
// 使い方: VV_PREFIX=vv240 VV_PORT=18240 [GROUPS=5000] node big.cjs <workdir> pg   （access-rules の setup 済みの環境。試験用の DB だけに実行する）
// グループ vvbig_0〜vvbig_<N-1>。0〜20 は深さ 20 の鎖、21 以降はその末端から 4 分木で広がる（最大の深さは約 26）。
// 利用者 alice・bob・dave を全グループの直接の所属者にする（約 3N 行）。carol は末端の 50 グループの所属者。erin はどれにも属さない。
const E = require('./e2e.cjs');
const { L, check, checks, wrapper, login, approve, mcp, loadIds, sleep, docker, PFX, ENV } = E;
const N = Number(process.env.GROUPS || 5000);
const t = n => L.T(n), c = n => L.C(n);
const cp = require('child_process');

function load() {
  const have = L.sql(`SELECT count(*) FROM ${t('Groups')} WHERE ${c('GroupName')} LIKE 'vvbig\_%'`);
  if (Number(have) > 0) { console.log('INFO 既存の大規模グループ', have, '件を使う'); return; }
  const s = Date.now();
  L.sql(`INSERT INTO ${t('Groups')} (${['TenantId', 'GroupName', 'Creator', 'Updator'].map(c).join(',')}) SELECT 1, 'vvbig_' || g, 1, 1 FROM generate_series(0, ${N - 1}) g`);
  L.sql(`INSERT INTO ${t('GroupChildren')} (${['GroupId', 'ChildId', 'Creator', 'Updator'].map(c).join(',')})
    SELECT p.${c('GroupId')}, ch.${c('GroupId')}, 1, 1 FROM generate_series(1, ${N - 1}) j
    JOIN ${t('Groups')} ch ON ch.${c('GroupName')} = 'vvbig_' || j
    JOIN ${t('Groups')} p ON p.${c('GroupName')} = 'vvbig_' || (CASE WHEN j <= 20 THEN j - 1 ELSE 20 + (j - 21) / 4 END)`);
  const uid = n => L.sql(`SELECT ${c('UserId')} FROM ${t('Users')} WHERE ${c('LoginId')} = '${n}'`);
  for (const u of ['vva_alice', 'vva_bob', 'vva_dave']) {
    L.sql(`INSERT INTO ${t('GroupMembers')} (${['GroupId', 'DeptId', 'UserId', 'ChildGroup', 'Creator', 'Updator'].map(c).join(',')}) SELECT ${c('GroupId')}, 0, ${uid(u)}, false, 1, 1 FROM ${t('Groups')} WHERE ${c('GroupName')} LIKE 'vvbig\_%'`);
  }
  L.sql(`INSERT INTO ${t('GroupMembers')} (${['GroupId', 'DeptId', 'UserId', 'ChildGroup', 'Creator', 'Updator'].map(c).join(',')}) SELECT ${c('GroupId')}, 0, ${uid('vva_carol')}, false, 1, 1 FROM ${t('Groups')} WHERE ${c('GroupName')} IN (${Array.from({ length: 50 }, (_, i) => `'vvbig_${N - 1 - i}'`).join(',')})`);
  console.log(`INFO 作成 ${((Date.now() - s) / 1000).toFixed(1)} 秒: グループ ${L.sql(`SELECT count(*) FROM ${t('Groups')}`)}、親子 ${L.sql(`SELECT count(*) FROM ${t('GroupChildren')}`)}、所属 ${L.sql(`SELECT count(*) FROM ${t('GroupMembers')}`)}`);
}
const pct = (a, p) => a[Math.min(a.length - 1, Math.floor(a.length * p))];
async function measure(label, access, want, conc) {
  const times = [];
  const one = async () => { const s = process.hrtime.bigint(); const m = await mcp(access); times.push(Number(process.hrtime.bigint() - s) / 1e6); return m.status; };
  for (let i = 0; i < 10; i++) { await one(); }
  times.length = 0;
  const bad = [];
  for (let i = 0; i < 200 / conc; i++) { const r = await Promise.all(Array.from({ length: conc }, one)); bad.push(...r.filter(x => x !== want)); }
  times.sort((a, b) => a - b);
  const mem = cp.spawnSync('docker', ['stats', '--no-stream', '--format', '{{.MemUsage}}', `${PFX}-wrapper`], { encoding: 'utf8', env: ENV }).stdout.trim();
  console.log(`PERF ${label}: p50 ${pct(times, 0.5).toFixed(1)} ms、p95 ${pct(times, 0.95).toFixed(1)} ms、最大 ${times[times.length - 1].toFixed(0)} ms（200 回、同時 ${conc}、応答 ${want}${bad.length ? '、想定外 ' + bad.length : ''}、ラッパーのメモリ ${mem}）`);
  return { p50: pct(times, 0.5), p95: pct(times, 0.95), ok: bad.length === 0 };
}
(async () => {
  const { ids: I } = loadIds();
  // 小規模（既存の 6 グループ）の基準
  const base = [];
  for (const cache of [0, 30]) {
    await wrapper({ Deny: { GroupIds: [Number(I.vva_G10)] }, CacheSeconds: cache });
    const tok = await approve(await login('vva_erin', { mode: 'pw' }));
    base.push(await measure(`小規模（グループ 6 件）erin 許可 CacheSeconds=${cache}`, tok.access, 200, 1));
  }
  load();
  const root = Number(L.sql(`SELECT ${c('GroupId')} FROM ${t('Groups')} WHERE ${c('GroupName')} = 'vvbig_0'`));
  console.log('INFO EXPLAIN（親子の読み取り）:', L.sql(`EXPLAIN (ANALYZE, FORMAT TEXT) SELECT c.${c('GroupId')}, c.${c('ChildId')} FROM ${t('GroupChildren')} c INNER JOIN ${t('Groups')} g ON g.${c('GroupId')} = c.${c('GroupId')} WHERE g.${c('TenantId')} = 1`).split('\n').filter(l => /Execution Time|Planning Time/.test(l)).join(' / '));
  const res = {};
  for (const cache of [0, 30]) {
    // carol のトークンは規則なしで取り、規則を足して再起動（状態は保持）
    await wrapper({}, { keepFiles: false });
    const carol = await approve(await login('vva_carol', { mode: 'pw' }));
    await wrapper({ Deny: { GroupIds: [root] }, CacheSeconds: cache }, { keepFiles: true });
    const erin = await approve(await login('vva_erin', { mode: 'pw' }));
    // 正しさ: 根を拒否 → 末端の所属者 carol は拒否（入れ子約 26 階層）、どこにも属さない erin は許可
    const s1 = (await mcp(carol.access)).status, s2 = (await mcp(erin.access)).status;
    check(`[大規模 ${N}] CacheSeconds=${cache}: 根のグループの拒否で、深さ約 26 の末端の所属者 carol が 403、無関係の erin が 200`, s1 === 403 && s2 === 200, `carol ${s1}、erin ${s2}`);
    res[`allow${cache}`] = await measure(`大規模（グループ ${N} 件）erin 許可 CacheSeconds=${cache}`, erin.access, 200, 1);
    res[`allowC${cache}`] = await measure(`大規模（グループ ${N} 件）erin 許可 CacheSeconds=${cache}`, erin.access, 200, 10);
    res[`deny${cache}`] = await measure(`大規模（グループ ${N} 件）carol 拒否（50 グループ所属）CacheSeconds=${cache}`, carol.access, 403, 1);
  }
  // 深さの上限
  await wrapper({}, {});
  const carol2 = await approve(await login('vva_carol', { mode: 'pw' }));
  await wrapper({ Deny: { GroupIds: [root] }, MaxGroupDepth: 10 }, { keepFiles: true });
  const d = (await mcp(carol2.access)).status;
  check(`[大規模 ${N}] 深さの上限 10 を超える所属（約 26 階層）は、安全側で拒否（403）`, d === 403, `status ${d}`);
  const lg = E.logs();
  check(`[大規模 ${N}] ラッパーのログにエラー・タイムアウトが出ない`, !/^fail:|timed out|Exception/m.test(lg), (lg.match(/fail:[^\n]*/) || [''])[0].slice(0, 100));
  const ng = checks.filter(x => !x[1]);
  console.log(`\n${checks.length - ng.length}/${checks.length} 件が合格`);
  if (ng.length) { console.log('不合格:', ng.map(x => x[0]).join(' / ')); process.exitCode = 1; }
})().catch(e => { console.error(e); process.exit(1); });
