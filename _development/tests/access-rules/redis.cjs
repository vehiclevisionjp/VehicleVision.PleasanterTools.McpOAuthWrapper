// Redis／Valkey（KvsBridgeState）の実機確認（#240・#245）。
// 使い方（作業ディレクトリーは git 管理外。VV_PREFIX=vv240 VV_PORT=18240 を付ける）:
//   node redis.cjs <workdir> pg limit [redis|valkey]   ID／パスワードモードの試行制限を Redis／Valkey で確認し、保存された鍵・値を全件 grep する
//   node redis.cjs <workdir> pg stop  [redis|valkey]   KVS の停止中の挙動（専用の使い捨てコンテナ）
//   node redis.cjs <workdir> pg multi                  ラッパー 2 インスタンス＋共有 Redis（nginx で振り分け）。試行制限の共有と CacheSeconds の保持
//   node redis.cjs <workdir> pg window                 15 分の窓の実時間（limit の最初に作った制限が 15 分後に外れること）
// 前提: access-rules の setup 済みの環境（up.sh・e2e.cjs setup）と、dotnet publish -c Release -o <workdir>/wrapper。
// 出力にパスワード・API キーの値は含めない。接続元はテスト用の X-Forwarded-For（nginx が TrustedProxyAddresses の送り元になる）で変える。
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync, spawnSync } = require('child_process');
const E = require('./e2e.cjs');
const { L, S, W, PFX, PORT, NET, target, check, checks, docker, startWrapper, Browser, decode, hidden, alertText, authorizeUrl, approve, mcp, sleep, one, loadIds, ENV } = E;

const LIMIT = '試行回数が上限';
const FAIL = 'ログインできません';
const sha = s => crypto.createHash('sha256').update(s).digest('hex').toUpperCase();
const cliOf = kvs => (kvs === 'valkey' ? 'valkey-cli' : 'redis-cli');
const kvsImage = kvs => (kvs === 'valkey' ? 'valkey/valkey:8-alpine' : 'redis:7-alpine');
const redisOut = (name, cli, ...args) => execFileSync('docker', ['exec', name, cli, ...args], { encoding: 'utf8', env: ENV }).toString();
const subnetBase = () => execFileSync('docker', ['network', 'inspect', NET, '--format', '{{range .IPAM.Config}}{{.Subnet}}{{end}}'], { encoding: 'utf8', env: ENV }).trim().split('.').slice(0, 2).join('.');
const LB = `${PFX}-lb`;
const wname = n => `${PFX}-w${n}`;
const wport = n => PORT + n;

// ---- nginx（振り分け）。X-Instance で 1／2 を選び、X-Test-Ip があれば X-Forwarded-For に使う ----
function lbUp() {
  const dir = path.join(W, 'lb');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'default.conf'), `map $http_x_test_ip $xff { default $remote_addr; ~. $http_x_test_ip; }
map $http_x_instance $up { default ${wname(1)}; 2 ${wname(2)}; }
server {
    listen 80;
    resolver 127.0.0.11 valid=1s;
    absolute_redirect off;
    location / {
        set $u $up;
        proxy_pass http://$u:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $xff;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_buffering off;
        proxy_read_timeout 120s;
    }
}
`);
  try { docker('rm', '-f', LB); } catch { /* なし */ }
  docker('run', '-d', '--name', LB, '--network', NET, '--ip', `${subnetBase()}.0.50`, '-p', `127.0.0.1:${PORT}:80`, '-v', `${path.join(dir, 'default.conf')}:/etc/nginx/conf.d/default.conf:ro`, 'nginx:stable');
}
const lbIp = () => `${subnetBase()}.0.50`;

async function waitHealth(port) {
  for (let i = 0; i < 90; i++) {
    try { const r = await fetch(`http://127.0.0.1:${port}/health/live`); if (r.ok) { return; } } catch { /* 待つ */ }
    await sleep(1000);
  }
  throw new Error('wrapper did not start: ' + E.logs(wname(1)).slice(-1500));
}

// ラッパーを n 台起動（共通の設定。KVS は Redis）。LB の経由で Issuer のホストを保つ。
async function startWrappers(count, { kvsName, prefix, rules = {}, pw = {}, modes = ['Password'] }) {
  const passwordLogin = { Provider: 'Local', MaxAttemptsPerIp: 12, MaxAttemptsPerLoginId: 8, MaxAttemptsPerLoginIdAndIp: 3, ...pw };
  const extra = { StateStore: 'Redis', KvsConnectionString: `${kvsName}:6379,connectTimeout=3000,syncTimeout=3000`, KvsKeyPrefix: prefix, TrustedProxyAddresses: [lbIp()] };
  for (let n = 1; n <= count; n++) {
    startWrapper(rules, { modes, passwordLogin, extra, name: wname(n), port: wport(n), keepFiles: true });
  }
  for (let n = 1; n <= count; n++) { await waitHealth(wport(n)); }
  for (let n = count + 1; n <= 2; n++) { try { docker('rm', '-f', wname(n)); } catch { /* なし */ } }
  target.headers = {};
  await waitLb();
}
async function waitLb() {
  for (let i = 0; i < 30; i++) { try { const r = await fetch(E.ISSUER + 'health/live'); if (r.ok) { return; } } catch { /* 待つ */ } await sleep(500); }
  throw new Error('lb');
}

// ID／パスワードのログイン（パスワードと接続元を指定する）
async function pwLogin(loginId, password, { ip, inst = 1 } = {}) {
  target.headers = { 'x-instance': String(inst), ...(ip ? { 'x-test-ip': ip } : {}) };
  const b = new Browser();
  const res = await b.req(authorizeUrl());
  const html = await res.text();
  const action = decode((html.match(/<form[^>]*action="([^"]*account\/password[^"]*)"/) || [])[1] || '');
  const form = { __RequestVerificationToken: hidden(html, '__RequestVerificationToken'), requestTicket: hidden(html, 'requestTicket'), decision: 'login', loginId, password };
  const post = await b.post(action, form);
  const body = await post.text();
  return { b, html: body, status: post.status, consent: /name="ticket"/.test(body), alert: alertText(body) };
}
const kind = r => (r.consent ? 'OK' : r.alert.includes(LIMIT) ? 'LIMIT' : r.alert.includes(FAIL) ? 'FAIL' : `?${r.status}:${r.alert.slice(0, 20)}`);
const GOOD = S.USER_PW, BAD = S.USER_PW + 'x';
const seq = async (steps) => { const out = []; for (const [id, pw, opt] of steps) { out.push(kind(await pwLogin(id, pw === 'good' ? GOOD : BAD, opt))); } return out; };

// ---- KVS の全キー・値の取り出し（Lua で、型ごとに全部）----
function dumpAll(name, cli) {
  const script = "local out={} for _,k in ipairs(redis.call('KEYS','*')) do local t=redis.call('TYPE',k).ok; table.insert(out,'KEY '..k..' '..t..' ttl='..redis.call('PTTL',k)); if t=='string' then table.insert(out,redis.call('GET',k)) elseif t=='hash' then for _,v in ipairs(redis.call('HGETALL',k)) do table.insert(out,v) end elseif t=='set' then for _,v in ipairs(redis.call('SMEMBERS',k)) do table.insert(out,v) end elseif t=='list' then for _,v in ipairs(redis.call('LRANGE',k,0,-1)) do table.insert(out,v) end elseif t=='zset' then for _,v in ipairs(redis.call('ZRANGE',k,0,-1)) do table.insert(out,v) end end end return table.concat(out,'\\n')";
  return execFileSync('docker', ['exec', name, cli, '--no-raw', 'EVAL', script, '0'], { encoding: 'latin1', env: ENV, maxBuffer: 64 * 1024 * 1024 });
}
const dumpRaw = (name, cli) => execFileSync('docker', ['exec', name, cli, 'EVAL', "local out={} for _,k in ipairs(redis.call('KEYS','*')) do local t=redis.call('TYPE',k).ok; table.insert(out,'KEY '..k..' '..t..' ttl='..redis.call('PTTL',k)); if t=='string' then table.insert(out,redis.call('GET',k)) elseif t=='hash' then for _,v in ipairs(redis.call('HGETALL',k)) do table.insert(out,v) end end end return table.concat(out,'\\n')", '0'], { encoding: 'latin1', env: ENV, maxBuffer: 64 * 1024 * 1024 });

const kvsStart = kvs => { try { docker('rm', '-f', `${PFX}-${kvs}`); } catch { /* なし */ } docker('run', '-d', '--name', `${PFX}-${kvs}`, '--network', NET, kvsImage(kvs)); };
const kvsEnsure = kvs => { const r = spawnSync('docker', ['inspect', '-f', '{{.State.Running}}', `${PFX}-${kvs}`], { encoding: 'utf8', env: ENV }); if (!/true/.test(r.stdout || '')) { kvsStart(kvs); } };

// ---------------------------------------------------------------- #240 試行制限
async function limit(kvs = 'redis') {
  kvsEnsure(kvs);
  const name = `${PFX}-${kvs}`, cli = cliOf(kvs), prefix = `vv240${kvs}`;
  await sleep(1500);
  lbUp();
  await startWrappers(1, { kvsName: name, prefix });
  const L0 = `[${kvs}]`;
  console.log(`INFO ${L0} 接続元は ${lbIp()} の nginx が付ける X-Forwarded-For（テスト用の IP）`);
  // T1: ID と接続元の組（上限 3）、成功時の戻し、通常の失敗と上限のメッセージ
  const A = '10.0.0.1', B = '10.0.0.2';
  const t1 = await seq([['vva_alice', 'bad', { ip: A }], ['vva_alice', 'bad', { ip: A }], ['vva_alice', 'good', { ip: A }], ['vva_alice', 'bad', { ip: A }], ['vva_alice', 'good', { ip: A }]]);
  check(`${L0} ID と接続元の組の上限 3: 失敗 2 回→成功（1 回分を戻す）→失敗は通常の失敗→その次は正パスワードでも上限`, t1.join(',') === 'FAIL,FAIL,OK,FAIL,LIMIT', t1.join(','));
  const keyIdip = `${prefix.length ? '{' + prefix + '}:' : ''}attempt:${sha('pw-idip:1:vva_alice|' + A)}`;
  const cnt = redisOut(name, cli, 'GET', keyIdip).trim();
  check(`${L0} 保存された計数: 成功の 1 回分を戻した後の失敗 2＋失敗 1＋上限で数えた 1 = 4（上限 3 を超えた状態）`, cnt === '4', `値 ${cnt}`);
  const ttl = Number(redisOut(name, cli, 'PTTL', keyIdip).trim());
  check(`${L0} 窓は 15 分（PTTL が 900000 ms 以下で正）`, ttl > 0 && ttl <= 900000, `PTTL ${ttl} ms`);
  const t1b = await seq([['vva_bob', 'good', { ip: A }], ['vva_alice', 'good', { ip: B }]]);
  check(`${L0} 別の ID（同じ接続元）・同じ ID（別の接続元）は影響を受けない`, t1b.join(',') === 'OK,OK', t1b.join(','));
  // T2: 存在しない ID も同じ上限・同じメッセージの列
  const ghost = await seq([['ghost-user', 'bad', { ip: '10.0.0.3' }], ['ghost-user', 'bad', { ip: '10.0.0.3' }], ['ghost-user', 'bad', { ip: '10.0.0.3' }], ['ghost-user', 'bad', { ip: '10.0.0.3' }]]);
  const real = await seq([['vva_carol', 'bad', { ip: '10.0.0.4' }], ['vva_carol', 'bad', { ip: '10.0.0.4' }], ['vva_carol', 'bad', { ip: '10.0.0.4' }], ['vva_carol', 'bad', { ip: '10.0.0.4' }]]);
  check(`${L0} 存在しない ID も、存在する ID と同じ列（失敗 3 回→上限）で数える`, ghost.join(',') === 'FAIL,FAIL,FAIL,LIMIT' && real.join(',') === ghost.join(','), `不在 ${ghost.join(',')} / 実在 ${real.join(',')}`);
  // T3: ID ごと（接続元を問わない、上限 8）
  const t3 = [];
  for (let i = 1; i <= 8; i++) { t3.push(...await seq([['vva_dave', 'bad', { ip: `10.1.0.${i}` }]])); }
  t3.push(...await seq([['vva_dave', 'good', { ip: '10.1.0.9' }]]));
  check(`${L0} ID ごとの上限 8: 接続元を変えて 8 回失敗すると、9 回目は新しい接続元でも正パスワードが上限`, t3.slice(0, 8).every(x => x === 'FAIL') && t3[8] === 'LIMIT', t3.join(','));
  // T4: 接続元ごと（上限 12。ID を変えても超えられない）
  const t4 = [];
  for (let i = 1; i <= 12; i++) { t4.push(...await seq([[`ghost-ip-${i}`, 'bad', { ip: '10.2.0.1' }]])); }
  t4.push(...await seq([['vva_erin', 'good', { ip: '10.2.0.1' }]]));
  const t4b = await seq([['vva_erin', 'good', { ip: '10.2.0.2' }]]);
  check(`${L0} 接続元ごとの上限 12: ID を変えて 12 回失敗すると、13 回目は有効な ID・正パスワードでも上限。別の接続元は通る`, t4.slice(0, 12).every(x => x === 'FAIL') && t4[12] === 'LIMIT' && t4b[0] === 'OK', `${t4.slice(10).join(',')} / ${t4b.join(',')}`);
  // 上限の画面は、通常の失敗とは別の文言（ID の存在は区別できない）
  const lim = await pwLogin('vva_alice', GOOD, { ip: A }), fail = await pwLogin('vva_alice', BAD, { ip: '10.0.0.77' });
  console.log(`INFO ${L0} 上限の文言「${lim.alert.slice(0, 24)}…」／通常の失敗の文言「${fail.alert.slice(0, 24)}…」（別の文言。存在する ID でも存在しない ID でも同じ列なので、上限から ID の存在は分からない）`);
  // 保存された鍵・値に、ID・パスワード・ハッシュ・API キーが残らない
  const apiKeys = L.sql(`SELECT ${L.C('ApiKey')} FROM ${L.T('Users')} WHERE ${L.C('LoginId')} LIKE 'vva_%'`).split('\n').filter(x => x.length >= 100);
  const all = dumpAll(name, cli) + '\n' + dumpRaw(name, cli);
  const attemptKeys = all.split('\n').filter(l => /^KEY .*attempt:/.test(l));
  const secretsToFind = { 'ログイン ID（vva_・ghost-）': ['vva_alice', 'vva_bob', 'vva_carol', 'vva_dave', 'vva_erin', 'ghost-user', 'ghost-ip-'], 'パスワード（正・誤）': [GOOD, BAD], 'SHA-512 のハッシュ': [crypto.createHash('sha512').update(GOOD).digest('hex')], 'API キー': apiKeys, '接続元の IP（10.x）': ['10.0.0.1', '10.1.0.1', '10.2.0.1'] };
  for (const [label, needles] of Object.entries(secretsToFind)) {
    const hit = needles.filter(n => all.toLowerCase().includes(n.toLowerCase()));
    check(`${L0} KVS の全キー・全値に ${label} が 0 件（${all.split('\n').filter(l => l.startsWith('KEY ')).length} キー、うち試行の計数 ${attemptKeys.length}）`, hit.length === 0, hit.map(x => x.slice(0, 4) + '…').join(','));
  }
  const bad = attemptKeys.filter(l => !/^KEY \{[A-Za-z0-9:_-]+\}:attempt:[0-9A-F]{64} string ttl=\d+/.test(l));
  check(`${L0} 試行の計数のキーはすべて「接頭辞:attempt:SHA-256 の 16 進」で、TTL が付いている`, bad.length === 0 && attemptKeys.length > 0, bad.slice(0, 2).join(' | '));
  const lg = E.logs(wname(1));
  check(`${L0} ラッパーのログに ID・パスワードが出ない（上限の発動は残る）`, ![GOOD, BAD, 'vva_alice', 'ghost-user'].some(x => lg.includes(x)) && lg.includes('試行回数が上限に達しました'));
  return { kvs, name, cli, prefix };
}

// ---------------------------------------------------------------- KVS の停止
async function stop(kvs = 'redis') {
  const name = `${PFX}-${kvs}-stop`, cli = cliOf(kvs), L0 = `[${kvs} 停止]`;
  try { docker('rm', '-f', name); } catch { /* なし */ }
  docker('run', '-d', '--name', name, '--network', NET, kvsImage(kvs));
  await sleep(1500);
  lbUp();
  await startWrappers(1, { kvsName: name, prefix: `vv240stop${kvs}` });
  // 停止前にトークンを取得
  const ok = await pwLogin('vva_carol', GOOD, { ip: '10.3.0.1' });
  const t = await approve(ok);
  const before = await mcp(t.access);
  check(`${L0} 稼働中: ログイン・トークン・MCP が通る`, ok.consent && t.access && before.status === 200, `mcp ${before.status}`);
  docker('stop', name);
  const t0 = Date.now();
  // 認可の開始（OAuth の状態を KVS に持つ）の時点で失敗するため、画面の HTML は得られない。
  target.headers = {};
  const azStatus = await fetch(authorizeUrl(), { redirect: 'manual' }).then(r => r.status).catch(() => 'none');
  const loginDown = await pwLogin('vva_bob', GOOD, { ip: '10.3.0.2' }).catch(e => ({ consent: false, alert: '', status: 'exception ' + String(e).slice(0, 60) }));
  const loginMs = Date.now() - t0;
  check(`${L0} 停止中のパスワードログインは通さない（フェイルクローズ）`, !loginDown.consent, `status ${loginDown.status} ${kind(loginDown)} ${loginMs} ms`);
  const mcpDown = await mcp(t.access).then(r => r.status).catch(e => 'exception');
  const health = await fetch(`http://127.0.0.1:${wport(1)}/health/live`).then(r => r.status).catch(() => 'none');
  console.log(`INFO ${L0} 停止中の応答: /connect/authorize ${azStatus}、発行済みトークンの MCP ${mcpDown}、/health/live ${health}、ログイン ${loginDown.status}（${loginMs} ms）`);
  check(`${L0} 停止中は発行済みトークンの MCP も通さない（状態を読めない）`, mcpDown !== 200, `status ${mcpDown}`);
  const lg = E.logs(wname(1));
  const errLines = lg.split('\n').filter(l => /Redis|redis|KVS|Connection/i.test(l) && /fail|crit|error|exception/i.test(l)).slice(0, 2).map(l => l.slice(0, 160));
  console.log(`INFO ${L0} ログ（先頭 2 行）: ${errLines.join(' // ')}`);
  check(`${L0} ログにパスワード・ID が出ない（例外の文面には KVS のホスト名とポートだけが出る）`, ![GOOD, 'vva_bob', 'vva_carol'].some(x => lg.includes(x)));
  docker('start', name);
  const t1 = Date.now();
  let back = null;
  for (let i = 0; i < 40 && back === null; i++) {
    const r = await pwLogin('vva_bob', GOOD, { ip: '10.3.0.3' }).catch(() => ({ consent: false }));
    if (r.consent) { back = Date.now() - t1; } else { await sleep(1000); }
  }
  check(`${L0} 再開後は再起動なしでログインが復旧する`, back !== null, back === null ? '' : `${back} ms`);
  const m2 = await mcp(t.access);
  check(`${L0} 再開後は発行済みのトークンで MCP が通る`, m2.status === 200, `status ${m2.status}`);
  try { docker('rm', '-f', name); } catch { /* なし */ }
}

// ---------------------------------------------------------------- 2 インスタンス
async function multi() {
  kvsEnsure('redis');
  await sleep(1000);
  lbUp();
  const { ids: I } = loadIds();
  const name = `${PFX}-redis`, cli = 'redis-cli';
  const g99 = Number(I.vva_G99);
  const carol = one(`SELECT ${L.C('UserId')} FROM ${L.T('Users')} WHERE ${L.C('LoginId')} = 'vva_carol'`);
  const setDeny = deny => {
    L.sql(`DELETE FROM ${L.T('GroupMembers')} WHERE ${L.C('GroupId')} = ${g99} AND ${L.C('UserId')} = ${carol}`);
    if (deny) { L.sql(`INSERT INTO ${L.T('GroupMembers')} (${['GroupId', 'DeptId', 'UserId', 'ChildGroup', 'Creator', 'Updator'].map(L.C).join(',')}) VALUES (${g99}, 0, ${carol}, ${L.BOOL(false)}, 1, 1)`); }
  };
  setDeny(false);
  const L0 = '[2 台]';
  await startWrappers(2, { kvsName: name, prefix: 'vv240multi', rules: { Deny: { GroupIds: [g99] }, CacheSeconds: 20 } });
  // 試行制限の共有（接続元と ID は同じ。1 台目で 3 回失敗→2 台目では正パスワードでも上限）
  const s1 = await seq([['vva_alice', 'bad', { ip: '10.5.0.1', inst: 1 }], ['vva_alice', 'bad', { ip: '10.5.0.1', inst: 1 }], ['vva_alice', 'bad', { ip: '10.5.0.1', inst: 1 }], ['vva_alice', 'good', { ip: '10.5.0.1', inst: 2 }]]);
  check(`${L0} 試行制限は共有: 1 台目で失敗 3 回→2 台目の正パスワードが上限`, s1.join(',') === 'FAIL,FAIL,FAIL,LIMIT', s1.join(','));
  const s2 = await seq([['vva_bob', 'bad', { ip: '10.5.0.2', inst: 2 }], ['vva_bob', 'bad', { ip: '10.5.0.2', inst: 1 }], ['vva_bob', 'bad', { ip: '10.5.0.2', inst: 2 }], ['vva_bob', 'good', { ip: '10.5.0.2', inst: 1 }]]);
  check(`${L0} 試行制限は共有: 1・2 台目に交互に失敗 3 回→1 台目の正パスワードが上限`, s2.join(',') === 'FAIL,FAIL,FAIL,LIMIT', s2.join(','));
  const s3 = await seq([['vva_alice', 'bad', { ip: '10.5.0.9', inst: 1 }], ['vva_alice', 'good', { ip: '10.5.0.9', inst: 2 }]]);
  check(`${L0} 成功の戻しも共有: 1 台目の失敗 1 回→2 台目の成功→（2 台目で）別の接続元の通常の失敗が続く`, s3.join(',') === 'FAIL,OK', s3.join(','));
  // トークンはどちらの台でも通る（OAuth の状態が共有）
  const login = await pwLogin('vva_carol', GOOD, { ip: '10.5.0.3', inst: 1 });
  const tok = await approve(login);
  target.headers = { 'x-instance': '2' };
  const m2 = await mcp(tok.access);
  target.headers = { 'x-instance': '1' };
  const m1 = await mcp(tok.access);
  check(`${L0} 1 台目で取ったトークンが、1・2 台目のどちらでも MCP に通る（状態は共有）`, m1.status === 200 && m2.status === 200, `1 台目 ${m1.status}、2 台目 ${m2.status}`);
  const call = async n => { target.headers = { 'x-instance': String(n) }; return (await mcp(tok.access)).status; };
  // 台ごとの保持。1 台目だけ保持させ、拒否へ変える。2 台目は保持が無いので、すぐ 403。
  await sleep(21000); // これまでの保持（両台）を切らす
  const w1 = await call(1);
  setDeny(true);
  const tDeny = Date.now();
  const first2 = await call(2);
  const first1 = await call(1);
  check(`${L0} CacheSeconds=20: 保持の無い 2 台目は、拒否へ変えた直後に 403（保持は台ごと）。保持のある 1 台目はまだ 200`, w1 === 200 && first2 === 403 && first1 === 200, `直前 1 台目 ${w1}、変更直後 2 台目 ${first2}、1 台目 ${first1}`);
  let ms1 = null;
  for (let i = 0; i < 100 && ms1 === null; i++) { if (await call(1) === 403) { ms1 = Date.now() - tDeny; } else { await sleep(500); } }
  check(`${L0} 1 台目も、保持が切れると（CacheSeconds=20 以内に）403 になる`, ms1 !== null && ms1 <= 21500, `${ms1} ms`);
  // 許可へ戻す。2 台とも拒否を保持している。それぞれが保持の切れるまで 403、その後に 200。
  await call(1); await call(2);
  setDeny(false);
  const tBack = Date.now();
  const back = { 1: null, 2: null };
  for (let i = 0; i < 120 && (back[1] === null || back[2] === null); i++) {
    for (const n of [1, 2]) { if (back[n] === null && await call(n) === 200) { back[n] = Date.now() - tBack; } }
    await sleep(500);
  }
  check(`${L0} 許可へ戻すと、台ごとに保持が切れてから 200（各台で CacheSeconds=20 以内。台で時刻が異なってよい）`, back[1] !== null && back[2] !== null && back[1] <= 21500 && back[2] <= 21500, `1 台目 ${back[1]} ms、2 台目 ${back[2]} ms`);
  console.log(`INFO ${L0} CacheSeconds=20 の反映時間: 拒否へ（1 台目）${ms1} ms、2 台目 0 ms（保持なし）／許可へ戻す 1 台目 ${back[1]} ms、2 台目 ${back[2]} ms`);
  // 保持しない既定（CacheSeconds=0）: 両台ともすぐに反映
  await startWrappers(2, { kvsName: name, prefix: 'vv240multi', rules: { Deny: { GroupIds: [g99] }, CacheSeconds: 0 } });
  const login0 = await pwLogin('vva_carol', GOOD, { ip: '10.5.0.4', inst: 1 });
  const tok0 = await approve(login0);
  const call0 = async n => { target.headers = { 'x-instance': String(n) }; return (await mcp(tok0.access)).status; };
  const pre = [await call0(1), await call0(2)];
  setDeny(true);
  const st = Date.now();
  const post = [await call0(1), await call0(2)];
  const dms = Date.now() - st;
  setDeny(false);
  const rec = [await call0(1), await call0(2)];
  check(`${L0} 保持しない既定（CacheSeconds 未指定相当の 0）: 拒否へ変えた直後に 2 台とも 403、許可へ戻した直後に 2 台とも 200`, pre.join() === '200,200' && post.join() === '403,403' && rec.join() === '200,200', `変更前 ${pre}、拒否直後 ${post}（${dms} ms で 2 回）、戻した直後 ${rec}`);
  const lg = E.logs(wname(1)) + E.logs(wname(2));
  check(`${L0} 2 台のログに ID・パスワードが出ない`, ![GOOD, BAD, 'vva_alice', 'vva_bob', 'vva_carol'].some(x => lg.includes(x)));
  const all = dumpAll(name, cli) + dumpRaw(name, cli);
  check(`${L0} 共有の KVS（2 台分）に ID・パスワードが 0 件`, ![GOOD, BAD, 'vva_alice', 'vva_bob', 'vva_carol'].some(x => all.includes(x)));
  setDeny(false);
}

// ---------------------------------------------------------------- 15 分の窓の実時間
const winFile = () => path.join(W, 'window.json');
async function windowStart() {
  kvsEnsure('redis'); await sleep(1000); lbUp();
  await startWrappers(1, { kvsName: `${PFX}-redis`, prefix: 'vv240win' });
  const ip = '10.9.9.9';
  const r = await seq([['vva_erin', 'bad', { ip }], ['vva_erin', 'bad', { ip }], ['vva_erin', 'bad', { ip }], ['vva_erin', 'good', { ip }]]);
  check('[窓] 失敗 3 回の後は正パスワードが上限（窓の開始）', r.join(',') === 'FAIL,FAIL,FAIL,LIMIT', r.join(','));
  fs.writeFileSync(winFile(), JSON.stringify({ t0: Date.now() - 3000 }));
}
async function windowCheck() {
  const { t0 } = JSON.parse(fs.readFileSync(winFile(), 'utf8'));
  lbUp();
  await startWrappers(1, { kvsName: `${PFX}-redis`, prefix: 'vv240win' });
  const minutes = (Date.now() - t0) / 60000;
  const r = await seq([['vva_erin', 'good', { ip: '10.9.9.9' }]]);
  console.log(`INFO [窓] 最初の失敗から ${minutes.toFixed(1)} 分後: ${r[0]}`);
  check(`[窓] 15 分を過ぎた後（${minutes.toFixed(1)} 分）は同じ ID・接続元で正パスワードが通る`, minutes >= 15 && r[0] === 'OK', r[0]);
}

(async () => {
  const cmd = process.argv[4], arg = process.argv[5];
  if (cmd === 'limit') { await limit(arg || 'redis'); }
  else if (cmd === 'stop') { await stop(arg || 'redis'); }
  else if (cmd === 'multi') { await multi(); }
  else if (cmd === 'window') { await windowStart(); }
  else if (cmd === 'windowcheck') { await windowCheck(); }
  else { console.log('usage: limit [redis|valkey] | stop [redis|valkey] | multi | window | windowcheck'); }
  if (checks.length) {
    const ng = checks.filter(c => !c[1]);
    console.log(`\n${checks.length - ng.length}/${checks.length} 件が合格`);
    if (ng.length) { console.log('不合格:', ng.map(c => c[0]).join(' / ')); process.exitCode = 1; }
  }
})().catch(e => { console.error(e); process.exit(1); });
