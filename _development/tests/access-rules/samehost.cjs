// ログイン再利用モード（D）＋許可・拒否リストを、nginx の同一ホスト構成で確認する（#245）。
// Pleasanter とラッパーを 1 つのホスト（http://127.0.0.1:<port>）に置き、nginx が振り分ける。
//   root: Issuer はホストのルート（/connect/・/account/・/.well-known/・/mcp がラッパー、ほかは Pleasanter）
//   sub : Issuer は /wrapper/（AllowIssuerSubPath。公開 MCP は /wrapper/mcp）
// ブラウザーの代わりに、Cookie の入れ物だけを持つクライアントで、Pleasanter の画面（nginx 経由）にログインしてラッパーの認可へ進む。
// 実ブラウザー（Edge）での確認ではない。
// 使い方: VV_PREFIX=vv240 node samehost.cjs <workdir> pg <root|sub>   （access-rules の setup 済みの環境）
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const E = require('./e2e.cjs');
const { L, S, W, PFX, NET, docker, startWrapper, Browser, decode, hidden, alertText, DENIED, check, checks, short, one, loadIds, sleep } = E;

const HPORT = 18260;
const ORIGIN = `http://127.0.0.1:${HPORT}`;
const MODE = process.argv[4] || 'root';
const SUB = MODE === 'sub' ? '/wrapper' : '';
const ISS = `${ORIGIN}${SUB}/`;
const CALLBACK = 'http://127.0.0.1:18298/callback';
const WNAME = `${PFX}-sh-w`, NGX = `${PFX}-sh-nginx`;
const verifier = 'v'.repeat(43);
const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');

function nginxUp() {
  const subnet = require('child_process').execFileSync('docker', ['network', 'inspect', NET, '--format', '{{range .IPAM.Config}}{{.Subnet}}{{end}}'], { encoding: 'utf8', env: E.ENV }).trim().split('.').slice(0, 2).join('.');
  const ip = `${subnet}.0.60`;
  const proxy = 'proxy_http_version 1.1; proxy_set_header Host $http_host; proxy_set_header X-Forwarded-For $remote_addr; proxy_set_header X-Forwarded-Proto $scheme; proxy_set_header X-Forwarded-Host $http_host; proxy_buffering off; proxy_read_timeout 120s;';
  const w = `set $wu ${WNAME}; proxy_pass http://$wu:8080; ${proxy}`, p = `proxy_pass http://${PFX}-pg-app:8080; ${proxy}`;
  const loc = MODE === 'sub'
    ? `location /wrapper/ { ${w} }
    location = /.well-known/oauth-authorization-server/wrapper { ${w} }
    location = /.well-known/openid-configuration/wrapper { ${w} }
    location ^~ /.well-known/oauth-protected-resource/wrapper/ { ${w} }`
    : `location /connect/ { ${w} }
    location /account/ { ${w} }
    location /.well-known/ { ${w} }
    location = /mcp { ${w} }
    location /mcp/ { ${w} }`;
  const dir = path.join(W, 'sh');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'default.conf'), `server {\n    listen 80; server_name _; resolver 127.0.0.11 valid=1s; absolute_redirect off; client_max_body_size 50m;\n    ${loc}\n    location / { ${p} }\n}\n`);
  try { docker('rm', '-f', NGX); } catch { /* なし */ }
  docker('run', '-d', '--name', NGX, '--network', NET, '--ip', ip, '-p', `127.0.0.1:${HPORT}:80`, '-v', `${path.join(dir, 'default.conf')}:/etc/nginx/conf.d/default.conf:ro`, 'nginx:stable');
  return ip;
}

let proxyIp;
async function wrapper(rules) {
  startWrapper(rules, {
    modes: ['PleasanterSession'], name: WNAME, port: HPORT + 1,
    extra: { Issuer: ISS, AllowIssuerSubPath: MODE === 'sub', PleasanterSession: { AllowInternalHttp: true, PublicUrl: ORIGIN + '/' }, TrustedProxyAddresses: [proxyIp], Clients: [{ ClientId: 'vv213', DisplayName: 'vv240 test', RedirectUris: [CALLBACK] }] }
  });
  for (let i = 0; i < 90; i++) {
    try { const r = await fetch(`http://127.0.0.1:${HPORT + 1}/health/live`); if (r.ok) { break; } } catch { /* 待つ */ }
    await sleep(1000);
  }
  for (let i = 0; i < 20; i++) { try { const r = await fetch(`${ISS}.well-known/openid-configuration`); if (r.status < 500) { return; } } catch { /* 待つ */ } await sleep(500); }
}

E.target.base = ORIGIN + '/'; // 相対 URL（/wrapper/... を含む）をホストのルートへ解決する
const authorizeUrl = () => `${ISS}connect/authorize?` + new URLSearchParams({ client_id: 'vv213', response_type: 'code', redirect_uri: CALLBACK, scope: 'mcp offline_access', state: 'st', code_challenge: challenge, code_challenge_method: 'S256', resource: ISS + (MODE === 'sub' ? 'mcp' : 'mcp') });

// Pleasanter（nginx 経由）にログインし、その Cookie でラッパーの認可へ進む
async function loginD(loginId) {
  const b = new Browser();
  const page = await b.req(ORIGIN + '/users/login');
  await page.text();
  const res = await b.post(ORIGIN + '/users/authenticate', { Users_LoginId: loginId, Users_Password: S.USER_PW, ControlId: 'Authenticate' });
  await res.text();
  const start = await b.req(authorizeUrl());
  let loc = start.headers.get('location') || '';
  let html = '', status = start.status;
  for (let i = 0; i < 4; i++) {
    if (!loc) { break; }
    const r = await b.req(loc.startsWith('http') ? loc : ORIGIN + loc);
    status = r.status; html = await r.text(); loc = r.status >= 300 && r.status < 400 ? (r.headers.get('location') || '') : '';
  }
  if (!html) { html = await start.text(); }
  return { b, html, status, consent: /name="ticket"/.test(html), alert: alertText(html) };
}
async function whoD(users) {
  const result = {};
  for (const u of users) { const r = await loginD(u); result[u] = r.consent ? '+' : (r.alert === DENIED ? '-' : `?${r.status}:${r.alert.slice(0, 20)}`); }
  return result;
}
async function approve(r) {
  const action = decode((r.html.match(/<form[^>]*action="([^"]*account\/consent[^"]*)"/) || [])[1] || '');
  const post = await r.b.post(ORIGIN + action, { __RequestVerificationToken: hidden(r.html, '__RequestVerificationToken'), requestTicket: hidden(r.html, 'requestTicket'), ticket: hidden(r.html, 'ticket'), decision: 'approve' });
  const loc = post.headers.get('location');
  const step = await r.b.req(loc.startsWith('http') ? loc : ORIGIN + loc);
  const code = new URL(step.headers.get('location')).searchParams.get('code');
  const tk = await fetch(`${ISS}connect/token`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'authorization_code', client_id: 'vv213', code, redirect_uri: CALLBACK, code_verifier: verifier, resource: ISS + 'mcp' }).toString() });
  return JSON.parse(await tk.text());
}
const mcp = async access => {
  const res = await fetch(`${ISS}mcp`, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: 'Bearer ' + access }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'vv240', version: '1' } } }) });
  return { status: res.status, text: await res.text() };
};
const expectAll = (name, got, want) => check(name, Object.entries(want).every(([k, v]) => got['vva_' + k] === v), short(got));

(async () => {
  const { ids: I, depts } = loadIds();
  const people = ['vva_alice', 'vva_bob', 'vva_carol', 'vva_dave', 'vva_erin'];
  const T = `[D・nginx 同一ホスト・${MODE === 'sub' ? '/wrapper サブパス' : 'ルート'}]`;
  proxyIp = nginxUp();
  await wrapper({});
  expectAll(`${T} 規則なし: 全員が同意画面へ進む`, await whoD(people), { alice: '+', bob: '+', carol: '+', dave: '+', erin: '+' });
  await wrapper({ Deny: { UserIds: [Number(I.vva_alice)] } });
  expectAll(`${T} ユーザーの拒否: alice だけ拒否`, await whoD(people), { alice: '-', bob: '+', carol: '+', dave: '+', erin: '+' });
  await wrapper({ Deny: { DeptIds: [Number(depts.A)] } });
  expectAll(`${T} 組織の拒否: 組織 A（alice・dave）が拒否`, await whoD(people), { alice: '-', bob: '+', carol: '+', dave: '-', erin: '+' });
  await wrapper({ Deny: { GroupIds: [Number(I.vva_G10)] } });
  expectAll(`${T} 入れ子のグループの拒否: alice（G12）と bob（組織 B が G11）が拒否`, await whoD(people), { alice: '-', bob: '-', carol: '+', dave: '+', erin: '+' });
  await wrapper({ Allow: { GroupIds: [Number(I.vva_G10)] } });
  expectAll(`${T} 入れ子のグループの許可: G10 の配下（alice・bob）だけ許可`, await whoD(people), { alice: '+', bob: '+', carol: '-', dave: '-', erin: '-' });
  await wrapper({ Allow: { GroupIds: [Number(I.vva_G10)] }, Deny: { DeptIds: [Number(depts.B)] } });
  expectAll(`${T} 拒否が許可に勝つ: G10 を許可・組織 B を拒否 → bob は拒否、alice は許可`, await whoD(people), { alice: '+', bob: '-', carol: '-' });
  // 通信中の 403
  await wrapper({ Deny: { GroupIds: [Number(I.vva_G99)] } });
  const r = await loginD('vva_carol');
  const t = await approve(r);
  const ok = await mcp(t.access_token);
  check(`${T} 許可の状態でトークンを発行でき、POST ${SUB}/mcp が 200`, ok.status === 200, `status ${ok.status}`);
  const carol = one(`SELECT ${L.C('UserId')} FROM ${L.T('Users')} WHERE ${L.C('LoginId')} = 'vva_carol'`);
  L.sql(`INSERT INTO ${L.T('GroupMembers')} (${['GroupId', 'DeptId', 'UserId', 'ChildGroup', 'Creator', 'Updator'].map(L.C).join(',')}) VALUES (${I.vva_G99}, 0, ${carol}, ${L.BOOL(false)}, 1, 1)`);
  const m = await mcp(t.access_token);
  check(`${T} 拒否へ変えた直後の通信が 403（通信中）`, m.status === 403, `status ${m.status}`);
  L.sql(`DELETE FROM ${L.T('GroupMembers')} WHERE ${L.C('GroupId')} = ${I.vva_G99} AND ${L.C('UserId')} = ${carol}`);
  const back = await mcp(t.access_token);
  check(`${T} 許可へ戻すと通信が 200`, back.status === 200, `status ${back.status}`);
  const lg = E.logs(WNAME);
  check(`${T} ログにパスワード・ログイン ID が出ない`, ![S.USER_PW, 'vva_alice', 'vva_carol'].some(x => lg.includes(x)));
  const ng = checks.filter(c => !c[1]);
  console.log(`\n${checks.length - ng.length}/${checks.length} 件が合格`);
  if (ng.length) { console.log('不合格:', ng.map(c => c[0]).join(' / ')); process.exitCode = 1; }
  for (const n of [NGX, WNAME]) { try { docker('rm', '-f', n); } catch { /* なし */ } }
})().catch(e => { console.error(e); process.exit(1); });
