// 項目 6: リポジトリのラッパー本体で OAuth の一連（動的登録 → 認可 → 同意 → トークン → /mcp）を通す。
// ラッパーの PleasanterUrl が内部 URL（loopback の HTTP）でも、/mcp が本体へ中継されるかを確認する。
// 使い方: DBMS=pg node p8-wrapper-flow.cjs <workdir>
const crypto = require('crypto');
const L = require('./lib.cjs');
const W = process.env.WRAPPER_BASE || 'http://localhost:18260';
const jar = {};
const absorb = res => { for (const c of res.headers.getSetCookie()) { const [kv] = c.split(';'); const i = kv.indexOf('='); jar[kv.slice(0, i)] = kv.slice(i + 1); } };
const cookie = () => Object.entries(jar).map(([k, v]) => k + '=' + v).join('; ');
const f = async (url, o = {}) => { const res = await fetch(url, { redirect: 'manual', ...o, headers: { ...(o.headers || {}), cookie: cookie() } }); absorb(res); return res; };
const hidden = (html, name) => { const m = html.match(new RegExp('<input[^>]*name="' + name + '"[^>]*value="([^"]*)"')) || html.match(new RegExp('<input[^>]*value="([^"]*)"[^>]*name="' + name + '"')); return m && m[1].replace(/&#x2B;/g, '+').replace(/&amp;/g, '&').replace(/&#x3D;/g, '=').replace(/&#x2F;/g, '/'); };
(async () => {
  const reg = await fetch(W + '/connect/register', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ client_name: 'vv211', redirect_uris: ['http://localhost:18299/callback'], grant_types: ['authorization_code'], response_types: ['code'], token_endpoint_auth_method: 'none' }) });
  const client = await reg.json(); console.log('動的登録', reg.status, Object.keys(client));
  const verifier = crypto.randomBytes(32).toString('base64url'); const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const q = new URLSearchParams({ client_id: client.client_id, response_type: 'code', redirect_uri: 'http://localhost:18299/callback', scope: 'mcp', state: 's1', code_challenge: challenge, code_challenge_method: 'S256', resource: W + '/mcp' });
  const authUrl = W + '/connect/authorize?' + q;
  let r = await f(authUrl); let html = await r.text(); console.log('認可画面', r.status);
  const key = L.sqlUserApiKey('vvuser1');
  r = await f(W + '/account/login', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ apiKey: key, keyMode: 'personal', requestTicket: hidden(html, 'requestTicket'), decision: 'login', __RequestVerificationToken: hidden(html, '__RequestVerificationToken') }) });
  html = await r.text();
  if (process.env.DEBUG_HTML) { console.log(html.replace(/value="[^"]{40,}"/g, 'value="<長い値>"').split('\n').filter(l => /form|input|alert|error|role=/.test(l)).join(' ').slice(0, 2500)); }
  console.log('API キーでの確認', r.status, '同意画面の ticket あり', !!hidden(html, 'ticket'));
  r = await f(W + '/account/consent', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ ticket: hidden(html, 'ticket'), requestTicket: hidden(html, 'requestTicket'), decision: 'approve', __RequestVerificationToken: hidden(html, '__RequestVerificationToken') }) });
  console.log('同意', r.status, (r.headers.get('location') || '').replace(/\?.*/, '?…'));
  let loc = r.headers.get('location'); let code = null;
  for (let i = 0; i < 4 && loc && !code; i++) {
    const u = new URL(loc, W);
    if (u.searchParams.get('code')) { code = u.searchParams.get('code'); break; }
    r = await f(u.toString()); loc = r.headers.get('location'); console.log(' 転送', r.status, (loc || '').replace(/\?.*/, '?…'));
  }
  if (!code) { console.log('コードを得られず'); return; }
  const tk = await fetch(W + '/connect/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: 'http://localhost:18299/callback', client_id: client.client_id, code_verifier: verifier, resource: W + '/mcp' }) });
  const tj = await tk.json(); console.log('トークン', tk.status, Object.keys(tj));
  const mcp = await fetch(W + '/mcp', { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: 'Bearer ' + tj.access_token }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'vv211', version: '1' } } }) });
  const text = await mcp.text();
  console.log('/mcp initialize', mcp.status, mcp.headers.get('content-type'), text.slice(0, 160).replace(/\s+/g, ' ').replace(/[0-9a-f]{64,}/g, '<hex>'));
})();
