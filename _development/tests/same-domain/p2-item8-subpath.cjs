// 項目 8: サブパスの振り分け（公開側 /mcp と /.well-known は検証用アプリ、Pleasanter の /mcp は内部経路だけ）
const L = require('./lib.cjs');
(async () => {
  const get = async (m, p, opt = {}) => { const r = await fetch(L.BASE + p, { method: m, redirect: 'manual', ...opt }); const t = await r.text(); let j = null; try { j = JSON.parse(t); } catch { } return { http: r.status, by: j && j.servedBy || (t.includes('Pleasanter') ? 'pleasanter?' : '-'), path: j && j.path, query: j && j.query, host: j && j.host, loc: r.headers.get('location'), len: t.length }; };
  for (const [m, p] of [['GET', '/mcp'], ['POST', '/mcp'], ['GET', '/mcp/'], ['POST', '/mcp/sub/path?x=1'], ['GET', '/mcp?a=b'], ['GET', '/.well-known/oauth-authorization-server'], ['GET', '/.well-known/oauth-protected-resource/mcp'], ['GET', '/.well-known/openid-configuration'], ['GET', '/wrapper/connect/authorize?client_id=x'], ['GET', '/wrapper'], ['GET', '/mcpx'], ['GET', '/users/login'], ['GET', '/api/users/get'], ['GET', '/healthz']]) {
    L.show(m + ' ' + p, await get(m, p, m === 'POST' ? { body: '{}', headers: { 'content-type': 'application/json', 'x-api-key': 'dummy' } } : {}));
  }
  // Pleasanter の /mcp: 有効化後、内部経路（検証用アプリ → Pleasanter）だけ通る
  const key = L.sql(`SELECT "ApiKey" FROM "Implem.Pleasanter"."Users" WHERE "LoginId"='vvuser1'`);
  const init = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'vv211', version: '1' } } });
  const pub = await fetch(L.BASE + '/mcp', { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'x-api-key': key }, body: init });
  const pubj = await pub.json().catch(() => ({}));
  L.show('公開側 POST /mcp（API キー付き）', { http: pub.status, servedBy: pubj.servedBy });
  const inn = await fetch(L.BASE + '/wrapper/mcp-internal', { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': key }, body: init });
  L.show('内部経路 検証用アプリ→Pleasanter /mcp', await inn.json());
})();
