// 本体の「API キーの作成」（POST /users/createapikey、Cookie）と、直接 UPDATE（一括発行ツールと同じ条件付き UPDATE）の
// 差を、Users 行・履歴・Statuses・API 認証で比べる（#215）。試験用の環境だけが対象。キーの値は出力しない。
// 使い方: node behavior.cjs <workdir> <pg|mssql|mysql>
const crypto = require('crypto');
const L = require('./lib.cjs');

const cols = ['Ver', 'UpdatedTime', 'Updator', 'Comments'];
const sel = (cs, table, where) => `SELECT ${cs.join(', ')} FROM ${table} WHERE ${where}`;
const len = c => (L.kind === 'mssql' ? `LEN(${c})` : `LENGTH(${c})`);
const nowExpr = () => L.sql(L.kind === 'mssql' ? 'SELECT CONVERT(varchar(23), GETDATE(), 121)' : L.kind === 'mysql' ? 'SELECT NOW(3)' : 'SELECT LOCALTIMESTAMP(3)');

function snap(userId) {
  const user = L.sql(sel([L.C('Ver'), L.C('UpdatedTime'), L.C('Updator'), `COALESCE(${L.C('Comments')}, '')`, `COALESCE(${len(L.C('ApiKey'))}, 0)`], L.T('Users'), `${L.C('UserId')} = ${userId}`));
  const history = L.sql(`SELECT COUNT(*) FROM ${L.T('Users_history')} WHERE ${L.C('UserId')} = ${userId}`);
  const statuses = L.sql(`SELECT ${L.C('StatusId')}, ${L.C('Ver')}, ${L.C('UpdatedTime')} FROM ${L.T('Statuses')} WHERE ${L.C('StatusId')} = 230`);
  const [ver, updatedTime, updator, comments, keyLen] = user.split('|');
  return { ver, updatedTime, updator, comments, keyLength: keyLen, historyRows: history, usersUpdatedStatus: statuses };
}
const keyOf = id => L.sql(`SELECT ${L.C('ApiKey')} FROM ${L.T('Users')} WHERE ${L.C('UserId')} = ${id}`);
const randomKey = () => crypto.randomBytes(64).toString('hex');
// ツールと同じ形の条件付き UPDATE（ApiKey だけを更新）。更新行数を返す。
function directUpdate(userId, key) {
  const t = L.T('Users'), a = L.C('ApiKey');
  const q = `UPDATE ${t} SET ${a} = '${key}' WHERE ${L.C('TenantId')} = 1 AND ${L.C('UserId')} = ${userId} AND (${a} IS NULL OR ${a} = '')`;
  if (L.kind === 'mssql') { return L.sql(q + '; SELECT @@ROWCOUNT'); }
  if (L.kind === 'mysql') { return L.sql(q + '; SELECT ROW_COUNT()'); }
  return L.sql(q).replace('UPDATE ', '');
}
// 本体の API でキーが通るか（ステータスコード。キーはヘッダー・本文に使うだけで出力しない）
async function apiStatus(key) {
  const r = await L.apiPost('/api/users/get', { ApiKey: key, View: { ColumnFilterHash: { UserId: '["Own"]' } } });
  return r.json && r.json.StatusCode;
}
async function mcpStatus(key) {
  const res = await fetch(L.BASE + '/mcp', { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'x-api-key': key },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'vv215', version: '1' } } }) });
  return res.status;
}
const diff = (b, a) => Object.fromEntries(Object.keys(b).filter(k => b[k] !== a[k]).map(k => [k, `${b[k]} -> ${a[k]}`]));

(async () => {
  const out = { dbms: L.kind, steps: {} };
  const adm = new L.Session();
  await adm.login('Administrator', 'pleasanter');
  await adm.post('/users/changepasswordatlogin', { Users_LoginId: 'Administrator', Users_Password: 'pleasanter', Users_ChangedPassword: L.secrets.ADMIN_NEW_PASSWORD, Users_ChangedPasswordValidator: L.secrets.ADMIN_NEW_PASSWORD, ControlId: 'ChangePasswordAtLogin' });
  await adm.post('/users/createapikey', { ControlId: 'CreateApiKey' });
  const adminKey = keyOf(1);
  const userPassword = 'Aa1!' + crypto.randomBytes(12).toString('hex');
  const ids = {};
  for (const name of ['vvuser1', 'vvuser2', 'vvuser3']) {
    const r = await L.apiPost('/api/users/create', { ApiKey: adminKey, LoginId: name, Name: name, Password: userPassword, MailAddress: `${name}@example.invalid`, TenantId: 1 });
    ids[name] = r.json && r.json.Id;
  }
  out.created = ids;

  // 1. 本体の createapikey（利用者本人の Cookie）
  const u1 = new L.Session();
  await u1.login('vvuser1', userPassword);
  const b1 = snap(ids.vvuser1);
  const c = await u1.post('/users/createapikey', { ControlId: 'CreateApiKey' });
  const a1 = snap(ids.vvuser1);
  out.steps.pleasanterCreateApiKey = { http: c.status, bodyHasKey: /[0-9a-f]{128}/.test(c.text), before: b1, after: a1, changed: diff(b1, a1) };

  // 2. 直接 UPDATE（ApiKey だけ）
  const k2 = randomKey();
  const b2 = snap(ids.vvuser2);
  const rows = directUpdate(ids.vvuser2, k2);
  const a2 = snap(ids.vvuser2);
  out.steps.directUpdate = { rows, before: b2, after: a2, changed: diff(b2, a2) };

  // 3. 本体の API と MCP の認証（両方とも、すぐ通るか）
  out.steps.authRightAfter = {
    pleasanterIssuedKey: { api: await apiStatus(keyOf(ids.vvuser1)), mcp: await mcpStatus(keyOf(ids.vvuser1)) },
    directlyUpdatedKey: { api: await apiStatus(k2), mcp: await mcpStatus(k2) }
  };

  // 4. 先に未登録のキーで呼び（失敗）、その後に直接 UPDATE した場合にすぐ通るか（失敗のキャッシュの有無）
  const k3 = randomKey();
  const before3 = await apiStatus(k3);
  directUpdate(ids.vvuser3, k3);
  out.steps.negativeThenUpdate = { before: before3, afterUpdate: { api: await apiStatus(k3), mcp: await mcpStatus(k3) } };

  // 5. 本体で削除（空にする更新）→ 古いキーが通らない → 直接 UPDATE で再発行 → 新しいキーがすぐ通る
  const oldKey = keyOf(ids.vvuser1);
  const b5 = snap(ids.vvuser1);
  const d = await u1.post('/users/deleteapikey', { ControlId: 'DeleteApiKey' });
  const a5 = snap(ids.vvuser1);
  const oldAfterDelete = await apiStatus(oldKey);
  const k5 = randomKey();
  const rows5 = directUpdate(ids.vvuser1, k5);
  out.steps.deleteThenReissue = {
    deleteHttp: d.status, deleteChanged: diff(b5, a5), oldKeyAfterDelete: oldAfterDelete,
    reissueRows: rows5, newKey: { api: await apiStatus(k5), mcp: await mcpStatus(k5) }, oldKeyAfterReissue: await apiStatus(oldKey)
  };

  // 6. 既にキーがある利用者への条件付き UPDATE は何も更新しない
  const k6 = randomKey();
  out.steps.noOverwrite = { rows: directUpdate(ids.vvuser2, k6), keyUnchanged: keyOf(ids.vvuser2) === k2 };

  console.log(JSON.stringify(out, null, 2));
})();
