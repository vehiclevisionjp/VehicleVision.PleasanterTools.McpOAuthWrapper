// 一括発行ツールで発行したキーを、Pleasanter 本体の API と MCP が受け付けるかを確かめる（#215）。
// 使い方: node cli-key-works.cjs <workdir> <pg|mssql|mysql> <apikey-issuer.dll のパス>
// 試験用 DB の管理者の資格情報でツールを動かす（権限の最小化は IntegrationTests で確認する）。キーは出力しない。
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const L = require('./lib.cjs');

const dll = path.resolve(process.argv[4]);
const admin = L.kind === 'mssql' ? 'sa' : L.kind === 'mysql' ? 'root' : 'postgres';
const dbms = L.kind === 'mssql' ? 'SQLServer' : L.kind === 'mysql' ? 'MySQL' : 'PostgreSQL';
const conn = L.kind === 'mssql'
  ? `Server=127.0.0.1,${L.ports.DBPORT};Database=Implem.Pleasanter;User ID=${admin};Password=${L.secrets.DB_ADMIN_PASSWORD};Encrypt=True;TrustServerCertificate=True`
  : L.kind === 'mysql'
    ? `Server=127.0.0.1;Port=${L.ports.DBPORT};Database=Implem.Pleasanter;User ID=${admin};Password=${L.secrets.DB_ADMIN_PASSWORD}`
    : `Host=127.0.0.1;Port=${L.ports.DBPORT};Database=Implem.Pleasanter;Username=${admin};Password=${L.secrets.DB_ADMIN_PASSWORD};Search Path='"Implem.Pleasanter"'`;
const keyOf = id => L.sql(`SELECT ${L.C('ApiKey')} FROM ${L.T('Users')} WHERE ${L.C('UserId')} = ${id}`);
const apiStatus = async key => (await L.apiPost('/api/users/get', { ApiKey: key, View: { ColumnFilterHash: { UserId: '["Own"]' } } })).json?.StatusCode;
const mcpStatus = async key => (await fetch(L.BASE + '/mcp', { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'x-api-key': key },
  body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'vv215', version: '1' } } }) })).status;

(async () => {
  const s = new L.Session();
  await s.login('Administrator', 'pleasanter');
  await s.post('/users/changepasswordatlogin', { Users_LoginId: 'Administrator', Users_Password: 'pleasanter', Users_ChangedPassword: L.secrets.ADMIN_NEW_PASSWORD, Users_ChangedPasswordValidator: L.secrets.ADMIN_NEW_PASSWORD, ControlId: 'ChangePasswordAtLogin' });
  await s.post('/users/createapikey', { ControlId: 'CreateApiKey' });
  const adminKey = keyOf(1);
  const r = await L.apiPost('/api/users/create', { ApiKey: adminKey, LoginId: 'vvcli1', Name: 'vvcli1', Password: 'Aa1!' + crypto.randomBytes(12).toString('hex'), MailAddress: 'vvcli1@example.invalid', TenantId: 1 });
  const userId = r.json.Id;
  const config = path.join(L.workdir, L.kind, 'run', 'cli-key-works.json');
  fs.mkdirSync(path.dirname(config), { recursive: true });
  fs.writeFileSync(config, JSON.stringify({ TenantId: 1, ConnectionAccess: { Allow: { UserIds: [userId] } } }));
  const audit = path.join(L.workdir, L.kind, 'run', 'cli-key-works-audit.log');
  const run = spawnSync('dotnet', [dll, 'issue', '--dbms', dbms, '--config', config, '--execute', '--expect-count', '1', '--audit-log', audit],
    { encoding: 'utf8', env: { ...process.env, APIKEY_ISSUER_READ_CONNECTION_STRING: conn, APIKEY_ISSUER_WRITE_CONNECTION_STRING: conn,
      // --audit-log には証左の秘密（16 進 32 文字以上）が必須（#388）
      APIKEY_ISSUER_HMAC_SECRET_HEX: crypto.randomBytes(32).toString('hex') } });
  const key = keyOf(userId);
  console.log(JSON.stringify({ dbms: L.kind, cliExit: run.status, keyIsHex128: /^[0-9a-f]{128}$/.test(key), api: await apiStatus(key), mcp: await mcpStatus(key) }));
})();
