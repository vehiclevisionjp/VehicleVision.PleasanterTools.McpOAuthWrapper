// 管理者の API キー（DB から読む。出力しない）で検証用ユーザーを作る。
const L = require('./lib.cjs');
(async () => {
  const [loginId, name, pwKey, mail] = process.argv.slice(3);
  const key = L.sql(`SELECT "ApiKey" FROM "Implem.Pleasanter"."Users" WHERE "LoginId"='Administrator'`);
  const r = await fetch(L.BASE + '/api/users/create', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ApiVersion: 1.1, ApiKey: key, LoginId: loginId, Name: name, Password: L.secrets[pwKey], MailAddress: mail, TenantId: 1 }) });
  const t = await r.text();
  console.log(r.status, t.replace(/[0-9a-f]{64,}/g, '<hex>').slice(0, 300));
  console.log(L.sql(`SELECT "UserId","LoginId","Disabled","PasswordChangeTime"::text,"PasswordExpirationTime"::text FROM "Implem.Pleasanter"."Users" ORDER BY 1`));
})();
