// 管理者の API キーを作る（検証用ユーザー作成の前提）。キーは出力しない。
const L = require('./lib.cjs');
(async () => {
  const b = await L.launch(); const ctx = await b.newContext(); const page = await ctx.newPage();
  await L.login(page, 'Administrator', L.secrets.ADMIN_PASSWORD);
  const r = await ctx.request.post(L.BASE + '/wrapper/call?path=/users/createapikey&mask=1&ct=application/x-www-form-urlencoded&names=.AspNetCore.Cookies', { data: 'ControlId=CreateApiKey', headers: { 'content-type': 'text/plain' } });
  const j = await r.json(); console.log('createapikey', j.http, j.bodyHasHex128);
  await b.close();
})();
