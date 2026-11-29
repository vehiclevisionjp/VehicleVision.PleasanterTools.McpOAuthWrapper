// 項目 4: 本体の「API キーの作成」(POST /users/createapikey) を利用者の Cookie で、サーバー側（検証用アプリ）から呼ぶ
const L = require('./lib.cjs');
const keyHash = () => require('crypto').createHash('sha256').update(L.sql(`SELECT coalesce("ApiKey",'') FROM "Implem.Pleasanter"."Users" WHERE "LoginId"='vvuser1'`)).digest('hex').slice(0, 8);
(async () => {
  const label = process.argv[3];
  const b = await L.launch(); const ctx = await b.newContext(); const page = await ctx.newPage();
  await L.login(page, 'vvuser1', L.secrets.USER2_PASSWORD);
  const cases = [
    ['Cookie(.AspNetCore.Cookies)のみ + X-Requested-With', '&names=.AspNetCore.Cookies&xrw=1'],
    ['Cookie(.AspNetCore.Cookies)のみ・X-Requested-With 無し', '&names=.AspNetCore.Cookies'],
    ['全Cookie + X-Requested-With', '&names=*&xrw=1'],
  ];
  for (const [name, q] of cases) {
    const before = keyHash();
    const r = await ctx.request.post(L.BASE + '/wrapper/call?path=/users/createapikey&mask=1&ct=application/x-www-form-urlencoded' + q, { data: 'ControlId=CreateApiKey', headers: { 'content-type': 'text/plain' } });
    const j = await r.json();
    console.log(label, name, JSON.stringify({ http: j.http, location: j.location, hasKeyInBody: j.bodyHasHex128, len: j.bodyLength, upstreamSetCookie: j.upstreamSetCookieNames, dbKeyChanged: before !== keyHash() }));
  }
  await b.close();
})();
