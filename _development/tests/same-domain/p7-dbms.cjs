// DBMS 差の確認（項目 2）: Cookie の本人確認、createapikey、テナントの DisableApi。DBMS=pg|mssql|mysql
// 使い方: DBMS=mssql node p7-dbms.cjs <workdir>
const L = require('./lib.cjs');
const brief = r => ({ sent: r.sentCookieNames, http: r.http, sc: r.summary && r.summary.statusCode, total: r.summary && r.summary.totalCount, loginId: r.summary && r.summary.loginId, msg: r.summary && r.summary.message });
const hash = () => require('crypto').createHash('sha256').update(L.sqlUserApiKey('vvuser1')).digest('hex').slice(0, 8);
(async () => {
  const b = await L.launch(); const ctx = await b.newContext(); const page = await ctx.newPage();
  const who = async l => L.show('[' + L.DBMS + '] ' + l, brief(await L.probe(ctx, '?names=.AspNetCore.Cookies')));
  await who('未ログイン');
  await L.login(page, 'vvuser1', L.secrets.USER2_PASSWORD);
  await who('ログイン後');
  const before = hash();
  const r = await ctx.request.post(L.BASE + '/wrapper/call?path=/users/createapikey&mask=1&ct=application/x-www-form-urlencoded&names=.AspNetCore.Cookies', { data: 'ControlId=CreateApiKey', headers: { 'content-type': 'text/plain' } });
  const j = await r.json();
  console.log('[' + L.DBMS + '] createapikey', JSON.stringify({ http: j.http, hasKeyInBody: j.bodyHasHex128, dbKeyChanged: before !== hash() }));
  L.sqlTenantDisableApi(true);
  await who('テナント DisableApi=true');
  L.sqlTenantDisableApi(false);
  await who('DisableApi=false に戻した後');
  await page.goto(L.BASE + '/users/logout'); await page.waitForLoadState('networkidle');
  await who('ログアウト後');
  await b.close();
})();
