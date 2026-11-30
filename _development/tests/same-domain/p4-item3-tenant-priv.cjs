// テナントの DisableApi と PrivilegedUsers（ユーザー切り替え）の挙動
// 使い方: node p4-item3-tenant-priv.cjs <workdir> <tenant|priv>   priv は Security.json の PrivilegedUsers に Administrator を入れて再起動してから
const L = require('./lib.cjs');
const brief = r => ({ sent: r.sentCookieNames, http: r.http, sc: r.summary && r.summary.statusCode, msg: r.summary && r.summary.message, loginId: r.summary && r.summary.loginId });
(async () => {
  const mode = process.argv[3];
  const b = await L.launch(); const ctx = await b.newContext(); const page = await ctx.newPage();
  if (mode === 'tenant') {
    await L.login(page, 'vvuser1', L.secrets.USER2_PASSWORD);
    L.show('DisableApi=false', brief(await L.probe(ctx, '?names=.AspNetCore.Cookies')));
    L.sqlTenantDisableApi(true);
    L.show('テナントの DisableApi=true（利用者）', brief(await L.probe(ctx, '?names=.AspNetCore.Cookies')));
    await page.goto(L.BASE + '/users/logout'); await L.login(page, 'Administrator', L.secrets.ADMIN_PASSWORD);
    L.show('テナントの DisableApi=true（Administrator）', brief(await L.probe(ctx, '?names=.AspNetCore.Cookies')));
    L.sqlTenantDisableApi(false);
    L.show('DisableApi=false に戻した後', brief(await L.probe(ctx, '?names=.AspNetCore.Cookies')));
  } else {
    await L.login(page, 'Administrator', L.secrets.ADMIN_PASSWORD);
    L.show('特権ユーザー（切り替え前）全Cookie', brief(await L.probe(ctx, '?names=*')));
    const sw = await ctx.request.post(L.BASE + '/users/2/switchuser', { headers: { 'X-Requested-With': 'XMLHttpRequest', 'content-type': 'application/x-www-form-urlencoded' }, data: '' });
    console.log('switchuser', sw.status(), (await sw.text()).slice(0, 160).replace(/\s+/g, ' '));
    L.show('切り替え後 全Cookie（SessionGuid あり）', brief(await L.probe(ctx, '?names=*')));
    L.show('切り替え後 .AspNetCore.Cookies のみ', brief(await L.probe(ctx, '?names=.AspNetCore.Cookies')));
    const ret = await ctx.request.post(L.BASE + '/users/2/returnoriginaluser', { headers: { 'X-Requested-With': 'XMLHttpRequest', 'content-type': 'application/x-www-form-urlencoded' }, data: '' });
    console.log('returnoriginaluser', ret.status());
    L.show('元に戻した後 全Cookie', brief(await L.probe(ctx, '?names=*')));
  }
  await b.close();
})();
