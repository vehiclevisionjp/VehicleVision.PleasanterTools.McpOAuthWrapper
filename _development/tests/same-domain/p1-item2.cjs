// 項目 2: 条件の確認（設定を変えた状態で、ログイン→本人確認）。ラベルは argv[3]
const L = require('./lib.cjs');
const brief = r => ({ http: r.http, sc: r.summary && r.summary.statusCode, msg: r.summary && r.summary.message, total: r.summary && r.summary.totalCount, loginId: r.summary && r.summary.loginId, sent: r.sentCookieNames, body: r.bodyHead });
(async () => {
  const label = process.argv[3];
  const b = await L.launch();
  for (const [id, pw] of [['vvuser1', L.secrets.USER2_PASSWORD], ['Administrator', L.secrets.ADMIN_PASSWORD]]) {
    const ctx = await b.newContext(); const page = await ctx.newPage();
    await L.login(page, id, pw);
    console.log(label, id, 'login url', page.url().replace(L.BASE, ''));
    L.show(label + ' ' + id + ' [Cookie転送]', brief(await L.probe(ctx, '?names=.AspNetCore.Cookies')));
    await ctx.close();
  }
  await b.close();
})();
