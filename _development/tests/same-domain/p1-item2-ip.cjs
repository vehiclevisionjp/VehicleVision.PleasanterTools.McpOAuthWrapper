// 項目 2: IP 制限（Security.json AllowIpAddresses）。ログインはブラウザー（nginx 経由）、本人確認は検証用アプリ（別コンテナ）から
const L = require('./lib.cjs');
(async () => {
  const label = process.argv[3];
  const b = await L.launch(); const ctx = await b.newContext(); const page = await ctx.newPage();
  const lp = await ctx.request.get(L.BASE + '/users/login');
  console.log(label, 'GET /users/login (nginx経由)', lp.status());
  if (lp.status() === 200) {
    await L.login(page, 'vvuser1', L.secrets.USER2_PASSWORD);
    console.log(label, 'ログイン後のURL', page.url().replace(L.BASE, ''));
    for (const q of ['?names=.AspNetCore.Cookies', '?names=.AspNetCore.Cookies&xff=192.168.127.1']) {
      const r = await L.probe(ctx, q);
      L.show(label + ' whoami' + q.replace('?names=.AspNetCore.Cookies', ''), { http: r.http, sc: r.summary && r.summary.statusCode, msg: r.summary && r.summary.message, login: r.summary && r.summary.loginId, body: r.bodyHead });
    }
  } else {
    const r = await L.probe(ctx, '?names=none');
    L.show(label + ' whoami(Cookie無し)', { http: r.http, body: r.bodyHead, msg: r.summary && r.summary.message });
  }
  await b.close();
})();
