// 別ホスト名での Cookie の挙動: pleasanter.test でログインし、wrapper.test（検証用アプリ）へ Cookie が届くか。
// 使い方: BASE=http://pleasanter.test:18211 node p4-item1-hosts.cjs <workdir>
const L = require('./lib.cjs');
const WRAPPER = process.env.WRAPPER || 'http://wrapper.test:18211';
(async () => {
  const b = await L.launch(['--host-resolver-rules=MAP pleasanter.test 127.0.0.1, MAP wrapper.test 127.0.0.1']);
  const ctx = await b.newContext(); const page = await ctx.newPage();
  await L.login(page, 'vvuser1', L.secrets.USER2_PASSWORD);
  console.log('ログイン後 URL', page.url());
  console.log('Cookie', (await ctx.cookies()).map(c => ({ n: c.name, d: c.domain })));
  const get = async (u) => { const r = await page.goto(u); const t = await page.locator('body').innerText(); try { return JSON.parse(t); } catch { return { http: r.status(), t: t.slice(0, 150) }; } };
  const o = await get(WRAPPER + '/wrapper/echo');
  console.log('wrapper.test が受け取った Cookie 名', JSON.stringify(o.cookieNames), 'host', o.host);
  const w = await get(WRAPPER + '/wrapper/whoami?names=*');
  console.log('wrapper.test の本人確認', JSON.stringify({ sent: w.sentCookieNames, http: w.http, sc: w.summary && w.summary.statusCode, msg: w.summary && w.summary.message }));
  // 親ドメイン共有の可否: Domain 属性が付くか
  const r = await ctx.request.get('http://127.0.0.1:18211/users/login', { headers: { Host: 'pleasanter.test:18211' } });
  console.log('Set-Cookie の Domain 属性', (r.headersArray().filter(h => h.name.toLowerCase() === 'set-cookie').map(h => /domain=/i.test(h.value))));
  await b.close();
})();
