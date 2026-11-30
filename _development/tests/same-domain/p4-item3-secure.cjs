// SecureCookies の挙動: ログイン時の Set-Cookie の属性（Secure）と、ブラウザー経由の本人確認。
// 使い方: BASE=https://localhost:18443 node p4-item3-secure.cjs <workdir> <ラベル>
const L = require('./lib.cjs');
(async () => {
  const label = process.argv[3] || '';
  const b = await L.launch(); const ctx = await b.newContext(); const page = await ctx.newPage();
  const sets = [];
  page.on('response', async r => { for (const h of await r.headersArray().catch(() => [])) { if (h.name.toLowerCase() === 'set-cookie') { sets.push(r.url().replace(L.BASE, '') + ' ' + h.value.replace(/=[^;]*/, '=<値>')); } } });
  await L.login(page, 'vvuser1', L.secrets.USER2_PASSWORD);
  console.log(label, 'ログイン後 URL', page.url().replace(L.BASE, ''));
  console.log(label, 'Set-Cookie', [...new Set(sets)]);
  console.log(label, 'ブラウザーの Cookie', (await ctx.cookies()).map(c => ({ n: c.name, secure: c.secure, ss: c.sameSite })));
  const j = await page.evaluate(async u => { const r = await fetch(u, { credentials: 'include' }); return r.json(); }, L.BASE + '/wrapper/whoami?names=.AspNetCore.Cookies');
  console.log(label, '本人確認', JSON.stringify({ sent: j.sentCookieNames, http: j.http, sc: j.summary && j.summary.statusCode, loginId: j.summary && j.summary.loginId }));
  await b.close();
})();
