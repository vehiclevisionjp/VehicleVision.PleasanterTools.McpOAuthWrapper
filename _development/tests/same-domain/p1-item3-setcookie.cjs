// 項目 3: 実際の Set-Cookie ヘッダー（値は伏せる）
const L = require('./lib.cjs');
(async () => {
  const b = await L.launch();
  const ctx = await b.newContext();
  const page = await ctx.newPage();
  page.on('response', async r => { const h = await r.allHeaders().catch(() => ({})); if (h['set-cookie']) console.log(r.status(), r.request().method(), r.url().replace(L.BASE, ''), '\n   ', h['set-cookie'].split('\n').map(s => s.replace(/^([^=]+)=[^;]*/, '$1=<値>')).join('\n    ')); });
  await L.login(page, 'vvuser1', L.secrets.USER2_PASSWORD);
  await page.goto(L.BASE + '/users/logout'); await page.waitForLoadState('networkidle');
  await b.close();
})();
