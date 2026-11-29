const L = require('./lib.cjs');
(async () => {
  const b = await L.launch(); const ctx = await b.newContext(); const page = await ctx.newPage();
  await L.login(page, 'vvuser1', L.secrets.USER2_PASSWORD);
  const own = { ApiVersion: 1.1, View: { ColumnFilterHash: { UserId: '["Own"]' } } };
  for (const [name, body] of [['Token無し', own], ['Token=bad', { ...own, Token: 'bad' }], ['Token=ページのToken', null]]) {
    let bd = body;
    if (!bd) { const t = await page.evaluate(() => (document.querySelector('#Token, input[name=Token]') || {}).value || null); console.log('ページに Token あり:', !!t); bd = { ...own, Token: t }; }
    const r = await ctx.request.post(L.BASE + '/wrapper/call?path=/api/users/get&names=.AspNetCore.Cookies', { data: JSON.stringify(bd), headers: { 'content-type': 'application/json' } });
    const j = await r.json(); console.log(name, JSON.stringify({ http: j.http, sc: j.summary && j.summary.statusCode, msg: j.summary && j.summary.message, login: j.summary && j.summary.loginId }));
  }
  // 全 Cookie 転送（SessionGuid も含む）でも
  const r = await ctx.request.post(L.BASE + '/wrapper/call?path=/api/users/get&names=*', { data: JSON.stringify(own), headers: { 'content-type': 'application/json' } });
  const j = await r.json(); console.log('Token無し・全Cookie', JSON.stringify({ http: j.http, sc: j.summary && j.summary.statusCode, login: j.summary && j.summary.loginId }));
  await b.close();
})();
