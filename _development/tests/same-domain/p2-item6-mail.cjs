// 項目 6: メール 2FA（NotificationType=Mail）。Mailpit の API から確認コードを読む
const L = require('./lib.cjs');
const brief = r => ({ http: r.http, sc: r.summary && r.summary.statusCode, total: r.summary && r.summary.totalCount, loginId: r.summary && r.summary.loginId });
(async () => {
  await fetch('http://127.0.0.1:18225/api/v1/messages', { method: 'DELETE' });
  const b = await L.launch(); const ctx = await b.newContext(); const page = await ctx.newPage();
  const who = async l => L.show(l, brief(await L.probe(ctx, '?names=.AspNetCore.Cookies')));
  await page.goto(L.BASE + '/users/login');
  await page.locator('#Users_LoginId').fill('vvuser1'); await page.locator('#Users_Password').fill(L.secrets.USER2_PASSWORD);
  await page.locator('#Login').click(); await page.waitForTimeout(4000);
  console.log('パスワード後 URL', page.url().replace(L.BASE, ''), 'Cookie名', (await ctx.cookies()).map(c => c.name));
  console.log('入力欄', await page.locator('input:visible,button:visible').evaluateAll(e => e.map(x => x.id || x.name || x.className)));
  console.log(await page.locator('#SecondaryAuthentications, #TotpRegister').allInnerTexts().then(t => t.join('|').slice(0, 300)));
  await who('6a パスワードだけ（確認コード未入力）');
  const list = await (await fetch('http://127.0.0.1:18225/api/v1/messages')).json();
  console.log('Mailpit の受信数', list.total, '宛先', list.messages && list.messages.map(m => m.To.map(t => t.Address)).join(';'));
  if (!list.total) { await b.close(); return; }
  const msg = await (await fetch('http://127.0.0.1:18225/api/v1/message/' + list.messages[0].ID)).json();
  const code = (msg.Text.match(/\b\d{8}\b/) || [])[0];
  console.log('件名', msg.Subject, '/ 8桁コードあり', !!code);
  // 誤コード
  const field = page.locator('#Users_SecondaryAuthenticationCode, input[name=SecondaryAuthenticationCode], #FirstTotpAuthenticationCode').first();
  await field.fill('00000000').catch(async () => { await page.keyboard.type('00000000'); });
  await page.locator('#SecondaryAuthenticate').click(); await page.waitForTimeout(3000);
  await who('6b 誤コード後');
  await field.fill(code).catch(async () => { await page.keyboard.type(code); });
  await page.locator('#SecondaryAuthenticate').click(); await page.waitForTimeout(3000);
  console.log('正コード後 URL', page.url().replace(L.BASE, ''));
  await who('6c 正コード後');
  await b.close();
})();
