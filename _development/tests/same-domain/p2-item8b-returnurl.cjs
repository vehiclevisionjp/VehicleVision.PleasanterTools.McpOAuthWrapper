// 項目 8 補足: ログイン後の戻り先（ReturnUrl）が、同一ホストのラッパーのパスへ戻れるか
const L = require('./lib.cjs');
(async () => {
  const b = await L.launch();
  for (const ret of ['/wrapper/connect/authorize?client_id=x&state=abc', 'http://localhost:18211/wrapper/connect/authorize?client_id=x', 'http://evil.example.invalid/x', '//evil.example.invalid/x']) {
    const ctx = await b.newContext(); const page = await ctx.newPage();
    await page.route('http://evil.example.invalid/**', r => r.fulfill({ status: 200, body: 'evil' }));
    await page.goto(L.BASE + '/users/login?ReturnUrl=' + encodeURIComponent(ret));
    await page.locator('#Users_LoginId').fill('vvuser1'); await page.locator('#Users_Password').fill(L.secrets.USER2_PASSWORD);
    await page.locator('#Login').click(); await page.waitForTimeout(3500);
    const u = page.url();
    const body = await page.locator('body').innerText().catch(() => '');
    console.log('ReturnUrl=' + ret, '→ 最終URL', u.replace(L.BASE, ''), body.includes('servedBy') ? '(ラッパー側が応答)' : '');
    // 未ログインでラッパーのパスを開く（ラッパーがログインへ転送する想定のため、Pleasanter 側の既定のログイン誘導も観察）
    await ctx.close();
  }
  // ログイン画面へ直接アクセスするとき、ログイン済みなら ReturnUrl はどうなるか
  const ctx = await b.newContext(); const page = await ctx.newPage();
  await L.login(page, 'vvuser1', L.secrets.USER2_PASSWORD);
  await page.goto(L.BASE + '/users/login?ReturnUrl=' + encodeURIComponent('/wrapper/connect/authorize?client_id=x'));
  await page.waitForLoadState('networkidle');
  console.log('ログイン済みで ReturnUrl 付きのログイン画面を開く → 最終URL', page.url().replace(L.BASE, ''));
  await b.close();
})();
