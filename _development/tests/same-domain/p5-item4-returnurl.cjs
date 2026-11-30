// 二段階認証・パスキーのログインで ReturnUrl が保たれるか。パスキーと二段階認証の併用。
// 使い方: node p5-item4-returnurl.cjs <workdir> <totp|mail|passkey>
//   totp/mail: Security.json の SecondaryAuthentication を DefaultEnable + Totp/Mail にしてから
//   passkey: Authentication.json の PasskeyParameters を有効にし、SecondaryAuthentication を Totp にしてから
const L = require('./lib.cjs');
const RET = '/wrapper/connect/authorize?client_id=x&state=abc';
const brief = r => ({ http: r.http, sc: r.summary && r.summary.statusCode, loginId: r.summary && r.summary.loginId });
const MAILPIT = 'http://127.0.0.1:18225';
async function pwLogin(page, ret) {
  await page.goto(L.BASE + '/users/login' + (ret ? '?ReturnUrl=' + encodeURIComponent(ret) : ''));
  await page.locator('#Users_LoginId').fill('vvuser1'); await page.locator('#Users_Password').fill(L.secrets.USER2_PASSWORD);
  await page.locator('#Login').click(); await page.waitForTimeout(3500);
}
async function typeCode(page, sel, code) { await page.locator(sel).click(); await page.keyboard.type(code); await page.locator('#SecondaryAuthenticate').click(); await page.waitForTimeout(3500); }
const finalState = async (page, label) => { const t = await page.locator('body').innerText().catch(() => ''); console.log(label, '最終 URL', page.url().replace(L.BASE, ''), t.includes('servedBy') ? '(ラッパー側が応答)' : '(Pleasanter の画面)'); };
(async () => {
  const mode = process.argv[3];
  const b = await L.launch(); const ctx = await b.newContext(); const page = await ctx.newPage();
  const who = async l => L.show(l, brief(await L.probe(ctx, '?names=.AspNetCore.Cookies')));
  if (mode === 'totp') {
    // 初回: 登録画面
    await pwLogin(page, RET);
    console.log('TOTP 初回 パスワード後 URL', page.url().replace(L.BASE, ''));
    const secret = (await page.locator('#qrCodeText').innerText().catch(() => '')).trim();
    await typeCode(page, '#FirstTotpAuthenticationCode', L.totp(secret));
    await finalState(page, '[TOTP 初回登録] ReturnUrl=' + RET);
    await who('TOTP 初回登録後');
    await page.goto(L.BASE + '/users/logout');
    // 2 回目
    await pwLogin(page, RET);
    console.log('TOTP 2回目 パスワード後 URL', page.url().replace(L.BASE, ''));
    await who('TOTP 2回目 コード前');
    await typeCode(page, '.totp-authentication-code >> nth=0', L.totp(L.sqlSecretKey('vvuser1')));
    await finalState(page, '[TOTP 2回目] ReturnUrl=' + RET);
    await who('TOTP 2回目 コード後');
    await page.goto(L.BASE + '/users/logout');
  }
  if (mode === 'mail') {
    await fetch(MAILPIT + '/api/v1/messages', { method: 'DELETE' });
    await pwLogin(page, RET);
    console.log('メール 2FA パスワード後 URL', page.url().replace(L.BASE, ''));
    await who('メール コード前');
    const list = await (await fetch(MAILPIT + '/api/v1/messages')).json();
    const msg = await (await fetch(MAILPIT + '/api/v1/message/' + list.messages[0].ID)).json();
    const code = (msg.Text.match(/\b\d{8}\b/) || [])[0];
    await typeCode(page, '#Users_SecondaryAuthenticationCode, input[name=SecondaryAuthenticationCode]', code);
    await finalState(page, '[メール 2FA] ReturnUrl=' + RET);
    await who('メール コード後');
  }
  if (mode === 'passkey') {
    const cdp = await ctx.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
    // パスワード + 二段階認証（SECOND=mail ならメール）でログインしてパスキーを登録
    await fetch(MAILPIT + '/api/v1/messages', { method: 'DELETE' });
    await pwLogin(page, null);
    if (process.env.SECOND === 'mail') {
      await page.waitForTimeout(3000);
      const list = await (await fetch(MAILPIT + '/api/v1/messages')).json();
      const msg = await (await fetch(MAILPIT + '/api/v1/message/' + list.messages[0].ID)).json();
      await typeCode(page, '#Users_SecondaryAuthenticationCode, input[name=SecondaryAuthenticationCode]', (msg.Text.match(/\b\d{8}\b/) || [])[0]);
    } else {
      await typeCode(page, '.totp-authentication-code >> nth=0', L.totp(L.sqlSecretKey('vvuser1')));
    }
    await page.goto(L.BASE + '/users/2'); await page.waitForLoadState('networkidle');
    await page.locator('#OpenPasskeyDialog').click(); await page.waitForTimeout(1500);
    await page.locator('#PasskeyDialog button:visible').first().click(); await page.waitForTimeout(3000);
    console.log('資格情報数', (await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials.length);
    await page.goto(L.BASE + '/users/logout'); await page.waitForLoadState('networkidle');
    // パスキーでログイン（ReturnUrl 付き）。二段階認証が有効でも要求されるか
    await page.goto(L.BASE + '/users/login?ReturnUrl=' + encodeURIComponent(RET)); await page.waitForLoadState('networkidle');
    console.log('ログイン画面の ReturnUrl 隠し欄', await page.locator('#ReturnUrl').inputValue().catch(() => '(なし)'));
    await page.locator('#PasskeyLogin').click(); await page.waitForTimeout(4500);
    console.log('パスキーでログイン後 入力欄', await page.locator('input:visible').evaluateAll(e => e.map(x => x.id || x.className)));
    await finalState(page, '[パスキー + 二段階認証が有効] ReturnUrl=' + RET);
    await who('パスキーのログイン直後（二段階認証の有無）');
    await page.goto(L.BASE + '/users/logout');
    // ReturnUrl なしの対照
    await page.goto(L.BASE + '/users/login'); await page.waitForLoadState('networkidle');
    await page.locator('#PasskeyLogin').click(); await page.waitForTimeout(4500);
    await finalState(page, '[パスキー ReturnUrl なし]');
    await who('パスキー（ReturnUrl なし）直後');
  }
  await b.close();
})();
