// 通し確認のブラウザーの起動。既定は手元の Microsoft Edge。
// 環境変数 E2E_BROWSER=chromium（CI）のときは、Playwright が取得した Chromium を使う（channel: 'chromium' は新しいヘッドレス。既定のヘッドレス専用ビルドは、フォーム送信後のリダイレクトを route で捕まえられない）。
// 試験は日本語の画面文言を確かめるため、コンテキストの言語を日本語にする（CI のランナーは英語ロケールで、画面が英語になる）。
const launchOptions = (extra = {}) => ({ channel: process.env.E2E_BROWSER === 'chromium' ? 'chromium' : 'msedge', headless: true, ...extra });
async function launch(chromium) {
  const browser = await chromium.launch(launchOptions());
  const newContext = browser.newContext.bind(browser);
  browser.newContext = (options = {}) => newContext({ locale: 'ja-JP', ...options });
  return browser;
}
module.exports = { launchOptions, launch };
