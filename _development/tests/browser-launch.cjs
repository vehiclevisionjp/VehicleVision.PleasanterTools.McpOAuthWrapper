// 通し確認のブラウザーの起動オプション。既定は手元の Microsoft Edge。
// 環境変数 E2E_BROWSER=chromium（CI）のときは、Playwright が取得した Chromium を使う（channel: 'chromium' は新しいヘッドレス。既定のヘッドレス専用ビルドは、フォーム送信後のリダイレクトを route で捕まえられない）。
const launchOptions = (extra = {}) => ({ ...(process.env.E2E_BROWSER === 'chromium' ? { channel: 'chromium' } : { channel: 'msedge' }), headless: true, args: ['--lang=ja-JP'], ...extra });
// 試験は日本語の画面文言を確かめるため、ブラウザーの言語を日本語にする（CI のランナーは英語ロケール）。
module.exports = { launchOptions };
