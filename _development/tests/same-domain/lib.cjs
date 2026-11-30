// #211 検証の共通部品。秘密は workdir（ignored の temp）の secrets.env から読む。
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const workdir = path.resolve(process.env.WORKDIR || process.argv[2] || '.');
const secrets = Object.fromEntries(fs.readFileSync(path.join(workdir, 'secrets.env'), 'utf8').split(/\r?\n/).filter(Boolean).map(l => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
const { chromium } = require(path.join(workdir, 'browser/node_modules/playwright-core'));
const BASE = process.env.BASE || 'http://localhost:18211';
const sql = q => execFileSync('docker', ['exec', 'vv211-pg', 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', 'Implem.Pleasanter', '-At', '-c', q], { encoding: 'utf8', env: { ...process.env, MSYS_NO_PATHCONV: '1' } }).trim();
async function launch(args = []) {
  const b = await chromium.launch({ channel: 'msedge', headless: true, args: process.env.HOST_RULES ? [...args, '--host-resolver-rules=' + process.env.HOST_RULES] : args });
  const orig = b.newContext.bind(b);
  b.newContext = (o = {}) => orig({ ignoreHTTPSErrors: true, ...o }); // 自己署名証明書（SAML の検証用）
  return b;
}
async function login(page, loginId, password) {
  await page.goto(BASE + '/users/login');
  await page.locator('#Users_LoginId').fill(loginId);
  await page.locator('#Users_Password').fill(password);
  await page.locator('[data-action="Authenticate"]').click();
  await page.waitForLoadState('networkidle');
}
// ブラウザーと同じ Cookie で検証用アプリを呼ぶ
async function probe(context, qs = '', pathName = '/wrapper/whoami') {
  const r = await context.request.get(BASE + pathName + qs);
  const text = await r.text();
  try { return JSON.parse(text); } catch { return { http: r.status(), text: text.slice(0, 200) }; }
}
const show = (label, o) => console.log(label, JSON.stringify(o));
module.exports = { BASE, secrets, sql, launch, login, probe, show, chromium };
// TOTP（RFC 6238、SHA-1、6 桁、30 秒）
const crypto = require('crypto');
function base32Decode(s) { const a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = ''; for (const c of s.replace(/[-\s=]/g, '').toUpperCase()) { bits += a.indexOf(c).toString(2).padStart(5, '0'); } const out = []; for (let i = 0; i + 8 <= bits.length; i += 8) { out.push(parseInt(bits.slice(i, i + 8), 2)); } return Buffer.from(out); }
function totp(secret, offsetSteps = 0) { const counter = Math.floor(Date.now() / 30000) + offsetSteps; const buf = Buffer.alloc(8); buf.writeBigUInt64BE(BigInt(counter)); const h = crypto.createHmac('sha1', base32Decode(secret)).update(buf).digest(); const o = h[19] & 15; return String(((h.readUInt32BE(o) & 0x7fffffff) % 1000000)).padStart(6, '0'); }
module.exports.totp = totp;
// DBMS ごとの SQL（DBMS=pg|mssql|mysql。既定は pg）
const DBMS = process.env.DBMS || 'pg';
const cp = (c, a) => execFileSync('docker', ['exec', c, ...a], { encoding: 'utf8', env: { ...process.env, MSYS_NO_PATHCONV: '1' } }).trim();
function sqlAny(pg, mssql, mysql) {
  if (DBMS === 'mssql') { return cp('vv211-mssql', ['/opt/mssql-tools18/bin/sqlcmd', '-C', '-S', 'localhost', '-U', 'sa', '-P', 'Aa1!' + secrets.PG_PASSWORD, '-d', 'Implem.Pleasanter', '-h', '-1', '-W', '-Q', 'SET NOCOUNT ON; ' + mssql]); }
  if (DBMS === 'mysql') { return cp('vv211-mysql', ['mysql', '-uroot', '-p' + secrets.PG_PASSWORD, 'Implem.Pleasanter', '-N', '-e', mysql]); }
  return sql(pg);
}
module.exports.DBMS = DBMS;
module.exports.sqlAny = sqlAny;
module.exports.sqlTenantDisableApi = v => sqlAny(
  `UPDATE "Implem.Pleasanter"."Tenants" SET "DisableApi"=${v} WHERE "TenantId"=1`,
  `UPDATE Tenants SET DisableApi=${v ? 1 : 0} WHERE TenantId=1`,
  `UPDATE Tenants SET DisableApi=${v ? 1 : 0} WHERE TenantId=1`);
module.exports.sqlSecretKey = id => sqlAny(
  `select "SecretKey" from "Implem.Pleasanter"."Users" where "LoginId"='${id}'`,
  `select SecretKey from Users where LoginId='${id}'`,
  `select SecretKey from Users where LoginId='${id}'`);
module.exports.sqlAddMail = (userId, addr) => sqlAny(
  `INSERT INTO "Implem.Pleasanter"."MailAddresses" ("OwnerId","OwnerType","MailAddress","Creator","Updator") VALUES (${userId},'Users','${addr}',1,1)`,
  `INSERT INTO MailAddresses (OwnerId,OwnerType,MailAddress,Creator,Updator) VALUES (${userId},'Users','${addr}',1,1)`,
  `INSERT INTO MailAddresses (OwnerId,OwnerType,MailAddress,Creator,Updator) VALUES (${userId},'Users','${addr}',1,1)`);
module.exports.sqlUserApiKey = id => sqlAny(
  `SELECT coalesce("ApiKey",'') FROM "Implem.Pleasanter"."Users" WHERE "LoginId"='${id}'`,
  `SELECT ISNULL(ApiKey,'') FROM Users WHERE LoginId='${id}'`,
  `SELECT IFNULL(ApiKey,'') FROM Users WHERE LoginId='${id}'`);
