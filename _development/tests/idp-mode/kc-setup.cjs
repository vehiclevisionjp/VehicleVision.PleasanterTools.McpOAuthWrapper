// #214 実機試験: Keycloak に試験用の realm・クライアント・利用者を作る。秘密は workdir の secrets.env から読み、出力しない。
// 使い方: node kc-setup.cjs <workdir> <setup|rotate|drop-old-keys>
//   setup: realm vv214、クライアント vv214-wrapper（機密・PKCE S256 必須）、利用者 vvuser1・vvuser2・vvunknown
//   rotate: より優先度の高い署名鍵（RSA）を追加する（IdP の鍵のローテーション）
//   drop-old-keys: 追加した鍵以外の署名鍵の提供者を削除する（旧鍵の廃止）
const fs = require('fs');
const path = require('path');
const workdir = path.resolve(process.argv[2] || '.');
const mode = process.argv[3] || 'setup';
const s = Object.fromEntries(fs.readFileSync(path.join(workdir, 'secrets.env'), 'utf8').split(/\r?\n/).filter(Boolean).map(l => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
const KC = 'http://localhost:18215';
const BASES = ['http://localhost:18214/account/oidc/callback', 'http://localhost:18214/wrapper/account/oidc/callback'];

async function token() {
  const r = await fetch(KC + '/realms/master/protocol/openid-connect/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'password', client_id: 'admin-cli', username: 'kcadmin', password: s.KC_ADMIN_PASSWORD }) });
  return (await r.json()).access_token;
}
async function api(t, method, p, body) {
  const r = await fetch(KC + '/admin' + p, { method, headers: { authorization: 'Bearer ' + t, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  return { status: r.status, body: text ? JSON.parse(text) : null };
}
(async () => {
  const t = await token();
  if (mode === 'setup') {
    console.log('realm', (await api(t, 'POST', '/realms', { realm: 'vv214', enabled: true, sslRequired: 'none' })).status);
    console.log('client', (await api(t, 'POST', '/realms/vv214/clients', { clientId: 'vv214-wrapper', enabled: true, publicClient: false, secret: s.KC_CLIENT_SECRET,
      standardFlowEnabled: true, directAccessGrantsEnabled: false, redirectUris: BASES, protocol: 'openid-connect',
      attributes: { 'pkce.code.challenge.method': 'S256' } })).status);
    for (const name of ['vvuser1', 'vvuser2', 'vvunknown']) {
      const r = await api(t, 'POST', '/realms/vv214/users', { username: name, email: name + '@example.invalid', emailVerified: true, enabled: true, firstName: name, lastName: 'Test',
        credentials: [{ type: 'password', value: s.KC_USER_PASSWORD, temporary: false }] });
      console.log('user', name, r.status);
    }
  } else if (mode === 'rotate') {
    const r = await api(t, 'POST', '/realms/vv214/components', { name: 'rsa-rotated-' + Date.now(), providerId: 'rsa-generated', providerType: 'org.keycloak.keys.KeyProvider',
      config: { priority: [String(1000 + Math.floor(Date.now() / 1000) - 1780000000)], enabled: ['true'], active: ['true'], keySize: ['2048'] } });
    console.log('rotate', r.status);
  } else if (mode === 'drop-old-keys') {
    const comps = (await api(t, 'GET', '/realms/vv214/components?type=org.keycloak.keys.KeyProvider')).body;
    const rotated = comps.filter(c => c.name.startsWith('rsa-rotated-')).map(c => c.name).sort();
    const keep = rotated[rotated.length - 1];
    for (const c of comps.filter(c => c.providerId.startsWith('rsa') && c.name !== keep)) { console.log('delete', c.name === keep ? 'keep' : 'old', (await api(t, 'DELETE', '/realms/vv214/components/' + c.id)).status); }
  }
})();
