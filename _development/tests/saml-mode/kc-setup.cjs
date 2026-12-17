// #255 実機試験: Keycloak に試験用の realm・SAML クライアント・利用者を作る。秘密は workdir の secrets.env から読み、出力しない。
// 使い方: node kc-setup.cjs <workdir> <setup|rotate|drop-old-keys|assertion-signature on|off>
//   setup: realm vv255、SAML クライアント（ルート配置用とサブパス配置用の 2 つ。署名はアサーションとレスポンスに付ける）、利用者 vvuser1・vvuser2・vvunknown
//   rotate: より優先度の高い署名鍵（RSA）を追加する（IdP の鍵のローテーション）
//   drop-old-keys: 追加した鍵以外の署名鍵の提供者を削除する（旧鍵の廃止）
//   assertion-signature on|off: アサーションの署名を付ける・外す（外すとラッパーは拒否しなければならない）
const fs = require('fs');
const path = require('path');
const workdir = path.resolve(process.argv[2] || '.');
const mode = process.argv[3] || 'setup';
const s = Object.fromEntries(fs.readFileSync(path.join(workdir, 'secrets.env'), 'utf8').split(/\r?\n/).filter(Boolean).map(l => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
const KC = 'http://localhost:18256';
const BASE = 'http://localhost:18255';
const REALM = 'vv255';
const CLIENTS = [
  { entity: BASE + '/account/saml/metadata', acs: BASE + '/account/saml/acs' },
  { entity: BASE + '/wrapper/account/saml/metadata', acs: BASE + '/wrapper/account/saml/acs' }
];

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
const attrs = (acs, assertionSig) => ({
  'saml.client.signature': 'false', 'saml.assertion.signature': String(assertionSig), 'saml.server.signature': 'true',
  'saml.signature.algorithm': 'RSA_SHA256', 'saml_name_id_format': 'username', 'saml.force.post.binding': 'true',
  'saml_assertion_consumer_url_post': acs, 'saml.authnstatement': 'true', 'saml_force_name_id_format': 'true'
});
(async () => {
  const t = await token();
  if (mode === 'setup') {
    console.log('realm', (await api(t, 'POST', '/realms', { realm: REALM, enabled: true, sslRequired: 'none' })).status);
    for (const c of CLIENTS) {
      console.log('client', c.entity, (await api(t, 'POST', `/realms/${REALM}/clients`, { clientId: c.entity, protocol: 'saml', enabled: true, redirectUris: [c.acs], attributes: attrs(c.acs, true) })).status);
    }
    for (const name of ['vvuser1', 'vvuser2', 'vvunknown']) {
      const r = await api(t, 'POST', `/realms/${REALM}/users`, { username: name, email: name + '@example.invalid', emailVerified: true, enabled: true, firstName: name, lastName: 'Test',
        credentials: [{ type: 'password', value: s.KC_USER_PASSWORD, temporary: false }] });
      console.log('user', name, r.status);
    }
  } else if (mode === 'assertion-signature') {
    const on = process.argv[4] !== 'off';
    for (const c of CLIENTS) {
      const list = (await api(t, 'GET', `/realms/${REALM}/clients?clientId=${encodeURIComponent(c.entity)}`)).body;
      const cl = list[0]; cl.attributes = { ...cl.attributes, ...attrs(c.acs, on) };
      console.log('assertion-signature', on, (await api(t, 'PUT', `/realms/${REALM}/clients/${cl.id}`, cl)).status);
    }
  } else if (mode === 'rotate') {
    const r = await api(t, 'POST', `/realms/${REALM}/components`, { name: 'rsa-rotated-' + Date.now(), providerId: 'rsa-generated', providerType: 'org.keycloak.keys.KeyProvider',
      config: { priority: [String(1000 + Math.floor(Date.now() / 1000) - 1780000000)], enabled: ['true'], active: ['true'], keySize: ['2048'] } });
    console.log('rotate', r.status);
  } else if (mode === 'drop-old-keys') {
    const comps = (await api(t, 'GET', `/realms/${REALM}/components?type=org.keycloak.keys.KeyProvider`)).body;
    const rotated = comps.filter(c => c.name.startsWith('rsa-rotated-')).map(c => c.name).sort();
    const keep = rotated[rotated.length - 1];
    for (const c of comps.filter(c => c.providerId.startsWith('rsa') && c.name !== keep)) { console.log('delete old', (await api(t, 'DELETE', `/realms/${REALM}/components/${c.id}`)).status); }
  }
})();
