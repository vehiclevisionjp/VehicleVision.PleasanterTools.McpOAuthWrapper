// 項目 10: Keycloak に検証用の realm・ユーザー・SAML クライアントを作る（管理 REST API）
const L = require('./lib.cjs');
const SP = process.env.SP_BASE || 'http://localhost:18211';
const KC = 'http://127.0.0.1:18230';
(async () => {
  const tr = await fetch(KC + '/realms/master/protocol/openid-connect/token', { method: 'POST', body: new URLSearchParams({ grant_type: 'password', client_id: 'admin-cli', username: 'kcadmin', password: L.secrets.KC_ADMIN_PASSWORD }) });
  const token = (await tr.json()).access_token; if (!token) { throw new Error('管理トークンを取得できません ' + tr.status); }
  const h = { authorization: 'Bearer ' + token, 'content-type': 'application/json' };
  const call = async (m, p, b) => { const r = await fetch(KC + '/admin/realms' + p, { method: m, headers: h, body: b ? JSON.stringify(b) : undefined }); console.log(m, p, r.status); return r; };
  await call('POST', '', { realm: 'vv211', enabled: true, sslRequired: 'none' });
  await call('POST', '/vv211/users', { username: 'samluser1', enabled: true, email: 'samluser1@example.invalid', emailVerified: true, firstName: 'Saml', lastName: 'User1', credentials: [{ type: 'password', value: L.secrets.KC_USER_PASSWORD, temporary: false }] });
  await call('POST', '/vv211/clients', { clientId: `${SP}/Saml2`, protocol: 'saml', enabled: true, redirectUris: [`${SP}/*`], baseUrl: `${SP}/`, frontchannelLogout: false,
    attributes: { 'saml.server.signature': 'true', 'saml.assertion.signature': 'false', 'saml.client.signature': 'false', 'saml_name_id_format': 'username', 'saml.force.post.binding': 'true', 'saml_assertion_consumer_url_post': `${SP}/Saml2/Acs`, 'saml.authnstatement': 'true' } });
  const md = await (await fetch(KC + '/realms/vv211/protocol/saml/descriptor')).text();
  console.log('metadata entityID', (md.match(/entityID="([^"]+)"/) || [])[1], 'SSO', (md.match(/SingleSignOnService[^>]*Location="([^"]+)"/) || [])[1]);
})();
