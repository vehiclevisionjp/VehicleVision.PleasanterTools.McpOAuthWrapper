// Authentication.json を SAML（Keycloak）向けに設定する: node samlcfg.cjs <workdir> <http|https>
const fs = require('fs'); const path = require('path');
const [wd, scheme] = process.argv.slice(2);
const origin = scheme === 'https' ? 'https://localhost:18443' : 'http://localhost:18211';
const f = path.join(wd, 'Parameters', 'Authentication.json');
const raw = fs.readFileSync(f, 'utf8'); const o = JSON.parse(raw.replace(/^\uFEFF/, ''));
o.Provider = 'SAML';
const s = o.SamlParameters;
Object.assign(s.SPOptions, { EntityId: origin + '/Saml2', ReturnUrl: origin + '/Users/SamlLogin', AuthenticateRequestSigningBehavior: 'Never', PublicOrigin: origin });
Object.assign(s.IdentityProviders[0], { EntityId: 'http://localhost:18230/realms/vv211', SignOnUrl: 'http://localhost:18230/realms/vv211/protocol/saml', Binding: 'HttpRedirect', LoadMetadata: true, MetadataLocation: 'http://vv211-keycloak:8080/realms/vv211/protocol/saml/descriptor', SigningCertificate: null });
fs.writeFileSync(f, '\uFEFF' + JSON.stringify(o, null, 4));
console.log('saml config', origin);
