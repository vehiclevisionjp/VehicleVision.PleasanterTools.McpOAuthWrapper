// Parameters/<file>.json を書き換える: node setparam.cjs <workdir> <File.json> '<o を変更する JS 式>'
const fs = require('fs'); const path = require('path');
const [wd, file, expr] = process.argv.slice(2);
const f = path.join(wd, 'Parameters', file);
const raw = fs.readFileSync(f, 'utf8'); const bom = raw.startsWith('\uFEFF');
const o = JSON.parse(raw.replace(/^\uFEFF/, ''));
new Function('o', expr)(o);
fs.writeFileSync(f, (bom ? '\uFEFF' : '') + JSON.stringify(o, null, 4));
console.log('patched', file, expr);
