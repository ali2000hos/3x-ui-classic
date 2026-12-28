// node testenv/next_page.test.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const source = fs.readFileSync(path.join(__dirname, '../web/assets/js/util/next_page.js'), 'utf8');
const nextPage = new Function(source + '; return nextPage;')();

assert.strictEqual(nextPage('?next=panel%2Finbounds'), 'panel/inbounds');
assert.strictEqual(nextPage('?next=panel%2Fapi-docs'), 'panel/api-docs');
assert.strictEqual(nextPage(''), 'panel/');
for (const bad of ['//evil.example', 'https://evil.example', 'panel//evil.example', 'panel/../x', 'panel\\evil', 'panelx', 'javascript:alert(1)']) {
  assert.strictEqual(nextPage('?next=' + encodeURIComponent(bad)), 'panel/', bad);
}
console.log('ok');
