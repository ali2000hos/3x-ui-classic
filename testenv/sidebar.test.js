const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const web = path.join(__dirname, '../web');
const source = fs.readFileSync(path.join(web, 'html/component/aSidebar.html'), 'utf8');
const script = source.split('<script data-cfasync="false">')[1].split('</script>')[0]
    .replace('{{ .base_path }}', '/custom/')
    .replace(/{{ i18n "nav\.(\w+)" }}/g, '$1');
let sidebar;
vm.runInNewContext(script, {
    Vue: {component(name, definition) { sidebar = definition; }},
    window: {innerWidth: 375}, themeSwitcher: {},
    LanguageManager: {getLanguage: () => 'fa-IR'},
    localStorage: {getItem: key => key === '/custom/panel/favorites' ? '["obsolete"]' : null},
});
const state = sidebar.data();
assert.ok(state.mobile && state.rtl);
assert.equal(state.pinned.length, 0);
assert.equal(state.groups.length, 4);
const items = state.groups.flatMap(group => group.items);
assert.equal(items.length, 8);
assert.equal(items.filter(item => !item.children).length, 2);
const pages = items.flatMap(item => item.children || [item]);
assert.equal(pages.length, 36);
assert.equal(new Set(pages.map(page => page.url)).size, 36);
for (const page of pages) {
    assert.ok(page.url.startsWith('/custom/panel/'), page.url);
    assert.ok(page.title, page.id);
}
const dir = path.join(web, 'translation');
const files = fs.readdirSync(dir).filter(name => /^translate\..*\.toml$/.test(name));
assert.ok(files.length >= 14);
for (const file of files) {
    const nav = fs.readFileSync(path.join(dir, file), 'utf8').split('[nav]')[1].split(/\n\[/)[0];
    const keys = new Set(Array.from(nav.matchAll(/^"(\w+)"\s*=\s*"[^"]+"/gm), m => m[1]));
    for (const [, key] of source.matchAll(/"nav\.(\w+)"/g)) assert.ok(keys.has(key), file + ' ' + key);
}

const settings = path.join(web, 'html/settings/panel');
const panels = fs.readdirSync(settings, {recursive:true}).filter(name => name.endsWith('.html'))
    .map(name => fs.readFileSync(path.join(settings, name), 'utf8')).join('\n');
const search = query => sidebar.computed.matches.call({...state,palette:{query,records:[]}});
for (const [, topic] of source.matchAll(/\['([a-z]+-[a-z0-9-]+)','[^']*','[^']*'\]/g)) {
    assert.equal(panels.split('id="topic-' + topic + '"').length, 2, topic);
}
assert.equal(search('2FA')[0].url, '/custom/panel/settings#security=security-2');
assert.equal(search('trusted proxies')[0].url, '/custom/panel/settings#security=security-3');
assert.equal(search('LDAP')[0].url, '/custom/panel/settings#system=system-6');
for (const pane of ['basic', 'advanced']) assert.equal(search(pane + 'Template')[0].url, '/custom/panel/xray#' + pane);
assert.equal(search('balancer')[0].url, '/custom/panel/xray#balancer');
assert.equal(search('SMTP')[0].url, '/custom/panel/settings#notifications=notifications-email');
for (const page of pages.slice(0, 6)) sidebar.methods.pin.call(state, page.id);
assert.equal(state.pinned.length, 5);
assert.ok(!state.pinned.includes(pages[0].id));
sidebar.methods.pin.call(state, pages[5].id);
assert.equal(state.pinned.length, 4);
