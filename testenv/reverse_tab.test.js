// node testenv/reverse_tab.test.js — the five bugs of the 2.9.1 Reverse tab must stay fixed
const assert = require('assert');
const fs = require('fs');
// a panel that keeps clients like the real one and can be told to fail
const server = { clients: {}, log: [], fail: '' };
const HttpUtil = {
    async get(url) {
        if (url.endsWith('/status')) return { success: true, obj: {} };
        return { success: true, obj: { settings: JSON.stringify({ clients: server.clients[url.split('/').pop()] }) } };
    },
    async post(url, data) {
        server.log.push(url);
        if (server.fail && url.includes(server.fail)) return { success: false };
        const id = data.id || url.split('/')[4];
        const next = data.settings && JSON.parse(data.settings).clients[0];
        if (url.endsWith('/addClient')) server.clients[id].push(next);
        if (url.endsWith('/updateClient')) server.clients[id] = server.clients[id].map(c => c.id === data.clientId ? next : c);
        if (url.endsWith('/delClient')) server.clients[id] = server.clients[id].filter(c => c.id !== data.clientId);
        return { success: true };
    },
};
const T = new Function('HttpUtil', fs.readFileSync(__dirname + '/../web/assets/js/model/reverse.js', 'utf8') + 'return ReverseTunnel;')(HttpUtil);

const hand = { type: 'field', inboundTag: ['in'], domain: ['full:x'], outboundTag: 'p' };
const template = () => ({
    outbounds: [{ tag: 'direct', protocol: 'freedom' }, { tag: 'blocked', protocol: 'blackhole' },
        { tag: 't', protocol: 'vless', settings: { address: 'a', port: 1, reverse: { tag: 'p' } } }],
    routing: { rules: [{ type: 'field', inboundTag: ['api'], outboundTag: 'api' }, { type: 'field', ip: ['x'], outboundTag: 'blocked' }, hand] },
});
const inbounds = [{ id: 1, tag: 'in', protocol: 'vless', clients: [{ email: 'e', reverse: { tag: 'p' } }] }];

// 1: a bridge and a portal never share a row key
assert.strictEqual(new Set(T.rows(template(), inbounds).map(r => r.key)).size, 2);
// 3: a tag in use anywhere is refused
for (const tag of ['direct', 'in', 'p', 'api', 'reverse-exit']) assert(T.tagTaken(template(), inbounds, T.rows(template(), inbounds), tag), tag);
assert(!T.tagTaken(template(), inbounds, [], 'new'));
// 4: editing never duplicates the rule, and it goes after the api and blocking rules
const t = template();
const rule = { type: 'field', inboundTag: ['in'], outboundTag: 'p' };
T.setRule(t, 'portal', 'p', rule);
T.setRule(t, 'portal', 'p', rule);
assert.deepStrictEqual(t.routing.rules.indexOf(rule), 2);
assert.strictEqual(t.routing.rules.length, 4);
// 5: deleting removes only the tunnel's own rule
T.removeRule(t, 'portal', 'p');
assert.deepStrictEqual(t.routing.rules.filter(r => r === hand).length, 1);
assert.strictEqual(t.routing.rules.length, 3);
// a freedom exit needs an allow rule (2: the form refuses a tunnel with no inbound or exit)
assert(!T.exitPasses({ protocol: 'freedom', settings: {} }));
assert(T.exitPasses(T.newExit()));
assert(T.newExit(['1.2.3.4']).settings.finalRules[0].ip.includes('1.2.3.4'));
// the default direct outbound only blocks: the core still refuses reverse traffic there
const direct = JSON.parse(fs.readFileSync(__dirname + '/../web/service/config.json', 'utf8')).outbounds.find(o => o.tag === 'direct');
assert(direct.settings.firewall.length === 1 && !T.exitPasses(direct));
assert(T.exitPasses({ protocol: 'freedom', settings: { firewall: [...direct.settings.firewall, { action: 'allow' }] } }));
const balanced = template();
balanced.routing.balancers = [{ tag: 'b', selector: ['po'] }];
assert(T.tagTaken(balanced, [], [], 'portal-x'));
// a tag named like a property of every object
for (const tag of ['constructor', '__proto__', 'toString']) {
    const [row] = T.rows({ outbounds: [], routing: {} }, [{ id: 1, tag: 'in', protocol: 'vless', clients: [{ email: 'e', reverse: { tag } }] }]);
    assert.strictEqual(row.tag, tag);
    assert.strictEqual(row.clients.length, 1);
}
// the outbound of a pasted link never takes a name in use
assert.strictEqual(T.connectionTag({ outbounds: [{ tag: 'tunnel-w' }, { tag: 'tunnel-w-2' }] }, 'w'), 'tunnel-w-3');

// ---- the page: what the buttons do, with the server above
const html = fs.readFileSync(__dirname + '/../web/html/xray.html', 'utf8');
const method = name => {
    const at = html.search(new RegExp(`^      (async )?${name}\\(`, 'm'));
    assert(at >= 0, name);
    return html.slice(at, html.indexOf('\n      },', at)).replace(/{{ i18n "[\w.]*\.(\w+)" }}/g, '$1') + '\n}';
};
const computed = name => new RegExp(`      ${name}: {\\s+get: function ?\\(\\) {([\\s\\S]*?)\\n?\\s*},?\\n      }`).exec(html)[1];
const ExitList = new Function(fs.readFileSync(`${__dirname}/../web/assets/js/model/exits.js`, 'utf8') + ';return ExitList;')();
const methods = ['reverseTagError', 'saveBridge', 'savePortal', 'deleteReverse', 'lostGroupLines', 'getReverseInbounds', 'getXraySetting', 'applyPortalChanges', 'updateXraySetting', 'readByHand'];
const open = () => {
    let stored = { revision: 'r1', xraySetting: template(), inboundTags: ['in', 'other'], clientReverseTags: ['p'] };
    const modal = { close() { this.closed = true; }, outboundJson: () => page.link };
    const http = {
        async get(url) {
            if (!url.endsWith('/options')) return HttpUtil.get(url);
            return { success: true, obj: Object.entries(server.clients).map(([id, clients]) => ({ id: +id, tag: id === '1' ? 'in' : 'other', protocol: 'vless',
                clients: clients.map(({ email, reverse }) => ({ email, reverse })) })) };
        },
        async post(url, data) {
            if (url === '/panel/xray/') return { success: true, obj: JSON.stringify(stored) };
            if (url !== '/panel/xray/update') return HttpUtil.post(url, data);
            server.log.push(url);
            if (server.fail === 'template') return { success: false };
            assert.strictEqual(data.revision, stored.revision);
            stored = { ...stored, revision: stored.revision + '+', xraySetting: JSON.parse(data.xraySetting) };
            return { success: true };
        },
    };
    const page = new Function('HttpUtil', 'ReverseTunnel', 'reverseModal', 'themeSwitcher', 'BalancerLoopback', 'ExitList', 'var result, xs; return {' + methods.map(method).join(',') + ',' +
        ['portalInbounds', 'reverseData', 'clientReverseTags'].map(n => `get ${n}() {${computed(n)}}`).join(',') +
        ', get templateSettings() { return JSON.parse(this.xraySetting); }, set templateSettings(v) { this.xraySetting = JSON.stringify(v, null, 2); } }')(http, T, modal, {}, { sync() {} }, ExitList);
    page.errors = [];
    page.$message = { error: m => page.errors.push(m), info() {}, warning() {} };
    page.$confirm = o => { page.confirm = o; };
    page.loading = () => {};
    return Object.defineProperties(page, Object.getOwnPropertyDescriptors({ portalChanges: [], exitInfo: { exits: [], users: {} }, storedReverseTags: [], reverseInbounds: [], loadingStates: {}, saveBtnDisable: true,
        get saved() { return stored.xraySetting; } }));
};
const load = async page => { await page.getXraySetting(); await page.getReverseInbounds(); server.log = []; };
const form = more => ({ type: 'portal', tag: 'w', inboundId: 1, inbounds: ['in'], client: '', uuid: 'new-id', flow: '', ...more });
(async () => {
    const reset = () => {
        server.fail = '';
        server.clients = { 1: [{ id: 'u', email: 'e', reverse: { tag: 'p' } }, { id: 'a/#', email: 'alice', totalGB: 5, resetMax: 2 }], 2: [{ id: 'b', email: 'bob' }] };
    };
    const w = page => page.reverseData.find(r => r.tag === 'w');

    // nothing reaches the server before Save, and leaving the page leaves the client as it was
    reset();
    let page = open();
    await load(page);
    page.savePortal(form({ client: 'alice' }), null);
    assert.deepStrictEqual(server.log, []);
    assert.deepStrictEqual(w(page).clients, [{ email: 'alice', inboundId: 1, pending: true }]);
    assert(page.reverseTagError('w'));
    assert(page.clientReverseTags.includes('w'));
    // a refused template changes nothing either
    const before = JSON.stringify(server.clients);
    server.fail = 'template';
    await page.updateXraySetting();
    assert.strictEqual(JSON.stringify(server.clients), before);
    assert.strictEqual(page.portalChanges.length, 1);
    // the client step fails after the save: the admin is told, and Save tries again
    server.fail = 'updateClient';
    await page.updateXraySetting();
    assert.strictEqual(JSON.stringify(server.clients), before);
    assert.deepStrictEqual(page.errors, ['reverseRetry']);
    assert(w(page) && !page.saveBtnDisable);
    server.fail = '';
    server.log = [];
    await page.updateXraySetting();
    assert.deepStrictEqual(server.log, ['/panel/xray/update', '/panel/api/inbounds/updateClient']);
    assert.deepStrictEqual(server.clients[1][1], { id: 'a/#', email: 'alice', totalGB: 5, resetMax: 2, enable: true, reverse: { tag: 'w' } });
    // a client another admin gave to a tunnel meanwhile keeps it
    assert(!await T.applyChange({ action: 'convert', inboundId: 1, email: 'alice', tag: 'other' }));
    assert.strictEqual(server.clients[1][1].reverse.tag, 'w');
    assert(page.saveBtnDisable && !w(page).clients[0].pending);
    assert(page.saved.routing.rules.some(r => r.outboundTag === 'w'));
    // an answer that got lost is not done twice
    assert(await T.applyChange({ action: 'convert', inboundId: 1, email: 'alice', tag: 'w' }));
    assert.strictEqual(server.log.length, 2);

    // deleting: the rule first, then the client, and only this one
    page.deleteReverse(w(page));
    await page.confirm.onOk();
    assert.strictEqual(server.clients[1].length, 2);
    assert(!w(page));
    await page.updateXraySetting();
    assert.deepStrictEqual(server.clients[1].map(c => c.email), ['e']);
    // the inbound's last client stays, and so does the rule
    page.errors = [];
    page.deleteReverse(page.reverseData.find(r => r.tag === 'p' && r.type === 'portal'));
    await page.confirm.onOk();
    assert.deepStrictEqual(page.errors, ['reverseLastClient']);
    assert.strictEqual(page.portalChanges.length, 0);

    // a new portal can be dropped again, a discarded page forgets it
    reset();
    page = open();
    await load(page);
    page.savePortal(form(), null);
    page.deleteReverse(w(page));
    await page.confirm.onOk();
    assert.strictEqual(page.portalChanges.length, 0);
    page.savePortal(form(), null);
    await page.getXraySetting();
    assert.strictEqual(page.portalChanges.length, 0);
    page.savePortal(form(), null);
    await page.updateXraySetting();
    assert.strictEqual(server.clients[1][2].email, 'tunnel-w');
    // deleted and made again before the save
    page.deleteReverse(w(page));
    await page.confirm.onOk();
    page.savePortal(form({ uuid: 'second' }), null);
    await page.updateXraySetting();
    assert.deepStrictEqual(server.clients[1].map(c => c.id), ['u', 'a/#', 'second']);

    // a client of another inbound, a bad name, or a client name in use is refused without an exception
    page.errors = [];
    const setting = page.xraySetting;
    page.savePortal(form({ tag: 'x', inboundId: 2, client: 'alice' }), null);
    page.savePortal(form({ tag: 'x y' }), null);
    page.savePortal(form({ tag: 'p' }), null);
    assert.deepStrictEqual(page.errors, ['reverseFill', 'reverseTagTaken', 'reverseTagTaken']);
    assert.strictEqual(page.xraySetting, setting);

    // a refused bridge changes nothing; a removed one leaves its outbound and what uses it
    page = open();
    await load(page);
    const outbound = { tag: 'tunnel-west', protocol: 'vless', settings: { address: 'a', port: 1, id: 'i' } };
    const start = template();
    start.outbounds.push(outbound);
    start.routing.rules.push({ type: 'field', domain: ['x'], outboundTag: 'tunnel-west' });
    page.templateSettings = start;
    const bridge = more => ({ type: 'bridge', tag: 'west', connection: 'tunnel-west', outbound, exit: T.exitTag, json: null, ...more });
    const unchanged = page.xraySetting;
    page.link = { protocol: 'vless', settings: {} };
    await page.saveBridge(bridge(), null);
    await page.saveBridge(bridge({ json: '{' }), null);
    assert.strictEqual(page.errors.length, 2);
    assert.strictEqual(page.xraySetting, unchanged);
    assert(!page.templateSettings.outbounds.some(o => o.tag === T.exitTag));
    page.link = JSON.parse(JSON.stringify(outbound));
    await page.saveBridge(bridge(), null);
    const row = page.reverseData.find(r => r.tag === 'west');
    assert.strictEqual(row.connection, 'tunnel-west');
    page.deleteReverse(row);
    assert(page.confirm.content.includes('reverseKeepsOutbound'));
    await page.confirm.onOk();
    assert.deepStrictEqual(page.templateSettings.outbounds.find(o => o.tag === 'tunnel-west'), outbound);
    assert(!page.reverseData.some(r => r.tag === 'west'));
    assert(!page.templateSettings.routing.rules.some(r => (r.inboundTag || []).includes('west')));
    // the next link of the same name gets a new outbound
    await page.saveBridge(bridge({ connection: '' }), null);
    assert.deepStrictEqual(page.templateSettings.outbounds.map(o => o.tag).slice(-2), [T.exitTag, 'tunnel-west-2']);

    // the modal lists the clients of the chosen inbound only, and its button always comes back
    const modalSource = fs.readFileSync(__dirname + '/../web/html/modals/xray_reverse_modal.html', 'utf8');
    const script = /<script[^>]*>([\s\S]*)<\/script>/.exec(modalSource)[1];
    let vue;
    const reverseModal = new Function('Vue', 'ReverseTunnel', 'RandomUtil', script + ';return reverseModal;')(function (o) { vue = o; }, T, { randomUUID: () => 'id' });
    reverseModal.show({ title: '', row: null, template: template(), inboundTags: ['in'], confirm() { throw new Error('x'); },
        inbounds: [{ id: 1, tag: 'in', protocol: 'vless', clients: [{ email: 'alice' }, { email: 'e', reverse: { tag: 'p' } }] }, { id: 2, tag: 'b', protocol: 'vless', clients: [] }] });
    assert.deepStrictEqual(reverseModal.clients(), [{ email: 'alice' }]);
    reverseModal.form.client = 'alice';
    reverseModal.form.inboundId = 2;
    vue.watch['reverseModal.form.inboundId']();
    assert.strictEqual(reverseModal.form.client, '');
    await reverseModal.ok().catch(() => {});
    assert.strictEqual(reverseModal.confirmLoading, false);
    // a source that no longer meets Xray can still be unticked
    reverseModal.show({ title: '', row: { type: 'portal', tag: 'p', inbounds: ['mieru'] }, template: template(), inboundTags: ['in'], inbounds: [] });
    assert(reverseModal.inboundTags.includes('mieru'));
    console.log('OK');
})().catch(e => { console.error(e); process.exit(1); });
