// Geo lists: places are read like geoRules in web/service/exits.go, and the server's
// list goes into the template without losing what an admin wrote by hand.
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({ URL, window: { atob, btoa, crypto, location: { protocol: 'https:' } }, crypto, TextDecoder, btoa, atob, location: { hostname: 'vpn.example' } });
vm.runInContext(read('util/index.js') + read('model/inbound.js') + read('model/georules.js') + ';globalThis.I = Inbound; globalThis.G = GeoRules', context);
const { I, G } = context;
const json = o => JSON.parse(JSON.stringify(o));

const exits = [{ id: 'aaaaaaaa', tag: 'direct', protocol: 'freedom' }, { id: 'bbbbbbbb', tag: 'de', balancer: true }];
const base = () => ({
    outbounds: [{ tag: 'direct', protocol: 'freedom' }, { tag: 'blocked', protocol: 'blackhole' }],
    routing: { rules: [
        { type: 'field', inboundTag: ['api'], outboundTag: 'api' },
        { type: 'field', ip: ['geoip:private'], outboundTag: 'blocked' },
        { type: 'field', port: '80', outboundTag: 'direct' },
        { type: 'field', ruleTag: '~default', network: 'tcp,udp', balancerTag: 'de' },
    ] },
});

// the same split as the Go side: [place, field, what the core gets]
for (const [place, field, value] of [
    ['1.2.3.0/24', 'ip', '1.2.3.0/24'], ['8.8.8.8', 'ip', '8.8.8.8'], ['2001:db8::1', 'ip', '2001:db8::1'],
    ['2001:db8::/32', 'ip', '2001:db8::/32'], ['geoip:ir', 'ip', 'geoip:ir'], ['ext-ip:geoip_IR.dat:ir', 'ip', 'ext:geoip_IR.dat:ir'],
    ['ext:iran.dat:ads', 'domain', 'ext:iran.dat:ads'], ['geosite:netflix', 'domain', 'geosite:netflix'],
    ['regexp:\\.ir$', 'domain', 'regexp:\\.ir$'], [' example.com ', 'domain', 'domain:example.com'], ['ir', 'domain', 'domain:ir'],
    ['01.2.3.4', 'domain', 'domain:01.2.3.4'],
]) {
    assert.strictEqual(G.kind(place), field, place);
    if (place.startsWith('01')) continue; // refused below
    const rule = G.write(base(), [{ match: [place], exit: 'aaaaaaaa' }], exits).routing.rules[2];
    assert.deepStrictEqual(json(rule[field]), [value], place);
}
assert.strictEqual(G.kind('  '), null);

for (const [place, error] of [['', 'empty'], ['a b', 'space'], ['http://x.com', 'url'], ['x.com/page', 'url'], ['1.2.3.0/33', 'address'],
    ['1.2.3', 'address'], ['01.2.3.4', 'address'], ['2001:db8::zz', 'prefix'], ['geoip:', 'incomplete'], ['GeoIP:ir', 'prefix'],
    ['ext:file', 'ext'], ['ext:geoip_IR.dat:ir', 'extIp'], ['.ir', 'name'], ['ایران.ir', 'ascii']]) {
    assert.strictEqual(G.placeError(place), error, place);
}

const rows = [
    { match: ['example.com', 'geoip:ir', 'ext-ip:my.dat:x'], exit: 'aaaaaaaa' },
    { match: ['geosite:category-ads-all'], exit: 'block' },
    { match: ['netflix.com'], exit: 'bbbbbbbb' },
];
const template = G.write(base(), [...rows, { match: [], exit: 'aaaaaaaa' }, { match: ['a.com'], exit: '' }], exits);
assert.deepStrictEqual(json(template.routing.rules.map(r => r.ruleTag || r.outboundTag)),
    ['api', 'blocked', '~geo-1-d', '~geo-1-i', '~geo-2-d', '~geo-3-d', 'direct', '~default']);
assert.deepStrictEqual(json(template.routing.rules[5]), { type: 'field', ruleTag: '~geo-3-d', domain: ['domain:netflix.com'], balancerTag: 'de' });
const back = G.read(template.routing.rules, exits, template.outbounds);
assert.deepStrictEqual(json(back.rows), rows);
assert.strictEqual(back.custom.length, 0);
assert.deepStrictEqual(json(G.write(json(template), back.rows, exits)), json(template));
assert(G.usesAddresses(rows) && !G.usesAddresses(rows.slice(1)));
// emptying the list leaves the rest as it was
assert.deepStrictEqual(json(G.write(json(template), [], exits)), base());

// no blackhole yet: one is added at the end, never as the default
const bare = G.write({ outbounds: [{ tag: 'blocked', protocol: 'freedom' }], routing: {} }, [{ match: ['a.com'], exit: 'block' }], exits);
assert.deepStrictEqual(json(bare.outbounds[1]), { tag: 'blocked-2', protocol: 'blackhole' });
assert.strictEqual(bare.routing.rules[0].outboundTag, 'blocked-2');

// rules edited by hand are kept word for word and their numbers are not reused
const hand = [
    { type: 'field', ruleTag: '~geo-1-d', domain: ['domain:x.com'], port: '443', outboundTag: 'direct' },
    { type: 'field', ruleTag: '~geo-2-d', domain: ['keyword'], outboundTag: 'direct' },
    { type: 'field', ruleTag: '~geo-3-d', domain: ['domain:y.com'], outboundTag: 'gone' },
    { type: 'field', ruleTag: '~geo-4-i', ip: ['geoip:ir'], outboundTag: 'direct', enabled: false },
];
const edited = base();
edited.routing.rules.splice(2, 0, ...hand);
assert.strictEqual(G.read(edited.routing.rules, exits, edited.outbounds).custom.length, 4);
const after = G.write(json(edited), [{ match: ['z.com'], exit: 'aaaaaaaa' }], exits);
assert.deepStrictEqual(json(after.routing.rules.slice(2, 6)), hand);
assert.strictEqual(after.routing.rules[6].ruleTag, '~geo-5-d');

// a client's own rows survive the form; an empty list and an untouched row leave no key
for (const [protocol, secret] of [['vless', 'id'], ['vmess', 'id'], ['trojan', 'password'], ['hysteria', 'auth']]) {
    const load = client => I.fromJson({ protocol, port: 1234, settings: { clients: [client] } });
    const save = inbound => json(JSON.parse(inbound.settings.toString()).clients[0]);
    const stored = { [secret]: 'x', email: 'a', geo: rows };
    const inbound = load(stored);
    assert.deepStrictEqual(save(I.fromJson(inbound.toJson())).geo, rows);
    inbound.clients[0].geo[0].match.push('b.com'); // a copy, not the stored object
    assert.strictEqual(rows[0].match.length, 3);
    inbound.clients[0].geo = [{ match: [], exit: '' }];
    assert(!('geo' in save(inbound)));
    assert(!('geo' in save(load({ [secret]: 'x', email: 'a' }))));
}

// a row that is not finished yet is not written, an untouched one is nothing
const known = [{ id: 'aaaaaaaa', tag: 'aaaaaaaa' }];
assert(G.complete({ match: ['a.com'], exit: 'aaaaaaaa' }, known) && G.complete({ match: ['geoip:ir'], exit: 'block' }, known));
for (const row of [{ match: [], exit: 'aaaaaaaa' }, { match: ['a.com'], exit: '' }, { match: ['a.com', 'a b'], exit: 'aaaaaaaa' }, { match: ['a.com'], exit: 'gone' }])
    assert(!G.complete(row, known) && !G.untouched(row), JSON.stringify(row));
assert(G.untouched({ match: [], exit: '' }));
console.log('OK');
