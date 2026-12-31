// The pure logic of the exit list: default, stubs, tags, rename keeps the id, deletion.
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/model/${f}`, 'utf8');
const context = vm.createContext({ crypto: require('crypto').webcrypto, TextEncoder });
vm.runInContext('var LanguageManager={getLanguage:()=>"en"};' + read('core_manager.js') + read('cleanup.js') + read('balancer_loopback.js') + read('exits.js') + ';globalThis.L = ExitList', context);
const { L } = context;
const json = o => JSON.parse(JSON.stringify(o));
const base = () => ({
    outbounds: [{ tag: 'direct' }, { tag: 'blocked', protocol: 'blackhole' }, { tag: 'de' }],
    routing: { rules: [{ type: 'field', outboundTag: 'de', domain: ['a'] }] },
});

// nothing changes without a subscription
let t = base();
L.normalize(t);
assert.deepStrictEqual(t, base());
assert.strictEqual(L.defaultTag(t), 'direct');

assert.match(L.newId(), /^[0-9a-f]{8}$/);
assert.strictEqual(L.newTag(t, 'My VPS 2', [], '00000000'), 'My-VPS-2');
assert.strictEqual(L.newTag(t, 'سرور', [], '00000000'), 'exit');
assert.strictEqual(L.newTag(t, 'de', [], '00000000'), 'de-2');
assert.strictEqual(L.newTag(t, 'de', ['de-2'], '00000000'), 'de-3');
for (const bad of ['', 'a/b', '~x', 'x'.repeat(65), 'de']) assert(L.tagError(t, bad), bad);
assert(L.tagError({ outbounds: [], observatory: { subjectSelector: ['s'] } }, 'sub'));
assert(L.tagError({ outbounds: [], routing: { balancers: [{ tag: 'b', selector: ['eu'] }] } }, 'eu-1'));

L.putSub(t, { id: '11111111', tag: 'sub', name: 'S', source: { url: 'https://x', hours: 12 }, isDefault: true });
assert.deepStrictEqual(json(t.routing.balancers), [{ tag: 'sub', selector: ['blocked'] }]);
assert(L.isDefault(t, 'sub', 'balancer') && !L.isDefault(t, 'direct', 'outbound'));
// a rule added later goes before the default rule on save
t.routing.rules.push({ type: 'field', outboundTag: 'de', ip: ['1.1.1.1'] });
L.normalize(t);
assert.strictEqual(t.routing.rules.at(-1).ruleTag, '~default');

// deleting "blocked" or the first outbound keeps the stub and the default
const plan = L.plan(t, ['blocked', 'direct'], []);
assert.deepStrictEqual(json(plan.template.routing.balancers), [{ tag: 'sub', selector: ['blocked'] }]);
assert.strictEqual(L.defaultTag(plan.template), 'sub');

// deleting the subscription: rule, stub and entry go, and the users are named
t.routing.rules.unshift({ type: 'field', balancerTag: 'sub', domain: ['b'] });
const gone = L.removeSub(t, 'sub');
assert.strictEqual(gone.template.exits.length, 0);
assert(!gone.template.routing.balancers);
assert(!gone.template.routing.rules.some(r => r.balancerTag === 'sub'));
const users = { '11111111': { count: 2, clients: ['a', 'b'] } };
assert.deepStrictEqual(json(L.lost(t, gone.template, [], users)), [{ tag: 'sub', name: 'S', count: 2, clients: ['a', 'b'], isDefault: true }]);

// switching the default off, and making an outbound the default
L.putSub(t, { id: '11111111', tag: 'sub', name: 'S', source: { url: 'https://x', hours: 1 }, isDefault: false });
assert(!L.defaultRule(t));
L.setDefault(t, 'sub', 'balancer');
L.setDefault(t, 'de', 'outbound');
assert(!L.defaultRule(t) && t.outbounds[0].tag === 'de');
L.setDefault(t, 'home', 'portal');
assert.strictEqual(t.routing.rules.at(-1).outboundTag, 'home');

// a rename keeps the id only when somebody has it, and follows later renames
const saved = [{ id: '22222222', tag: 'de' }];
t = base();
L.keepId(t, saved, {}, 'de', 'nl');
assert(!t.exits);
L.keepId(t, saved, { '22222222': { count: 1 } }, 'de', 'nl');
L.keepId(t, saved, {}, 'nl', 'fr');
assert.deepStrictEqual(json(t.exits), [{ id: '22222222', tag: 'fr' }]);

// groups: what can join, a rename follows, and a deleted member leaves
t = base();
t.outbounds.push({ tag: 'warp', protocol: 'wireguard' });
assert.deepStrictEqual(json(L.groupable([...t.outbounds, { tag: 'plain', protocol: 'freedom' }, { tag: 'via', protocol: 'freedom', sendThrough: '10.0.0.2' }]).map(o => o.tag)),
    ['direct', 'de', 'warp', 'via'].filter(x => x !== 'direct' || !t.outbounds[0].protocol));
L.putSub(t, { id: '33333333', tag: 'g', name: 'G', source: { tags: ['de', 'warp', 'home'] }, isDefault: false });
L.renameMember(t, 'de', 'fr');
t.outbounds.find(o => o.tag === 'de').tag = 'fr';
assert.deepStrictEqual(json(t.exits[0].source.tags), ['fr', 'warp', 'home']);
let left = L.plan(t, ['fr'], []);
assert.deepStrictEqual(json(left.groups), [{ name: 'G', lost: ['fr'] }]);
assert.deepStrictEqual(json(left.template.exits[0].source.tags), ['warp', 'home']);
// a deleted subscription leaves its groups too
const both = { outbounds: [{ tag: 'x', protocol: 'blackhole' }], routing: {}, exits: [] };
L.putSub(both, { id: '0000000b', tag: 'de', name: 'DE', source: { url: 'https://x/s', hours: 1 } });
L.putSub(both, { id: '0000000c', tag: 'line', name: 'Line', source: { tags: ['de', 'home'], ordered: true } });
const without = L.leaveGroups(L.removeSub(both, 'de'), ['de']);
assert.deepStrictEqual(json(without.template.exits), [{ id: '0000000c', tag: 'line', name: 'Line', source: { tags: ['home'], ordered: true } }]);
assert.deepStrictEqual(json(without.groups), [{ name: 'Line', lost: ['de'] }]);
left = L.leaveGroups({ template: json(left.template), rules: [] }, ['warp', 'home']);
assert.deepStrictEqual(json(left.groups), [{ name: 'G', lost: [] }]);
assert(!left.template.exits.length && !left.template.routing.balancers);

// a balancer as a group: selectors are beginnings of tags, the way out of this server comes after
// the others, then what it falls back to
const old = {
    outbounds: [{ tag: 'direct', protocol: 'freedom' }, { tag: 'blocked', protocol: 'blackhole' }, ...['de-1', 'de-2', 'nl', 'us'].map(tag => ({ tag, protocol: 'vless' }))],
    routing: { rules: [{ type: 'field', balancerTag: 'fast', port: '1' }], balancers: [
        { tag: 'fast', selector: ['de'], strategy: { type: 'leastPing' } },
        { tag: 'chain', selector: ['de-2', 'd'], fallbackTag: '_bl_last' },
        { tag: 'last', selector: ['nl', 'tunnel'], fallbackTag: 'us' },
        { tag: 'shut', selector: ['nl'], fallbackTag: 'blocked' },
        { tag: 'to-group', selector: ['nl'], fallbackTag: '_bl_G' },
        { tag: 'G', selector: ['blocked'] }, { tag: 'a/b', selector: ['nl'] }] },
    exits: [{ id: '0000000d', tag: 'G', source: { tags: ['us', 'nl'] } }],
};
const from = tag => json(L.fromBalancer(old, tag, ['tunnel']));
assert.deepStrictEqual(from('fast'), { tags: ['de-1', 'de-2'], ordered: false });
assert.deepStrictEqual(from('chain'), { tags: ['de-1', 'de-2', 'direct', 'nl', 'tunnel', 'us'], ordered: true });
assert.deepStrictEqual(from('shut'), { tags: ['nl'], ordered: false });
assert.deepStrictEqual(from('to-group'), { tags: ['nl', 'us'], ordered: true });
assert.deepStrictEqual(from('a/b'), { error: 'tag' });
const tunnel = json(old);
tunnel.outbounds.push({ tag: 'up', settings: { reverse: { tag: 'back' } } });
tunnel.routing.rules.push({ type: 'field', inboundTag: ['back'], balancerTag: 'fast' });
assert.deepStrictEqual(json(L.fromBalancer(tunnel, 'fast', [])), { error: 'tunnel' });

// the hint about the address of this server: only when there is another way out
const lone = { outbounds: [{ tag: 'direct', protocol: 'freedom' }, { tag: 'blocked', protocol: 'blackhole' }], routing: {} };
assert.strictEqual(L.directDefault(lone, []), '');
assert.strictEqual(L.directDefault(lone, [{ tag: 'tunnel' }]), 'direct');
assert.strictEqual(L.directDefault(old, []), 'direct');
assert.strictEqual(L.directDefault({ ...old, outbounds: [...old.outbounds].reverse() }, []), '');

// smart connection to a group and back: same tag and id, rules and default follow
const cores = [{ Name: 'a', Port: 1111, Proxy: true }, { Name: 'b', Port: 2222, Proxy: true }];
const smart = { Port: 10808, Candidates: ['a', 'b'], Preferred: 'b', Auto: true };
t = base();
t.outbounds.unshift({ tag: 'smart-connection', protocol: 'socks', settings: { address: '127.0.0.1', port: 10808 } });
t.routing.rules.push({ type: 'field', outboundTag: 'smart-connection', domain: ['x'] });
const start = json(t);
let moved = L.smartToGroup(t, smart, cores, '44444444', 'Smart');
assert.deepStrictEqual(json(t), start);
assert.deepStrictEqual(json(moved.template.exits), [{ id: '44444444', tag: 'smart-connection', name: 'Smart', source: { tags: ['core-b', 'core-a'] } }]);
assert(!moved.template.outbounds.some(o => o.tag === 'smart-connection') && moved.template.outbounds.some(o => o.tag === 'core-a'));
assert.strictEqual(moved.template.routing.rules[1].balancerTag, 'smart-connection');
assert(L.isDefault(moved.template, 'smart-connection', 'balancer') && moved.first === 'direct');
const back = L.groupToSmart(moved.template, 10808).template;
assert.deepStrictEqual(json(back.routing.rules), start.routing.rules);
assert.deepStrictEqual(json(back.outbounds[0]), start.outbounds[0]);
assert.deepStrictEqual(json(back.exits), [{ id: '44444444', tag: 'smart-connection', name: 'Smart' }]);
assert(!back.routing.balancers);
const refused = change => { const x = json(start); change(x); return L.smartToGroup(x, smart, cores, '44444444', 'S').error; };
assert.strictEqual(refused(x => x.outbounds.push({ tag: 'c', proxySettings: { tag: 'smart-connection' } })), 'linked');
assert.strictEqual(refused(x => { x.routing.balancers = [{ tag: 'b', selector: ['smart'] }]; }), 'linked');
assert.strictEqual(refused(x => x.outbounds.push({ tag: 'core-a', protocol: 'vless' })), 'core');
assert.strictEqual(L.smartToGroup(start, smart, [cores[0]], '4', 'S').error, 'core');
assert.strictEqual(refused(x => { x.outbounds[0].settings.port = 9; }), 'linked');
assert.strictEqual(refused(x => { x.routing.balancers = [{ tag: 'b', selector: 'x,core' }]; }), 'core');
assert.strictEqual(refused(x => { x.exits = [{ id: '55555555', tag: 'g', source: { tags: ['smart-connection'] } }]; }), 'linked');
assert.strictEqual(L.groupToSmart({ ...json(moved.template), burstObservatory: { subjectSelector: ['smart'] } }, 10808).error, 'linked');

// a stub always leads to something that blocks: that is all an older version sees
const stub = outbounds => {
    const x = { outbounds: json(outbounds), exits: [{ id: '66666666', tag: 'de', source: { tags: ['a'] } }], routing: {} };
    L.normalize(x);
    const once = json(x);
    assert.deepStrictEqual(json(L.normalize(x) || x), once);
    const [tag] = x.routing.balancers[0].selector;
    assert.deepStrictEqual(x.outbounds.filter(o => o.tag.startsWith(tag)).map(o => o.protocol), ['blackhole']);
    return tag;
};
assert.strictEqual(stub([{ tag: 'blocked', protocol: 'blackhole' }]), 'blocked');
assert.strictEqual(stub([{ tag: 'blocked', protocol: 'freedom' }, { tag: 'hole', protocol: 'blackhole' }]), 'hole');
assert(stub([{ tag: 'blocked', protocol: 'blackhole' }, { tag: 'blocked-not', protocol: 'freedom' }]).startsWith('exit-block-'));
assert(stub([{ tag: 'direct', protocol: 'freedom' }]).startsWith('exit-block-'));

// members are called tag/key
assert(L.tagError({ outbounds: [{ tag: 'nl/x', protocol: 'vless' }] }, 'nl') && !L.tagError({ outbounds: [{ tag: 'nlx', protocol: 'vless' }] }, 'nl'));

const m = (key, extra) => ({ key, measured: true, alive: true, ms: 100, loss: 0, ...extra });
assert.deepStrictEqual(json(L.sortMembers([
    m('dead', { alive: false }), m('new', { measured: false }), m('slow', { ms: 900 }),
    m('lossy', { loss: 50 }), m('fast'), m('used', { active: true, alive: false }),
]).map(x => x.key)), ['used', 'fast', 'slow', 'lossy', 'new', 'dead']);
// a display name: the tag stays, and the id the clients hold
t = base();
assert.deepStrictEqual(json(L.groupable([{ tag: 'plain', protocol: 'freedom' }, { tag: 'hole', protocol: 'blackhole' }, { tag: 'de' }], true).map(o => o.tag)), ['plain', 'de']);
L.setName(t, [{ id: '77777777', tag: 'direct' }], 'direct', 'آلمان');
L.setName(t, [], 'direct', 'Germany');
assert.deepStrictEqual(json(t.exits), [{ id: '77777777', tag: 'direct', name: 'Germany' }]);
assert.strictEqual(L.nameOf(t, 'direct') + L.nameOf(t, 'de') + L.nameOf(null, 'x'), 'Germany');
// "de" was renamed to "fr" and keeps its id: a new "de" must not get the same one
t.exits = [{ id: '22222222', tag: 'fr' }];
L.setName(t, saved, 'de', 'New');
assert(t.exits[1].tag === 'de' && t.exits[1].id !== '22222222');
// the entry of a deleted exit keeps its tag taken
assert.strictEqual(L.newTag(t, 'fr', [], '00000000'), 'fr-2');
assert.deepStrictEqual([{ tag: 'a', protocol: 'freedom' }, { tag: '', protocol: 'freedom' }, { tag: '~x', protocol: 'freedom' }, { tag: 'b', protocol: 'blackhole' },
    { tag: 'r', protocol: 'vless', settings: { reverse: { tag: 'r' } } }].map(L.canName), [true, false, false, false, false]);

// a way straight out of this server blocks what "direct" blocks, and never joins a group by its family alone
const own = [{ tag: 'direct', protocol: 'freedom', settings: { finalRules: [{ action: 'block', ip: ['10.0.0.0/8'] }] } }];
assert.deepStrictEqual(json(L.serverOutbound(own, 'x', '')), { tag: 'x', protocol: 'freedom', settings: { firewall: [{ action: 'block', ip: ['10.0.0.0/8'] }] } });
assert.deepStrictEqual(json(L.serverOutbound([], 'x', '4')), { tag: 'x', protocol: 'freedom', settings: { firewall: [{ action: 'block', ip: ['geoip:private'] }] }, targetStrategy: 'ForceIPv4' });
let via = L.serverOutbound(own, 'x', '2001:db8::7');
assert(via.sendThrough === '2001:db8::7' && via.targetStrategy === 'ForceIPv6');
via = L.serverOutbound(own, 'x', '203.0.113.7');
assert(via.sendThrough === '203.0.113.7' && via.targetStrategy === 'ForceIPv4');
assert(!L.groupable([L.serverOutbound(own, 'x', '4')]).length && L.groupable([via]).length === 1);
assert.deepStrictEqual(json(L.viaChoices([])), ['']);
assert.deepStrictEqual(json(L.viaChoices(['10.0.0.9'])), ['']);
assert.deepStrictEqual(json(L.viaChoices(['2001:db8::7', '10.0.0.9'])), ['', '4', '6', '10.0.0.9', '2001:db8::7']);
assert.deepStrictEqual(json(L.viaChoices(['1.0.0.1', '1.0.0.2'])), ['', '1.0.0.1', '1.0.0.2']);
assert.deepStrictEqual(json(L.viaChoices(['2001:db8::7', '1.0.0.1', '1.0.0.2'], 'UseIPv4')), ['', '1.0.0.1', '1.0.0.2']);
assert.deepStrictEqual(json(L.viaChoices(['2001:db8::7', '1.0.0.1'], 'UseIPv6')), ['']);

// a tag taken from a deleted exit: the renamed one keeps its own id and name, the old id is gone
t = { exits: [{ id: 'aaaaaaaa', tag: 'fr', name: 'France' }, { id: 'bbbbbbbb', tag: 'de', name: 'Germany' }] };
L.keepId(t, [], {}, 'fr', 'de');
assert.deepStrictEqual(json(t.exits), [{ id: 'aaaaaaaa', tag: 'de', name: 'France' }]);
t = { exits: [{ id: 'bbbbbbbb', tag: 'de', name: 'Germany' }] };
L.keepId(t, [], {}, 'us', 'de');
assert(t.exits.length === 1 && t.exits[0].tag === 'de' && t.exits[0].id !== 'bbbbbbbb');
{
    // ids of entries written by hand
    const saved = [{ id: 'aaaaaaaa', tag: 'germany' }, { id: 'bbbbbbbb', tag: 'fast' }];
    const fill = exits => { const x = { exits }; L.fillIds(x, saved); return json(x.exits); };
    const group = { tags: ['de-1'] };
    assert.deepStrictEqual(fill([{ tag: 'fast', source: group }]), [{ tag: 'fast', source: group, id: 'bbbbbbbb' }]);
    assert.deepStrictEqual(fill([{ tag: 'germany', name: 'G' }]), [{ tag: 'germany', name: 'G', id: 'aaaaaaaa' }]);
    // the entry a deleted outbound left, and a name for a group that is there
    assert.deepStrictEqual(fill([{ id: 'aaaaaaaa', tag: 'germany', name: 'G' }, { tag: 'germany', source: group }]), [{ id: 'aaaaaaaa', tag: 'germany', name: 'G', source: group }]);
    assert.deepStrictEqual(fill([{ id: 'aaaaaaaa', tag: 'germany', source: group }, { tag: 'germany', name: 'G' }]), [{ id: 'aaaaaaaa', tag: 'germany', source: group, name: 'G' }]);
    // the id went along to another tag; two sources stay two, for the server to refuse
    const moved = fill([{ id: 'aaaaaaaa', tag: 'uk' }, { tag: 'germany', source: group }]);
    assert.ok(moved[0].id === 'aaaaaaaa' && /^[0-9a-f]{8}$/.test(moved[1].id) && moved[1].id !== 'aaaaaaaa');
    assert.notStrictEqual(L.claimId({ exits: [{ id: 'bbbbbbbb', tag: 'uk' }] }, saved, 'fast'), 'bbbbbbbb');
    assert.strictEqual(L.claimId({ exits: [{ id: 'cccccccc', tag: 'fast' }] }, saved, 'fast'), 'cccccccc');
    assert.strictEqual(fill([{ id: 'aaaaaaaa', tag: 'x', source: group }, { tag: 'x', source: group }]).length, 2);

    const text = { routing: { balancers: [{ selector: 'a,b' }, { selector: ['c'] }, {}] }, observatory: { subjectSelector: 'a' } };
    L.asLists(text);
    assert.deepStrictEqual(json(text), { routing: { balancers: [{ selector: ['a', 'b'] }, { selector: ['c'] }, {}] }, observatory: { subjectSelector: ['a'] } });

    // a rule with both tags goes where the core sends it today
    const x = { routing: { balancers: [{ tag: 'fast' }, { tag: 'other' }], rules: [{ outboundTag: 'blocked', balancerTag: 'fast' }, { balancerTag: 'fast' }, { outboundTag: 'blocked', balancerTag: 'other' }] } };
    L.dropBalancer(x, 'fast');
    assert.deepStrictEqual(json(x.routing), { balancers: [{ tag: 'other' }], rules: [{ outboundTag: 'blocked' }, { balancerTag: 'fast' }, { outboundTag: 'blocked', balancerTag: 'other' }] });
}
console.log('exit list ok');
