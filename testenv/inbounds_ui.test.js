// helpers of the inbounds page: live speed from traffic deltas
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const context = vm.createContext({});
vm.runInContext(fs.readFileSync(`${__dirname}/../web/assets/js/util/inbounds_ui.js`, 'utf8') +
  ';globalThis.liveSpeeds = liveSpeeds; globalThis.sortableColumns = sortableColumns; globalThis.expiryRank = expiryRank', context);

const s = context.liveSpeeds({
  traffics: [{ IsInbound: true, Tag: 'in', Up: 100, Down: 200 }, { IsOutbound: true, Tag: 'out', Up: 5, Down: 5 },
    { IsInbound: true, Tag: 'idle', Up: 0, Down: 0 }],
  clientTraffics: [{ email: 'a', up: 10, down: 0 }, { email: 'idle', up: 0, down: 0 }],
}, 10);
assert.deepStrictEqual(Object.keys(s.inbounds), ['in']);
assert.strictEqual(s.inbounds.in.down, 20);
assert.deepStrictEqual(Object.keys(s.clients), ['a']);
assert.strictEqual(s.clients.a.up, 1);
assert.strictEqual(Object.keys(context.liveSpeeds(null, 10).clients).length, 0);

const [plain, sorted] = context.sortableColumns([{ key: 'x' }, { key: 'port' }],
  { port: r => r.port }, { key: 'port', order: 'ascend' });
assert.strictEqual(plain.sorter, undefined);
assert.strictEqual(sorted.sortOrder, 'ascend');
assert.ok(sorted.sorter({ port: 80 }, { port: 443 }) < 0);
assert.ok(context.expiryRank(5, 100) < context.expiryRank(-1, 100));
assert.ok(context.expiryRank(-1, 100) < context.expiryRank(0, 100));
console.log('OK');
const entries = [1,2].map(id => ({
  id, enable: true, remark: 'Office' + id, protocol: 'vless',
  toInbound: () => ({ clients: [{email:'test',enable:true,comment:'Device',password:'secret'}] }),
  clientStats:[{ email:'test', enable:true, up:1, down:2, total:id===1?10:3, expiryTime:0 }],
}));
const find = filters => context.clientDirectory(entries,{text:'',...filters},['test'],1000);
assert.strictEqual(find({text:'deV',online:true}).length,1);
assert.strictEqual(find({state:'depleted',id:2})[0].used,3);
assert.strictEqual(find({state:'active',id:2}).length,0);
assert.strictEqual(find({text:'secret'}).length,0);
assert.notStrictEqual(find({})[0].key,find({})[1].key);
const col = {key:'client',width:120};
assert.strictEqual(context.sizedColumns([col],{client:200})[0].width,200);
assert.strictEqual(context.sizedColumns([col],{client:2})[0].width,120);
assert.strictEqual(col.width,120);

const record={revision:'r1',protocol:'vless',settings:'{"clients":[{"email":"kept"}]}',
    streamSettings:'{"network":"tcp","security":"tls","tlsSettings":{"alpn":["h2"]},"sockopt":{"tcpFastOpen":true}}'};
const plan=context.presetStream(record,'vless','grpc','echo');
assert.equal(plan.stream.grpcSettings.serviceName,'echo');
assert(plan.stream.sockopt.tcpFastOpen);
assert.equal(JSON.parse(record.streamSettings).network,'tcp');
assert.throws(()=>context.presetStream(record,'vless','ws','/path'));
assert.throws(()=>context.presetStream(record,'vless','grpc','bad path'));
assert.throws(()=>context.presetStream({...record,revision:''},'vless','grpc','test'));
assert.throws(()=>context.presetStream({...record,settings:'{"clients":[{"flow":"vision"}]}'},'vless','grpc','test'));
assert.throws(()=>context.presetStream(record,'vmess','grpc','test'));

for(const route of ['users','accounts','sessions','quotas','traffic','diagnostics','add-inbound','add-client','sing-box','wireguard','amneziawg']){
    assert.equal(context.inboundDestination('#'+route), route);
}
for (const key of ['#search=users','#delete','#users?active','#constructor']) assert.equal(context.inboundDestination(key),'');
const targets=entries.map(e=>({...e,isMultiUser:()=>true}));
targets[1].protocol='sing-box';
targets.push({...targets[0],id:3,isMultiUser:()=>false});
for(const action of ['bulk','import','add'])assert.deepEqual(Array.from(context.clientTargets(targets,action),r=>r.id),[1]);
assert.deepEqual(Array.from(context.clientTargets(targets,'export'),r=>r.id),[1,2]);
const groups=context.directoryGroups(find({id:2}),find({}).map(r=>r.key));
assert.equal(groups.size,1);
assert.deepEqual(Array.from(groups.get(2)),['test']);
assert.equal(context.inboundDestination('#user=client%40test'),'users');

// one row per person
{
  const box = (id, ...clients) => ({ id, enable: true, remark: 'In' + id, protocol: 'vless', toInbound: () => ({ clients }),
    clientStats: clients.map((c, n) => ({ id: id * 10 + n, email: c.email, enable: true, up: 1, down: 1, total: c.totalGB || 0, expiryTime: c.expiryTime || 0 })) });
  const user = (email, subId, more) => ({ email, subId, enable: true, ...more });
  const all = [box(1, user('ali', 's1', { totalGB: 10 }), user('sara', 's3', { expiryTime: 5000 }), user('x1')),
    box(2, user('ali_2', 's1', { totalGB: 10 }), user('sara_2', 's3', { totalGB: 9 })), box(3, user('tv', 's2'))];
  const plain = v => JSON.parse(JSON.stringify(v));
  const tree = (filters, accounts = []) => context.directoryTree(all, { text: '', ...filters }, ['ali_2'], 1000, accounts);
  const names = rows => plain(rows.map(r => r.email));
  assert.deepEqual(names(tree({})), ['ali', 'sara', 'x1', 'tv']);
  const [ali, sara, x1] = tree({});
  assert.deepEqual([ali.children.length, ali.used, ali.total, ali.active, plain(ali.subs)], [2, 4, 20, true, ['s1']]);
  assert.deepEqual([sara.total, sara.expiry, sara.mixedExpiry], [0, 5000, true]);
  assert.equal(x1.children, undefined);
  // an account joins a second subscription, also for clients that are not its members
  const account = { ID: 7, Name: 'Ali R', Quota: 100, Used: 30, Clients: [{ InboundID: 2, Email: 'ali_2' }, { InboundID: 3, Email: 'tv' }] };
  const joined = tree({}, [account])[0];
  assert.deepEqual([joined.email, joined.children.length, joined.used, joined.total, plain(joined.subs)], ['Ali R', 3, 30, 100, ['s1', 's2']]);
  // a filter hides clients, the totals stay those of the person; a name keeps all clients
  assert.deepEqual([names(tree({ id: 2 })[0].children), tree({ id: 2 })[0].used], [['ali_2'], 4]);
  assert.deepEqual(names(tree({ text: 'ali r' }, [account])[0].children), ['ali', 'ali_2', 'tv']);
  assert.deepEqual(names(tree({ text: 'sara_2' })[0].children), ['sara_2']);
  const rows = tree({ id: 2 }), pick = (before, keys) => plain(context.pickPeople(rows, before, keys));
  assert.deepEqual(pick([], ['sub:s1']), ['2:ali_2']);
  assert.deepEqual(pick(['sub:s1', '2:ali_2'], ['2:ali_2']), []);
  assert.deepEqual(pick(['sub:s1', '2:ali_2'], ['sub:s1', '2:ali_2', '2:sara_2']), ['2:ali_2', '2:sara_2']);
  // "add to more inbounds" must know the inbounds a filter hides
  const people = context.clientPeople(context.clientDirectory(all, { text: '' }, [], 1000), []);
  const ids = row => plain(context.rowClients(row, people).map(r => r.inbound.id));
  assert.deepEqual([ids(rows[0]), ids({ ...people[3].rows[0], subs: ['s2'] })], [[1, 2], [3]]);
  // a start that has not begun does not hide the client that ends first
  const soon = Date.now() + 1e8;
  const late = context.clientPeople([-30 * 864e5, soon].map((expiry, n) => ({ key: String(n), email: 'z' + n, client: { subId: 'z' }, expiry, used: 0, total: 0 })), []);
  assert.equal(late[0].expiry, soon);
  assert.equal(context.commonName(['c0', 'c1']), '');
  assert.equal(context.commonName(['user1', 'user2']), 'user');
}

// methods of the page itself, read from its template
const page = fs.readFileSync(`${__dirname}/../web/html/inbounds.html`, 'utf8');
const method = (name, globals) => {
  const code = page.match(new RegExp(`\\n      ((?:async )?${name}\\([\\s\\S]*?\\n      }),`))[1];
  return vm.runInNewContext(`({${code}}).${name}`, globals);
};
const nodes = method('deletedInbounds', {}).call({ clientCount: { 1: { clients: 12 }, 2: { clients: 3 } } },
  [{ id: 1, remark: 'Office' }, { id: 2, remark: '<b>x' }, { id: 9, remark: 'Tunnel' }]);
const text = n => Array.isArray(n) ? n.map(text).join('') : n == null ? '' : String(n);
const h = (tag, data, children = data) => text(children);
const shown = nodes(h);
for (const part of ['Office #1', '<b>x #2', 'Tunnel #9', ': 15']) assert.ok(shown.includes(part), part);
let exported;
method('exportClients', { txtModal: { show: (title, body) => { exported = JSON.parse(body); } } }).call({
  dbInbounds: [{ id: 1, storedProtocol: 'vless', settings: '{"clients":[{"email":"a"}]}' }],
  getClientStats: () => ({ up: 1, down: 2, allTime: 3, lastOnline: 4, resetCount: 5 }),
}, 1);
assert.strictEqual(exported.clients[0].resetCount, 5);
(async () => {
  // a bulk change that stops half way keeps what is left selected and says so
  const said = [], users = [1, 2, 3].map(id => ({ key: id + ':u', email: 'u', inbound: { id } }));
  const bulk = { loadingStates: {}, loading() {}, async getDBInbounds() {}, clientAdjustment: () => ({}), healthText: en => en, adjust: { days: 5, gb: 0 },
    postBulk: async id => id === 2 ? null : { changed: 1, skipped: 0 }, showBulk: d => said.push(d.changed), $message: { warning: t => said.push(t) } };
  await method('changeDirectoryUsers', { directoryGroups: context.directoryGroups }).call(bulk, 'adjust', users.map(r => r.key), users);
  assert.deepStrictEqual([said, Array.from(bulk.directoryKeys), bulk.adjust.days], [[1, 'Not done on: #2, #3'], ['2:u', '3:u'], 5]);
  let reply = { success: false }, rows;
  const list = method('getDBInbounds', { HttpUtil: { get: async () => reply }, setTimeout: run => run() });
  const state = { getLastOnlineMap() {}, getOnlineUsers() {}, setInbounds: r => { rows = r; } };
  await list.call(state);
  assert.deepStrictEqual([state.loadFailed, state.refreshing, rows], [true, false, undefined]);
  reply = { success: true, obj: [] };
  await list.call(state);
  assert.deepStrictEqual([state.loadFailed, state.refreshing, rows.length], [false, false, 0]);
})().catch(e => { console.error(e); process.exit(1); });
