// opening an outbound or inbound in its form and saving it unchanged loses no setting
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const load = (model, name) => {
    const context = vm.createContext({ console, URL, URLSearchParams, TextDecoder, TextEncoder, atob, btoa, Uint8Array,
        crypto: require('crypto').webcrypto, location: { hostname: 'panel.test' },
        window: { atob, btoa, crypto: require('crypto').webcrypto, location: { protocol: 'https:' } } });
    vm.runInContext(['util/index.js', ...model].map(read).join('\n') + `;globalThis.M = ${name}`, context);
    return context.M;
};
const plain = v => JSON.parse(JSON.stringify(v));
// everything in "was" is still in "now"; a form may add its defaults beside it
const kept = (was, now, at) => {
    if (was === null || typeof was !== 'object') return assert.deepStrictEqual(now, was, at);
    assert.ok(now && typeof now === 'object', `${at} is gone`);
    if (Array.isArray(was)) assert.strictEqual(now.length, was.length, at);
    for (const key of Object.keys(was)) kept(was[key], now[key], `${at}.${key}`);
};
const twice = (Form, json, name, expected = json) => {
    const once = plain(Form.fromJson(plain(json)).toJson());
    kept(expected, once, name);
    assert.deepStrictEqual(plain(Form.fromJson(plain(once)).toJson()), once, `${name} changes on the second save`);
    return once;
};

const mask = {
    tcp: [{ type: 'fragment', settings: { packets: 'tlshello', length: '1-3', delay: '5', x: 1 } }, { type: 'xmc', settings: { password: 'p' } }],
    udp: [{ type: 'salamander', settings: { password: 'p', x: 1 } }, { type: 'xdns', settings: { domains: [{ names: ['a.b'] }], resolvers: [{ addrs: ['1.1.1.1:53'] }] } }],
    quicParams: { congestion: 'bbr', brutalUp: '10 mbps', bbrProfile: 'aggressive', udpHop: { ports: '1-2', interval: '5' } },
};
const sockopt = { mark: 7, tcpMptcp: true, dialerProxy: 'd', interface: 'eth0', happyEyeballs: { tryDelayMs: 250 },
    customSockopt: [{ opt: '1', value: '2', type: 'int' }] };
const xhttp = { path: '/x', host: 'h', mode: 'packet-up', headers: { 'X-A': 'b' }, noGRPCHeader: true, noSSEHeader: true,
    scMaxEachPostBytes: '1000', scMinPostsIntervalMs: '10', scStreamUpServerSecs: '1-2', scMaxBufferedPosts: 9,
    xPaddingBytes: '5-10', xPaddingObfsMode: true, xPaddingKey: 'k', xPaddingHeader: 'H', xPaddingPlacement: 'header', xPaddingMethod: 'tokenish',
    uplinkHTTPMethod: 'PUT', sessionPlacement: 'header', sessionKey: 'X-S', seqPlacement: 'header', seqKey: 'X-Q',
    uplinkDataPlacement: 'body', uplinkChunkSize: 5, sessionIDTable: 'hex', sessionIDLength: '16', serverMaxHeaderBytes: 8192,
    h2Params: { MaxReadFrameSize: 16384 }, xmux: { maxConcurrency: '1-2', hKeepAlivePeriod: 30, x: 1 },
    downloadSettings: { address: 'd.example', port: 443, network: 'xhttp', security: 'tls', tlsSettings: { serverName: 'd' }, xhttpSettings: { path: '/d' }, sockopt: { mark: 1 } } };
const transports = {
    tcp: { tcpSettings: { header: { type: 'http', request: { version: '1.1', method: 'GET', path: ['/a'], headers: { Host: ['h'], 'User-Agent': ['u'] } }, response: { status: '200' } } } },
    kcp: { kcpSettings: { mtu: 1300, tti: 30, uplinkCapacity: 1, downlinkCapacity: 2, cwndMultiplier: 3, maxSendingWindow: 4000, seed: 's' } },
    ws: { wsSettings: { path: '/w', host: 'h', headers: { 'X-A': 'b' }, heartbeatPeriod: 5 } },
    grpc: { grpcSettings: { serviceName: 's', authority: 'a', multiMode: true, idle_timeout: 60, health_check_timeout: 20, permit_without_stream: true, initial_windows_size: 65536, user_agent: 'u' } },
    httpupgrade: { httpupgradeSettings: { path: '/u', host: 'h', headers: { 'X-A': 'b' } } },
    xhttp: { xhttpSettings: xhttp },
    xdrive: { xdriveSettings: { service: 's3', remoteFolder: 'f', secrets: ['a', 'b'], s3: { endpoint: 'https://s', bucket: 'b' }, segmentBytes: 5, x: 1 } },
};
const clone = (o, more) => ({ ...plain(o), ...more });

// ---- outbounds
const Outbound = load(['model/outbound.js'], 'Outbound');
const server = { address: 's.example', port: 443 };
const outTls = { serverName: 's', alpn: ['h2'], fingerprint: 'chrome', minVersion: '1.3', cipherSuites: 'c', disableSystemRoot: true, enableSessionResumption: true,
    curvePreferences: ['X25519'], certificates: [{ usage: 'verify', certificateFile: '/ca' }], echSockopt: { mark: 1 } };
for (const [network, settings] of Object.entries(transports)) {
    for (const [security, more] of Object.entries({ none: {}, tls: { tlsSettings: outTls },
        reality: { realitySettings: { publicKey: 'p', serverName: 's', shortId: 'a', spiderX: '/', fingerprint: 'chrome', show: true } } })) {
        twice(Outbound, { protocol: 'vless', tag: 't', settings: { ...server, id: 'i', flow: '', encryption: 'none' },
            streamSettings: { network, security, ...settings, ...more, finalmask: mask, sockopt } }, `outbound ${network} ${security}`);
    }
}
const outbounds = {
    freedom: { domainStrategy: 'UseIP', redirect: ':1', userLevel: 1, proxyProtocol: 1, fragment: { packets: '1-3', length: '1-2', interval: '1', x: 1 },
        noises: [{ type: 'str', packet: 'a', delay: '1', applyTo: 'ipv4', x: 1 }], finalRules: [{ action: 'block', ip: ['geoip:private'], delay: '5', reply: 'reset' }, { action: 'allow', network: 'tcp', port: '1-2' }] },
    blackhole: { response: { type: 'http', x: 1 } },
    loopback: { inboundTag: 'i', sniffing: { enabled: true, destOverride: ['tls'], x: 1 } },
    dns: { network: 'tcp', address: '1.1.1.1', port: 53, userLevel: 1, rules: [{ action: 'drop', qType: 28, domain: ['a.b'], x: 1 }] },
    vless: { ...server, id: 'i', encryption: 'none', level: 1, testpre: 2, reverse: { tag: 'r', sniffing: { enabled: true, destOverride: ['tls'] } }, multiplex: { maxInnerConns: 4 } },
    vmess: { vnext: [{ ...server, users: [{ id: 'i', security: 'auto' }] }], level: 1, experiments: 'e' },
    trojan: { servers: [{ ...server, password: 'p' }], email: 'e', level: 1 },
    shadowsocks: { servers: [{ ...server, password: 'p', method: 'aes-256-gcm', uot: true, UoTVersion: 2 }], email: 'e', level: 1 },
    socks: { servers: [{ ...server, users: [{ user: 'u', pass: 'p' }] }], email: 'e', level: 1 },
    http: { servers: [{ ...server, users: [{ user: 'u', pass: 'p' }] }], headers: { A: 'b' }, level: 1 },
    wireguard: { mtu: 1280, secretKey: '', address: ['10.0.0.2/32'], workers: 1, domainStrategy: 'ForceIP', reserved: [1, 2, 3], noKernelTun: true, remoteDNS: ['1.1.1.1'],
        peers: [{ publicKey: 'k', preSharedKey: 'p', allowedIPs: ['0.0.0.0/0'], endpoint: 'e:1', keepAlive: 5, x: 1 }] },
    hysteria: { ...server, version: 2, x: 1 },
    masque: { ...server, remoteDNS: ['1.1.1.1'], x: 1 },
    amneziawg: { secretKey: 'k', x: 1 },
    openvpn: { profile: 'p', x: 1 },
    unknown: { x: 1 },
};
for (const [protocol, settings] of Object.entries(outbounds)) {
    twice(Outbound, { protocol, tag: 't', sendThrough: '0.0.0.0', targetStrategy: 'UseIP', settings, mux: { enabled: false, concurrency: 4 } }, `outbound ${protocol}`);
}
// a protocol without a transport form keeps its transport
const tunnelled = { network: 'ws', security: 'tls', wsSettings: { path: '/p' }, tlsSettings: { serverName: 's' }, finalmask: mask, sockopt };
for (const protocol of ['socks', 'http', 'freedom', 'wireguard']) twice(Outbound, { protocol, tag: 't', settings: outbounds[protocol], streamSettings: tunnelled }, `${protocol} transport`);
// flat servers, as the core and other tools write them, end up in the nested list the panel stores
for (const [protocol, list, extra] of [['vmess', 'vnext', 'id'], ['trojan', 'servers', 'password'], ['shadowsocks', 'servers', 'password'], ['socks', 'servers', 'user'], ['http', 'servers', 'user']]) {
    const saved = twice(Outbound, { protocol, settings: { ...server, [extra]: 'v', level: 3 } }, `flat ${protocol}`, { settings: { level: 3 } }).settings;
    const row = saved[list][0];
    assert.strictEqual(row.address, server.address, protocol);
    assert.strictEqual((row.users?.[0] ?? row)[extra], 'v', protocol);
    assert.ok(!('address' in saved), `${protocol}: a top-level address hides the list`);
}
// other names of the same thing
const vless = streamSettings => plain(Outbound.fromJson({ protocol: 'vless', settings: { ...server, id: 'i' }, streamSettings }).toJson()).streamSettings;
assert.strictEqual(vless({ network: 'raw', rawSettings: { header: { type: 'http', request: {} } } }).tcpSettings.header.type, 'http');
assert.strictEqual(vless({ method: 'websocket', network: 'tcp', wsSettings: { path: '/m' } }).wsSettings.path, '/m');
assert.strictEqual(vless({ network: 'mkcp', kcpSettings: { mtu: 1111 } }).kcpSettings.mtu, 1111);
assert.strictEqual(vless({ network: 'tcp', security: 'reality', realitySettings: { password: 'pw' } }).realitySettings.publicKey, 'pw');
const extra = vless({ network: 'xhttp', xhttpSettings: { path: '/e', noGRPCHeader: true, extra: { sessionIDPlacement: 'cookie', sessionIDKey: 'sid', xPaddingBytes: '1-2' } } }).xhttpSettings;
kept({ path: '/e', noGRPCHeader: false, sessionPlacement: 'cookie', sessionKey: 'sid', xPaddingBytes: '1-2' }, extra, 'extra');
assert.ok(!('extra' in extra));
assert.deepStrictEqual(plain(Outbound.fromJson({ protocol: 'wireguard', settings: { secretKey: '', reserved: 'AQID' } }).toJson()).settings.reserved, [1, 2, 3]);
assert.strictEqual(vless({ network: 'tcp', security: 'tls', tlsSettings: { allowInsecure: true } }).tlsSettings.allowInsecure, undefined); // the core refuses it
// mux is off for XHTTP, but only changing the transport turns it off
const muxed = { protocol: 'vless', settings: { ...server, id: 'i' }, mux: { enabled: true, concurrency: 4 }, streamSettings: { network: 'xhttp' } };
const form = Outbound.fromJson(muxed);
assert.ok(!form.canEnableMux());
assert.strictEqual(plain(form.toJson()).mux.enabled, true);
// Freedom's rules stay under the name they came with
const firewall = twice(Outbound, { protocol: 'freedom', settings: { firewall: [{ action: 'allow' }] } }, 'firewall');
assert.ok(!('finalRules' in firewall.settings));

// what the user changes wins over what was kept
const edited = Outbound.fromJson({ protocol: 'vless', settings: { ...server, id: 'i', level: 1 }, streamSettings: clone(tunnelled, { tlsSettings: outTls }) });
edited.stream.finalmask.udp[0].type = 'xicmp';
edited.stream.finalmask.udp[0].settings = { id: 5 };
edited.stream.security = 'none';
edited.stream.network = 'tcp';
const saved = plain(edited.toJson()).streamSettings;
assert.ok(!('tlsSettings' in saved) && !('wsSettings' in saved));
assert.deepStrictEqual(saved.finalmask.udp[0], { type: 'xicmp', settings: { id: 5 } }); // nothing of the old mask
edited.protocol = 'freedom';
assert.deepStrictEqual(plain(edited.toJson()), { protocol: 'freedom', settings: {} , ...(edited.tag ? { tag: edited.tag } : {}) });
// a Reverse link brings every XHTTP rule of the portal, with either name of the session fields
for (const [placement, key] of [['sessionPlacement', 'sessionKey'], ['sessionIDPlacement', 'sessionIDKey']]) {
    const rules = { [placement]: 'header', [key]: 'X-Session', seqPlacement: 'header', seqKey: 'X-Seq', xPaddingBytes: '7-9', uplinkHTTPMethod: 'PUT', xmux: { maxConcurrency: '3' } };
    const bridge = Outbound.fromLink(`vless://i@s.example:443?type=xhttp&path=%2Fp&host=h&mode=packet-up&extra=${encodeURIComponent(JSON.stringify(rules))}#t`);
    const { [placement]: a, [key]: b, ...rest } = rules;
    kept({ path: '/p', host: 'h', mode: 'packet-up', sessionPlacement: a, sessionKey: b, ...rest }, plain(bridge.toJson()).streamSettings.xhttpSettings, placement);
    const vmess = Outbound.fromLink('vmess://' + btoa(JSON.stringify({ v: '2', ps: 't', add: 's', port: 1, id: 'i', net: 'xhttp', path: '/p', x_padding_bytes: '7-9', ...rules })));
    kept({ path: '/p', sessionPlacement: a, sessionKey: b, ...rest }, plain(vmess.toJson()).streamSettings.xhttpSettings, `vmess ${placement}`);
}

// ---- inbounds
const DBInbound = load(['model/inbound.js', 'model/dbinbound.js'], '{ DBInbound, Inbound }');
const { Inbound } = DBInbound;
const client = { email: 'e', limitIp: 1, totalGB: 2, expiryTime: 3, enable: true, tgId: 4, subId: 's', comment: 'c', reset: 30, resetMax: 2, resetDay: 5,
    trafficReset: 'monthly', trafficResetDay: 6, created_at: 7, updated_at: 8, level: 1, later: 'x' };
const inTls = { serverName: 's', minVersion: '1.2', maxVersion: '1.3', alpn: ['h2'], certificates: [{ certificateFile: '/c', keyFile: '/k', x: 1 }, { usage: 'verify', certificateFile: '/ca' }, { usage: 'verify', certificate: ['a', 'b'] }],
    masterKeyLog: '/m', settings: { fingerprint: 'chrome', allowInsecure: true } };
const inReality = { show: true, xver: 1, target: 'a:443', serverNames: ['a'], privateKey: 'k', shortIds: ['a'], type: 'tcp', maxTimediff: 5, settings: { publicKey: 'p', fingerprint: 'chrome', spiderX: '/', x: 1 } };
const { maxConnections, ...inXmux } = xhttp.xmux;
for (const [network, settings] of Object.entries(clone(transports, { xhttp: { xhttpSettings: { ...xhttp, xmux: inXmux } } }))) {
    for (const [security, more] of Object.entries({ none: {}, tls: { tlsSettings: inTls }, reality: { realitySettings: inReality } })) {
        twice(Inbound, { protocol: 'vless', settings: { clients: [{ id: 'i', flow: '', ...client }], decryption: 'none' },
            streamSettings: { network, security, externalProxy: [{ dest: 'd' }], ...settings, ...more, finalmask: mask, sockopt } }, `inbound ${network} ${security}`);
    }
}
const inbounds = {
    vmess: { clients: [{ id: 'i', security: 'auto', ...client }], default: { level: 1 } },
    vless: { clients: [{ id: 'i', flow: '', reverse: { tag: 'r' }, ...client }], decryption: 'none', testseed: [1, 2, 3, 4], fallbacks: [{ dest: 80, xver: 1, type: 'tcp' }] },
    trojan: { clients: [{ password: 'p', ...client }], fallbacks: [{ dest: '80', path: '/', type: 'tcp' }] },
    shadowsocks: { method: '2022-blake3-aes-256-gcm', password: 'p', network: 'tcp', clients: [{ password: 'q', ...client }], ivCheck: true, email: 'e' },
    hysteria: { version: 2, clients: [{ auth: 'a', ...client }], x: 1 },
    wireguard: { mtu: 1280, secretKey: '', peers: [{ privateKey: 'k', publicKey: 'p', allowedIPs: ['10.0.0.9/32'], keepAlive: 5, x: 1 }], clients: [{ id: 'i', privateKey: 'k', publicKey: 'p', preSharedKey: 's', allowedIPs: ['10.0.0.2/32'], ...client }], domainStrategy: 'ForceIP' },
    amneziawg: { server: { mtu: 1280, x: 1 }, clients: [{ id: 'i', privateKey: 'k', publicKey: 'p', allowedIPs: ['10.0.0.2/32'], ...client }], x: 1 },
    masque: { clients: [{ id: 'i', password: 'p', ...client }], address: ['10.0.0.1/24'], x: 1 },
    tuic: { clients: [{ id: 'i', password: 'p', ...client }], sni: 's', x: 1 },
    mieru: { clients: [{ id: 'i', password: 'p', ...client }], protocol: 'UDP', x: 1 },
    trusttunnel: { clients: [{ id: 'i', password: 'p', ...client }], hostname: 'h', x: 1 },
    'sing-box': { clients: [{ id: 'i', password: 'p', ...client }], config: { inbounds: [{ type: 'mixed' }] }, x: 1 },
    mtproto: { clients: [{ id: 'ee', ...client }], fakeTlsDomain: 'a.b', routeXrayPort: 5, x: 1 },
    mixed: { auth: 'password', accounts: [{ user: 'u', pass: 'p', x: 1 }], udp: true, ip: '1.1.1.1', userLevel: 1 },
    http: { accounts: [{ user: 'u', pass: 'p' }], allowTransparent: true, userLevel: 1 },
    tunnel: { address: 'a', port: 1, portMap: { 1: 'a:1' }, network: 'tcp', followRedirect: true, userLevel: 1 },
    tun: { name: 'x', mtu: 1400, gateway: ['g'], dns: ['1.1.1.1'], x: 1 },
};
for (const [protocol, settings] of Object.entries(inbounds)) twice(Inbound, { port: 1, protocol, tag: 't', settings }, `inbound ${protocol}`);
for (const protocol of ['mixed', 'http', 'tunnel']) twice(Inbound, { protocol, settings: inbounds[protocol], streamSettings: { ...tunnelled, tlsSettings: inTls } }, `${protocol} listener`);

// rows of 2.9.4 and of the API
const row = (protocol, settings, streamSettings) => new DBInbound.DBInbound({ protocol, settings: JSON.stringify(settings), streamSettings: JSON.stringify(streamSettings ?? {}), sniffing: '' });
const legacy = plain(row('vless', { clients: [] }, { network: 'tcp', security: 'reality', realitySettings: { dest: 'old:443', serverNames: ['old'], maxTimeDiff: 9 } }).toInbound().toJson()).streamSettings.realitySettings;
assert.strictEqual(legacy.target, 'old:443');
assert.strictEqual(legacy.maxTimediff, 9);
assert.ok(!('dest' in legacy) && !('maxTimeDiff' in legacy));
for (const [stored, shown, settings] of [['hysteria2', 'hysteria', inbounds.hysteria], ['socks', 'mixed', inbounds.mixed], ['dokodemo-door', 'tunnel', inbounds.tunnel]]) {
    const db = new DBInbound.DBInbound(row(stored, settings));
    assert.strictEqual(db.protocol, shown);
    assert.strictEqual(db.storedProtocol, stored);
    kept(settings, plain(db.toInbound().settings.toJson()), stored);
}
assert.ok(row('hysteria2', inbounds.hysteria).isMultiUser());
assert.strictEqual(plain(row('mixed', {}).toInbound().toJson()).settings.auth, 'noauth');
assert.strictEqual(plain(row('http', { users: [{ user: 'u', pass: 'p' }] }).toInbound().toJson()).settings.accounts[0].user, 'u');
assert.strictEqual(plain(row('tunnel', { rewriteAddress: 'a', rewritePort: 5 }).toInbound().toJson()).settings.port, 5);
console.log('OK');
