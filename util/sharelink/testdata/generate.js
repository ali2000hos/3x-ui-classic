// node util/sharelink/testdata/generate.js — writes links.json with what the panel's
// JavaScript (Outbound.fromLink) makes of each link. All hosts and keys are made up.
// A case given as [link, jsLink] is one the JavaScript cannot read as it is: the Go
// result for link is compared with the JavaScript result for jsLink.
const fs = require('fs'), vm = require('vm'), crypto = require('crypto');
const read = f => fs.readFileSync(`${__dirname}/../../../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({ window: { atob }, TextDecoder, TextEncoder, URL, URLSearchParams, atob });
vm.runInContext(read('util/index.js') + read('model/outbound.js') + ';globalThis.O = Outbound', context);

// fixed "random" bytes, so that running this again changes nothing
const bytes = (label, n) => Buffer.concat(Array.from({ length: Math.ceil(n / 32) },
    (_, i) => crypto.createHash('sha256').update(label + i).digest())).subarray(0, n);
const enc = encodeURIComponent;
const b64 = s => Buffer.from(s).toString('base64');
const vmess = o => 'vmess://' + b64(JSON.stringify(o, null, 2));
const login = b64('u:p');
const uuid = '3f1b2c84-9a57-4e0d-b6c1-5d2a7e9f0a13';
const pbk = bytes('pbk', 32).toString('base64url');
const pqv = bytes('pqv', 1952).toString('base64url');
const pin = bytes('pin', 32).toString('hex');
const vlessEnc = 'mlkem768x25519plus.native.0rtt.' + bytes('enc', 32).toString('base64url');
const ech = 'cloudflare-ech.com+https://dns.example.com/dns-query';
const key16 = bytes('k16', 16).toString('base64'), key32 = bytes('k32', 32).toString('base64');
const key32b = bytes('k32b', 32).toString('base64');

// MASQUE WARP takes an EC key pair as base64 DER
const ec = crypto.createECDH('prime256v1');
ec.setPrivateKey(bytes('ec', 32));
const b64url = b => b.toString('base64url');
const ecKey = crypto.createPrivateKey({ format: 'jwk', key: { kty: 'EC', crv: 'P-256', d: b64url(ec.getPrivateKey()),
    x: b64url(ec.getPublicKey().subarray(1, 33)), y: b64url(ec.getPublicKey().subarray(33)) } });
const warpKey = ecKey.export({ type: 'sec1', format: 'der' }).toString('base64');
const warpPub = crypto.createPublicKey(ecKey).export({ type: 'spki', format: 'der' }).toString('base64');

const fm = o => 'fm=' + enc(JSON.stringify(o));
const fragment = { tcp: [{ type: 'fragment', settings: { packets: 'tlshello', length: '10-20', delay: '1-2' } }] };
const fragmentBare = { tcp: [{ type: 'fragment' }, { settings: { length: '0' } }] };
const sudoku = { tcp: [{ type: 'sudoku', settings: { password: 'sudoku-pass', ascii: 'prefer_ascii', paddingMin: 0 } }] };
const headerTcp = { tcp: [{ type: 'header-custom', settings: {
    clients: [[{ type: 'str', packet: 'GET / HTTP/1.1\r\n\r\n', rand: 0 }]], servers: [] } }] };
const kcpMask = { udp: [{ type: 'mkcp-legacy', settings: { header: 'wechat', value: '' } }] };
const noise = { udp: [{ type: 'noise', settings: { reset: 30, noise: [
    { type: 'array', rand: '10-20', randRange: '0-255', delay: '5' }, { type: 'str', packet: 'ping', delay: '5' }] } }] };
const salamander = { udp: [{ type: 'salamander', settings: { password: 'mask-pass', packetSize: '' } }] };
const gecko = { udp: [{ type: 'salamander', settings: { password: 'mask-pass', packetSize: '512-1200' } }] };
const quic = { quicParams: { congestion: 'brutal', brutalUp: '50 mbps', brutalDown: '100 mbps', maxIdleTimeout: 45,
    initStreamReceiveWindow: 0, udpHop: { ports: '20000-30000', interval: '5-10' } } };
const quicBare = { quicParams: { debug: false, brutalUp: '1 mbps' } };

const download = { address: 'down.example.com', port: 8443, security: 'tls',
    tlsSettings: { serverName: 'down.example.com', alpn: ['h2'] }, xhttpSettings: { path: '/down' } };
const extra = { xPaddingBytes: '100-1000', xPaddingObfsMode: true, xPaddingKey: 'pad', xPaddingHeader: 'X-Pad',
    xPaddingPlacement: 'header', xPaddingMethod: 'tokenish', sessionIDPlacement: 'header', sessionIDKey: 'X-Session',
    sessionPlacement: 'header', sessionKey: 'X-Session', seqPlacement: 'query', seqKey: 'seq',
    sessionIDTable: 'Base62', sessionIDLength: '8-16', scMaxEachPostBytes: '500000', uplinkHTTPMethod: 'PUT',
    headers: { 'User-Agent': 'example' }, mode: 'packet-up',
    xmux: { maxConcurrency: '8-16', hMaxRequestTimes: '100-200', warmConnections: 2 }, downloadSettings: download };
const realityDown = { downloadSettings: { address: '192.0.2.7', port: 443, security: 'reality',
    realitySettings: { serverName: 'www.example.com', password: pbk, shortId: 'a1b2' } } };

const trojan = q => `trojan://s3cret%40pass@t.example.com:443?${q}`;
// without TLS or VLESS encryption the core takes VLESS and Trojan to private addresses only
const vless = (q, name = '#node') => `vless://${uuid}@${/security=(tls|reality)|encryption=mlkem/.test(q)
    ? 'v.example.com' : '10.0.0.5'}:443?${q}${name}`;
const ss = (method, password) => b64(`${method}:${password}`).replace(/=+$/, '');

const cases = [
    vless('type=tcp&security=none&encryption=none'),
    vless('type=tcp', ''),
    vless(`type=tcp&security=reality&pbk=${pbk}&fp=chrome&sni=www.example.com&sid=a1b2c3d4&spx=%2Fabc&pqv=${pqv}&flow=xtls-rprx-vision`, '#Reality%20%D8%AA%D9%87%D8%B1%D8%A7%D9%86'),
    vless(`type=tcp&security=tls&sni=v.example.com&alpn=h2%2Chttp%2F1.1&fp=firefox&pcs=${pin}&vcn=cert.example.com&ech=${enc(ech)}`),
    vless(`type=tcp&encryption=${vlessEnc}&flow=xtls-rprx-vision`),
    vless('type=tcp&headerType=http&host=a.example.com%2Cb.example.com&path=%2Fone%2C%2Ftwo'),
    vless('type=tcp&headerType=http'),
    vless('type=ws&path=%2Fws%3Fed%3D2048&host=cdn.example.com&security=tls&sni=cdn.example.com'),
    vless('type=ws'),
    vless('type=grpc&serviceName=svc&authority=g.example.com&mode=multi&security=tls'),
    vless('type=grpc&mode=gun'),
    vless('type=httpupgrade&path=%2Fup&host=h.example.com'),
    vless(`type=kcp&headerType=wechat-video&seed=old-seed&mtu=1200&tti=30&${fm(kcpMask)}`),
    vless('type=kcp&mtu=-1&tti=abc'),
    vless('type=xhttp&path=%2Fx&host=x.example.com&mode=auto&security=tls'),
    vless('type=xhttp&x_padding_bytes=100-500'),
    vless(`type=xhttp&path=%2Fx&mode=packet-up&x_padding_bytes=1-2&extra=${enc(JSON.stringify(extra))}&security=tls&sni=x.example.com`),
    vless(`type=xhttp&extra=${enc(JSON.stringify(realityDown))}&security=tls`),
    vless(`type=xhttp&mode=stream-one&extra=${enc(JSON.stringify({ downloadSettings: download }))}`),
    vless(`type=xhttp&extra=${enc(JSON.stringify({ downloadSettings: { port: 1 }, sessionIDTable: 'ab', sessionIDLength: '2', xmux: 'no' }))}`),
    vless('type=xhttp&extra=%7Bbroken&x_padding_bytes=10-20'),
    vless(`type=tcp&${fm(fragment)}&security=tls`),
    vless(`type=tcp&${fm(fragmentBare)}`),
    vless(`type=tcp&${fm(sudoku)}`),
    vless(`type=tcp&${fm(headerTcp)}`),
    vless(`type=tcp&fm=%7Bbroken`),
    vless(`type=kcp&${fm(noise)}`),
    vless(`type=xhttp&${fm(quic)}&security=tls`),
    vless(`type=xhttp&${fm(quicBare)}&security=tls`),
    trojan('type=tcp&security=tls&sni=t.example.com#trojan'),
    trojan('security=reality&type=grpc&serviceName=s&pbk=' + pbk + '&fp=chrome&sni=www.example.com&sid=&spx=%2F'),
    `trojan://pw@[2001:db8::1]:443?type=ws&security=tls#v6`,
    `ss://${ss('aes-256-gcm', 'pass:with:colons')}@s.example.com:8388#ss`,
    `ss://${ss('chacha20-ietf-poly1305', 'password')}@192.0.2.1:8388`,
    `ss://${ss('2022-blake3-aes-256-gcm', `${key32}:${key32b}`)}@s.example.com:8388?type=tcp#2022`,
    `ss://${ss('2022-blake3-aes-128-gcm', key16)}@s.example.com:8388?type=ws&path=%2Fs&security=tls&sni=s.example.com#ss-ws`,
    // panel forms the JavaScript cannot read: SIP022 percent encoded, URL-safe base64,
    // and the old all-base64 form
    [`ss://2022-blake3-aes-256-gcm:${enc(key32)}:${enc(key32b)}@s.example.com:8388#sip022`,
        `ss://${ss('2022-blake3-aes-256-gcm', `${key32}:${key32b}`)}@s.example.com:8388#sip022`],
    [`ss://${Buffer.from('aes-128-gcm:>>>???').toString('base64url')}@s.example.com:8388#urlsafe`,
        `ss://${ss('aes-128-gcm', '>>>???')}@s.example.com:8388#urlsafe`],
    [`ss://${b64('aes-256-gcm:p@ss@s.example.com:8388')}#legacy`,
        `ss://${ss('aes-256-gcm', 'p@ss')}@s.example.com:8388#legacy`],
    vmess({ v: '2', ps: 'vmess tcp', add: 'm.example.com', port: 443, id: uuid, scy: 'auto', net: 'tcp', type: 'none', tls: 'none' }),
    vmess({ add: 'm.example.com', port: '443', id: uuid, net: 'tcp', type: 'http', host: 'h.example.com', path: '/a' }),
    vmess({ ps: 'ws', add: 'm.example.com', port: 443, id: uuid, net: 'ws', path: '/ws', host: 'cdn.example.com', tls: 'tls',
        sni: 'cdn.example.com', alpn: 'h2,http/1.1', fp: 'chrome', vcn: 'cert.example.com', pcs: pin }),
    vmess({ ps: 'grpc', add: 'm.example.com', port: 443, id: uuid, net: 'grpc', path: 'svc', authority: 'g.example.com', type: 'multi' }),
    vmess({ ps: 'up', add: '192.0.2.3', port: 80, id: uuid, net: 'httpupgrade', tls: '' }),
    vmess({ ps: 'kcp', add: 'm.example.com', port: 443, id: uuid, net: 'kcp', type: 'dtls', path: 'seed', mtu: 1300, tti: '40',
        fm: JSON.stringify(kcpMask) }),
    vmess({ ps: 'xhttp', add: 'm.example.com', port: 443, id: uuid, net: 'xhttp', type: 'packet-up', mode: 'packet-up',
        path: '/x', host: 'x.example.com', tls: 'tls', sni: 'x.example.com', x_padding_bytes: '100-200',
        scMaxEachPostBytes: 500000, xPaddingObfsMode: true, sessionKey: 'k', sessionIDKey: 'k2',
        downloadSettings: download, xmux: { maxConnections: 4 } }),
    vmess({ add: 'm.example.com', port: 443, id: uuid }),
    `hysteria2://auth-pass@hy.example.com:443?security=tls&sni=hy.example.com#hy2`,
    `hysteria2://user:p%40ss@hy.example.com:443`,
    `hysteria2://pw@hy.example.com:443?alpn=h3%2Ch2&fp=chrome&pinSHA256=${pin}&vcn=c.example.com&ech=${enc(ech)}&mport=20000-30000&insecure=1#opts`,
    `hysteria2://pw@hy.example.com:443?obfs=salamander&obfs-password=mask-pass&${fm(salamander)}#fm`,
    `hysteria2://pw@hy.example.com:443?obfs=salamander&obfs-password=mask-pass&pcs=${pin}`,
    `hysteria2://pw@hy.example.com:443?${fm(gecko)}&obfs=gecko&obfs-password=mask-pass&minPacketSize=512&maxPacketSize=1200`,
    `hysteria://pw@hy.example.com:443?congestion=bbr&up=10&down=50&udphopPort=20000-30000&udphopInterval=10&initStreamReceiveWindow=100000&maxStreamReceiveWindow=100000&initConnectionReceiveWindow=200000&maxConnectionReceiveWindow=200000&maxIdleTimeout=60&keepAlivePeriod=10&disablePathMTUDiscovery=true`,
    `hysteria2://pw@hy.example.com:443?udphopPort=20000-30000&udphopIntervalMin=5&udphopIntervalMax=x`,
    // the JavaScript does not know hy2, IPv6 here, the standard "/?" or gecko without fm
    [`hy2://pw@hy.example.com:443?sni=a.example.com`, `hysteria2://pw@hy.example.com:443?sni=a.example.com`],
    [`hysteria2://pw@hy.example.com:443/?sni=a.example.com#slash`, `hysteria2://pw@hy.example.com:443?sni=a.example.com#slash`],
    [`hysteria2://pw@hy.example.com:443?obfs=gecko&obfs-password=mask-pass&minPacketSize=512&maxPacketSize=1200`,
        `hysteria2://pw@hy.example.com:443?${fm({ udp: [{ type: 'salamander', settings: { password: 'mask-pass', packetSize: '512-1200' } }] })}`],
    `socks://user:p%40ss@p.example.com:1080#socks`,
    `socks5://${b64('a:b')}@[2001:db8::2]:1080`,
    `socks://alice@p.example.com:1080/`,
    `http://p.example.com:8080`,
    `http://${login}@192.0.2.9:3128#http%20proxy`,
    `masque://m.example.com:443?type=masque&security=tls&alpn=h2&sni=m.example.com&path=%2Fm&headers=${enc(JSON.stringify({ Authorization: 'Basic ZXhhbXBsZQ==' }))}#masque`,
    `masque://${enc(warpKey)}@192.0.2.4?publickey=${enc(warpPub)}&address=172.16.0.9%2F32&dns=1.1.1.1,8.8.8.8&host=h.example.com&fp=chrome`,
];

const out = cases.map(c => {
    const [link, jsLink] = [].concat(c);
    const { tag = '', ...outbound } = JSON.parse(JSON.stringify(context.O.fromLink(jsLink ?? link).toJson()));
    return { link, jsLink, name: tag, outbound };
});
fs.writeFileSync(__dirname + '/links.json', JSON.stringify(out, null, 1) + '\n');
console.log(out.length, 'links');
