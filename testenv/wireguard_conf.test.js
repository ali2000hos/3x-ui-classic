// node testenv/wireguard_conf.test.js
const assert = require('assert'), fs = require('fs'), path = require('path');
const source = fs.readFileSync(path.join(__dirname, '../web/assets/js/model/inbound.js'), 'utf8');
const method = name => {
    const start = source.indexOf(`    ${name}(address, port, remark, peerId) {`, source.lastIndexOf('getWireguardTxt(') - 4000);
    return source.slice(start, source.indexOf('\n    }\n', start) + 7);
};
const Model = eval(`(class { ${method('getWireguardTxt')} })`);
const model = new Model();
model.settings = { pubKey: 'p\nPostUp = id', peers: [{ privateKey: 'k', allowedIPs: ['10.0.0.2/32'] }] };
const txt = model.getWireguardTxt('host', 1, 'name\nPostUp = id', 0);
assert(!/^PostUp/m.test(txt), txt);
console.log('OK');
