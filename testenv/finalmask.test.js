// node testenv/finalmask.test.js — masks carry the fields the core reads
const assert = require('assert');
const fs = require('fs');
const load = (file, name) => {
    const source = fs.readFileSync(__dirname + '/../web/assets/js/model/' + file, 'utf8');
    const start = source.search(new RegExp('^class ' + name + ' extends', 'm'));
    assert.ok(start >= 0, name);
    const end = source.indexOf('\nclass ', start + 1);
    return new Function('class CommonClass {}\nconst XrayCommonClass = CommonClass;\n' + source.slice(start, end) + '\nreturn ' + name + ';')();
};

for (const file of ['inbound.js', 'outbound.js']) {
    const Udp = load(file, 'UdpMask');
    assert.deepStrictEqual(new Udp('xicmp', { ip: '0.0.0.0', id: 1 }).toJson().settings, { dgram: false, ips: [] });
    assert.deepStrictEqual(new Udp('xicmp', { dgram: true, ips: ['1.2.3.4'] }).toJson().settings, { dgram: true, ips: ['1.2.3.4'] });
    const Tcp = load(file, 'TcpMask');
    for (const length of ['', '0', '0-0']) {
        assert.strictEqual(new Tcp('fragment', { length }).toJson().settings.length, '100-200');
    }
    assert.strictEqual(new Tcp('fragment', { length: '1-3' }).toJson().settings.length, '1-3');
}
console.log('ok');
