// the XHTTP frame size is stored in h2Params and other h2Params keys stay
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/assets/js/${f}`, 'utf8');
const context = vm.createContext({ console, window: { crypto: require('crypto').webcrypto } });
vm.runInContext(read('util/index.js') + read('model/inbound.js') +
  ';globalThis.S = xHTTPStreamSettings', context);
const s = context.S.fromJson({ h2Params: { MaxConcurrentStreams: 5 } });
s.maxReadFrameSize = 16384;
assert.deepStrictEqual({ ...s.toJson().h2Params }, { MaxConcurrentStreams: 5, MaxReadFrameSize: 16384 });
s.maxReadFrameSize = '';
assert.deepStrictEqual({ ...s.toJson().h2Params }, { MaxConcurrentStreams: 5 });
assert.strictEqual(context.S.fromJson({}).toJson().h2Params, undefined);
assert.strictEqual(context.S.fromJson({ h2Params: null }).maxReadFrameSize, undefined);
console.log('OK');
