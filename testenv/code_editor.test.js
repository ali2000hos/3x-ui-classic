// node testenv/code_editor.test.js
const assert = require('assert');
const { CodeEditor } = require('../web/assets/js/util/code_editor.js');

(async () => {
    const loaded = [];
    let fail = true;
    CodeEditor.addScript = src => {
        if (fail && src.includes('jshint')) return Promise.reject(new Error('offline'));
        loaded.push(src);
        return Promise.resolve();
    };
    await assert.rejects(CodeEditor.load('/cm/', '1'));
    fail = false;
    loaded.length = 0;
    const first = CodeEditor.load('/cm/', '1');
    assert.strictEqual(CodeEditor.load('/cm/', '1'), first, 'loaded once');
    await first;
    assert.deepStrictEqual(loaded, CodeEditor.files.map(f => `/cm/${f}?1`));
    console.log('ok');
})().catch(err => {
    console.error(err);
    process.exit(1);
});
