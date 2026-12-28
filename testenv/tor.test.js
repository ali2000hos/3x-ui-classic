const assert = require('node:assert/strict');
const {CoreManagerMixin} = require('../web/assets/js/model/core_manager.js');

(async () => {
    let confirmation;
    const calls = [];
    const panel = {
        ...CoreManagerMixin.methods,
        coreForm:{Kind:'tor', Name:'local', Port:19053, Version:'system', Options:{exitCountry:' xx '}},
        $confirm(dialog) {confirmation = dialog;},
        async coreSend(...args) {calls.push(args);return true;},
    };
    await panel.coreSubmit();
    assert.equal(calls.length, 0);
    const chosen = panel.coreForm.Options.exitCountry;
    assert.match(chosen, /^[A-Z]{2}$/);
    assert.notEqual(chosen, 'XX');
    assert(confirmation.content.includes('127.0.0.1:19053'));
    assert(confirmation.content.includes('Exit country ' + chosen));
    panel.coreForm.Options.exitCountry = 'XX';
    await confirmation.onOk();
    const [action, saved, confirmed] = calls[0];
    assert.equal(action, 'create');
    assert.equal(saved.Options.exitCountry, chosen);
    assert.equal(confirmed, true);
    panel.coreLaunch('start', saved);
    assert.equal(calls.length, 1);
    await confirmation.onOk();
    assert.equal(calls[1][1].Options.exitCountry, chosen);
    assert.equal(calls[1][1].Port, 19053);
    assert.equal(calls[1][2], true);
    panel.coreLaunch('start', {Kind:'paqet', Name:'remote'});
    assert.deepEqual(calls[2], ['start',{Name:'remote'}]);
    console.log('Tor preview, random selection and confirmation passed');
})().catch(err => {console.error(err); process.exitCode = 1;});
