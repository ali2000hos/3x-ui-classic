const assert = require('node:assert/strict');
const {CoreManagerMixin} = require('../web/assets/js/model/core_manager.js');

// Match the stale record kept by coremgr.TestLoadKeepsInvalidInstance.
const installed = {Kind:'paqet', Installed:['v1'], Network:true};
const view = {...CoreManagerMixin.methods, coreData:{Cores:[installed]}};
const missing = view.coreBy('gone');
assert.equal(missing.Missing,true);
assert.deepEqual(missing.Installed,[]);
assert.equal(missing.Network,false);
assert.equal(view.coreStatus({Kind:'gone',Enabled:true}), 'Driver unavailable');
assert.equal(view.coreBy('paqet'),installed);
assert.equal(view.coreStatus({Kind:'paqet',Enabled:false}), 'Stopped');
view.coreFA=true;
assert.equal(view.coreStatus({Kind:'gone',Enabled:false}), 'هسته پشتیبانی نمی‌شود');
