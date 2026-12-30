const test = require('node:test');
const assert = require('node:assert/strict');
const mixin = require('../web/assets/js/model/outbound_probe.js');
const ok = {data:{success:true, obj:{success:true, delay:10, firstByteMs:7, bytes:64, ip:'192.0.2.1'}}};
const pause = ms => new Promise(resolve => setTimeout(resolve,ms));
function panel() {
    return {
        ...mixin.data(), ...mixin.methods,
        xraySetting:'template', outboundTestUrl:'https://test.invalid/private', oldOutboundTestUrl:'https://test.invalid/private',
        templateSettings:{outbounds:Array.from({length:5}, (_,i) => ({tag:'private'+i, protocol:'vless'}))},
        $set(obj,key,v){obj[key]=v;},
        ct:en=>en, $message:{warning:()=>{}},
        outboundTestResult(i){return this.outboundTestStates[i]?.result;},
        isOutboundUntestable:()=>false, tcpTestable:()=>true,
    };
}
test('batch stays bounded, retries respect cooldown, summary excludes private data', async t => {
    const vm = panel();
    t.after(()=>mixin.beforeDestroy.call(vm));
    let active=0, peak=0, summary;
    global.sessionStorage={setItem(key,data){summary=data;}};
    global.axios={async post(path,payload){
        peak=Math.max(peak,++active);
        await pause(5);
        active--;
        if (JSON.parse(payload.outbound).tag==='private2')
            return {data:{success:true,obj:{success:false,category:'auth',retryAfter:60}}};
        return ok;
    }};
    await vm.testAllOutbounds();
    assert.equal(peak,2);
    assert.deepEqual(vm.probeProgress,{total:5,completed:5,failed:1,cancelled:false});
    assert.doesNotMatch(summary,/private|192\.0\.2/);
    const q=JSON.parse(summary);
    assert.equal(q.avgFirstByteMs,7);
    assert.equal(q.errors.auth,1);
    assert.ok(vm.probeWait(2)>0);
    await vm.testAllOutbounds();
    assert.equal(vm.probeProgress.total,4);
    vm.probeNow+=61000;
    assert.equal(vm.probeWait(2),0);
});
test('A/B shares saved target and mode, upload requires confirmation', async ()=>{
    const vm=panel(), posts=[];
    global.axios={async post(_,data){posts.push(data);return ok;}};
    await vm.runProbes([0,2],true);
    assert.deepEqual(vm.probePair,[0,2]);
    assert.equal(posts.length,2);
    assert.equal(posts[0].expectedURL,vm.oldOutboundTestUrl);
    assert.equal(posts[0].expectedURL,posts[1].expectedURL);
    assert.equal(posts[0].mode,posts[1].mode);
    vm.testMode='upload';
    let confirm;
    vm.$confirm=opts=>confirm=opts;
    vm.outboundTestUrl='https://test.invalid/unsaved';
    vm.testOutbound(3);
    assert.equal(confirm,undefined);
    vm.outboundTestUrl=vm.oldOutboundTestUrl;
    vm.testOutbound(3);
    assert.equal(posts.length,2);
    confirm.onOk();
    await pause(0);
    assert.equal(posts[2].mode,'upload');
});
test('stop aborts in-flight tests, retains results, skips queued tests', async ()=>{
    const vm=panel();
    let calls=0;
    global.axios={post(_,data,{signal}){
        if (++calls===1) return Promise.resolve(ok);
        return new Promise((_,reject)=>signal.addEventListener('abort',()=>reject(new Error('aborted'))));
    }};
    const work=vm.testAllOutbounds();
    await pause(0);
    vm.stopProbes();
    await work;
    assert.equal(calls,3);
    assert.equal(vm.testingAll,false);
    assert.equal(vm.probeProgress.cancelled,true);
    assert.equal(vm.probeProgress.completed,1);
    assert.equal(vm.outboundTestResult(0).delay,10);
});
