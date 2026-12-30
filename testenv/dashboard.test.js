const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const read = file => fs.readFileSync(__dirname + '/../web/' + file, 'utf8');
const location = {hash:'#geodata', pathname:'/custom/panel/', search:'?q=1'};
const calls = [];
const context = {
    location, window: {location, dispatchEvent:e=>calls.push(e.type)}, Event,
    document:{getElementById:()=>({})},
    history:{replaceState:(_,__,url)=>calls.push(url)},
};
const dashboard = vm.runInNewContext(read('assets/js/model/dashboard.js') + '\nDashboardMixin', context);
const app = {...dashboard.methods, versionModal:{show:(_,key)=>calls.push(key)},logModal:{},xraylogModal:{visible:true},
    customGeoModal:{},backupModal:{},loadCustomGeo:()=>calls.push('geo'),openLogs:()=>calls.push('log'),
    openSelectV2rayVersion:()=>calls.push('version'),loadQuality:()=>calls.push('quality')};
for(const route of ['geodata','backup','logs','quality','system-status','xray-version','unknown']){
    location.hash='#'+route;
    app.openDashboardRoute();
    assert.equal(app.logModal.visible,route==='logs');
    assert.equal(app.backupModal.visible,route==='backup');
}
assert.equal(app.xraylogModal.visible,false);
assert.deepEqual(calls,['2','geo','log','quality','version']);
location.hash='#backup';
dashboard.watch['logModal.visible'].call(app,false);
assert.equal(calls.length,5);
dashboard.watch['backupModal.visible'].call(app,false);
assert.deepEqual(calls.slice(-2),['/custom/panel/?q=1','hashchange']);
const settings = read('html/settings.html');
const methods = settings.match(/openSettingsSection\(\) \{[\s\S]*?warnSettingsExit\(e\)[\s\S]*?\n      \},/)[0];
const editor = vm.runInNewContext('({' + methods + '})',context);
editor.user={};
editor.saveBtnDisable=false;
for(const route of ['security','subscriber','api','system','notifications','telegram','subscription','general']){
    location.hash='#'+route;
    editor.openSettingsSection();
    assert.equal(editor.settingsSection,route);
    assert(settings.includes("settingsSection === '"+route+"'"));
}
location.hash='#unknown';
editor.openSettingsSection();
assert.equal(editor.settingsSection,'general');
const leave={preventDefault(){ this.prevented=true; }};
editor.warnSettingsExit(leave);
assert(leave.prevented);
console.log('Dashboard routes, modal close, settings and pending draft passed');

// A delayed rotation must not reveal a secret after leaving and reopening the tab.
async function testTokenNavigation() {
    const source = settings.slice(settings.indexOf('    watch: {'), settings.indexOf('      openSettingsSection() {'));
    let resolveRotation;
    context.HttpUtil = {post: (_, data) => data.action==='rotate'
        ? new Promise(resolve => { resolveRotation=resolve; })
        : Promise.resolve({success:true, obj:[]})};
    const options = vm.runInNewContext('({' + source + '}})',context);
    const panel = {...options.methods, tokensSecure:true, tokenSecret:'previous', settingsSection:'api', tokenGeneration:0};
    const pending = panel.manageToken('rotate',{name:'example'});
    assert.equal(panel.tokenSecret,'');
    for (const section of ['general','api']) {
        panel.settingsSection=section;
        options.watch.settingsSection.call(panel,section);
    }
    resolveRotation({success:true, obj:'rotated'});
    await pending;
    assert.equal(panel.tokenSecret,'');
    assert.equal(panel.tokenBusy,false);
}
testTokenNavigation().catch(error=>{console.error(error);process.exitCode=1;});
