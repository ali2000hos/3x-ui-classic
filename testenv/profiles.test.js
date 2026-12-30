const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const Vue = require('../web/assets/vue/vue.min.js');
global.document = {createElement:()=>({get textContent(){return this.innerHTML;}})};
const read = file => fs.readFileSync(__dirname + '/../web/' + file, 'utf8');
const compile = html => Vue.compile('<div>' + html + '</div>', {delimiters:['[[',']]']});
const nodes = node => [node, ...(node.children || []).flatMap(nodes)];
const text = tree => nodes(tree).map(n=>n.text).join(' ');
const {SubscriptionProfilesMixin, shareProfileDefaults} = vm.runInNewContext(read('assets/js/model/setting.js') +
    '\n({SubscriptionProfilesMixin,shareProfileDefaults})');
const settings = read('html/settings/panel/subscription/json.html');
const editor = settings.slice(settings.indexOf('<a-collapse-panel key="profiles"'),settings.indexOf('<a-collapse-panel key="7"'));
const view = new Vue({...compile(editor),mixins:[SubscriptionProfilesMixin],
    data:()=>({allSetting:{subJsonProfiles:''},lang:'fa',shareProfiles:()=>{}})});
assert.match(text(view._render()), /پروفایل جدید/);
view.addSubProfile();
assert.equal(view.currentProfile.explicitOnly,true);
const first = {name:'Private',inbounds:['A','B'],weights:{A:2},strategy:'leastLoad',extra:{keep:[true,123]},filters:['adult','udp443'],
    test:{timeout:5,extra:'keep'},warpEndpoints:['example.org:443'],warp:'warp-pro',rules:[{ip:['geoip:ir'],outboundTag:'direct',extra:1}]};
const second = {name:'Next',dns:{hosts:{'example.com':'127.0.0.1'}}};
view.allSetting.subJsonProfiles=JSON.stringify([first,second]);
view.lang='en';
const tree=view._render();
assert.match(text(tree), /Endpoint overrides/);
assert.match(text(tree), /Routing and filters/);
const input=nodes(tree).find(n=>n.tag==='a-input' && n.data.attrs.value==='Private');
input.data.on.change({target:{value:'Changed'}});
assert.match(text(tree), /TCP concurrent/);
view.setProfileOption('template','httpPort',4210);
view.setProfileOption('template','tcpConcurrent',false);
view.setProfileOption('template','sniffing','on');
view.setProfileOption('test','interval',60);
view.setProfileOption('warpTest','url','https://example.org/');
view.setProfileOption('weights','B',3);
view.editProfileRule(0,{outboundTag:'block'});
view.editProfileRule(1,{domain:['geosite:youtube'],outboundTag:'proxy'});
view.editProfileRule(1,null,-1);
view.editProfileRule(0,null);
const expected={...first,template:{httpPort:4210,tcpConcurrent:false,sniffing:'on'},name:'Changed',weights:{A:2,B:3},test:{...first.test,interval:60},warpTest:{url:'https://example.org/'},
    rules:[{...first.rules[0],outboundTag:'block'}]};
assert.deepEqual(JSON.parse(view.allSetting.subJsonProfiles),[expected,second]);
const shared=JSON.parse(JSON.stringify(shareProfileDefaults(view.allSetting.subJsonProfiles)));
assert.deepEqual(shared[0].template,expected.template);
assert.doesNotMatch(JSON.stringify(shareProfileDefaults('[{"template":{"logLevel":"secret","token":"secret","httpPort":"secret","sniffing":"secret"}}]')), /secret/);
assert.deepEqual(shared[0].filters,['adult','udp443']);
assert.doesNotMatch(JSON.stringify(shared), /Changed|example|127\.0\.0\.1|extra/);
view.moveProfile(1);
assert.deepEqual(JSON.parse(view.allSetting.subJsonProfiles),[second,expected]);
view.moveProfile(0);
assert.deepEqual(JSON.parse(view.allSetting.subJsonProfiles),[second]);
assert.match(text(view._render()),/native Xray/);
for (const raw of ['[{"template":"bad"}]','{','[null]' ,'{}','[{"rules":[null]}]','[{"dns":{"id":9007199254740993}}]']) {
    view.allSetting.subJsonProfiles=raw;
    assert.match(nodes(view._render()).find(n=>n.tag==='a-alert').data.attrs.message, /Check advanced JSON/);
    view.addSubProfile();
    assert.equal(view.allSetting.subJsonProfiles,raw);
}

async function extras() {
    const html=read('html/modals/client_extras_modal.html').replace(/\{\{ i18n "([^"]+)" \}\}/g,'$1');
    const HttpUtil={};
    const m=vm.runInNewContext(html.slice(html.indexOf('const clientExtrasModal ='),html.indexOf('const clientExtrasModalApp'))+'\nclientExtrasModal',
        {HttpUtil,LanguageManager:{getLanguage:()=>'en'},app:{$message:{error(){}}}});
    const modal=new Vue({...compile(html.slice(html.indexOf('<a-modal'),html.indexOf('</a-modal>')+10)),
        data:()=>({clientExtrasModal:m,themeSwitcher:{currentTheme:'light'}})});
    let finish;
    HttpUtil.get=()=>new Promise(resolve=>{finish=resolve;});
    m.email='old';
    const pending=m.loadLinks();
    m.email='new';
    finish({success:true,obj:[{value:'secret'}]});
    await pending;
    assert.equal(m.ready,false);
    assert.equal(m.links.length,0);
    HttpUtil.get=async url=>{
        assert.equal(url,'/panel/api/inbounds/compatibility/new?profile=A%26B');
        return {success:true,obj:'OK report'};
    };
    m.profile='A&B';
    await m.checkCompatibility();
    m.ready=true;
    m.addLink('profile:warp');
    m.addLink('profile:wow');
    m.links[0].value='wireguard://private';
    const rendered=modal._render();
    assert.equal(nodes(rendered).filter(n=>n.tag==='a-input-password').length,2);
    assert.match(text(rendered),/OK report/);
    assert.doesNotMatch(text(rendered),/wireguard:\/\/private/);
    m.openBulk(['a','b']);
    m.links[0].remark='profile:warp';
    m.links[0].value='wireguard://private';
    await m.saveLinks(); // no HttpUtil.post in bulk mode for a reserved link
    assert.doesNotMatch(text(modal._render()), /OK report/);
    console.log('OK profile editor, reserved links and reports');
}
extras().catch(e=>{console.error(e);process.exitCode=1;});

const page=read('html/settings/panel/subscription/subpage.html');
const downloads=page.match(/<details v-if="links.length && app.enabled".*?<\/details>/s)[0].replace(/\{\{ i18n "([^"]+)" \}\}/g,'$1');
const subscriber=new Vue({...compile(downloads),data:()=>({lang:'en',links:['demo'],app:{enabled:true},
    exportProfiles:['regular','private'],exportProfile:'regular',dohProfiles:['private'],exportFormat:'report',exportUrl:'/sub/demo'})});
assert.match(text(subscriber._render()), /Compatibility report/);
assert.doesNotMatch(text(subscriber._render()), /Private DoH check/);
subscriber.exportProfile='private';
subscriber.exportFormat='doh-health';
assert.match(text(subscriber._render()), /Check health/);
nodes(subscriber._render()).find(n=>n.tag==='a-select').data.on.change('regular');
assert.equal(subscriber.exportFormat,'report');
