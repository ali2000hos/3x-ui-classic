const assert = require('node:assert/strict');
const {CoreOutbound: core,CoreManagerMixin} = require('../web/assets/js/model/core_manager.js');
const i = {Name:'demo',Port:22777,Proxy:true};
const t = {outbounds:[{tag:'direct',protocol:'freedom'}]};
assert.equal(core.inspect(null,i),'invalid');
assert.equal(core.change(t,{...i,Proxy:false}),false);
assert.equal(core.change(t,i),true);
assert.deepEqual(t.outbounds[1],{tag:'core-demo',protocol:'socks',settings:{address:'127.0.0.1',port:22777}});
assert.equal(core.inspect({outbounds:[{}, {tag:'core-demo',protocol:'socks',settings:{servers:[t.outbounds[1].settings]}}]},i),'remove');
assert.equal(core.inspect(t,{...i,Port:99}),'conflict');
t.routing = {rules:[{outboundTag:'core-demo'}]};
assert.equal(core.change(t,i),false);
t.routing = {balancers:[{selector:['core-']}]};
assert.equal(core.change(t,i),false);
delete t.routing;
t.outbounds[0].proxySettings = {tag:'core-demo'};
assert.equal(core.change(t,i),false);
delete t.outbounds[0].proxySettings;
assert.equal(core.change(t,i),true);
assert.equal(t.outbounds.length,1);
const def = {Kind:'paqet',Installed:['v1'],Fields:[{Key:'key',Secret:true},{Key:'role',Options:['client','server']},{Key:'peer'}]};
const draft = core.draft(def);
assert.equal(draft.Options.role,'client');
assert.equal(draft.Version,'v1');
const edit = core.draft(def,{...i,AutoRestart:false,Options:{key:'never show this',role:'server'}});
assert.equal(edit.Options.key,'');
assert.equal(edit.AutoRestart,false);
assert.equal(CoreManagerMixin.computed.coreFields.call({coreForm:edit,coreBy:()=>def}).some(f=>f.Key==='peer'),false);
console.log('Core Manager outbound safety, instance form and secret handling passed');
assert.equal(core.draft({Kind:'aether',Installed:['v2.4.0'],Fields:[{Key:'mode',Options:['masque','psiphon']}]}).Options.mode,'psiphon');
// apply and remove post the preview argument back: a bare name is refused as a stale preview
assert(require('fs').readFileSync(`${__dirname}/../web/html/settings/xray/cores.html`, 'utf8').includes("coreSend('preview',i)"));

const {CoreConnection: smart, PaqetForwards: forwards} = require('../web/assets/js/model/core_manager.js');
const en = s => s;
const candidates = [i, {...i,Name:'spare',Port:22778}, {...i,Name:'server',Proxy:false,Port:22779}];
assert.deepEqual(smart.draft(null), {Enabled:false,Monitor:false,Auto:false,Notify:false,
    Candidates:[],Preferred:'',Port:10808,Interval:300});
const cfg = {...smart.draft(),Enabled:true,Monitor:true,Auto:true,Notify:true,
    Candidates:['demo','spare'],Preferred:'demo'};
assert.equal(smart.problem(cfg,candidates,en),'');
assert.equal(smart.dailyMiB(cfg),'9.00');
for (const patch of [{Port:i.Port},{Port:1023},{Candidates:[]},{Candidates:['demo']},
    {Candidates:['demo','demo']},{Candidates:['demo','server']},{Preferred:'server'},
    {Interval:59},{Interval:3601},{Monitor:false}]) assert(smart.problem({...cfg,...patch},candidates,en));
const link = {Smart:true,Proxy:true,Port:cfg.Port};
assert.equal(core.change(t,link),true);
assert.equal(t.outbounds.at(-1).tag,'smart-connection');
assert.equal(core.inspect(t,{...link,Port:10999}),'conflict');
t.routing = {rules:[{outboundTag:'smart-connection'}]};
assert.equal(core.change(t,link),false);
delete t.routing;
assert.equal(core.change(t,link),true);

const rule = {protocol:'tcp', port:1234, target:'[::1]:443'};
assert.deepEqual(forwards.read(),[]);
assert.deepEqual(forwards.read(JSON.stringify([rule])),[rule]);
assert.throws(()=>forwards.read('{}'));
assert.equal(forwards.problem([rule,{...rule,protocol:'udp',target:'example.com:53'}],1080,en),'');
assert(forwards.problem([rule,rule],1080,en));
assert(forwards.problem([rule],rule.port,en));
for (const patch of [{port:80},{port:65536},{protocol:'other'},{target:'host:01'},{target:'::1:443'},
    {target:'example.com:65536'},{target:'user@example.com:80'}]) assert(forwards.problem([{...rule,...patch}],1080,en));

// Render the real bilingual template using the bundled Vue compiler, without browser globals.
const Vue = require('../web/assets/vue/vue.min.js');
global.document = {createElement:()=>({get textContent(){return this.innerHTML;}})};
global.LanguageManager = {getLanguage:()=> 'en'};
global.IntlUtil = {formatDate:String};
global.CoreOutbound = core;
global.ExitList = eval(['cleanup.js','exits.js'].map(f=>require('fs').readFileSync(`${__dirname}/../web/assets/js/model/${f}`,'utf8')).join('')+';ExitList');
const template = require('fs').readFileSync(__dirname+'/../web/html/settings/xray/cores.html','utf8')
    .replace(/\{\{.*?\}\}/g,'').trim();
const render = Vue.compile(template,{delimiters:['[[',']]']});
const view = new Vue({...render,mixins:[CoreManagerMixin],data:()=>({
    themeSwitcher:{currentTheme:'light'},xraySetting:JSON.stringify(t),
})});
function textOf(node) {
    return [node.text,...(node.children || []).map(textOf)].join(' ');
}
const catalog = {...def,Versions:['v1'],Fields:[...def.Fields,{Key:'forward'}]};
view.coreData = {Cores:[catalog],Instances:candidates.map(c=>({...c,Kind:'paqet',Options:{}})),
    Connection:{Config:cfg,Active:'demo',Stats:[{Name:'demo',Checked:1,Healthy:true,SuccessRate:75,Score:72,
        Bytes:16384,SpeedBPS:102400,LatencyMS:94,History:[false,true]}],Events:['changed']}};
view.coreSection='smart';
view.coreConfigure();
assert.match(textOf(view._render()), /Smart connection.*72\/100.*94 ms.*100\.0 KiB\/s.*9\.00 MiB/s);
view.coreFA = true;
assert.match(textOf(view._render()), /اتصال هوشمند.*پایش.*تلگرام/s);
view.coreChoose(['spare']);
assert.equal(view.coreConnectionForm.Auto,false);
assert.equal(view.coreConnectionForm.Preferred,'spare');
assert.equal(cfg.Preferred,'demo');
view.coreMonitor(false);
assert.equal(view.coreConnectionForm.Monitor,false);
assert.equal(cfg.Monitor,true);

async function save() {
    global.basePath = '/custom/';
    global.document.querySelector = () => ({content:'demo-csrf'});
    const calls = [];
    global.fetch = async (url,options) => {
        assert.equal(url,'/custom/panel/api/cores');
        assert.equal(options.headers['X-CSRF-Token'],'demo-csrf');
        calls.push(JSON.parse(options.body));
        return {ok:true,json:async()=>({success:true})};
    };
    view.coreRefresh = async()=>{};
    view.$message = {success:()=>{},error:assert.fail};
    const payload = JSON.parse(JSON.stringify(view.coreConnectionForm));
    const pending = {outbounds:[{tag:'direct',protocol:'freedom'}]};
    assert(core.change(pending,link));
    view.xraySetting = JSON.stringify(pending);
    const errors = [];
    view.$message.error = msg=>errors.push(msg);
    for (const patch of [{Enabled:false},{Port:10809}]) {
        view.coreConnectionForm = {...payload,...patch};
        await view.coreSaveConnection();
        assert.match(errors.shift(), /smart-connection/);
        assert.equal(calls.length,0);
    }
    view.$message.error = assert.fail;
    // Keeping the same port while changing the preferred output is safe.
    view.coreConnectionForm = smart.draft(payload);
    await view.coreSaveConnection();
    assert.deepEqual(calls.shift(),{Action:'connection',Connection:payload,Confirm:true});
    assert.equal(view.coreConnectionForm,null);
    // After an occupied-port restart, the old listener can differ from API defaults.
    view.coreData.Connection = {Config:smart.draft(),Error:'listener unavailable'};
    pending.outbounds[1].settings.port = 10989;
    view.xraySetting = JSON.stringify(pending);
    assert.equal(view.coreSmart.Proxy,false);
    assert.equal(view.coreSmart.Port,10989);
    assert.match(textOf(view._render()), /10989.*حذف خروجی/s);
    pending.routing = {rules:[{outboundTag:'smart-connection'}]};
    assert.equal(core.change(pending,view.coreSmart),false);
    delete pending.routing;
    pending.outbounds[1].settings.address='example.com';
    assert.equal(core.change(pending,view.coreSmart),false);
    pending.outbounds[1].settings.address='127.0.0.1';
    assert.equal(core.change(pending,view.coreSmart),true);
    assert.equal(core.change(pending,view.coreSmart),false);
    assert.equal(pending.outbounds.length,1);
    view.coreEdit(catalog,{...i,Options:{role:'client',forward:JSON.stringify([rule])}});
    assert.equal(view.coreFields.some(f=>f.Key==='forward'),false);
    assert.match(textOf(view._render()),/افزودن قانون/);
    view.coreForwards.splice(0,1);
    await view.coreSubmit();
    assert.equal(calls.shift().Instance.Options.forward,'[]');
    view.coreEdit(catalog,{...i,Options:{role:'client',forward:JSON.stringify([rule])}});
    view.coreForm.Options.role='server';
    await view.coreSubmit();
    assert.equal(calls.shift().Instance.Options.forward,'');
    for (const kind of ['dnstt','vaydns','masterdns','slipstream']) {
        assert(view.coreDNS(kind+'-server') && view.coreDNS(kind+'-client'));
    }
    const dns = {Name:'sample',Kind:'vaydns-server',Port:15353,Options:{listen:'192.0.2.1',targetPort:'1080'}};
    view.coreForm=dns;
    view.coreEditing=false;
    let confirmation;
    view.$confirm=opts=>{confirmation=opts;};
    await view.coreSubmit();
    assert.equal(calls.length,0);
    await confirmation.onOk();
    assert.deepEqual(calls.shift(),{Action:'create',Instance:dns,Confirm:true});
    await view.coreDNSProbe(dns,'socks5');
    assert.deepEqual(calls.shift(),{Action:'dnsHealth',Confirm:false,Instance:{Name:'sample',Options:{probe:'socks5'}}});
    view.$message.error = msg=>errors.push(msg);
    const vpn={
        Kind:'vpn',Title:'VPN',Versions:['v1'],Installed:['v1'],
        Fields:['provider','account','country','city','method','profile','extra'].map(Key=>({Key,Label:Key,Secret:['profile','extra'].includes(Key)})),
    };
    const ff={...vpn,Kind:'firefox',Fields:vpn.Fields.filter(f=>!['extra','provider'].includes(f.Key))};
    const aether={...vpn,Kind:'aether',Fields:[{Key:'mode',Options:['psiphon','masque-h2']},{Key:'country'}],Versions:['v2.4.0','v2.5.0'],Installed:['v2.4.0','v2.5.0']};
    const providers=[
        {ID:'proton',Title:'Proton VPN',Kind:'vpn',Methods:['wireguard','wg-tcp','openvpn'],Portal:'https://account.protonvpn.com/'},
        {ID:'custom',Title:'Custom VPN',Kind:'vpn',Methods:['socks5','http','https']},
        {ID:'firefox',Title:'Firefox VPN',Kind:'firefox',Methods:['firefox-h2']},
        {ID:'warp',Title:'WARP',Kind:'aether',Methods:['masque-h2']},
        {ID:'psiphon',Title:'Psiphon',Kind:'aether',Methods:['psiphon']},
    ];
    view.coreData={Cores:[catalog,vpn,ff,aether],Instances:[],Providers:providers};
    view.coreFA=false;
    assert.deepEqual(Array.from(view.coreCatalog,c=>c.Kind),['paqet','aether']);
    view.coreSection='vpn';
    assert.match(textOf(view._render()),/Proton VPN.*Firefox VPN.*WARP.*Psiphon/s);
    assert.deepEqual(Array.from(view.coreCatalog,c=>c.Kind),['vpn','firefox','aether']);
    assert.equal(view.corePortal(providers[0]),providers[0].Portal);
    const forbiddenPortal=new URL('https://example.test/');
    forbiddenPortal.username='test';
    forbiddenPortal.password='fixture';
    for(const Portal of ['javascript:1',forbiddenPortal.href,'http://example.test/'])assert.equal(view.corePortal({Portal}),'');
    providers.push(
        {ID:'mullvad',Title:'Mullvad',Kind:'vpn',Methods:['lwo','wireguard']},
        {ID:'windscribe',Title:'Windscribe',Kind:'vpn',Methods:['http','socks5','openvpn']},
        {ID:'nord',Title:'NordVPN',Kind:'vpn',Methods:['openvpn','wireguard','ikev2']},
        {ID:'surfshark',Title:'Surfshark',Kind:'vpn',Methods:['openvpn']},
        {ID:'express',Title:'ExpressVPN',Kind:'vpn',Methods:['wireguard','openvpn'],Portal:'https://www.expressvpn.com/sign-in'},
        {ID:'torguard',Title:'TorGuard',Kind:'vpn',Methods:['wireguard','openvpn','v2ray','socks5','openconnect']},
        {ID:'vpngate',Title:'VPN Gate',Kind:'vpn',Methods:['openvpn']});
    // The WSNet helper belongs to Windscribe alone; older servers omit WSNet.
    assert.doesNotMatch(textOf(view._render()),/WSNet/);
    const helper={Versions:[],Installed:[],Active:'',Previous:'',Busy:false,Invalid:false};
    Vue.set(view.coreData,'WSNet',helper);
    const rendered=()=>textOf(view._render());
    assert.match(rendered(),/No verified WSNet build for this host/);
    assert.equal(view.coreWSNetActions.length,0);
    Vue.set(view.coreData,'WindscribeLogin',true);
    assert.match(rendered(),/Using the manually installed helper/);
    view.coreData.WindscribeLogin=false;
    helper.Versions=['v2','v1'];
    assert.equal(rendered().split('OpenVPN sign-in').length,2);
    assert.match(rendered(),/Windscribe.*WSNet.*Not installed.*Install.*v2.*NordVPN/s);
    const button=(label,node=view._render())=>{
        if(node.tag==='a-button' && textOf(node).trim().replace(/\s+/g, ' ').startsWith(label))return node;
        for(const child of node.children||[]){
            const found=button(label,child);
            if(found)return found;
        }
    };
    async function helperAction(label,Action,Version) {
        confirmation=null;
        button(label).data.on.click({});
        assert.equal(calls.length,0);
        assert.match(confirmation.content,/Windscribe/);
        await confirmation.onOk();
        assert.deepEqual(calls.shift(),{Action,Instance:{Kind:'wsnet',Version},Confirm:true});
    }
    await helperAction('Install v2','wsnetInstall','v2');
    helper.Active='v1';
    helper.Installed=['v1'];
    await helperAction('Update v2','wsnetInstall','v2');
    Object.assign(helper,{Active:'v2',Previous:'v1',Installed:['v1','v2']});
    await helperAction('Roll back to v1','wsnetRollback','v1');
    assert.equal(view.coreWSNetActions.length,1);
    helper.Busy=true;
    assert.equal(button('Roll back to v1').data.attrs.disabled,true);
    helper.Busy=false;
    helper.Previous='manual';
    await helperAction('Roll back to manual installation','wsnetRollback','manual');
    await helperAction('Activate v1','wsnetInstall','v1');
    helper.Invalid=true;
    assert.match(rendered(),/Verification failed/);
    await helperAction('Repair v2','wsnetInstall','v2');
    view.coreFA=true;
    assert.match(rendered(),/اعتبارسنجی ناموفق.*ترمیم.*بازگشت به.*نسخهٔ دستی/s);
    view.coreFA=false;
    Vue.delete(view.coreData,'WSNet');
    console.log('WSNet card installation, update, reactivation, repair and rollback passed');
    for(const [provider,method,relay] of [['mullvad','lwo','se-sto-wg-001'],['nord','openvpn','auto/tcp'],
        ['surfshark','openvpn','al-tia.prod.surfshark.com_tcp.ovpn'],['proton','openvpn','192.0.2.1'],
        ['torguard','wireguard','nl.torguard.com'],['torguard','v2ray',''],['windscribe','openvpn','node.windscribe.com/tcp'],['windscribe','http','127.0.0.1:8888'],
        ['torguard','socks5','proxy.torguard.org:1080'],['torguard','openconnect','https://example.org']]){
        await view.coreCreateProvider(provider,method);
        assert(view.coreAccess && !view.coreFields.some(f=>f.Key==='profile'||f.Key==='extra'));
        view.coreForm.Name='account-test';
        const kind=view.coreAccessKind;
        const secret=kind==='device'?'0'.repeat(16):'https://example.org/private-test';
        if(kind==='subscription'){
            const a={...view.coreAccess,secret,relay};
            assert(!view.coreAccessDraft({Options:{}},a).RefreshSubscription);
            assert(view.coreAccessDraft({Options:{}},{...a,refreshSubscription:true}).RefreshSubscription);
        }
        Object.assign(view.coreAccess,{relay,username:'fixture',password:'only-service',secret,udpPort:33770});
        await view.coreSubmit();
        assert.equal(calls.length,0);
        assert(!JSON.stringify(confirmation).includes(secret));
        await confirmation.onOk();
        const cmd=calls.shift();
        assert(cmd.Confirm);
        if(['gateway','endpoint'].includes(kind)){
            assert.equal(cmd.Action,'create');
            assert.equal(JSON.parse(cmd.Instance.Options.profile).server,relay);
        }else{
            assert.equal(cmd.Action,'providerCreate');
            assert.equal(cmd.Instance.Options.profile,'');
            if(kind==='service')assert.equal(JSON.parse(cmd.Instance.Options.extra).password,'only-service');
            else assert.equal(cmd.Access.Secret,secret);
            if(kind==='device')assert.equal(cmd.Access.Relay,relay+':33770');
        }
        assert.equal(view.coreAccess,null);
    }
    const previousFetch=global.fetch;
    const label='Netherlands',host='nl.torguard.com';
    global.fetch=async (url,options)=>{
        await previousFetch(url,options);
        const data=JSON.parse(options.body);
        const rows=data.Format==='locations'?[{Host:host,Label:label}]:['Paris','London'];
        return {ok:true,json:async()=>({success:true,obj:JSON.stringify(rows)})};
    };
    await view.coreCreateProvider('express','openvpn');
    view.coreForm.Options.profile='local draft';
    await view.coreLoadCountries();
    assert.deepEqual(calls.shift(),{Action:'providerRelays',Confirm:true,Instance:{Kind:'vpn',Options:{provider:'express',method:'openvpn'}}});
    view.coreLocationSearch='PAR';
    assert.deepEqual([...view.coreVisibleLocations],['Paris']);
    assert.equal(view.coreForm.Options.profile,'local draft');
    assert.match(rendered(),/Load public locations/);
    view.coreCancelForm();
    assert.equal(view.coreCountries.length,0);
    await view.coreCreateProvider('torguard','wireguard');
    Object.assign(view.coreAccess,{username:'fixture',password:'only-service'});
    await view.coreLoadRelays();
    assert.deepEqual(calls.shift(),{Action:'providerRelays',Confirm:true,Format:'locations',Instance:{Kind:'vpn',Options:{provider:'torguard',method:'wireguard'}}});
    view.coreAccess.search='nether';
    assert.deepEqual([...view.coreVisibleRelays],[host]);
    assert.match(rendered(),/Netherlands · nl.torguard.com/);
    assert.equal(view.coreAccess.allowTGRegistration,false);
    view.coreAccess.relay=host;
    const access=()=>view.coreAccessDraft({Options:{...view.coreForm.Options}},view.coreAccess);
    assert.deepEqual(access(),{Relay:host});
    view.coreAccess.allowTGRegistration=true;
    assert.deepEqual(access(),{Relay:host,AllowTGRegistration:true});
    assert.match(view.coreAccessHelp(),/additional keys/);
    view.coreChangeMethod('openvpn');
    assert.equal(view.coreAccess.allowTGRegistration,false);
    assert.equal(view.coreAccess.password,'');
    assert.deepEqual(Object.keys(view.coreAccess.labels),[]);
    view.coreCancelForm();
    // VPN Gate: no account, only the choice of a country
    global.fetch=async (url,options)=>{
        await previousFetch(url,options);
        return {ok:true,json:async()=>({success:true,obj:'["KR","JP"]'})};
    };
    await view.coreCreateProvider('vpngate');
    assert.equal(view.coreAccessKind,'public');
    assert.deepEqual(Array.from(view.coreFields,f=>f.Key),['method']);
    assert.doesNotMatch(rendered(),/Service password|existing profile/);
    assert.match(rendered(),/No account or password/);
    const gate=()=>view.coreAccessDraft({Options:{...view.coreForm.Options}},view.coreAccess);
    assert.deepEqual(gate(),{Relay:''});
    await view.coreLoadRelays();
    assert.deepEqual(calls.shift(),{Action:'providerRelays',Confirm:true,Instance:{Kind:'vpn',Options:{provider:'vpngate',method:'openvpn'}}});
    assert.equal(view.coreRelayLabel('KR'),'South Korea · KR');
    view.coreAccess.relay='KR';
    assert.deepEqual(gate(),{Relay:'KR'});
    view.coreCancelForm();
    assert.deepEqual(Array.from(view.coreDirectoryMethods({ID:'vpngate',Methods:['openvpn']})),['openvpn']);
    // an existing profile has nothing to upload and no sign-in
    view.coreEdit(view.coreBy('vpn'),{Kind:'vpn',Name:'gate',Version:'1.14.12',Port:20001,Options:{provider:'vpngate',method:'openvpn',country:'KR'}});
    assert.deepEqual(Array.from(view.coreFields,f=>f.Key),['method']);
    assert.match(rendered(),/create a new profile and delete this one/);
    assert.doesNotMatch(rendered(),/2FA|uploaded profile/);
    view.coreCancelForm();
    global.fetch=previousFetch;
    await view.coreCreateProvider('nord','openvpn');
    const master={Name:'source',Kind:'vpn',Options:{accountID:'opaque',account:'demo',provider:'nord',method:'openvpn'}};
    view.coreData.Instances.push(master);
    view.coreAccess.source='source';
    view.coreAccess.relay='de1.nordvpn.com/udp';
    const linkedDraft={Options:{provider:'nord',method:'openvpn'}};
    assert.equal(view.coreAccessDraft(linkedDraft,view.coreAccess).Source,'source');
    assert.equal(linkedDraft.Options.account,'demo');
    assert(!linkedDraft.Options.extra);
    view.coreData.Instances.pop();
    assert.equal(view.coreAccessDraft(linkedDraft,view.coreAccess),null);
    view.coreCancelForm();
    await view.coreCreateProvider('nord','ikev2');
    Object.assign(view.coreAccess,{relay:'127.0.0.1:11080',username:'local',password:'fixture'});
    const sidecar={Options:{method:'ikev2'}};
    assert.equal(view.coreAccessDraft(sidecar,view.coreAccess),false);
    assert.equal(JSON.parse(sidecar.Options.profile).server,'127.0.0.1:11080');
    view.coreAccess.relay='example.org:11080';
    assert.equal(view.coreAccessDraft(sidecar,view.coreAccess),null);
    view.coreCancelForm();
    // Proton inventory requests disclose no credentials and manual addresses survive selection.
    await view.coreCreateProvider('proton','openvpn');
    view.coreForm.Name='proton-test';
    const manual='192.0.2.17/udp', listed='192.0.2.18@eu.protonvpn.net/tcp';
    Object.assign(view.coreAccess,{relay:manual,username:'fixture',password:'only-service'});
    assert.match(rendered(),/third-party directory.*qdm12.*OpenVPN credentials.*Load servers/s);
    const beforeProton=global.fetch;
    let directory=[];
    global.fetch=async (url,options)=>{
        await beforeProton(url,options);
        return {ok:true,json:async()=>({success:true,obj:JSON.stringify(directory)})};
    };
    const catalogRequest={Action:'providerRelays',Format:'locations',Confirm:true,Instance:{Kind:'vpn',Options:{provider:'proton',method:'openvpn'}}};
    await view.coreLoadRelays();
    assert.deepEqual(calls.shift(),catalogRequest);
    assert.equal(view.coreAccess.relay,manual);
    assert.match(errors.pop(),/No compatible relay/);
    directory=[listed];
    await view.coreLoadRelays();
    assert.deepEqual(calls.shift(),catalogRequest);
    assert.equal(view.coreAccess.relay,'');
    assert.match(rendered(),/Enter manually/);
    view.coreAccess.relay=listed;
    button('Enter manually').data.on.click({});
    assert.equal(view.coreAccess.relay,manual);
    assert.equal(view.coreAccessDraft(view.coreForm,view.coreAccess).Relay,manual);
    await view.coreLoadRelays();
    assert.deepEqual(calls.shift(),catalogRequest);
    assert.equal(view.coreAccess.relay,manual);
    button('Choose from list').data.on.click({});
    assert.equal(view.coreAccess.relay,listed);
    global.fetch=beforeProton;
    await view.coreSubmit();
    await confirmation.onOk();
    const provision=calls.shift();
    assert.deepEqual(provision.Access,{Relay:listed});
    assert(!JSON.stringify(provision).includes(manual));
    console.log('Optional Proton directory, service credential isolation and manual selection passed');
    await view.coreCreateProvider('mullvad','lwo');
    const largeCatalog=Array.from({length:12000},(_,i)=>'relay-'+i);
    Object.assign(view.coreAccess,{servers:largeCatalog,updated:'now',search:'',relay:'relay-11999',secret:'0'.repeat(16)});
    assert.equal(view.coreVisibleRelays.length,101);
    assert(view.coreVisibleRelays.includes('relay-11999'));
    view.coreAccess.search='RELAY-11999';
    assert.deepEqual([...view.coreVisibleRelays],['relay-11999']);
    view.coreAccess.servers=[];
    assert.equal(view.coreAccessDraft(view.coreForm,view.coreAccess),null);
    view.coreChangeMethod('wireguard');
    assert.equal(view.coreAccess.secret,'');
    view.coreStartAccess(false);
    assert(view.coreFields.some(f=>f.Key==='profile'));
    let name;
    await view.coreCreateProvider('proton','wg-tcp',x=>{name=x;});
    assert(view.coreFields.some(f=>f.Key==='extra'));
    assert.match(textOf(view._render()),/complete 2FA/);
    const raw='[Interface]\nPrivateKey=private-placeholder';
    const file={target:{files:[new Blob([raw])],value:'private-file'}};
    await view.coreReadProfile(file,'profile');
    assert.equal(file.target.value,'');
    assert.equal(view.coreForm.Options.profile,raw);
    view.coreForm.Options.extra='private';
    view.coreChangeMethod('wireguard');
    assert.equal(view.coreForm.Options.extra,'');
    assert.equal(view.coreForm.Options.profile,'');
    assert(!view.coreFields.some(f=>f.Key==='extra'));
    await view.coreReadProfile(file,'profile');
    view.coreForm.Name='test-profile';
    await view.coreSubmit();
    assert.equal(calls.length,0);
    assert(!JSON.stringify(confirmation).includes('private-placeholder'));
    await confirmation.onOk();
    const create=calls.shift();
    assert.equal(create.Confirm,true);
    assert.equal(create.Instance.Options.provider,'proton');
    assert.equal(create.Instance.Options.profile,raw);
    assert.equal(name,'test-profile');
    assert.equal(view.coreForm,null);
    view.coreEdit(vpn,create.Instance);
    assert.equal(view.coreForm.Options.profile,'');
    view.coreChangeMethod('wg-tcp');
    assert.equal(view.coreForm.Options.method,'wireguard');
    await view.coreSubmit();
    await confirmation.onOk();
    const editProfile=calls.shift();
    assert.equal(editProfile.Action,'edit');
    assert.equal(editProfile.Instance.Options.profile,'');
    await view.coreCreateProvider('custom','socks5');
    const hasWarning=node=>/plaintext/.test(node.data?.attrs?.message)||(node.children||[]).some(hasWarning);
    assert(hasWarning(view._render()));
    const late=view.coreReadProfile(file,'profile');
    await view.coreCreateProvider('firefox','firefox-h2');
    await late;
    assert.equal(view.coreForm.Options.profile,'');
    view.coreForm.Name='firefox';
    view.coreForm.Options.profile='{"password":"forbidden"}';
    await view.coreSubmit();
    assert.match(errors.pop(),/Arman/);
    assert.equal(calls.length,0);
    // Firefox login and challenges stay outside the instance and its serialized settings.
    ff.Installed=['v1.0.24','v1.0.23'];
    providers[2].Methods.push('firefox-h3');
    const secure=CoreManagerMixin.computed.coreLoginSecure;
    for(const url of ['http://example.test/','http://localhost.example.test/','http://127.0.0.1.example.test/']){
        global.location=new URL(url);
        assert.equal(secure(),false);
    }
    for(const url of ['http://localhost/','http://[::1]/','http://127.0.0.1/','https://example.test/']){
        global.location=new URL(url);
        assert.equal(secure(),true);
    }
    const tokenQuery=global.document.querySelector;
    global.document.querySelector=()=>null;
    assert.equal(secure(),false);
    global.document.querySelector=tokenQuery;
    await view.coreCreateProvider('firefox','firefox-h2');
    assert.match(textOf(view._render()),/Sign in with Mozilla via Arman/);
    assert.equal(view.coreLogin,null);
    view.coreForm.Name='fox';
    view.coreLoginMode(true);
    assert(!view.coreFields.some(f=>f.Key==='profile'));
    assert.match(textOf(view._render()),/tmpfs/);
    await view.coreSubmit();
    assert.match(errors.pop(),/Complete sign-in/);
    const fetchDefault=global.fetch;
    const steps=['working','need_captcha','need_totp','need_email_code','need_unblock_code','need_email_link','done'];
    const captcha='data:image/png;base64,AAAA';
    global.fetch=async (url,options)=>{
        const resp=await fetchDefault(url,options);
        const {Action,Login}=JSON.parse(options.body);
        if(Action==='firefoxLogin'&&!Login.Cancel){
            const Step=steps.shift();
            resp.json=async()=>({success:true,obj:JSON.stringify({ID:'pending',Step,Captcha:Step==='need_captcha'?captcha:''})});
        }
        if(Action==='providerRelays')resp.json=async()=>({success:true,obj:'["DE","JP"]'});
        return resp;
    };
    const credentials={email:'admin@example.invalid',password:'only-for-this-request'};
    Object.assign(view.coreLogin,credentials);
    const pendingSignIn=view.coreLoginSignIn();
    assert.equal(view.coreLogin.password,'');
    assert.equal(view.coreLogin.email,'');
    await pendingSignIn;
    assert.deepEqual(calls.shift(),{Action:'firefoxLogin',Confirm:true,Instance:{Kind:'firefox',Version:'v1.0.24'},Login:{Email:credentials.email,Password:credentials.password}});
    assert.equal(view.coreLogin.step,'working');
    assert.equal(view._loginPoll._idleTimeout,1500);
    assert.equal(view._loginExpiry._idleTimeout,240000);
    clearTimeout(view._loginPoll);
    await view.coreLoginSignIn();
    assert.deepEqual(calls.shift().Login,{ID:'pending'});
    const hasImage=node=>node.data?.attrs?.src===captcha||(node.children||[]).some(hasImage);
    assert(hasImage(view._render()));
    for(const current of ['need_captcha','need_totp','need_email_code','need_unblock_code','need_email_link']){
        assert.equal(view.coreLogin.step,current);
        if(current==='need_email_link')assert.match(textOf(view._render()),/I confirmed the link/);
        else view.coreLogin.answer='001234';
        const otp=view.coreLoginSignIn();
        assert.equal(view.coreLogin.answer,'');
        await otp;
        assert.deepEqual(calls.shift().Login,{ID:'pending',Answer:current==='need_email_link'?'confirmed':'001234'});
    }
    assert.equal(calls.shift().Action,'providerRelays');
    assert.deepEqual([...view.coreCountries],['DE','JP']);
    view.coreForm.Options.country='JP';
    await view.coreSubmit();
    assert(!JSON.stringify(confirmation).includes(credentials.password));
    await confirmation.onOk();
    const savedFirefox=calls.shift();
    assert.equal(savedFirefox.Action,'providerCreate');
    assert.deepEqual(savedFirefox.Login,{ID:'pending'});
    assert.equal(savedFirefox.Instance.Options.country,'JP');
    assert(!('profile' in savedFirefox.Instance.Options));
    assert(!('Access' in savedFirefox));
    assert.equal(calls.length,0);
    await view.coreCreateProvider('firefox','firefox-h2');
    view.coreLoginMode(true);
    Object.assign(view.coreLogin,credentials);
    steps.push('working');
    const lateSignIn=view.coreLoginSignIn();
    view.coreCancelForm();
    await lateSignIn;
    assert.equal(calls.shift().Action,'firefoxLogin');
    assert.deepEqual(calls.shift().Login,{ID:'pending',Cancel:true});
    assert.equal(view.coreLogin,null);
    await view.coreCreateProvider('firefox','firefox-h2');
    view.coreLoginMode(true);
    Object.assign(view.coreLogin,credentials);
    steps.push('need_totp');
    await view.coreLoginSignIn();
    view.coreChangeMethod('firefox-h3');
    assert.equal(calls.shift().Action,'firefoxLogin');
    assert.deepEqual(calls.shift().Login,{ID:'pending',Cancel:true});
    assert.equal(view.coreLogin,null);
    assert(view.coreFields.some(f=>f.Key==='profile'));
    // The WSNet helper is optional. Its account-specific relays cannot leak to manual mode.
    await view.coreCreateProvider('windscribe','openvpn');
    assert.doesNotMatch(textOf(view._render()),/via WSNet/);
    Vue.set(view.coreData,'WindscribeLogin',true);
    assert.match(textOf(view._render()),/Sign in with Windscribe via WSNet/);
    Object.assign(view.coreAccess,{username:'old-manual',password:'manual-only',servers:['stale']});
    view.coreLoginMode(true);
    assert.equal(view.coreAccess.password,'');
    assert.equal(view.coreAccess.servers.length,0);
    assert.match(textOf(view._render()),/Personal use only/);
    assert.doesNotMatch(textOf(view._render()),/Get credentials|Load servers/);
    const windInstance={Kind:'vpn',Version:'v1',Options:{provider:'windscribe',method:'openvpn'}};
    const art='   _ <b>\n / |';
    global.fetch=async (url,options)=>{
        const resp=await fetchDefault(url,options);
        const {Action,Login}=JSON.parse(options.body);
        if(Action==='windscribeLogin'&&!Login.Cancel){
            const Step=steps.shift();
            resp.json=async()=>({success:true,obj:JSON.stringify({ID:'active',Step,Captcha:Step==='need_captcha'?art:''})});
        }
        if(Action==='providerRelays')resp.json=async()=>({success:true,obj:'["us.example"]'});
        return resp;
    };
    steps.push('need_totp','need_captcha','done');
    const windUser={email:'personal',password:'once-only'};
    Object.assign(view.coreLogin,windUser);
    await view.coreLoginSignIn();
    const windAuth={Email:windUser.email,Password:windUser.password};
    assert.deepEqual(calls.shift(),{Action:'windscribeLogin',Confirm:true,Instance:windInstance,Login:windAuth});
    assert.equal(view.coreLogin.password,'');
    assert.equal(view.coreLogin.step,'need_totp');
    view.coreLogin.code='012345';
    await view.coreLoginSignIn();
    assert.equal(calls.length,0);
    view.coreLogin.password=windUser.password;
    await view.coreLoginSignIn();
    assert.deepEqual(calls.shift().Login,{...windAuth,ID:'active',Code:'012345'});
    assert.equal(view.coreLogin.code,'');
    const hasArt=node=>node.data?.domProps?.textContent===art||(node.children||[]).some(hasArt);
    assert(hasArt(view._render()));
    Object.assign(view.coreLogin,{password:windUser.password,answer:'07'});
    await view.coreLoginSignIn();
    assert.deepEqual(calls.shift().Login,{...windAuth,ID:'active',Answer:'07'});
    assert.deepEqual(calls.shift(),{Action:'providerRelays',Format:'locations',Confirm:true,Instance:windInstance,Login:{ID:'active'}});
    assert.deepEqual([...view.coreAccess.servers],['us.example/udp','us.example/tcp']);
    assert.equal(view.coreLogin.answer,'');
    view.coreAccess.relay='us.example/tcp';
    view.coreForm.Name='wsnet';
    await view.coreSubmit();
    assert.doesNotMatch(confirmation.content,/Get credentials/);
    await confirmation.onOk();
    const windSave=calls.shift();
    assert.equal(windSave.Action,'providerCreate');
    assert.deepEqual(windSave.Login,{ID:'active'});
    assert.deepEqual(windSave.Access,{Relay:'us.example/tcp'});
    assert(!('profile' in windSave.Instance.Options || 'extra' in windSave.Instance.Options));
    assert(!JSON.stringify(windSave).includes(windUser.password));
    await view.coreCreateProvider('windscribe','openvpn');
    view.coreLoginMode(true);
    steps.push('need_captcha');
    Object.assign(view.coreLogin,windUser,{code:'000123'});
    await view.coreLoginSignIn();
    assert.deepEqual(calls.shift().Login,{...windAuth,Code:'000123'});
    view.coreChangeMethod('socks5');
    assert.deepEqual(calls.shift(),{Action:'windscribeLogin',Confirm:true,Instance:windInstance,Login:{ID:'active',Cancel:true}});
    assert.equal(view.coreLogin,null);
    assert.equal(view.coreAccessKind,'gateway');
    console.log('Windscribe optional WSNet, challenge retries, scoped relay selection and private save passed');
    // Authorization is explicitly started, scoped to an enabled provider and kept out of the profile.
    await view.coreCreateProvider('nord','openvpn');
    assert.equal(view.coreLoginKind,'');
    Vue.set(view.coreData,'BrowserLogins',['nord','surfshark']);
    for(const bad of ['https://mysurfshark.com','http://surfshark.com','https://surfshark.com.example.org','https://surfshark.com:444',forbiddenPortal.href,'javascript:alert(1)']){
        assert.equal(view.coreAuthorizationURL('surfshark',bad),'');
    }
    assert(view.coreExchangeValid('x'.repeat(48)));
    assert(!view.coreExchangeValid('nordvpn://login?account_token='+'x'.repeat(48)));
    assert(!view.coreExchangeValid('nordvpn://login?exchange_token='+'x'.repeat(48)+'&action=other'));
    const nordUrl=new URL('oauth/login-redirect?attempt=00000000-0000-4000-8000-000000000001','https://api.nordvpn.com/v1/users/').href;
    assert.equal(view.coreAuthorizationURL('nord',nordUrl+'&redirect=other'),'');
    const surfUrl='https://surfshark.com/login-code?login-code=aB1234';
    assert.equal(view.coreAuthorizationURL('nord',surfUrl),'');
    assert.equal(view.coreAuthorizationURL('surfshark',nordUrl),'');
    for(const [provider,method] of [['nord','openvpn'],['nord','wireguard'],['surfshark','openvpn']]){
        await view.coreCreateProvider(provider,method);
        assert.equal(view.coreLoginKind,provider);
        if(method==='wireguard')assert.equal(view.coreAccess,null);
        else Object.assign(view.coreAccess,{username:'manual',password:'manual-only',relay:'old'});
        view.coreLoginMode(true);
        assert.equal(calls.length,0);
        assert.equal(view.coreAccess.relay,'');
        assert.match(rendered(),method==="wireguard"?/NordLynx-compatible WireGuard/:/Experimental browser sign-in/);
        assert.doesNotMatch(rendered(),/Service password|Service username|Mozilla email/);
        const nord=provider==='nord';
        const first=nord?'exchange':'approve';
        const redirect=nord?nordUrl:surfUrl;
        const relay=method==='wireguard'?'de1.nordvpn.com':nord?'de1.nordvpn.com/tcp':'al-tia.prod.surfshark.com_tcp.ovpn';
        const replies=nord?[first,'done']:[first,'approve','need_totp','done'];
        global.fetch=async (url,options)=>{
            const resp=await fetchDefault(url,options);
            const {Action,Login}=JSON.parse(options.body);
            if(Action===provider+'Login'&&!Login.Cancel){
                const Step=replies.shift();
                resp.json=async()=>({success:true,obj:JSON.stringify({ID:'active',Step,URL:Step===first?redirect:''})});
            }
            if(Action==='providerRelays')resp.json=async()=>({success:true,obj:JSON.stringify([relay])});
            return resp;
        };
        const instance={Kind:'vpn',Version:'v1',Options:{provider,method}};
        await view.coreLoginSignIn();
        assert.deepEqual(calls.shift(),{Action:provider+'Login',Confirm:true,Instance:instance,Login:{}});
        assert.equal(view.coreLogin.url,redirect);
        const safeLink=node=>node.data?.attrs?.href===redirect&&node.data.attrs.target==='_blank'&&node.data.attrs.rel==='noopener noreferrer'||(node.children||[]).some(safeLink);
        assert(safeLink(view._render()));
        if(nord) {
            view.coreLogin.answer='https://example.test/invalid';
            await view.coreLoginSignIn();
            assert.match(errors.pop(),/exchange/);
            assert.equal(calls.length,0);
        } else {
            for(const step of ['approve','need_totp']){
                assert.match(rendered(),/I approved/);
                await view.coreLoginSignIn();
                assert.deepEqual(calls.shift().Login,{ID:'active',Answer:'confirmed'});
                assert.equal(view.coreLogin.step,step);
            }
            assert.equal(view.coreLogin.url,'');
            const hasCode=node=>node.data?.attrs?.label==='Authenticator code'||(node.children||[]).some(hasCode);
            assert(hasCode(view._render()));
        }
        const answer=nord?'nordvpn://login?action=login&exchange_token='+'x'.repeat(48):'012345';
        view.coreLogin.answer=answer;
        await view.coreLoginSignIn();
        assert.deepEqual(calls.shift().Login,{ID:'active',Answer:answer});
        assert.deepEqual(calls.shift(),{Action:'providerRelays',...(nord?{Format:'locations'}:{}),Confirm:true,Instance:instance,Login:{ID:'active'}});
        assert.equal(view.coreLogin.answer,'');
        assert.equal(view.coreLogin.url,'');
        assert.deepEqual([...view.coreAccess.servers],[relay]);
        view.coreAccess.relay=relay;
        view.coreForm.Name='browser-sign-in';
        await view.coreSubmit();
        await confirmation.onOk();
        const cmd=calls.shift();
        assert.deepEqual(cmd.Login,{ID:'active'});
        assert.deepEqual(cmd.Access,{Relay:relay});
        assert(!('profile' in cmd.Instance.Options||'extra' in cmd.Instance.Options));
        for(const secret of [answer,redirect,'manual-only'])assert(!JSON.stringify(cmd).includes(secret));
    }
    console.log('Nord and Surfshark browser approval, exchange, second factor and private save passed');
    await view.coreCreateProvider('proton','openvpn');
    assert.equal(view.coreLoginKind,'');
    Vue.set(view.coreData,'ProtonLogin',true);
    assert.equal(view.coreLoginKind,'proton');
    const protonAccount={email:'proton-user',password:'ephemeral-only',code:'123456'};
    const protonInstance={Kind:'vpn',Version:'v1',Options:{provider:'proton',method:'openvpn'}};
    global.fetch=async (url,options)=>{
        const resp=await fetchDefault(url,options);
        const {Action}=JSON.parse(options.body);
        if(Action==='protonLogin')resp.json=async()=>({success:true,obj:JSON.stringify({ID:'proton-test',Step:'done'})});
        if(Action==='providerRelays')resp.json=async()=>({success:true,obj:JSON.stringify([listed])});
        return resp;
    };
    for(const input of [manual,'']){
        await view.coreCreateProvider('proton','openvpn');
        Object.assign(view.coreAccess,{relay:input,username:'service-user',password:'service-secret'});
        view.coreLoginMode(true);
        assert.equal(view.coreAccess.relay,input);
        assert.equal(view.coreAccess.username,'');
        assert.equal(view.coreAccess.password,'');
        assert.match(rendered(),/temporary account access.*session revocation.*Load servers/s);
        const account={...protonAccount,code:input?'':protonAccount.code};
        Object.assign(view.coreLogin,account);
        if(input){
            await view.coreLoadRelays();
            assert.deepEqual(calls.shift(),catalogRequest);
            view.coreToggleProtonRelay();
        }
        await view.coreLoginSignIn();
        const Login={Email:account.email,Password:account.password};
        if(account.code)Login.Code=account.code;
        assert.deepEqual(calls.shift(),{Action:'protonLogin',Instance:protonInstance,Confirm:true,Login});
        assert.equal(view.coreLogin.step,'done');
        assert.equal(view.coreLogin.password+view.coreLogin.code+view.coreLogin.email,'');
        if(!input){
            assert.deepEqual(calls.shift(),catalogRequest);
            view.coreAccess.relay=listed;
        }
        assert.equal(calls.length,0);
        view.coreForm.Name='proton-account';
        await view.coreSubmit();
        await confirmation.onOk();
        const cmd=calls.shift();
        assert.equal(cmd.Action,'providerCreate');
        assert.deepEqual(cmd.Login,{ID:'proton-test'});
        assert.deepEqual(cmd.Access,{Relay:input||listed});
        assert(!('profile' in cmd.Instance.Options||'extra' in cmd.Instance.Options));
        for(const secret of [...Object.values(protonAccount),'service-secret'])assert(!JSON.stringify(cmd).includes(secret));
    }
    console.log('Proton account opt-in, optional OTP, public directory and private save passed');
    providers.find(p=>p.ID==='windscribe').Methods.push('wireguard');
    await view.coreCreateProvider('windscribe','wireguard');
    assert.equal(view.coreLoginKind,'');
    Vue.set(view.coreData,'WindscribeWireGuardLogin',true);
    const locations=[{Host:'relay-a',Country:'de',City:'ber'},{Host:'relay-b',Country:'nl',City:'ams'}];
    for(const [provider,method] of [['proton','wireguard'],['proton','wg-tcp'],['windscribe','wireguard']]){
        const Login={ID:'wg-session'};
        global.fetch=async (url,options)=>{
            const resp=await fetchDefault(url,options);
            const {Action}=JSON.parse(options.body);
            if(Action===provider+'Login')resp.json=async()=>({success:true,obj:JSON.stringify({...Login,Step:'done'})});
            if(Action==='providerRelays')resp.json=async()=>({success:true,obj:JSON.stringify(locations)});
            return resp;
        };
        await view.coreCreateProvider(provider,method);
        assert.equal(view.coreLoginKind,provider);
        assert.equal(view.coreAccess,null);
        view.coreForm.Name='wg-plan';
        for(const refresh of [false,true]){
            view.coreLoginMode(true);
            assert(view.corePlanLogin);
            assert.equal(view.coreLogin.keep,false);
            assert.equal(view.coreLogin.sync,false);
            assert.equal(view.coreLogin.hours,6);
            if(provider==='windscribe' && !refresh)assert.doesNotMatch(rendered(),/Keep signed in/);
            if(refresh){
                if(provider==='windscribe')Vue.set(view.coreData,'WindscribeSessionLogin',true);
                assert.match(rendered(),/Keep signed in/);
                view.coreLogin.keep=true;
                view.coreLogin.sync=method==='wireguard';
                assert.match(rendered(),/Auto Sync.*reusable session/s);
            }
            Object.assign(view.coreLogin,protonAccount);
            const Instance={Kind:'vpn',Version:'v1',Name:'wg-plan',Port:refresh?15001:0,Options:{provider,method}};
            await view.corePlanSignIn();
            if(provider==='windscribe' && !refresh){
                assert.match(confirmation.title,/Register a WireGuard device/);
                assert.equal(calls.length,0);
                await confirmation.onOk();
            }
            assert.deepEqual(calls.shift(),{Action:provider+'Login',Instance,Confirm:true,
                Login:{Email:protonAccount.email,Password:protonAccount.password,Code:protonAccount.code,
                    ...(refresh?{KeepSession:true,SyncHours:method==='wireguard'?6:0}:{})}});
            assert.deepEqual(calls.shift(),{Action:'providerRelays',Instance,Confirm:true,Format:'locations',Login});
            assert.equal(view.coreLogin.password+view.coreLogin.code+view.coreLogin.email,'');
            assert.deepEqual([...view.coreAccess.servers],['relay-a','relay-b']);
            assert.match(rendered(),/Servers permitted at sign-in/);
            assert.doesNotMatch(rendered(),/Gluetun/);
            if(refresh){
                view.coreAccess.search='ams';
                assert.deepEqual([...view.coreVisibleRelays],['relay-b']);
                assert.match(rendered(),/Search allowed servers|relay-b/);
            }
            const Relay=refresh||method==='wg-tcp'?'':'relay-a';
            view.coreAccess.relay='not-listed';
            assert.equal(view.coreAccessDraft(JSON.parse(JSON.stringify(view.coreForm)),view.coreAccess),null);
            view.coreAccess.relay=Relay;
            await view.coreSubmit();
            await confirmation.onOk();
            const cmd=calls.shift();
            assert.equal(cmd.Action,refresh?'providerRefresh':'providerCreate');
            assert.deepEqual(cmd.Login,Login);
            assert.equal(cmd.Instance.Name,Instance.Name);
            assert.equal(cmd.Instance.Port,Instance.Port);
            assert(!('profile' in cmd.Instance.Options||'extra' in cmd.Instance.Options));
            for(const secret of Object.values(protonAccount))assert(!JSON.stringify(cmd).includes(secret));
            if(refresh){
                assert(!('Access' in cmd));
                assert.equal(cmd.Instance.Options.account,'mine');
                view.coreData.Instances.pop();
            }else{
                assert.deepEqual(cmd.Access,{Relay});
                const existing={...cmd.Instance,Port:15001,Running:false,Enabled:false,PlanServers:0,PlanUpdated:123456,
                    Options:{...cmd.Instance.Options,country:'de',city:'ber',account:'mine'}};
                view.coreData.Instances.push(existing);
                view.coreEdit(vpn,existing);
                assert.equal(view.coreLoginKind,'');
                existing.PlanServers=2;
                existing.Running=true;
                assert.equal(view.coreLoginKind,'');
                existing.Running=false;
                assert.equal(view.coreLoginKind,provider);
            }
        }
    }
    console.log('WireGuard plan sign-in, Auto, listed relay, stopped-profile refresh and secret isolation passed');
    view.coreChooseVPN('profiles');
    for(const PlanSession of [true,false]){
        const accountID=PlanSession?'private-id':'';
        const i={Kind:'vpn',Version:'v1',Name:'wg-plan',Options:{provider:'proton',method:'wireguard',accountID},
            PlanSession,PlanPublic:!PlanSession,PlanServers:3,PlanSyncStatus:'ok',PlanLimit:8192,PlanUsed:123,PlanSyncHours:6};
        const Instance={Kind:i.Kind,Name:i.Name,Options:{accountID}};
        view.coreData.Instances.push(i);
        view.coreEdit(vpn,i);
        assert.equal(view.coreLoginKind,'');
        view.coreCancelForm();
        assert.match(rendered(),/Auto Sync.*Sync Now/s);
        if(PlanSession)assert.match(rendered(),/Saved session.*Provider usage.*123.*Sign out/s);
        else {
            assert.doesNotMatch(rendered(),/Sign out|Provider usage/);
            i.PlanServers=0;
            Vue.set(i,'PlanUpdated',12345678);
            assert(rendered().includes(view.corePlanTime(i.PlanUpdated)));
        }
        for(const SyncHours of [0,1,6,12,24]){
            await view.corePlanAction(i,'planSchedule',SyncHours);
            assert.deepEqual(calls.shift(),{Action:'planSchedule',Instance,Login:{SyncHours},Confirm:true});
        }
        await view.corePlanAction(i,'planSchedule',7);
        await view.corePlanAction(i,'planSync');
        assert.deepEqual(calls.shift(),{Action:'planSync',Instance,Login:{},Confirm:true});
        i.PlanSyncStatus='busy';
        await view.corePlanAction(i,'planSync');
        assert.equal(calls.length,0);
        i.PlanSyncStatus='expired';
        if(PlanSession){
            assert.match(rendered(),/Session expired/);
            assert.doesNotMatch(rendered(),/Sync Now/);
            await view.corePlanAction(i,'planSync');
            assert.equal(calls.length,0);
        }
        confirmation=null;
        await view.corePlanAction(i,'planLogout');
        if(PlanSession){
            assert.match(confirmation.content,/WireGuard key and saved server list remain/);
            await confirmation.onOk();
            assert.deepEqual(calls.shift(),{Action:'planLogout',Instance,Login:{},Confirm:true});
        }else assert.equal(confirmation,null);
        view.coreData.Instances.pop();
    }
    console.log('Optional saved sessions and public catalogs, scheduling, manual sync, expiry and logout passed');
    global.fetch=fetchDefault;
    delete global.location;
    console.log('Firefox login, challenge rendering, cancellation, private save and country discovery passed');
    await view.coreCreateProvider('warp');
    assert.equal(view.coreForm.Version,'v2.5.0');
    assert.equal(view.coreForm.Options.mode,'masque-h2');
    await view.coreCreateProvider('psiphon');
    assert.equal(view.coreForm.Options.mode,'psiphon');
    view.coreCancelForm();
    {   // "Add exit" of a free VPN: the form, then a start, then the outbound in the draft
        const {coreSend,xraySetting,coreRefresh}=view, providers=view.coreData.Providers;
        view.coreData.Providers=[];
        view.coreRefresh=async()=>{assert(view.coreData.Providers.length || !global.window.location.hash);view.coreData.Providers=providers;};
        const hadWindow=global.window, sent=[];
        const added=()=>JSON.parse(view.xraySetting).outbounds.filter(o=>o.tag==='core-free'), {info}=view.$message;
        view.$message.info=()=>{view.xraySetting=JSON.stringify(view.templateSettings);}; // the page's own setter does this
        global.window={...hadWindow,location:{hash:''}};
        view.xraySetting=JSON.stringify({outbounds:[{tag:'direct',protocol:'freedom'}]});
        view.coreData.Instances.push({Name:'free',Kind:'aether',Proxy:true,Port:41000,Options:{}});
        let started=false;
        view.coreSend=async(...a)=>{sent.push(a);view.coreData.Instances.at(-1).Enabled=started;return started;};
        for(const step of ['refused','added','kept']){
            await view.coreAddExit('psiphon');
            assert.equal(global.window.location.hash,'vpn=psiphon');
            assert.equal(view.coreForm.Options.mode,'psiphon');
            view.coreFormSaved('free');
            await new Promise(setImmediate);
            assert.deepEqual(sent.pop(),['start',{Name:'free'},true]);
            assert.deepEqual(added().map(o=>o.settings.port),step==='refused'?[]:[41000]);
            started=true;
        }
        // Tor is no provider: its own form, and the start repeats what was confirmed
        const tor={...aether,Kind:'tor',Installed:[],Fields:[{Key:'exitCountry'}]}, {error}=view.$message, said=[];
        view.coreData.Cores.push(tor);
        view.$message.error=m=>said.push(m);
        view.coreCancelForm();
        await view.coreAddExit('tor');
        assert(!view.coreForm && /tor/.test(said[0]) && !sent.length);
        tor.Installed.push('system');
        await view.coreAddExit('tor');
        assert.equal(global.window.location.hash,'cores');
        assert.equal(view.coreForm.Kind,'tor');
        Object.assign(view.coreData.Instances.at(-1),{Kind:'tor',Options:{exitCountry:'DE'}});
        Object.assign(view.coreForm,{Name:'free',Port:41000});
        view.coreForm.Options.exitCountry='de';
        await view.coreSubmit();
        await confirmation.onOk();
        await new Promise(setImmediate);
        assert.deepEqual(sent.map(a=>a[0]),['create','start']);
        assert.deepEqual(sent.pop(),['start',{Name:'free',Kind:'tor',Port:41000,Options:{exitCountry:'DE'}},true]);
        assert.equal(view.coreForm,null);
        // a cancelled installation does not bring its form later
        aether.Installed=[];
        await view.coreAddExit('psiphon');
        confirmation.onCancel();
        aether.Installed=['v2.5.0'];
        await confirmation.onOk();
        assert.equal(view.coreForm,null);
        aether.Installed=['v2.4.0','v2.5.0'];
        view.coreError='offline';
        await view.coreAddExit('tor');
        assert(said.pop()==='offline' && !view.coreForm);
        view.coreError='';
        view.$message.error=error;
        view.coreData.Cores.pop();
        view.coreData.Instances.pop();
        // every provider of the panel is in the menu
        const read=f=>require('fs').readFileSync(`${__dirname}/../${f}`,'utf8'), menu=read('web/html/settings/xray/outbounds.html');
        const known=[...read('coremgr/provider.go').split('func Providers()')[1].split('func ')[0].matchAll(/^\t\t\{"([a-z]+)"/gm)].map(m=>m[1]);
        assert(known.length>9);
        const keys=menu.split('exit-add-menu')[1].split('</a-menu>')[0].match(/<a-menu-item [^>]*>/g).map(t=>t.match(/ key="(\w+)"/)?.[1]); // the keyboard needs them
        assert(keys.length>=known.length && keys.every(Boolean) && new Set(keys).size===keys.length);
        for(const id of known)assert(menu.includes({nord:'showNord()',warp:'showWarp()'}[id]||`coreAddExit('${id}')`),id);
        Object.assign(view,{coreSend,xraySetting,coreRefresh});
        view.$message.info=info;
        global.window=hadWindow;
    }
    view.coreSection='cores';
    view.coreFA=true;
    console.log('VPN providers, secure file import, protocol isolation and confirmation passed');
    let build = {selected:'official',available:false,version:'26.12.22 + #7797',running:true};
    global.HttpUtil = {
        get:async url=>({success:true,obj:{
            '/panel/api/cores':{Cores:[],Instances:[]},
            '/panel/api/server/status':{xray:{state:'running'}},
            '/panel/api/server/xrayBuild':build,
        }[url]}),
        post:async (url,form)=>{calls.push({url,form});return {success:true};},
    };
    view.coreRefresh = CoreManagerMixin.methods.coreRefresh.bind(view);
    await view.coreRefresh();
    confirmation = null;
    view.coreSwitchXray();
    assert.equal(confirmation,null);
    assert.match(textOf(view._render()), /در دسترس نیست/);
    build = {...build,available:true};
    await view.coreRefresh();
    assert.match(textOf(view._render()), /رسمی.*پیش‌فرض.*#7797.*فعال‌سازی بیلد اختیاری/s);
    view.coreSwitchXray();
    assert.match(confirmation.content,/قطع می‌شود/);
    assert.equal(calls.length,0);
    build = {...build,running:false};
    await view.coreRefresh();
    await confirmation.onOk();
    assert.match(errors.pop(),/تغییر کرد/);
    assert.equal(calls.length,0);
    view.coreSwitchXray();
    assert.match(confirmation.content,/متوقف/);
    await confirmation.onOk();
    assert.deepEqual(calls.shift(),{url:'/panel/api/server/xrayBuild/quota',form:{confirmed:true}});
    build = {...build,selected:'quota',available:false};
    view.coreFA = false;
    await view.coreRefresh();
    assert.match(textOf(view._render()), /Hysteria 2 fix.*Restore official Xray/s);
    view.coreSwitchXray();
    await confirmation.onOk();
    assert.deepEqual(calls.shift(),{url:'/panel/api/server/xrayBuild/official',form:{confirmed:true}});
    assert.equal(view.coreBusy,false);
    console.log('Smart proxy, monitoring, bilingual Vue rendering, API payloads and Paqet forwarding passed');
}
// The listener is only switched off after the group is saved and in use; on the way back it is on first.
async function moveSmart() {
    const tag = 'smart-connection', id = '44444444';
    const run = async (back, fail, more) => {
        const log = [], config = {Enabled:!back,Port:10808,Candidates:['a','b'],Preferred:'b',Auto:!!more?.auto};
        let asked, template = {outbounds:[{tag:'direct'},{tag,protocol:'socks',settings:{address:'127.0.0.1',port:10808}}],routing:{rules:[]}};
        if (back) template = ExitList.smartToGroup(template,config,cores,id,'S').template;
        global.HttpUtil = {post:async (url,body)=>{assert.equal(url,'/panel/xray/exits/choose');assert.equal(body.id,id);log.push('pin '+body.key);return {success:fail!=='pin'};}};
        const page = {
            ct:en=>en, nothingUnsaved:()=>!more?.unsaved, xraySetting:'old', themeSwitcher:{currentTheme:'dark'},
            get templateSettings(){return template;}, set templateSettings(t){template=t;this.xraySetting='new';},
            coreData:{Instances:cores,Connection:{Config:config}}, exitInfo:{exits:[],subs:[]},
            $message:{warning:()=>log.push('warning'),error:()=>log.push('error')}, $confirm:c=>{asked=c;},
            coreSend:async (a,c)=>{log.push('listener '+c.Enabled);return fail!=='listener';},
            updateXraySetting:async()=>{log.push('save');return fail!=='save';},
            applyLive:async()=>{log.push('apply');return fail!=='apply';},
            async loadExits(){
                if (fail==='load' || fail==='reload' && log.length) return false;
                this.exitInfo = {exits:[{id,tag}],subs:[{id,tag,members:[{name:'core-b',key:'kb'}]}]};
                return true;
            },
        };
        await CoreManagerMixin.methods.coreMoveSmart.call(page,back);
        if (asked) await asked.onOk();
        assert.equal(page.xraySetting, fail==='save' || !log.includes('save') ? 'old' : 'new');
        if (page.xraySetting==='new') assert.equal(template.exits[0].id,id);
        return log.join(', ');
    };
    const cores = [{Name:'a',Port:1111,Proxy:true},{Name:'b',Port:2222,Proxy:true}];
    assert.equal(await run(false),'save, pin kb, apply, listener false');
    assert.equal(await run(false,null,{auto:true}),'save, pin , apply, listener false');
    assert.equal(await run(false,'load'),'');
    assert.equal(await run(false,'save'),'save');
    assert.equal(await run(false,'pin'),'save, pin kb, warning');
    assert.equal(await run(false,'reload'),'save, warning');
    assert.equal(await run(false,'apply'),'save, pin kb, apply, warning');
    assert.equal(await run(true),'listener true, save, apply');
    assert.equal(await run(true,'listener'),'listener true');
    assert.equal(await run(true,'apply'),'listener true, save, apply, warning');
    assert.equal(await run(false,null,{unsaved:true}),'warning');
}
save().then(moveSmart).catch(e=>{ console.error(e); process.exitCode = 1; });

const gostFields = mode => CoreManagerMixin.computed.coreFields.call({
    coreFA:true,coreForm:{Kind:'gost',Options:{mode}},
    coreBy:()=>({Fields:['mode','bind','targets','allow','peer','username','password','host','connections','tunnelID','liveTargets'].map(Key=>({Key}))}),
}).map(f=>f.Key);
assert.deepEqual(gostFields('socks5'),['mode','username','password','connections']);
assert.deepEqual(gostFields('udp'),['mode','bind','targets','allow','liveTargets']);
assert.deepEqual(gostFields('rtcp'),['mode','targets','peer','username','password','connections','liveTargets']);
assert.deepEqual(gostFields('reverse'),['mode','bind','targets','allow','host','connections','liveTargets']);

assert.deepEqual(gostFields('tunnel-server'),['mode','username','password','connections']);
assert.deepEqual(gostFields('tunnel-bind'),['mode','targets','peer','username','password','connections','tunnelID']);
assert.deepEqual(gostFields('tunnel-connect'),['mode','bind','allow','peer','username','password','connections','tunnelID']);
