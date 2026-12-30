const assert=require('node:assert/strict');
const Vue=require('../web/assets/vue/vue.min.js');
const {CoreManagerMixin,XrayNavigation}=require('../web/assets/js/model/core_manager.js');
global.LanguageManager={getLanguage:()=>'en'};
global.window={location:{hash:''},history:{pushState(_,title,hash){window.location.hash=hash}}};
global.history={state:null,replaceState(_,title,hash){window.location.hash=hash}};
global.location=new URL('https://panel.example/');
global.document={querySelector:()=>({content:'csrf'}),getElementById:()=>null};
global.basePath='/prefix/';
const opened=[];
const app=new Vue({mixins:[CoreManagerMixin,XrayNavigation],data:()=>({
    templateSettings:{outbounds:[{tag:'draft'}]},localPolicy:{Sites:[{Domain:'draft'}]},
    localView:{},localDomains:null,localSection:'sites',
}),methods:{
    coreTab(active){this.coreActive=active;},coreDetails(section){opened.push(section);},
    changeCode(){opened.push('editor');},addOutbound(){opened.push('add');},editOutbound(n){opened.push(n);},
    localInspect(action){assert.equal(action,'domains');this.localDomains=[{Domain:'one.test'}];},
}});
const proton={ID:'proton',Kind:'vpn',Methods:['wireguard','openvpn'],Title:'Proton VPN'};
const base={Name:'Plan',Kind:'vpn',PlanServers:2,Options:{accountID:'opaque',provider:'proton',method:'wireguard',profile:'must-not-send'}};
app.coreData={Providers:[proton],Cores:['gost','paqet','sing-box','mieru-client','masterdns-server','telemt','openvpn-server','tor','vpn'].map(Kind=>({Kind})),
    Instances:[base,{...base,Name:'Linked',Running:true,Enabled:true,Options:{...base.Options,credentialSource:'Plan'}},
        {Name:'Remote',Kind:'gost',Enabled:true,Options:{mode:'rtcp'}},{Name:'Tunnel',Kind:'gost',Options:{mode:'tunnel-connect'}}]};
async function go(hash,pane){
    window.location.hash='#'+hash;
    await app.openXrayRoute();
    assert.equal(app.xrayPane,'tpl-'+pane);
    assert.equal(app.coreActive,pane==='cores' && hash!=='audit');
}
async function run(){
    for(const key of ['basic','routing','outbound','dns','balancer','reverse','advanced'])await go(key,key);
    for(const hash of ['outbound-test','add-outbound','outbound=0','outbound=-1','outbound=1','outbound=0x0'])await go(hash,'outbound');
    await go('domain=0','local');
    assert.equal(app.domainIndex,0);
    await go('webserver','local');
    assert.equal(app.localSection,'server');
    await go('backups','local');
    assert.equal(app.localSection,'backup');
    await go('audit','cores');
    assert.deepEqual(opened,['editor','add',0,'audit']);
    assert.equal(app.templateSettings.outbounds[0].tag,'draft');
    assert.equal(app.localPolicy.Sites[0].Domain,'draft');
    // a dialog link leaves no trace, so the same link works again
    for(let i=0;i<2;i++){
        app.toolsOpen=false;
        await go('config-tools','basic');
        assert.equal(app.toolsOpen,true);
        assert.equal(window.location.hash,'#basic');
    }
    for(const hash of ['add-outbound','outbound=0']){
        await go(hash,'outbound');
        assert.equal(window.location.hash,'#outbound');
    }
    await go('cores','cores');
    assert.equal(app.toolsOpen,false);
    app.coreGroup='proxy';
    assert.deepEqual(app.coreCatalog.map(i=>i.Kind),['gost','sing-box']);
    await go('core=Plan','cores');
    assert.deepEqual(app.coreInstances.map(i=>i.Name),['Plan']);
    for(const [hash,expected] of [['forward','Remote'],['gost-reverse','Tunnel']]){
        await go(hash,'cores');
        assert.deepEqual(app.coreInstances.map(i=>i.Name),[expected]);
        app.coreForm={Kind:'gost',Options:{}};
        assert.deepEqual(app.coreFieldOptions({Key:'mode',Options:['tcp','rtcp','socks5','reverse','tunnel-server']}),
            hash==='forward'?['tcp','rtcp']:['reverse','tunnel-server']);
        app.coreForm=null;
    }
    await go('instances','cores');
    assert.equal(app.coreInstances.length,4);
    app.coreState='errors';
    assert.deepEqual(app.coreInstances.map(i=>i.Name),['Remote']);
    app.$set(app.coreData,'Maintenance',{gost:true});
    assert.equal(app.coreInstances.length,0);
    app.coreState='stopped';
    assert.ok(app.coreInstances.some(i=>i.Name==='Remote'));
    app.coreSearch='Remote';
    await go('cores','cores');
    assert.equal(app.coreGroup,'proxy');
    assert.equal(app.coreSearch,'');
    await go('instances','cores');
    assert.equal(app.coreSearch,'Remote');
    assert.equal(app.coreState,'stopped');
    await go('vpn=proton:active','cores');
    assert.equal(app.vpnTab,'active');
    assert.deepEqual(app.coreInstances.map(i=>i.Name),['Linked']);
    await go('vpn=proton','cores');
    assert.equal(app.vpnTab,'all');
    assert.equal(app.vpnFilter,'proton');
    for(const [tab,count] of [['accounts',1],['profiles',2],['active',1]]){
        app.coreChooseVPN(tab,'proton');
        assert.equal(app.coreInstances.length,count);
    }
    app.coreChooseVPN('servers','proton');
    assert.equal(window.location.hash,'#vpn=proton:servers');
    const requests=[];
    global.fetch=async (url,options)=>{
        assert.equal(url,'/prefix/panel/api/cores');
        const cmd=JSON.parse(options.body);
        assert(!options.body.includes('must-not-send'));
        requests.push(cmd);
        return {ok:true,json:async()=>({success:true,obj:JSON.stringify([{Country:'DE',City:'ber',Host:'a'},{Country:'NL',City:'ams',Host:'b'}])})};
    };
    await app.coreBrowse(proton,'wireguard',base);
    assert.deepEqual(requests.shift(),{Action:'planLocations',Confirm:true,Login:{},Instance:{Name:'Plan',Kind:'vpn',Options:{accountID:'opaque'}}});
    app.coreSearch='ams';
    assert.deepEqual([...app.coreVisibleDirectory],['NL · ams · b']);
    app.coreSearch='';
    app.coreDirectory.rows.push(...Array(99).fill('Frankfurt'));
    assert.equal(app.coreDirectoryMatches.length,101);
    assert.equal(app.coreVisibleDirectory.length,100);
    app.coreDirectory.page=2;
    assert.deepEqual([...app.coreVisibleDirectory],['Frankfurt']);
    global.HttpUtil={get:async url=>({success:true,obj:url.endsWith('/cores')?{...app.coreData,Instances:[{...base,PlanUpdated:77}]}:{}})};
    await app.coreRefresh();
    assert.equal(app.coreDirectory,null);
    await app.coreBrowse(proton,'openvpn');
    assert.equal(requests.shift().Action,'providerRelays');
    const late=app.coreBrowse(proton,'wireguard',base);
    app.coreChooseVPN('servers','windscribe');
    await late;
    assert.equal(app.coreDirectory,null);
    console.log('Xray routes, draft retention, core filters, VPN tabs and server list isolation passed');
}
run().catch(e=>{console.error(e);process.exitCode=1;});
