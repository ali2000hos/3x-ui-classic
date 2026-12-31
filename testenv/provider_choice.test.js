const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const Choice=vm.runInNewContext(fs.readFileSync(__dirname+'/../web/assets/js/model/dbinbound.js','utf8')+'\nVPNChoice');
for(const id of ['mullvad','proton','windscribe','surfshark','nord','express','torguard','custom','firefox','warp','psiphon','vpngate']){
    const method=id==='psiphon'?'psiphon':id==='firefox'?'firefox-h2':'wireguard';
    const kind=['warp','psiphon'].includes(id)?'aether':id==='firefox'?id:'vpn';
    const row=(name,account,country,city)=>({Name:name,Kind:kind,Options:{account,country,city,mode:method,method,provider:id,profile:'private'}});
    const rows=[];
    const c=new Choice();
    c.choose('provider',id,rows);
    c.choose('method',method,rows);
    assert.ok(!c.valid(rows));
    rows.push(row('one','work','de','fra'),row('two','work','de','ber'),row('three','work','nl','ams'));
    c.choose('method',method,rows);
    assert.equal(c.account,'work');
    assert.ok(c.valid(rows));
    rows.push(row('four','other','fr','par'));
    c.choose('method',method,rows);
    assert.equal(c.account,'');
    assert.ok(!c.valid(rows));
    c.choose('account','work',rows);
    assert.equal(c.options(rows,'country').join(),'de,nl');
    c.choose('country','de',rows);
    assert.equal(c.options(rows,'city').join(),'ber,fra');
    c.choose('city','fra',rows);
    assert.equal(c.options(rows,'server').join(),'one');
    c.choose('server','one',rows);
    c.failover=true;
    const saved=JSON.stringify(c);
    assert.ok(!saved.includes('private'));
    assert.equal(JSON.stringify(new Choice(saved)),saved);
    c.choose('country','nl',rows);
    assert.equal(c.city+c.server,'');
    assert.equal(c.failover,false);
    c.choose('country','@anti403',rows);
    assert.ok(c.anti403 && c.failover && c.valid(rows));
    assert.equal(c.country+c.city+c.server,'');
    assert.ok(new Choice(JSON.stringify(c)).anti403);
    c.choose('country','de',rows);
    assert.ok(!c.anti403 && !c.failover);
    c.choose('method','other',rows);
    assert.ok(!c.valid(rows));
    c.choose('provider','different',rows);
    assert.equal(c.account+c.method+c.server,'');
}

{
    for(const [provider,method] of [['windscribe','wireguard'],['proton','wireguard'],['proton','wg-tcp']]){
        const rows=[{Name:'base',Kind:'vpn',DynamicVPN:true,PlanServers:100,
            Options:{provider,method,account:'work',accountID:'opaque'}}];
        const c=new Choice();
        c.choose('provider',provider,rows);
        c.choose('method',method,rows);
        assert.equal(c.account,'opaque');
        assert.ok(c.dynamic && c.valid(rows));
        c.choose('country','@anti403',rows);
        assert.ok(c.anti403 && c.dynamic && new Choice(JSON.stringify(c)).valid(rows));
        c.account='work';
        assert.ok(!c.canUseCatalog(rows));
        const legacy={...rows[0],PlanServers:0,DynamicVPN:false,Options:{provider,method,account:'work'}};
        assert.deepEqual([...c.options([legacy,...rows],'account')],['opaque','work']);
        assert.ok(!c.canUseCatalog([legacy,...rows]));
    }
    const source={Name:'base',Kind:'vpn',DynamicVPN:true,Enabled:false,
        Options:{provider:'mullvad',method:'wireguard',account:'work',accountID:'A',country:'de',city:'fra'}};
    const rows=[source];
    const c=new Choice();
    c.choose('provider','mullvad',rows);
    c.choose('method','wireguard',rows);
    assert.equal(c.account,'A');
    assert.ok(c.dynamic && c.valid(rows) && !c.failover);
    const alias=new Choice(JSON.stringify({...c,account:'work'}));
    assert.ok(alias.valid([{...source,PlanPublic:true,PlanServers:100}]));
    const auto=JSON.stringify(c);
    assert.equal(JSON.stringify(new Choice(auto)),auto);
    c.choose('country','@anti403',rows);
    assert.ok(c.dynamic && c.anti403 && c.failover && c.valid(rows));
    assert.ok(new Choice(JSON.stringify(c)).dynamic);
    for(const mode of [auto,JSON.stringify(c)]) {
        const old=JSON.parse(mode);
        delete old.dynamic;
        const legacy=new Choice(JSON.stringify(old));
        assert.equal(JSON.stringify(legacy),JSON.stringify(old));
        assert.ok(!legacy.dynamic && legacy.canUseCatalog(rows));
        legacy.choose('country',old.anti403?'@anti403':'',rows);
        assert.equal(JSON.stringify(legacy),mode);
    }
    c.choose('country','de',rows);
    assert.ok(!c.dynamic && !c.anti403 && !c.failover);
    c.choose('country','',rows);
    c.choose('city','fra',rows);
    assert.ok(!c.dynamic);
    c.choose('city','',rows);
    assert.ok(c.dynamic);
    c.choose('server','base',rows);
    assert.ok(!c.dynamic && c.valid(rows));
    const pinned=JSON.stringify(c);
    assert.equal(JSON.stringify(new Choice(pinned)),pinned);
    assert.ok(!pinned.includes('dynamic'));
    c.choose('country','',rows);
    assert.equal(JSON.stringify(c),auto);
    rows.push({...source,Name:'foreign',Options:{...source.Options,accountID:'B'}});
    rows.push({...source,Name:'wrong_method',Options:{...source.Options,method:'lwo'}});
    rows.push({...source,Name:'wrong_provider',Options:{...source.Options,provider:'nord'}});
    source.Options.revoked='yes';
    assert.ok(!c.valid(rows));
    delete source.Options.revoked;
    source.DynamicVPN=false;
    assert.ok(!c.valid(rows));
    c.choose('country','@anti403',rows);
    assert.ok(!c.dynamic && c.anti403 && c.valid(rows));
    assert.ok(!JSON.stringify(c).includes('dynamic'));
}

async function verifyImport() {
    const {CoreManagerMixin}=require('../web/assets/js/model/core_manager.js');
    const entries=[];
    const provider={Kind:'vpn',Portal:'https://example.org/'};
    global.window={isSecureContext:true,showDirectoryPicker:async()=>({values:async function*(){yield* entries;}})};
    const app={...CoreManagerMixin.methods,coreProvider:provider,coreForm:{Kind:'vpn',Options:{method:'wireguard'}},
        ct:s=>s,$confirm:args=>{app.confirm=args;}};
    const file={kind:'file',name:'test.conf',getFile:async()=>({name:'test.conf',size:4,arrayBuffer:async()=>Buffer.from('test')})};
    entries.push(file);
    await app.coreWaitForExport();
    assert.equal(app.coreWaiting,'folder');
    entries.length=0;
    await app.coreWaitForExport();
    assert.equal(app.coreWaiting,'waiting');
    app.coreEndImport();
    assert.equal(app._coreWatch,null);
    await app.coreWaitForExport();
    entries.push(file);
    await new Promise(resolve=>setTimeout(resolve,1700));
    assert.equal(app.coreForm.Options.profile,undefined);
    await app.confirm.onOk();
    assert.equal(app.coreForm.Options.profile,'test');
    app.coreForm.Options.profile='';
    app.coreForm.Options.method='openvpn';
    await app.confirm.onOk();
    assert.equal(app.coreForm.Options.profile,'');
    assert.equal(app.coreWatchType(provider,'openvpn'),'.ovpn');
    assert.equal(app.coreWatchType(provider,'http'),'');
    window.isSecureContext=false;
    assert.equal(app.coreWatchType(provider,'wireguard'),'');
}
verifyImport().catch(error=>{console.error(error);process.exitCode=1;});
{
    const rows=['one','two','three'].map((Name,i)=>({Name,Kind:'vpn',Options:{
        provider:'proton',method:'openvpn',account:'Shared label',accountID:i===2?'other':'primary'
    }}));
    const choice=new Choice();
    choice.choose('provider','proton',rows);
    choice.choose('method','openvpn',rows);
    assert.equal(choice.options(rows,'account').join(','),'other,primary');
    choice.choose('account','primary',rows);
    assert.equal(choice.options(rows,'server').join(','),'one,two');
    const old=new Choice(JSON.stringify({...choice,account:'Shared label',server:'one'}));
    assert(old.valid(rows));
}
