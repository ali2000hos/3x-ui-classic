const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = path => fs.readFileSync(__dirname + '/../web/assets/js/' + path, 'utf8');

async function run() {
    const HttpUtil = {post: async path => {
        assert.equal(path, '/panel/api/inbounds/health/4');
        return {success:true, obj:[{Check:'TCP',State:'ok'}]};
    }};
    const mixin = vm.runInNewContext(source('model/inbound_health.js') + '\nInboundHealthMixin',
        {HttpUtil,LanguageManager:{getLanguage:()=>'fa_IR'}});
    const ui = {...mixin.data(), ...mixin.methods, dbInbounds:[
        {id:7,remark:'Test',up:50,down:30,total:100,clientStats:[
            {email:'one',up:20,down:20,total:40},{email:'two',down:40,total:0}]}
    ]};
    ui.activity.InboundPeriods = [{InboundID:7,Daily:17,Monthly:25}];
    ui.quotaReport = mixin.computed.quotaReport.call(ui);
    assert.equal(ui.quotaReport.rows[0].period.Daily,17);
    assert.equal(ui.quotaReport.rows[0].period.Monthly,25);
    assert.equal(ui.quotaReport.rows[1].period,null);
    assert.equal(ui.quotaReport.inboundBytes,80);
    assert.equal(ui.quotaReport.clientBytes,80);
    assert.equal(ui.quotaReport.alerts,2);
    ui.quotaScope='alerts';
    assert.equal(mixin.computed.quotaRows.call(ui)[0].label,'one');
    ui.quotaThreshold=95;
    assert.equal(mixin.computed.quotaReport.call(ui).alerts,1);
    // the usage colours turn with the quota alert unless the panel has its own margin
    const {ColorUtils}=vm.runInNewContext(source('util/index.js')+'\n({ColorUtils})',{window:{},navigator:{},document:{},axios:{},Vue:{}});
    const colour=used=>ColorUtils.usageColor(used,ui.usageMargin(100),100);
    ui.quotaThreshold=80;
    assert.deepEqual([79,80,99,100].map(colour),['green','orange','orange','red']);
    ui.trafficDiff=5;
    assert.deepEqual([94,95].map(colour),['green','orange']);
    ui.trafficDiff=0;
    ui.quotaThreshold=95;
    ui.quotaSearch='two';
    assert.equal(mixin.computed.quotaRows.call(ui).length,0);
    await ui.checkListener({id:4,port:443});
    assert.equal(ui.healthSteps[0].State,'ok');
    HttpUtil.post = async () => { throw Error(); };
    await ui.checkListener({id:4,port:443});
    assert.equal(ui.healthSteps[0].State,'fail');
    assert.equal(ui.healthBusy,false);

    ui.inboundView='traffic';
    HttpUtil.get=async route=>{
        if(route.endsWith('getOutboundsTraffic'))return {success:true,obj:[{tag:'exit',up:42,down:9}]};
        if(route.endsWith('flows'))return {success:true,obj:[{Inbound:5,Up:30,Down:4,Email:'hidden'}]};
        return {success:true,obj:{Instances:[
            {Name:'pro',PlanSession:true,PlanUsed:7,PlanLimit:70,Options:{key:'hidden'}},
            {Name:'ff',FirefoxUsage:{remaining_bytes:8,limit_bytes:10}},
            {Name:'stale',PlanSession:false,PlanUsed:51,PlanLimit:70}
        ]}};
    };
    await ui.loadTrafficSources();
    assert.equal(ui.trafficSources.length,4);
    assert.equal(ui.trafficSources[0].up,42);
    assert.equal(ui.trafficSources[1].down,4);
    assert.equal(ui.trafficSources[2].used,7);
    assert.equal(ui.trafficSources[3].remaining,8);
    assert.doesNotMatch(JSON.stringify(ui.trafficSources),/hidden|stale/);
    HttpUtil.get=async()=>{throw Error()};
    await ui.loadTrafficSources();
    assert.equal(ui.trafficError,true);
    assert.equal(ui.trafficSources.length,0);

    const accountMixin=vm.runInNewContext(source('model/inbound_health.js')+'\nInboundHealthMixin',{
        basePath:'/',themeSwitcher:{currentTheme:'dark'},document:{querySelector:()=>null},LanguageManager:{getLanguage:()=>'en-US'},
        fetch:async()=>({json:async()=>({success:true,obj:'token-for-original-account'})})
    });
    const accounts={...accountMixin.data(),...accountMixin.methods,accountsOpen:true,
        accountLoad:async()=>accounts.accountEdit({ID:2,Name:'other'})};
    let dialog;
    accounts.$confirm=options=>{dialog=options;};
    accounts.accountEdit({ID:1,Name:'original'});
    accounts.accountConfirm('rotate','New read token','effect');
    assert.equal(accounts.accountBusy,false);
    assert.match(dialog.title,/New read token · original/);
    assert.equal(dialog.okType,'danger');
    await dialog.onOk();
    assert.equal(accounts.accountDraft.ID,2);
    assert.equal(accounts.accountToken,'');
    accounts.accountSave=()=>assert.fail('the confirmed account is no longer open');
    await dialog.onOk();

    const picker={accountSearch:'',accountDraft:{Members:[950]},dbInbounds:[{protocol:'vless',tag:'in',
        clientStats:Array.from({length:1000},(_,i)=>({id:i+1,email:'user'+(i+1)}))}]};
    const options=()=>Array.from(accountMixin.computed.accountOptions.call(picker),o=>o.id);
    assert.equal(options().length,101);
    assert(options().includes(950));
    picker.accountSearch='USER77 ';
    assert.deepEqual(options(),[77,...Array.from({length:10},(_,i)=>770+i),950]);

    const list={...accountMixin.data(),...accountMixin.methods};
    let reply={success:false};
    const loader=vm.runInNewContext(source('model/inbound_health.js')+'\nInboundHealthMixin.methods.accountLoad',{HttpUtil:{get:async()=>reply}});
    await loader.call(list);
    assert(list.accountError && !list.accountLoading);
    reply={success:true,obj:[{ID:1}]};
    await loader.call(list);
    assert(!list.accountError && list.accounts.length===1);

    let page;
    vm.runInNewContext(source('subscription.js'), {
        Vue:function(opts){page=opts;}, themeSwitcher:{},URL,Base64:{decode:t=>Buffer.from(t,'base64').toString()},window:{innerWidth:360,location:{href:'https://example.org/'}},
        document:{getElementById:()=>({getAttribute:()=>''})}
    });
    const data=page.data;
    for(const [key,get] of Object.entries(page.computed)) Object.defineProperty(data,key,{get});
    Object.assign(data.app,{enabled:true,uploadByte:5,downloadByte:5,totalByte:10});
    data.app.subUrl='https://example.org/sub/a';
    data.exportFormat='sing-box';
    data.exportProfile='A&B';
    assert.equal(data.exportUrl,'https://example.org/sub/a?export=sing-box&profile=A%26B');
    assert.equal(data.isMobile,true);
    data.links=['vmess://'+Buffer.from('{"ps":"سرور"}').toString('base64'),'hysteria2://x@y:1?a=1#%D8%A2','tuic://a@b','vless://a@b#%zz','ss://a@b#Germany #2'];
    assert.deepEqual(Array.from(data.configs,c=>c.name),['سرور','آ','TUIC 3','VLESS 4','Germany #2']);
    const qrText=vm.runInNewContext(source('util/index.js')+'\nqrText',{window:{},document:{},navigator:{},axios:{},Vue:{}});
    assert.equal(Buffer.from(qrText('vless://a@b#آ'),'latin1').toString(),'vless://a@b#آ');
    assert.equal(qrText('x'.repeat(2953)).length,2953);
    assert.equal(qrText('x'.repeat(2954)),'');
    const withEndpoint=vm.runInNewContext(source('util/index.js')+'\nwarpWithEndpoint',{window:{},document:{},navigator:{},axios:{},Vue:{}});
    const warpOut={tag:'warp',settings:{mtu:1420,peers:[{publicKey:'p',endpoint:'a:1'}]},streamSettings:{sockopt:{domainStrategy:'ForceIPv4v6'},finalmask:{udp:[1]}}};
    const plain=JSON.parse(JSON.stringify(withEndpoint(warpOut,{endpoint:'b:2'})));
    assert.deepEqual(plain,{tag:'warp',settings:{mtu:1280,peers:[{publicKey:'p',endpoint:'b:2'}]},streamSettings:{sockopt:{domainStrategy:'ForceIPv4v6'}}});
    assert.deepEqual(JSON.parse(JSON.stringify(withEndpoint(warpOut,{endpoint:'b:2',mask:{udp:[2]}}))).streamSettings.finalmask,{udp:[2]});
    data.search='hysteria';
    assert.deepEqual(Array.from(data.shown,c=>c.name),['آ']);
    assert.equal(data.usedPercent,100);
    assert.equal(data.isActive,false);
    data.app.totalByte=0;
    assert.equal(data.isActive,true);
    data.app.expireMs=data.nowMs;
    assert.equal(data.isActive,false);
    data.app.expireMs=-1;
    assert.equal(data.isActive,true);
    data.app.enabled=false;
    const Vue = require('../web/assets/vue/vue.min.js');
    global.document = {createElement:()=>({get textContent(){return this.innerHTML;}})};
    const html = path => fs.readFileSync(__dirname+'/../web/html/'+path+'.html','utf8');
    // quic-go has no CUBIC: a server set to it runs New Reno
    assert.match(html('form/protocol/tuic'), /v-for="cc in \['bbr', 'new_reno'\]"/);
    // remarks reach this window from imported files, and form labels must follow the panel language
    assert.doesNotMatch(html('modals/inbound_info_modal'), /v-html/);
    for(const form of ['client','inbound','protocol/mtproto']) assert.doesNotMatch(html('form/'+form), /="[^"\[{(]*[\u0600-\u06ff]/);
    const template = html('inbounds');
    const section = template.slice(template.indexOf('<div v-if="loadingStates.fetched'),template.indexOf('<a-alert v-if="unreadable')).replace(/\{\{ i18n "([^"]+)" \}\}/g,'$1');
    const compile = content => Vue.compile('<div>'+content+'</div>',{delimiters:['[[',']]']});
    const textOf = node => [node.text,...(node.children||[]).map(textOf)].join(' ');
    const view = new Vue({...compile(section),mixins:[mixin],methods:{presetCreate(){},previewPresets(){},applyPresets(){}},data:()=>({
        presetOpen:true,presetBusy:false,presetProtocol:'vless',presetNetwork:'ws',presetPath:'/vpn',presetIds:[],presetRows:[],
        themeSwitcher:{currentTheme:'light'},loadingStates:{fetched:true},inboundView:'',reportView:false,directory:false,person:null,clientPicker:false,clientDestinations:[],
        SizeFormatter:{sizeFormat:n=>String(n)},dbInbounds:ui.dbInbounds
    })});
    assert.match(textOf(view._render()), /قالب‌های ورودی/);
    view.healthSteps=[{Check:'WS',State:'fail',Detail:'Invalid WebSocket upgrade'}];
    assert.match(textOf(view._render()), /2\s+· هشدار سهمیه.*Invalid WebSocket upgrade/s);
    view.fetchActivity=()=>{};
    view.quotaOpen=true;
    view.activity={Now:Date.now(),Rows:[{Email:'demo',Protocol:'mtproto',Count:2}],Hours:[{Protocol:'mtproto',Bytes:55,Hour:Math.floor(Date.now()/3600000)}]};
    assert.match(textOf(view._render()), /مصرف ساعتی.*mtproto · 55/s);
    assert.equal(view.sessionCount,2);
    const summary = html('settings/panel/subscription/subpage').match(/<section class="service-summary".*?<\/section>/s)[0]
        .replace(/\{\{ i18n "([^"]+)" \}\}/g,'$1');
    const subscriber = new Vue({...compile(summary),computed:page.computed,methods:page.methods,
        data:()=>({lang:'fa-IR',links:[],app:{enabled:true,totalByte:50,uploadByte:25,downloadByte:25},nowMs:100})});
    assert.match(textOf(subscriber._render()),/subscription.spent/);
    assert.match(html('settings/panel/subscription/subpage'),/<a-layout id="app"[^\n]* :dir="rtl \? 'rtl' : 'ltr'"/);
    assert.equal(subscriber.rtl,true);
    subscriber.app.totalByte=0;
    assert.match(textOf(subscriber._render()),/subscription.active/);
    assert.equal(data.isActive,false);
}
run().catch(error=>{console.error(error);process.exitCode=1;});

{
    const {protocolChart,sessionRates} = vm.runInNewContext(source('model/inbound_health.js') + '\n({protocolChart,sessionRates})');
    const chart = protocolChart([{Hour:0,Protocol:'tuic',Bytes:99},{Hour:1,Protocol:'mtproto',Bytes:8},
        {Hour:24,Protocol:'tuic',Bytes:4},{Hour:24,Protocol:'mtproto',Bytes:3}],24*3600000,'tuic');
    assert.equal(chart.bars.length,24);
    assert.equal(chart.bars[23].bytes,4);
    assert.equal(chart.totals[0].bytes,11);
    const monthOnly=protocolChart([],24*3600000,'',[{Protocol:'old'}]);
    assert.equal(monthOnly.totals[0].name,'old');
    assert.equal(monthOnly.totals[0].bytes,0);
    const rows=sessionRates({Now:1000,Rows:[{ID:'a',Up:20,Down:4},{ID:'b',Up:10,Down:12}]},
        {Now:4000,Rows:[{ID:'a',Up:50,Down:4},{ID:'b',Up:10,Down:18},{Email:'telegram',Count:4}]});
    assert.equal(rows[0].upRate,10);
    assert.equal(rows[1].downRate,2);
    assert.equal(rows[2].upRate,undefined);
    const flow={ID:'f',Flow:{Sample:1000},Up:0,Down:0};
    const measured=sessionRates({Rows:[flow]}, {Rows:[{...flow,Flow:{Sample:6000},Up:500}]});
    assert.equal(measured[0].upRate,100);
    assert.equal(sessionRates({Rows:measured},{Rows:measured})[0].upRate,100);
}

{
    const gostRates = vm.runInNewContext(source('model/inbound_health.js') + '\ngostRates');
    const sample=(Now,Generation,InputBytes)=>({Now,Gost:[{Name:'service',Identity:{User:'user',At:Now,Generation,InputBytes,OutputBytes:InputBytes*2}}]});
    const old=sample(1000,'abc',3), next=sample(4000,'abc',33);
    gostRates(old,next);
    assert.equal(next.Gost[0].Identity.upRate,10);
    assert.equal(next.Gost[0].Identity.downRate,20);
    for(const reset of [sample(7000,'xyz',50),sample(7000,'abc',2),sample(50000,'abc',50)]){
        gostRates(next,reset);
        assert.equal(reset.Gost[0].Identity.upRate,undefined);
    }
}
{
    const mixin = vm.runInNewContext(source('model/inbound_health.js') + '\nInboundHealthMixin');
    const ui={activity:{Periods:[{Protocol:'tuic',Daily:11,Monthly:25,FirstHour:5},{Protocol:'vless',Daily:7,Monthly:25,FirstHour:3}]}};
    const totals = () => mixin.computed.usagePeriods.call(ui);
    assert.equal(totals().daily,18);
    assert.equal(totals().monthly,50);
    assert.equal(totals().first,3*3600000);
    ui.chartProtocol='tuic';
    assert.equal(totals().monthly,25);
    ui.dbInbounds=[{protocol:'tuic',up:1,down:2},{protocol:'other',up:9,down:10}];
    assert.equal(mixin.computed.quotaReport.call(ui).inboundBytes,3);
    ui.quotaSearch='';ui.quotaScope='top';
    ui.quotaReport={rows:[{label:'low',parent:'A',ratio:1,used:5},{label:'high',parent:'B',ratio:0,used:10},{label:'inbound',used:90}]};
    assert.equal(mixin.computed.quotaRows.call(ui)[0].label,'high');
}
