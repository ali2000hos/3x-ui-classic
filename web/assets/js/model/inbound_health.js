// The list already belongs to this administrator. Keep account and inbound
// totals separate: counting both would double-count the same traffic.
function panelQuotas(inbounds, threshold, protocol, periods) {
    const rows = [];
    let inboundBytes = 0, clientBytes = 0;
    function add(item, parent) {
        const used = Math.max(0, Number(item.up)||0) + Math.max(0, Number(item.down)||0);
        const limit = Math.max(0, Number(item.total)||0);
        const ratio = limit ? used / limit : 0;
        rows.push({period:parent ? null : periods?.get(item.id),label:parent ? item.email : item.remark || item.tag || '#' + item.id,
            parent:parent ? parent.remark || parent.tag || '#' + parent.id : '',
            used,limit,ratio,warning:limit>0 && ratio*100 >= threshold});
        return used;
    }
    for (const inbound of inbounds) {
        if(protocol && inbound.protocol!==protocol)continue;
        inboundBytes += add(inbound);
        if (Array.isArray(inbound.clientStats)) for (const client of inbound.clientStats) clientBytes += add(client,inbound);
    }
    return {rows, inboundBytes,clientBytes,alerts:rows.filter(r=>r.warning).length};
}

function protocolChart(hours, now, protocol, periods=[]) {
    const first = Math.floor(now/3600000)-23;
    const bars = Array.from({length:24},(_,i)=>({at:(first+i)*3600000,bytes:0}));
    const totals = new Map(periods.map(r=>[r.Protocol,0]));
    for(const r of hours || []){
        const bar=bars[r.Hour-first];
        if(!bar) continue;
        totals.set(r.Protocol,(totals.get(r.Protocol)||0)+r.Bytes);
        if(!protocol || protocol===r.Protocol) bar.bytes+=r.Bytes;
    }
    const peak=Math.max(1,...bars.map(b=>b.bytes));
    return {bars,peak,totals:Array.from(totals,([name,bytes])=>({name,bytes})).sort((a,b)=>b.bytes-a.bytes)};
}

function gostRates(previous,report) {
    const elapsed=(report.Now-previous.Now)/1000;
    if(!(elapsed>0&&elapsed<15))return;
    const users=new Map((previous.Gost||[]).map(g=>[g.Name,g.Identity]));
    for(const g of report.Gost||[]){
        const id=g.Identity, old=users.get(g.Name);
        if(!id?.At||!old?.At||!id.Generation||id.Generation!==old.Generation||id.User!==old.User||
            id.InputBytes<old.InputBytes||id.OutputBytes<old.OutputBytes)continue;
        id.upRate=Math.round((id.InputBytes-old.InputBytes)/elapsed);
        id.downRate=Math.round((id.OutputBytes-old.OutputBytes)/elapsed);
    }
}

function sessionRates(previous,report) {
    const last=new Map((previous.Rows||[]).filter(r=>r.ID&&!r.Ended).map(r=>[r.ID,r]));
    return report.Rows.map(r=>{
        const old=last.get(r.ID);
        const elapsed=((r.Flow?.Sample??report.Now)-(old?.Flow?.Sample??previous.Now))/1000;
        if(r.Flow && old?.Flow && elapsed===0)return {...r,upRate:old.upRate,downRate:old.downRate};
        if(!old||r.Ended||!(elapsed>0&&elapsed<15)||r.Up<old.Up||r.Down<old.Down)return r;
        return {...r,upRate:(r.Up-old.Up)/elapsed,downRate:(r.Down-old.Down)/elapsed};
    });
}


const InboundHealthMixin = {
    data() {
        return {accountsOpen:false,accounts:[],accountLoading:false,accountError:false,accountSearch:'',accountDraft:null,accountToken:'',accountBusy:false,sessionsOpen:false,pastSessions:false,sessionSearch:'',activity:{Rows:[],Now:0},activityError:false,chartProtocol:'',healthBusy:false,healthTitle:'',healthSteps:[],healthOpen:false,
            trafficSources:[],trafficLoading:false,trafficError:false,quotaOpen:false,quotaScope:'all',quotaSearch:'',quotaThreshold:80};
    },
    watch:{
        inboundView(view,previous){
            this.trafficSources=[];
            if(view==='traffic'){
                this.loadTrafficSources();
                if(previous==='quotas')this.fetchActivity(true);
            }
        },
        pastSessions(on){if(on&&this.sessionsOpen)this.fetchActivity(true);},
        sessionsOpen(on){
            clearInterval(this._pollSessions);
            if(!on)this.activity.Rows=this.activity.Rows.filter(r=>!r.Flow);
            if(on){
                this.fetchActivity(true);
                this._pollSessions=setInterval(()=>this.fetchActivity(this.pastSessions),3000);
            }
        },
        quotaOpen(on){if(on)this.fetchActivity(true);},
    },
    beforeDestroy(){clearInterval(this._pollSessions);},
    computed: {
        accountOptions(){
            const q=this.accountSearch.trim().toLowerCase(), picked=new Set(this.accountDraft?.Members);
            let shown=0;
            // The select draws every option it gets, so list the members and the first 100 matches.
            return this.dbInbounds.flatMap(i=>Array.isArray(i.clientStats)?i.clientStats.filter(c=>c.id).map(c=>({id:c.id,label:c.email+' · '+i.protocol+' · '+(i.remark||i.tag)})):[])
                .filter(o=>picked.has(o.id) || o.label.toLowerCase().includes(q) && shown++<100);
        },
        accountProtocols(){return [...new Set(this.dbInbounds.map(i=>i.protocol).filter(Boolean))];},
        accountDetail(){return this.accounts.find(a=>a.ID===this.accountDraft?.ID);},
        sessionCount(){return this.activity.Rows.reduce((sum,r)=>sum+(r.Ended?0:r.Count),0);},
        sessionRows(){
            const q=this.sessionSearch.trim().toLowerCase();
            return this.activity.Rows.filter(r=>Boolean(r.Ended)===this.pastSessions&&
                (r.Email+' '+r.Protocol).toLowerCase().includes(q)).sort((a,b)=>(b.Ended||b.Started)-(a.Ended||a.Started));
        },
        usagePeriods() {
            const rows = (this.activity.Periods || []).filter(r => !this.chartProtocol || r.Protocol===this.chartProtocol);
            return rows.reduce((item,r) => ({
                daily:item.daily+r.Daily, monthly:item.monthly+r.Monthly,
                first:Math.min(item.first,r.FirstHour*3600000)
            }),{daily:0,monthly:0,first:Infinity});
        },
        usageChart(){return protocolChart(this.activity.Hours,this.activity.Now,this.chartProtocol,this.activity.Periods);},
        quotaReport() {
            const periods=new Map((this.activity?.InboundPeriods||[]).map(r=>[r.InboundID,r]));
            return panelQuotas(this.dbInbounds,this.quotaThreshold,this.chartProtocol,periods);
        },
        quotaRows() {
            const term=this.quotaSearch.trim().toLowerCase();
            return this.quotaReport.rows.filter(r =>
                (this.quotaScope==='all' || (this.quotaScope==='alerts' ? r.warning :
                 ['clients','top'].includes(this.quotaScope) ? r.parent : !r.parent)) &&
                (!term || (r.label+' '+r.parent).toLowerCase().includes(term))).sort((a,b)=>this.quotaScope==='top' ? b.used-a.used : b.ratio-a.ratio || b.used-a.used);
        },
    },
    methods:{
        async loadTrafficSources(){
            if(this.trafficLoading)return;
            this.trafficLoading=true;
            const results=await Promise.allSettled([
                HttpUtil.get('/panel/xray/getOutboundsTraffic'),
                HttpUtil.get('/panel/api/cores/flows'),
                HttpUtil.get('/panel/api/cores')
            ]);
            this.trafficLoading=false;
            if(this.inboundView!=='traffic')return;
            this.trafficError=results.some(r=>!r.value?.success);
            const [outbounds,flows,cores]=results.map(r=>r.value?.success?r.value.obj:null);
            // Provider quotas and process counters overlap listener traffic. Never add them together.
            this.trafficSources=[
                ...(outbounds||[]).map(o=>({name:'Xray · '+o.tag,up:o.up,down:o.down})),
                ...(flows||[]).map(f=>({name:'sing-box · #'+f.Inbound,up:f.Up,down:f.Down}))
            ];
            for(const i of cores?.Instances||[]){
                if(i.PlanSession && i.PlanLimit>0)this.trafficSources.push({name:'VPN · '+i.Name,used:i.PlanUsed,limit:i.PlanLimit});
                const u=i.FirefoxUsage;
                if(u && !u.unlimited)this.trafficSources.push({name:'Firefox VPN · '+i.Name,remaining:u.remaining_bytes,limit:u.limit_bytes});
            }
        },
        sessionDevices(email) {
            clientExtrasModal.open(email);
            clientExtrasModal.tab='devices';
        },
        async accountLoad(){
            this.accountLoading=true;
            const msg=await HttpUtil.get('/panel/api/inbounds/accounts');
            this.accountLoading=false;
            this.accountError=!msg?.success;
            if(msg?.success && Array.isArray(msg.obj))this.accounts=msg.obj;
        },
        confirmAction(title,content,okText,run,okType='danger'){
            this.$confirm({title,content,okText,okType,class:themeSwitcher.currentTheme,autoFocusButton:'cancel',
                cancelText:this.healthText('Cancel','انصراف'),onOk:run});
        },
        accountConfirm(action,label,effect){
            const d=this.accountDraft;
            this.confirmAction(label+' · '+d.Name,effect,label,()=>{if(this.accountDraft===d)return this.accountSave(action);},action==='reset'?'primary':'danger');
        },
        accountEdit(row){
            this.accountToken='';
            this.accountSearch='';
            this.accountDraft={ID:row?.ID||0,Name:row?.Name||'',Enabled:row?.Enabled??true,
                Quota:row?.Quota?row.Quota/1073741824:0,Expiry:row?.Expiry?new Date(row.Expiry).toISOString().slice(0,16):'',
                Protocols:row?.Protocols?.split(',')||[],SessionLimit:row?.SessionLimit||0,DeviceLimit:row?.DeviceLimit||0,
                Members:(row?.Clients||[]).map(c=>c.TrafficID)};
        },
        async accountSave(action){
            if(this.accountBusy)return;
            const d=this.accountDraft;
            this.accountBusy=true;
            this.accountToken='';
            try {
                const body=action==='save'?{...d,Action:action,Protocols:d.Protocols.join(','),
                    Quota:Math.round(d.Quota*1073741824),Expiry:d.Expiry?Date.parse(d.Expiry+'Z'):0}:{ID:d.ID,Action:action};
                const res=await fetch(basePath+'panel/api/inbounds/accounts',{method:'POST',credentials:'same-origin',mode:'same-origin',
                    headers:{'Content-Type':'application/json','X-Requested-With':'XMLHttpRequest','X-CSRF-Token':document.querySelector('meta[name="csrf-token"]')?.content||''},
                    body:JSON.stringify(body)});
                const msg=await res.json();
                if(!msg.success)throw Error(msg.msg||'Request failed');
                await this.accountLoad();
                if(this.accountDraft!==d)return;
                if(action==='rotate' && this.accountsOpen)this.accountToken=msg.obj;
                else if(action==='save'||action==='delete')this.accountDraft=null;
                this.$message.success(this.healthText('Policy updated','سیاست به‌روز شد'));
            }catch(e){this.$message.error(e.message);}
            finally{this.accountBusy=false;}
        },

        endGostConnections(g){
            const id=g.Identity;
            if(!id?.CurrentConns)return;
            this.confirmAction(this.healthText('Restart this dedicated SOCKS5 instance?','نمونهٔ اختصاصی SOCKS5 بازراه‌اندازی شود؟')+' '+g.Name+' · '+id.User,
                this.healthText('All its connections will close. The user can reconnect.','همهٔ اتصال‌های همین نمونه قطع می‌شوند. کاربر می‌تواند دوباره متصل شود.'),
                this.healthText('Restart','بازراه‌اندازی'),async()=>{
            try{
                await coreRequest({Action:'restart',Confirm:true,Instance:{Name:g.Name,Options:{disconnectUser:id.User,generation:id.Generation}}});
                await this.fetchActivity(false);
            }catch(e){this.$message.error(e.message);}
            });
        },
        closeSingFlow(row){
            this.confirmAction(this.healthText('Close this flow only?','فقط این جریان قطع شود؟'),this.healthText('The client may reconnect.','اتصال مجدد ممکن است.'),
                this.healthText('Close flow','قطع جریان'),async()=>{
            try{
                await coreRequest({Action:'closeFlow',Inbound:{id:row.Inbound},FlowID:row.ID,Confirm:true});
                await this.fetchActivity(false);
            }catch(e){this.$message.error(e.message);}
            });
        },
        async fetchActivity(history){
            if(this._activityBusy){
                if(history)this._pendingActivity=true;
                return;
            }
            this._activityBusy=true;
            try{
                const includeFlows=this.sessionsOpen||this.inboundView==='traffic';
                const msg=await HttpUtil.get('/panel/api/inbounds/activity'+(includeFlows?'?flows=1'+(history?'&history=1':''):(history?'?history=1':'')));
                if(!msg?.success||!Array.isArray(msg.obj?.Rows)) throw Error();
                const data=msg.obj;
                if(!this.sessionsOpen)data.Rows=data.Rows.filter(r=>!r.Flow);
                gostRates(this.activity,data);
                this.activity={...data,Rows:sessionRates(this.activity,data),Hours:history?data.Hours:this.activity.Hours,Periods:history?data.Periods:this.activity.Periods,
                    InboundPeriods:history?data.InboundPeriods:this.activity.InboundPeriods};
                this.activityError=false;
            }catch{this.activityError=true;this.activity={Rows:[],Now:0};}
            finally{this._activityBusy=false;
                if(this._pendingActivity){
                    this._pendingActivity=false;
                    if(this.sessionsOpen||this.quotaOpen)this.fetchActivity(true);
                }}
        },
        // Bytes before a limit from which usage counts as near it: the panel's setting, or the quota alert share while that is 0.
        usageMargin(total){return this.trafficDiff || (total||0)*(100-this.quotaThreshold)/100;},
        healthText(en,fa){return LanguageManager.getLanguage().startsWith('fa')?fa:en;},
        async checkListener(ib) {
            if(this.healthBusy)return;
            this.healthOpen=true;
            this.healthBusy=true;
            this.healthSteps=[];
            this.healthTitle=(ib.remark || ib.tag || ib.id)+' · '+ib.port;
            try {
                const msg=await HttpUtil.post('/panel/api/inbounds/health/'+ib.id);
                if(!msg?.success || !Array.isArray(msg.obj)) throw new Error();
                this.healthSteps=msg.obj;
            } catch {
                this.healthSteps=[{Check:'API',State:'fail',Detail:this.healthText('Check access and retry.','دسترسی را بررسی و دوباره تلاش کنید.')}];
            } finally { this.healthBusy=false; }
        },
    },
};
