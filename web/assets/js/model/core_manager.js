// Only edit the pending Xray template. Never save, restart or rewrite routes here.
const CoreOutbound = {
    inspect(template, instance) {
        const tag = instance.Smart ? 'smart-connection' : 'core-' + instance.Name;
        if (!Array.isArray(template?.outbounds) || !template.outbounds.length) return 'invalid';
        const found = template.outbounds.filter(o => o?.tag === tag);
        if (!found.length) return 'add';
        const o = found[0];
        const peers = o.settings?.servers ?? [o.settings];
        if(o.settings?.servers && ('address' in o.settings || 'port' in o.settings))return 'conflict';
        if (found.length !== 1 || o.protocol !== 'socks' || peers?.length !== 1 ||
            peers[0]?.address !== '127.0.0.1' || peers[0]?.port !== instance.Port) return 'conflict';
        const uses = value => {
            if (value === tag) return true;
            if (!value || typeof value !== 'object') return false;
            for (const [k,v] of Object.entries(value)) {
                if (['selector', 'subjectSelector'].includes(k) && Array.isArray(v) &&
                    v.some(prefix => tag.startsWith(prefix))) return true;
                if (uses(v)) return true;
            }
            return false;
        };
        // Changing the default outbound or implicitly removing a chain is unsafe.
        if (template.outbounds[0] === o || uses({...template, outbounds:template.outbounds.filter(t => t !== o)})) return 'linked';
        return 'remove';
    },
    change(template, instance) {
        const mode = this.inspect(template, instance);
        // A stopped smart listener may still have a removable draft outbound.
        if (!instance.Proxy && !(instance.Smart && mode === 'remove')) return false;
        const tag = instance.Smart ? 'smart-connection' : 'core-' + instance.Name;
        if (mode === 'add') {
            template.outbounds.push({tag, protocol:'socks',settings:{address:'127.0.0.1',port:instance.Port}});
        } else if (mode === 'remove') {
            template.outbounds = template.outbounds.filter(o => o?.tag !== tag);
        } else return false;
        return true;
    },
    psiphonOnly(kind,version) {
        return kind === 'aether' && version === 'v2.4.0';
    },
    draft(core, instance) {
        const options = {};
        for (const f of core.Fields || []) {
            options[f.Key] = f.Secret ? '' : (instance?.Options?.[f.Key] || f.Options?.[0] || '');
        }
        if (this.psiphonOnly(core.Kind,instance?.Version || core.Installed[0])) options.mode = 'psiphon';
        return {
            Kind:core.Kind, Name:instance?.Name || '', Version:instance?.Version || core.Installed[0],
            Port:instance?.Port || ({ipsec:4500,"openvpn-server":1194}[core.Kind]||0), AutoRestart:instance?.AutoRestart ?? true, Options:options,
        };
    },
};

const CoreConnection = {
    draft(config) {
        const c = config || {};
        return {
            Enabled:!!c.Enabled, Monitor:!!c.Monitor, Auto:!!c.Auto, Notify:!!c.Notify,
            Candidates:[...(c.Candidates || [])], Preferred:c.Preferred || '',
            Port:c.Port || 10808, Interval:c.Interval || 300,
        };
    },
    problem(c, instances, ct) {
        if (!c.Enabled) return '';
        if (!Number.isInteger(c.Port) || c.Port < 1024 || c.Port > 65535)
            return ct('Choose a local port from 1024 to 65535.','یک پورت محلی بین ۱۰۲۴ و ۶۵۵۳۵ انتخاب کنید.');
        if (instances.some(i => i.Port === c.Port))
            return ct('A core already uses this port.','این پورت قبلاً برای یک هسته انتخاب شده است.');
        if (c.Candidates.length < 1 || c.Candidates.length > 8 || new Set(c.Candidates).size !== c.Candidates.length ||
            c.Candidates.some(name => !instances.some(i => i.Name === name && i.Proxy)))
            return ct('Select 1–8 compatible instances.','بین ۱ تا ۸ نمونهٔ سازگار انتخاب کنید.');
        if (!c.Candidates.includes(c.Preferred))
            return ct('Select an output from the candidates.','یک خروجی از نمونه‌های انتخابی برگزینید.');
        if (c.Auto && (!c.Monitor || c.Candidates.length < 2))
            return ct('Automatic switching needs monitoring and at least two outputs.','تغییر خودکار به پایش و دست‌کم دو خروجی نیاز دارد.');
        if (c.Monitor && (!Number.isInteger(c.Interval) || c.Interval < 60 || c.Interval > 3600))
            return ct('Set an interval of 60–3600 seconds.','فاصلهٔ پایش باید بین ۶۰ و ۳۶۰۰ ثانیه باشد.');
        return '';
    },
    dailyMiB(c) {
        // Response bodies only. Handshakes and tunnel overhead are additional.
        return (Math.ceil(Math.ceil(86400 / c.Interval) * c.Candidates.length * 16 / 1024 * 100) / 100).toFixed(2);
    },
};

const PaqetForwards = {
    read(value) {
        const rows = value ? JSON.parse(value) : [];
        if (!Array.isArray(rows)) throw new Error('Invalid forwarding rules');
        return rows.map(({protocol,port,target}) => ({protocol,port,target}));
    },
    problem(rows, socksPort, ct) {
        if (rows.length > 32) return ct('Use at most 32 forwards.','حداکثر ۳۲ قانون انتقال مجاز است.');
        const used = new Set();
        for (const {protocol,port,target} of rows) {
            if (!['tcp','udp'].includes(protocol) || !Number.isInteger(port) || port < 1024 || port > 65535)
                return ct('Choose TCP or UDP and a local port from 1024 to 65535.','پروتکل TCP یا UDP و پورت محلی بین ۱۰۲۴ و ۶۵۵۳۵ را انتخاب کنید.');
            if (used.has(protocol + port) || port === socksPort)
                return ct('Duplicate forward or conflict with the SOCKS port.','قانون تکراری است یا با پورت SOCKS تداخل دارد.');
            used.add(protocol + port);
            const match = /^(?:\[[a-fA-F0-9:.]+\]|[a-zA-Z0-9.-]+):([1-9]\d{0,4})$/.exec(target);
            if (!match || +match[1] < 1 || +match[1] > 65535)
                return ct('Enter a destination like host:443 or [IPv6]:443.','مقصد را مانند host:443 یا [IPv6]:443 وارد کنید.');
        }
        return '';
    },
};

// The global Axios interceptor sends forms, while Core Manager takes JSON.
async function coreRequest(command) {
    const response = await fetch(basePath + 'panel/api/cores', {
        method:'POST',credentials:'same-origin',mode:'same-origin',
        headers:{'Content-Type':'application/json','X-Requested-With':'XMLHttpRequest',
            'X-CSRF-Token':document.querySelector('meta[name="csrf-token"]')?.content || ''},
        body:JSON.stringify(command),
    });
    const msg = await response.json();
    if (!response.ok || !msg.success) throw new Error(msg.msg || response.statusText);
    return msg;
}

// Fixed hash routes keep all Xray drafts in the same Vue instance.
const XrayNavigation = {
    data:()=>({xrayPane:'tpl-basic',xrayRoute:'basic',domainIndex:-1,coreFilters:new Map()}),
    beforeDestroy(){window.removeEventListener('hashchange',this.openXrayRoute);},
    methods:{
        changePage(key) {
            const route=key.slice(4);
            window.location.hash=route==='local'?'domains':route;
        },
        async openXrayRoute() {
            const hash=window.location.hash;
            let [route,target='']=hash.slice(1).split('=');
            try{target=decodeURIComponent(target);}catch{target='';}
            const index=/^(0|[1-9]\d*)$/.test(target)?Number(target):-1;
            const core=['core','cores','engines','maintenance','versions','instances','vpn','smart','forward','gost-reverse','audit'].includes(route);
            const local=['local','domains','domain','webserver','backups'].includes(route);
            const outbound=['add-outbound','outbound-test','outbound'].includes(route);
            const tab=core?'cores':local?'local':outbound?'outbound':
                ['basic','advanced','dns','routing','balancer','reverse'].includes(route)?route:'basic';
            if(this.xrayRoute==='config-tools' && route!=='config-tools')this.toolsOpen=false;
            if(['cores','instances','versions','audit'].includes(this.xrayRoute)){
                this.coreFilters.set(this.xrayRoute,{group:this.coreGroup,state:this.coreState,search:this.coreSearch});
            }
            this.xrayRoute=route;
            this.xrayPane='tpl-'+tab;
            this.coreTarget=route==='core'?target:'';
            this.coreSection=route==='core'||route==='maintenance'?'cores':core?route:'cores';
            const filters=this.coreFilters.get(route);
            this.coreGroup=filters?.group||'';
            this.coreState=filters?.state||'';
            this.coreSearch=filters?.search||'';
            const [provider,section]=route==='vpn'?target.split(':'):[];
            this.vpnTab=['accounts','profiles','active','servers'].includes(section)?section:'all';
            this.vpnFilter=/^[a-z0-9-]+$/.test(provider||'')?provider:'';
            this.coreDirectory=null;
            this.coreDetail='';
            this.coreTab(core && route!=='audit');
            if(route==='audit')this.coreDetails('audit');
            if(local){
                this.localSection=route==='webserver'?'server':route==='backups'?'backup':'sites';
                this.domainIndex=route==='domain'?index:-1;
                if(!this.localView)await this.localLoad();
                if(window.location.hash!==hash)return;
                if(this.localSection==='sites' && !this.localDomains)await this.localInspect('domains');
            }
            await this.$nextTick();
            if(window.location.hash!==hash)return;
            // on a phone the tab strip is a plain scroller, elsewhere Ant moves it
            if(window.innerWidth<=576)document.querySelector('.ant-tabs-tab-active')?.scrollIntoView({inline:'center',block:'nearest'});
            if(route==='domain' && index>=0)document.getElementById('local-domain-'+index)?.scrollIntoView({block:'center'});
            // these open a dialog: keep the hash free so that the same link works again and a reload opens nothing
            if(['config-tools','add-outbound','outbound'].includes(route))history.replaceState(history.state,'',route==='config-tools'?'#basic':'#outbound');
            if(route==='config-tools')this.toolsOpen=true;
            if(route==='advanced')this.changeCode();
            if(route==='add-outbound')this.addOutbound();
            if(route==='outbound' && index>=0 && this.templateSettings.outbounds?.[index])this.editOutbound(index);
            if(route==='outbound-test')document.getElementById('outbound-probes')?.scrollIntoView({block:'center'});
        },
    },
};

const CoreManagerMixin = {
    data() {
        return {
            coreFA:LanguageManager.getLanguage().startsWith('fa'), coreActive:false,
            coreData:{Cores:[],Instances:[]}, coreXray:{}, coreXrayBuild:null, coreBusy:false, coreFetching:false,
            coreGroup:'',coreState:'',coreTarget:'',coreSearch:'',vpnTab:'all',vpnFilter:'',coreDirectory:null,
            coreSection:typeof window!=='undefined' && window.location?.hash==='#vpn'?'vpn':'cores',coreProviderID:'',coreAccess:null,coreLogin:null,coreCountries:[],coreLocationSearch:'',coreLocationLoading:false,coreFileBusy:false, coreWaiting:'',
            coreForm:null, coreEditing:false, coreLog:'', corePreview:null, coreResult:'',
            coreDetail:'', coreRows:[], coreRowsLoading:false, coreError:'', coreSequence:0, coreConnectionForm:null, coreForwards:[],
        };
    },
    beforeDestroy() { clearInterval(this.coreTimer); this.coreCancelForm(); },
    computed:{
        corePlanMethod() {
            const o=this.coreForm?.Options;
            return this.coreForm?.Kind==='vpn' && (
                o.provider==='proton' && ['wireguard','wg-tcp'].includes(o.method) ||
                o.provider==='windscribe' && o.method==='wireguard');
        },
        corePlanLogin() { return this.corePlanMethod && !!this.coreLogin; },
        coreCanKeepSession() {
            return this.corePlanLogin && (!this.coreLogin.wind || !!this.coreData.WindscribeSessionLogin);
        },
        coreLoginKind() {
            const i=this.coreForm;
            if(!i)return '';
            if(this.corePlanMethod){
                if(this.coreEditing && !this.coreData.Instances.some(s=>s.Name===i.Name && s.PlanServers>0 && !s.PlanSession && !s.PlanPublic && !s.Enabled && !s.Running))return '';
                if(i.Options.provider==='proton' && this.coreData.ProtonLogin)return 'proton';
                if(i.Options.provider==='windscribe' && this.coreData.WindscribeWireGuardLogin)return 'windscribe';
                return '';
            }
            if(this.coreEditing)return '';
            if(i.Kind==='firefox' && i.Version==='v1.0.24')return 'firefox';
            if(i.Kind==='vpn' && i.Options.provider==='nord' && i.Options.method==='wireguard' && this.coreData.BrowserLogins?.includes('nord'))return 'nord';
            if(i.Kind==='vpn' && this.coreAccess && i.Options.method==='openvpn'){
                const id=i.Options.provider;
                if(id==='proton' && this.coreData.ProtonLogin)return id;
                if(id==='windscribe' && (this.coreData.WindscribeLogin || this.coreLogin?.wind))return id;
                if(['nord','surfshark'].includes(id) && this.coreData.BrowserLogins?.includes(id))return id;
            }
            return '';
        },
        coreLoginSecure() {
            const loc=globalThis.location;
            return !!globalThis.document?.querySelector?.('meta[name="csrf-token"]')?.content &&
                (loc?.protocol==='https:' || loc?.protocol==='http:' && ['localhost','127.0.0.1','[::1]'].includes(loc.hostname));
        },
        coreAccessKind() {
            if(this.corePlanLogin)return 'service';
            if(this.coreEditing || this.coreForm?.Kind!=='vpn')return '';
            const {provider,method}=this.coreForm.Options;
            if(provider==='vpngate')return 'public';
            if(provider==='nord' && method==='wireguard' && this.coreLogin)return 'service';
            if(provider==='mullvad')return 'device';
            if(provider==='windscribe' && ['socks5','http'].includes(method))return 'gateway';
            if(method==='openvpn' && ['surfshark','nord','torguard','proton','windscribe'].includes(provider)||method==='wireguard'&&provider==='torguard')return 'service';
            if(method==='v2ray')return 'subscription';
            if(['socks5','http','https','openconnect','ikev2'].includes(method))return 'endpoint';
            return '';
        },
        coreGeography(){
            const rows=Object.values(this.coreAccess?.locations||{});
            const country=this.coreForm?.Options?.country;
            return {country:[...new Set(rows.map(r=>r.Country).filter(Boolean))].sort(),
                city:[...new Set(rows.filter(r=>!country||country===r.Country).map(r=>r.City).filter(Boolean))].sort()};
        },
        coreVisibleRelays() {
            if(!this.coreAccess)return [];
            const {servers,search,relay}=this.coreAccess;
            const query=search.trim().toLowerCase();
            const shown=[];
            for(const host of servers){
                const row=this.coreAccess.locations?.[host];
                const {country,city}=this.coreForm.Options;
                if(row && !(this.corePlanLogin && this.coreEditing) && (country&&row.Country!==country||city&&row.City!==city))continue;
                if(!query||host.toLowerCase().includes(query)||this.coreAccess.labels?.[host]?.toLowerCase().includes(query)||row?.City?.toLowerCase().includes(query)||row?.Country?.toLowerCase().includes(query))shown.push(host);
                if(shown.length===100)break;
            }
            if(relay && !query && !shown.includes(relay) && servers.includes(relay))shown.unshift(relay);
            return shown;
        },
        coreAccountSources() {
            const o=this.coreForm?.Options;
            if(!this.coreAccess||this.coreLogin||this.coreAccessKind!=='service'||o?.method!=='openvpn')return [];
            return this.coreData.Instances.filter(i=>i.Kind==='vpn' && i.Options?.accountID && !i.Options.revoked && !i.Options.credentialSource &&
                i.Options.provider===o.provider && i.Options.method===o.method);
        },
        coreVisibleLocations() {
            const query=this.coreLocationSearch.trim().toLowerCase();
            return this.coreCountries.filter(name=>name.toLowerCase().includes(query));
        },
        coreProviders() {return this.coreData.Providers||[];},
        coreWSNet() {return this.coreData.WSNet;},
        coreWSNetActions() {
            const w=this.coreWSNet;
            if(!w)return [];
            const choices=[];
            for(const version of w.Versions||[]) {
                const active=version===w.Active;
                if(active && !w.Invalid || version===w.Previous && w.Installed?.includes(version))continue;
                const label=active?this.ct('Repair','ترمیم')
                    : version===w.Versions[0] && w.Active?this.ct('Update','به‌روزرسانی')
                    : w.Installed?.includes(version)?this.ct('Activate','فعال‌سازی'):this.ct('Install','نصب');
                choices.push({version,label,action:'wsnetInstall'});
            }
            if(w.Previous && w.Previous!==w.Active)
                choices.push({version:w.Previous,label:this.ct('Roll back to','بازگشت به'),action:'wsnetRollback'});
            return choices;
        },
        coreProvider() {
            if(this.coreProviderID)return this.coreProviders.find(p=>p.ID===this.coreProviderID);
            return this.coreForm?.Kind==='aether'?null:this.coreProviderFor(this.coreForm);
        },
        coreCatalog() {
            return this.coreData.Cores.filter(c=>{
                if(this.coreSection==='vpn')return this.coreProviders.some(p=>p.Kind===c.Kind);
                if(this.coreSection==='forward')return ['gost','paqet'].includes(c.Kind);
                if(this.coreSection==='gost-reverse')return c.Kind==='gost';
                if(this.coreSection==='engines')return ['gost','sing-box'].includes(c.Kind);
                if(this.coreSection!=='versions' && !this.coreTarget && ['vpn','firefox'].includes(c.Kind))return false;
                return this.coreMatchKind(c.Kind,c.Title);
            });
        },
        coreFilteredProviders(){
            return this.coreProviders.filter(p=>(!this.vpnFilter||p.ID===this.vpnFilter) &&
                (this.vpnTab!=='all'||this.coreMatches(p.Title,...p.Methods)));
        },
        coreVPNProfiles(){
            const groups=new Map();
            for(const i of this.coreData.Instances){
                const p=this.coreProviderFor(i);
                if(!p)continue;
                if(!groups.has(p.ID))groups.set(p.ID,[]);
                groups.get(p.ID).push(i);
            }
            return groups;
        },
        coreInstances() {
            return this.coreData.Instances.filter(i=>{
                const p=this.coreProviderFor(i), o=i.Options||{};
                if(this.coreSection==='vpn'){
                    if(!p || this.vpnFilter && this.vpnFilter!==p.ID)return false;
                    if(this.vpnTab==='active' && !i.Running || this.vpnTab==='accounts' && o.credentialSource)return false;
                }else if(this.coreSection==='forward'){
                    if(i.Kind!=='paqet' && !(i.Kind==='gost' && ['tcp','udp','rtcp','rudp'].includes(o.mode)))return false;
                }else if(this.coreSection==='gost-reverse'){
                    if(i.Kind!=='gost' || !['reverse','tunnel-server','tunnel-bind','tunnel-connect'].includes(o.mode))return false;
                }else if(this.coreSection==='engines' && !['gost','sing-box'].includes(i.Kind))return false;
                if(this.coreSection==='versions' && !this.coreMatchKind(i.Kind,this.coreBy(i.Kind).Title,i.Name))return false;
                if(this.coreTarget && this.coreTarget!==i.Name && this.coreTarget!==i.Kind)return false;
                const paused=this.corePaused('all') || this.corePaused(i.Kind);
                if(this.coreState==='running'&&!i.Running || this.coreState==='stopped'&&(i.Running || i.Enabled && !paused))return false;
                const failed=!paused && i.Enabled && !i.Running;
                if(this.coreState==='errors' && !(failed || this.coreBy(i.Kind).Missing || o.revoked || ['error','expired'].includes(i.PlanSyncStatus)))return false;
                return this.coreMatches(i.Name,i.Kind,this.coreBy(i.Kind).Title,p?.Title,o.method,o.mode,o.account,o.country,o.city);
            });
        },
        coreDirectoryMatches(){
            return this.coreDirectory?.rows.filter(r=>this.coreMatches(r))||[];
        },
        coreVisibleDirectory(){
            const end=(this.coreDirectory?.page||1)*100;
            return this.coreDirectoryMatches.slice(end-100,end);
        },
        coreAuditRows(){
            return this.coreRows.filter(r=>this.coreMatches(r.Actor,r.Section,r.Action,r.Result,r.Change));
        },
        corePending() {
            try {return JSON.parse(this.xraySetting);} catch {return null;}
        },
        coreSmart() {
            const status = this.coreData.Connection;
            const c = status?.Config;
            const active = !!c?.Enabled && !status.Error;
            // Bind failure can leave the service reporting defaults. Recover the old
            // port from the draft, still subject to all CoreOutbound ownership checks.
            const outbounds = this.corePending?.outbounds;
            const saved = !active && Array.isArray(outbounds)
                ? outbounds.find(o => o?.tag === 'smart-connection')?.settings : null;
            const previous=saved?.port ?? saved?.servers?.[0]?.port;
            const port = Number.isInteger(previous) && previous >= 1024 && previous <= 65535 ? previous : c?.Port;
            return {Smart:true, Proxy:active, Port:port};
        },
        coreProbeVolume() {
            const c = this.coreConnectionForm;
            return c && c.Interval >= 60 && c.Interval <= 3600 ? CoreConnection.dailyMiB(c) : '—';
        },
        coreCandidates() {
            return this.coreData.Instances.filter(i => i.Proxy && !this.coreBy(i.Kind).Missing);
        },
        coreFields() {
            if (!this.coreForm) return [];
            const i = this.coreForm;
            const fa = {
                role:['نقش'], interface:['رابط شبکه'], localIP:['آدرس رابط','IPv4 یا IPv6 بدون پورت'],
                gatewayMAC:['آدرس MAC دروازه'],
                peer:i.Kind==='paqet'?['سرور','IP:port یا [IPv6]:port']:['آدرس سرور UDP','فقط IP، پیش‌فرض 127.0.0.1'],
                listen:['آدرس شنود UDP','در حالت خالی فقط روی 127.0.0.1 گوش می‌دهد.'],
                peerPort:['پورت UDP سرور'], targetPort:['پورت سرویس مقصد','سرویس محلی باید احراز هویت و مصرف کاربران را مدیریت کند.'],
                domain:['نام دامنه'], dnsttCompat:['سازگاری با DNSTT'],
                key:['کلید مشترک','کلید تصادفی مشترک بین ۱۶ تا ۲۵۶ بایت'],
                conn:['تعداد اتصال‌ها','بین ۱ تا ۲۵۶، پیش‌فرض ۱'], mtu:['MTU در KCP','بین ۵۷۶ تا ۱۵۰۰، پیش‌فرض ۱۳۵۰'],
                sndwnd:['پنجرهٔ ارسال KCP','بین ۱ تا ۳۲۷۶۸، خالی برای پیش‌فرض نسخه'],
                rcvwnd:['پنجرهٔ دریافت KCP','بین ۱ تا ۳۲۷۶۸، خالی برای پیش‌فرض نسخه'],
                mode:i.Kind==='ipsec'?['حالت IPsec']:i.Kind === 'aether'?['حالت اتصال','در ترکیب X-over-Y خروجی نهایی X است.']:['حالت KCP'],
                exitCountry:['کشور خروجی Tor','کد دوحرفی مثل DE، مقدار XX برای قرعه‌کشی یک‌باره یا خالی برای انتخاب خودکار'],
                country:['کشور سایفون','کد دوحرفی مانند DE، خالی برای انتخاب خودکار'],
                psiphonMode:['نوع اتصال سایفون','فقط برای حالت‌های سایفون'],
                family:['نسخهٔ IP وارپ','پیش‌فرض IPv4 است.'],
            };
            if(['vpn','firefox'].includes(i.Kind))Object.assign(fa,{
                account:['برچسب حساب','عنوان قابل نمایش، بدون اطلاعات محرمانه'],
                city:['برچسب شهر'], country:i.Kind==='firefox'?['کشور','کد دوحرفی یا fastest']:['برچسب کشور'],
                method:['پروتکل'],profile:['فایل پیکربندی'],extra:['اطلاعات اتصال یا انتقال'],
            });
            if(i.Kind==='gost') Object.assign(fa,{
                mode:['نوع سرویس'],bind:['آدرس شنود','پیش‌فرض 127.0.0.1'],allow:['شبکه‌های مجاز','برای شنود غیرمحلی فهرست CIDR با جداکنندهٔ کاما الزامی است.'],
                targets:['مقصدها','حداکثر ۳۲ نشانی host:port با جداکنندهٔ کاما'],strategy:['انتخاب مقصد'],host:['نام دقیق میزبان HTTP'],
                peer:['همتای GOST','برای همتای بیرونی TLS معتبر لازم است. برای تونل محلی نشانی 127.0.0.1:port سرویس tunnel-server را وارد کنید.'],
                tunnelID:['شناسهٔ تونل','در tunnel-bind و tunnel-connect یک UUID یکسان با حروف کوچک وارد کنید. شناسه جای رمز را نمی‌گیرد.'],
                liveTargets:['به‌روزرسانی زندهٔ مقصدها','برای تغییر مقصدها بدون راه‌اندازی دوباره، از ابتدا on را انتخاب کنید.'],username:['نام کاربری'],password:['رمز عبور'],
                upload:['آپلود سرویس (KiB/s)'],download:['دانلود سرویس (KiB/s)'],connections:['سقف اتصال هم‌زمان'],rate:['اتصال جدید در ثانیه'],metricsPort:['پورت محلی آمار','اختیاری، فقط روی 127.0.0.1'],
            });
            return (this.coreBy(i.Kind)?.Fields || []).filter(f => {
                if(this.coreLogin && f.Key==='profile')return false;
                if(i.Kind==='vpn'){
                    if(['provider','accountID','credentialSource','revoked','plan'].includes(f.Key))return false;
                    if(this.coreAccess?.source && f.Key==='account')return false;
                    if(i.Options.credentialSource && ['profile','extra'].includes(f.Key))return false;
                    if(this.coreAccess && ['profile','extra'].includes(f.Key))return false;
                    if(i.Options.provider==='vpngate')return f.Key==='method'; // the server choice fills the rest
                    if(f.Key==='extra')return ['stealth','wstunnel','openvpn','openconnect','lwo','quic','udp2tcp','wg-tcp','shadowsocks'].includes(i.Options.method);
                }
                if(i.Kind==='gost'){
                    const mode=i.Options.mode, remote=['rtcp','rudp','tunnel-bind'].includes(mode), socks=mode==='socks5';
                    const relay=mode==='tunnel-server', connect=mode==='tunnel-connect';
                    if(['bind','allow'].includes(f.Key)) return !remote && !socks && !relay;
                    if(['targets','strategy'].includes(f.Key)) return !socks && !relay && !connect;
                    if(f.Key==='liveTargets') return ['tcp','udp','rtcp','rudp','reverse'].includes(mode);
                    if(f.Key==='host') return mode==='reverse';
                    if(f.Key==='tunnelID') return mode==='tunnel-bind' || connect;
                    if(f.Key==='peer') return remote || connect;
                    if(['username','password'].includes(f.Key)) return remote || socks || relay || connect;
                    if(f.Key==='connections') return mode!=='udp';
                }
                if (i.Kind === 'paqet' && f.Key === 'forward') return false;
                if (i.Kind === 'paqet' && f.Key === 'peer') return i.Options.role === 'client';
                if (i.Kind === 'aether') {
                    if (['country','psiphonMode'].includes(f.Key)) return i.Options.mode.includes('psiphon');
                    if (f.Key === 'family') return i.Options.mode !== 'psiphon';
                }
                return true;
            }).map(f => this.coreFA && fa[f.Key] ? {...f,Label:fa[f.Key][0],Hint:fa[f.Key][1] || f.Hint} : f);
        },
        coreLogRows() {
            return this.coreData.Instances.find(i => i.Name === this.coreLog)?.Events || [];
        },
    },
    methods:{
        ct(en,fa) { return this.coreFA ? fa : en; },
        coreChoose(names) {
            const c = this.coreConnectionForm;
            c.Candidates = names;
            if (!names.includes(c.Preferred)) c.Preferred = names[0] || '';
            if (names.length < 2) c.Auto = false;
        },
        coreMonitor(enabled) {
            this.coreConnectionForm.Monitor = enabled;
            if (!enabled) this.coreConnectionForm.Auto = false;
        },
        coreConfigure() {
            this.coreConnectionForm = CoreConnection.draft(this.coreData.Connection.Config);
        },
        async coreSaveConnection() {
            const c = this.coreConnectionForm;
            const error = CoreConnection.problem(c, this.coreData.Instances, this.ct);
            if (error) return this.$message.error(error);
            const payload = CoreConnection.draft(c);
            if ((!payload.Monitor || !payload.Enabled) && (payload.Interval < 60 || payload.Interval > 3600))
                payload.Interval = this.coreData.Connection.Config.Interval || 300;
            if (!payload.Enabled && (payload.Port < 1024 || payload.Port > 65535))
                payload.Port = this.coreData.Connection.Config.Port || 10808;
            const mode = this.coreLink(this.coreSmart);
            if (mode !== 'add' && (!payload.Enabled || payload.Port !== this.coreSmart.Port || (!this.coreSmart.Proxy && mode === 'conflict'))) {
                return this.$message.error(this.ct(
                    'Remove the smart-connection outbound from the Xray draft and save it before disabling or changing the listener.',
                    'پیش از غیرفعال‌سازی یا تغییر پورت، خروجی smart-connection را از پیش‌نویس Xray حذف کنید و قالب را ذخیره کنید.'));
            }
            if (await this.coreSend('connection',payload,true)) this.coreConnectionForm = null;
        },
        coreMatches(...values){
            return !this.coreSearch || values.join(' ').toLowerCase().includes(this.coreSearch.trim().toLowerCase());
        },
        coreMatchKind(kind,title,name=''){
            if(this.coreTarget && this.coreTarget!==kind)return false;
            const group=['xray','sing-box','gost'].includes(kind)?'proxy':
                /^(aether|paqet|trusttunnel|mieru)/.test(kind)?'tunnel':
                ['openvpn-server','ipsec','vpn','firefox','wireguard'].includes(kind)?'vpn':
                this.coreDNS(kind)?'dns':kind==='telemt'?'telegram':'other';
            return (!this.coreGroup || this.coreGroup===group) && this.coreMatches(kind,title,name);
        },
        coreFieldOptions(f) {
            if(f.Key!=='mode')return f.Options;
            if(this.coreProvider)return this.coreProvider.Methods;
            if(this.coreForm.Kind==='gost' && !this.coreEditing){
                if(this.coreSection==='forward')return f.Options.filter(m=>['tcp','udp','rtcp','rudp'].includes(m));
                if(this.coreSection==='gost-reverse')return f.Options.filter(m=>m==='reverse'||m.startsWith('tunnel-'));
            }
            return f.Options;
        },
        coreNewInstance(c) {
            this.coreEdit(c);
            if(c.Kind==='gost' && this.coreSection==='gost-reverse')this.coreForm.Options.mode='reverse';
        },
        coreChooseVPN(tab,id=''){
            if(this.xrayRoute==='vpn' && (tab!==this.vpnTab || id!==this.vpnFilter)){
                const key=id+(tab==='all'?'':':'+tab);
                window.history?.pushState(null,'',key?'#vpn='+key:'#vpn');
            }
            this.vpnTab=tab;
            this.vpnFilter=id;
            this.coreSearch='';
            this.coreDirectory=null;
        },
        coreDirectoryMethods(p){
            return p.Methods.filter(m=>p.ID==='mullvad'||p.ID==='firefox'||
                m==='openvpn' && ['proton','windscribe','surfshark','nord','torguard','express','vpngate'].includes(p.ID)||
                m==='wireguard' && ['nord','torguard','express'].includes(p.ID));
        },
        async coreBrowse(p,method,profile){
            if(profile && (!this.coreLoginSecure || !profile.PlanServers || profile.PlanPublic))return;
            if(!profile && !this.coreDirectoryMethods(p).includes(method))return;
            const state=this.coreDirectory={label:p.Title+' · '+(profile?.Name||method),rows:[],loading:true,page:1,
                profile:profile?.Name,updated:profile?.PlanUpdated,account:profile?.Options.accountID,session:profile?.PlanSession};
            this.coreSearch='';
            try{
                const command=profile?{Action:'planLocations',Confirm:true,Login:{},Instance:{Kind:'vpn',Name:profile.Name,Options:{accountID:profile.Options.accountID}}}
                    :{Action:'providerRelays',Confirm:true,Format:'locations',Instance:{Kind:p.Kind,Options:{provider:p.ID,method}}};
                const msg=await coreRequest(command);
                if(this.coreDirectory!==state)return;
                state.rows=JSON.parse(msg.obj).filter(r=>!r.Methods||r.Methods.includes(method))
                    .map(r=>typeof r==='string'?r:[r.Country,r.City,r.Label,r.Host].filter(Boolean).join(' · ')).filter(Boolean);
            }catch(e){if(this.coreDirectory===state)this.$message.error(e.message);}
            finally{state.loading=false;}
        },
        coreBy(kind) {
            // A restored instance can outlive its driver. Keep stop, events and deletion available.
            return this.coreData.Cores.find(c => c.Kind === kind) ||
                {Kind:kind,Title:kind,Missing:true,Installed:[],Fields:[],Network:false};
        },
        async coreDetails(section) {
            this.coreDetail = section;
            this.coreRows = [];
            this.coreRowsLoading = true;
            const msg = await HttpUtil.get('/panel/api/cores/' + section);
            if (section !== this.coreDetail) return;
            this.coreRowsLoading = false;
            if (!msg.success) return this.$message.error(msg.msg);
            this.coreRows = msg.obj || [];
        },
        corePaused(kind) {
            return !!this.coreData.Maintenance?.[kind];
        },
        corePause(kind) {
            const on = !this.corePaused(kind);
            this.coreConfirm(on?'maintenanceOn':'maintenanceOff',{Kind:kind},
                on ? this.ct('Start maintenance','شروع تعمیرات') : this.ct('End maintenance','پایان تعمیرات'));
        },
        coreDNS(kind) {return /^(dnstt|slipstream|vaydns|masterdns)-(client|server)$/.test(kind);},
        coreDNSProbe(i,mode) {
            if (mode==='tls') {
                const host=window.prompt(this.ct('TLS certificate name of the destination service','نام گواهی TLS سرویس مقصد'))?.trim();
                if(!host) return;
                mode+=':'+host;
            }
            return this.coreSend('dnsHealth',{Name:i.Name,Options:{probe:mode}});
        },
        coreSyncStatus(status) {
            switch(status){
            case 'ok':return this.ct('Updated','به‌روز شد');
            case 'busy':return this.ct('Syncing…','در حال همگام‌سازی…');
            case 'error':return this.ct('Sync failed','همگام‌سازی ناموفق بود');
            case 'expired':return this.ct('Session expired. Sign out locally, then sign in again.','نشست منقضی شده است. در پنل خارج شوید و دوباره وارد شوید.');
            default:return this.ct('No sync yet','هنوز همگام نشده است');
            }
        },
        corePlanAction(i,action,hours) {
            if(!this.coreLoginSecure || !i.PlanSession && !i.PlanPublic || this.coreBusy || i.PlanSyncStatus==='busy')return;
            const instance={Kind:'vpn',Name:i.Name,Options:{accountID:i.Options.accountID||''}};
            const submit=()=>this.coreSend(action,instance,true,null,action==='planSchedule'?{SyncHours:hours}:{});
            if(action==='planLogout' && i.PlanSession){
                this.$confirm({title:this.ct('Sign out','خروج از حساب')+' · '+i.Name,
                    content:this.ct('Remove the saved session and stop syncing on this panel? The WireGuard key and saved server list remain.','نشست ذخیره‌شده حذف و همگام‌سازی در این پنل متوقف شود؟ کلید WireGuard و فهرست سرورها باقی می‌مانند.'),
                    okText:this.ct('Sign out','خروج از حساب'),cancelText:this.ct('Cancel','انصراف'),onOk:submit});
            }else if(i.PlanSyncStatus!=='expired' && (action==='planSync' || action==='planSchedule' && [0,1,6,12,24].includes(hours)))return submit();
        },
        corePlanTime(seconds) { return seconds>0 ? IntlUtil.formatDate(seconds*1000) : ''; },
        coreStatus(i) {
            if (this.corePaused('all') || this.corePaused(i.Kind)) return this.ct('Maintenance','تعمیرات');
            if (this.coreBy(i.Kind).Missing) return this.ct('Driver unavailable','هسته پشتیبانی نمی‌شود');
            if (!i.Enabled) return this.ct('Stopped','متوقف');
            if (!i.Running) return i.Retry ? this.ct('Retry scheduled','تلاش مجدد') : this.ct('Offline','قطع');
            if (i.Kind==='sing-box') return i.Ready ? this.ct('API listening','API در حال شنود') : this.ct('Checking API','در حال بررسی API');
            if (!i.Proxy && this.coreBy(i.Kind).HasReadiness) return i.Ready ? this.ct("Listener ready","شنونده آماده است") : this.ct("Checking listener","در حال بررسی شنونده");
            if (!i.Proxy) return this.ct('Running','در حال اجرا');
            return i.Ready ? this.ct('SOCKS ready','آمادهٔ اتصال') : this.ct('Waiting for SOCKS','در انتظار اتصال');
        },
        coreTab(active) {
            clearInterval(this.coreTimer);
            this.coreActive = active;
            if (!active) return;
            this.coreRefresh();
            this.coreTimer = setInterval(() => {
                if (!document.hidden && !this.coreBusy && !this.coreFetching && !this.coreError) this.coreRefresh();
            }, 6000);
        },
        async coreRefresh() {
            this.coreFetching = true;
            const seq = ++this.coreSequence;
            try {
                const [msg,status,build] = await Promise.all([
                    HttpUtil.get('/panel/api/cores'),HttpUtil.get('/panel/api/server/status'),
                    HttpUtil.get('/panel/api/server/xrayBuild'),
                ]);
                if (seq !== this.coreSequence) return;
                if (!msg.success || !msg.obj) {
                    this.coreDirectory=null;
                    this.coreError = msg.msg || this.ct('Unable to load cores','دریافت اطلاعات ناموفق بود');
                    return;
                }
                this.coreError = '';
                const x = msg.obj;
                x.Cores.sort((a,b) => Number(b.Kind==='sing-box') - Number(a.Kind==='sing-box') || a.Kind.localeCompare(b.Kind));
                x.Instances.sort((a,b) => a.Name.localeCompare(b.Name));
                const directory=this.coreDirectory;
                if(directory?.profile && !x.Instances.some(i=>i.Name===directory.profile && i.PlanServers &&
                    !i.Options.revoked && i.Options.accountID===directory.account && i.PlanUpdated===directory.updated &&
                    i.PlanSession===directory.session))this.coreDirectory=null;
                this.coreData = x;
                this.coreXray = status.obj?.xray || {};
                this.coreXrayBuild = build.success ? build.obj : null;
            } finally { if (seq === this.coreSequence) this.coreFetching = false; }
        },
        coreSwitchXray() {
            const build = this.coreXrayBuild;
            if (this.coreBusy || !build) return;
            const rollback = build.selected === 'quota';
            if (!rollback && (build.selected !== 'official' || !build.available)) return;
            this.$confirm({
                title: rollback ? this.ct('Restore official Xray?', 'بازگشت به Xray رسمی؟')
                    : this.ct('Use the Hysteria 2 build?', 'فعال‌سازی بیلد اصلاح‌شدهٔ Hysteria 2؟') + ' ' + build.version,
                content: (build.running
                    ? this.ct('Xray will restart and disconnect all active Xray users.', 'Xray دوباره راه‌اندازی می‌شود و اتصال تمام کاربران فعال آن قطع می‌شود.')
                    : this.ct('Xray will remain stopped until started.', 'Xray تا زمان راه‌اندازی متوقف می‌ماند.'))
                    + (rollback ? '' : this.ct(' Return to the official build before updating Xray.', ' پیش از به‌روزرسانی Xray به بیلد رسمی برگردید.')),
                okText:this.ct('Confirm','تأیید'), cancelText:this.ct('Cancel','انصراف'),
                onOk: async () => {
                    if (this.coreBusy) return;
                    const current = this.coreXrayBuild;
                    if (!current || current.selected !== build.selected || current.running !== build.running ||
                        (!rollback && (!current.available || current.version !== build.version))) {
                        return this.$message.error(this.ct('Xray changed. Review the current state and try again.', 'وضعیت Xray تغییر کرد. دوباره بررسی و تأیید کنید.'));
                    }
                    this.coreBusy = true;
                    try {
                        const reply = await HttpUtil.post('/panel/api/server/xrayBuild/' + (rollback ? 'official' : 'quota'), {confirmed:true});
                        if (reply.success && !reply.msg) this.$message.success(this.ct('Done','انجام شد'));
                        await this.coreRefresh();
                    } finally {
                        this.coreBusy = false;
                    }
                },
            });
        },
        coreProviderFor(i) {
            if(!i)return null;
            const o=i.Options||{};
            const id=i.Kind==='aether'?(o.mode==='psiphon'?'psiphon':'warp'):i.Kind==='vpn'?o.provider:i.Kind;
            return this.coreProviders.find(p=>p.Kind===i.Kind&&p.ID===id);
        },
        corePortal(p) {
            if(!p?.Portal)return '';
            if(p.ID==='torguard' && this.coreAccessKind==='service')return 'https://torguard.net/managecredentials.php';
            if(p.ID==='windscribe' && this.coreForm?.Options?.method==='openvpn')return 'https://windscribe.com/getconfig/openvpn';
            try{
                const url=new URL(p.Portal);
                return url.protocol==='https:'&&!url.username&&!url.password?url.href:'';
            }catch{return '';}
        },
        // the server describes a provider in English only
        coreProviderLimit(p) {
            return this.coreFA && {
                mullvad:'LWO نسخهٔ ۱ و ۲. نشانی مبهم‌سازی‌شده باید با رلهٔ انتخابی یکی باشد. SOCKS داخلی به تونل متصل نیاز دارد.',
                proton:'OpenVPN با اعتبارنامهٔ سرویس. WG TCP نشانی جداگانه می‌خواهد. ProTun و Stealth در دسترس نیستند.',
                windscribe:'HTTP و SOCKS5 به درگاه محلی و جداگانهٔ برنامهٔ Windscribe نیاز دارند که از قبل وارد حساب شده باشد و فقط هنگام اتصال اشتراک‌گذاری کند. IKEv2 به درگاه محلی جداگانه نیاز دارد. Stealth و WStunnel آزمایشی‌اند و نشانی مجاز TLS، گواهی عمومی منطبق و پروفایل OpenVPN TCP می‌خواهند.',
                surfshark:'OpenVPN با اعتبارنامهٔ سرویس. IKEv2 به درگاه محلی جداگانه نیاز دارد. Dausos در دسترس نیست. NoBorders و Camouflage روش انتقال مستقل نیستند.',
                nord:'WireGuard سازگار با NordLynx، OpenVPN، SOCKS یا درگاه جداگانهٔ IKEv2. بدون NordWhisper.',
                express:'از خروجی دستی مجاز استفاده کنید. Lightway، Turbo و کلیدهای تحت مدیریت برنامه در دسترس نیستند.',
                torguard:'اعتبارنامهٔ سرویس VPN برای WireGuard یا OpenVPN. V2Ray نشانی اشتراک HTTPS یا لینک اشتراک‌گذاری می‌پذیرد. محدودیت‌های پلن اعمال می‌شود.',
                vpngate:'بدون حساب. سرورهای پروژهٔ دانشگاه تسوکوبا در ژاپن و افراد داوطلب.',
                custom:'فقط پروفایل‌هایی که خودتان وارد می‌کنید.',
                firefox:'کلاینت غیررسمی Arman. VPN داخلی Firefox که از Mozilla VPN جداست. فقط پورت‌های وب TCP. روش انتقال انتخابی ممکن است تغییر کند.',
            }[p.ID] || p.Limit;
        },
        coreProfileHelp(p) {
            if(p.ID==='vpngate')return this.ct('No account needed. To change the country or renew the list of relays, create a new profile and delete this one.','حساب نمی‌خواهد. برای عوض کردن کشور یا تازه کردن فهرست سرورها، پروفایل تازه بسازید و این یکی را حذف کنید.');
            if(p.Kind==='aether')return this.ct('Managed by Aether. No account file needed.','با Aether مدیریت می‌شود و به فایل حساب نیاز ندارد.');
            if(p.Kind==='firefox')return this.ct('Use scripts/firefox-profile.sh locally. Import its private JSON file. Never upload browser sessions or passwords.','ابزار scripts/firefox-profile.sh را روی دستگاه خود اجرا و فایل خصوصی JSON را وارد کنید. رمز و نشست مرورگر را وارد نکنید.');
            if(!p.Portal)return this.ct('Import your own authorized client configuration.','پیکربندی مجاز کلاینت خود را وارد کنید.');
            return this.ct('Sign in on the provider site, complete 2FA there and export the selected client profile. Only import service credentials. Never enter website passwords or verification codes here.','در سایت ارائه‌دهنده وارد شوید، تأیید دومرحله‌ای را همان‌جا انجام دهید و فایل پروتکل انتخابی را بگیرید. فقط اطلاعات اتصال سرویس را وارد کنید. رمز سایت و کد تأیید را اینجا ننویسید.');
        },
        coreProfileHint(key,mode) {
            if(['stealth','wstunnel'].includes(mode))return key==='extra'?'JSON · endpoint (IPv4:port), serverName, username, password':this.ct('Experimental · TCP .ovpn with verified server identity. The outer TLS certificate must match serverName.','آزمایشی · پروفایل TCP با هویت معتبر سرور. گواهی بیرونی باید با serverName مطابقت داشته باشد.');
            if(key==='extra')return ({
                lwo:'JSON · {"version":2} · v1 default · endpoint (host:port) · '+this.ct('optional','اختیاری'),
                shadowsocks:'JSON · endpoint (host:port), password',
                quic:'JSON · endpoint (host:port), hostname, token, caPEM ('+this.ct('optional','اختیاری')+')',
                udp2tcp:'JSON · endpoint (host:port)',
                'wg-tcp':'JSON · endpoint (host:port)',
            })[mode]||this.ct('Service credentials JSON · username, password','اطلاعات اتصال سرویس در قالب JSON · username, password');
            if(mode.startsWith('firefox-'))return 'JSON · refresh_token';
            if(mode==='v2ray')return this.ct('Up to 32 share links, one per line. Multiple links use URLTest.','حداکثر ۳۲ لینک، هر کدام در یک سطر. چند لینک با URLTest انتخاب می‌شوند.');
            if(['socks5','http','https','ikev2'].includes(mode))return 'JSON · server (host:port), username, password';
            if(mode==='openconnect')return 'JSON · server (https://…), flavor, tls';
            if(mode==='openvpn')return this.ct('OpenVPN .ovpn with embedded certificates','فایل .ovpn با گواهی‌های درون‌خطی');
            return this.ct('WireGuard .conf with one peer','فایل WireGuard با یک همتا');
        },
        async coreCreateProvider(id,method,onCreated) {
            if(!this.coreProviders.length)await this.coreRefresh();
            const p=this.coreProviders.find(p=>p.ID===id);
            if(!p)return this.$message.error(this.ct('Unknown provider','ارائه‌دهنده پیدا نشد'));
            const c=this.coreBy(p.Kind);
            const allowed=v=>!this.coreLimited(c.Kind,v)||id==='psiphon';
            const version=c.Installed.find(allowed);
            if(!version){
                const release=c.Versions?.find(allowed);
                if(!release)return this.$message.error(this.ct('No verified build for this host.','نسخهٔ سازگار موجود نیست.'));
                let wanted=true; // Cancel also works while the download runs
                return this.$confirm({title:p.Title+' · '+c.Title+' '+release,onCancel:()=>{wanted=false;},
                    content:this.ct('Install the verified build before creating this profile?','برای ایجاد پروفایل، نسخهٔ تأییدشده نصب شود؟'),
                    okText:this.ct('Install','نصب'),cancelText:this.ct('Cancel','انصراف'),
                    onOk:async()=>{if(await this.coreSend('install',{Kind:c.Kind,Version:release},true) && this.coreBy(c.Kind).Installed.includes(release) && wanted)
                        await this.coreCreateProvider(id,method,onCreated);},
                });
            }
            this.coreEdit(c);
            const i=this.coreForm;
            i.Version=version;
            this.coreProviderID=id;
            this._coreCreated=onCreated;
            if(p.Kind==='vpn')i.Options.provider=id;
            i.Options[p.Kind==='aether'?'mode':'method']=p.Methods.includes(method)?method:p.Methods[0];
            this.coreStartAccess(!!this.coreAccessKind);
        },
        // "Add exit" of a VPN: the form of Core Manager, then started, with its outbound in the draft.
        async coreAddExit(id) {
            await this.coreRefresh(); // before the new page: it refreshes too and would drop this answer
            if(this.coreError)return this.$message.error(this.coreError);
            const tor=id==='tor' && this.coreBy(id);
            window.location.hash=tor?'cores':'vpn='+id;
            const start=async name=>{
                const find=()=>this.coreData.Instances.find(i=>i.Name===name);
                if(!find())await this.coreRefresh();
                const i=find();
                if(!i)return this.$message.error(this.ct('Created. Start it here and add its outbound.','ساخته شد. آن را همین‌جا روشن و خروجی‌اش را اضافه کنید.'),8);
                // the panel starts Tor only with the settings that were confirmed
                await this.coreSend('start',tor?{Name:name,Kind:i.Kind,Port:i.Port,Options:{exitCountry:i.Options.exitCountry}}:{Name:name},true);
                const now=find(); // after a slow first start the panel goes on trying
                if(now?.Enabled && this.coreLink(now)==='add')this.coreToggleLink(now);
            };
            if(!tor)return this.coreCreateProvider(id,'',start);
            if(!tor.Installed.length)return this.$message.error(this.ct('Install the "tor" package on the server first.','ابتدا بستهٔ tor را روی سرور نصب کنید.'),8);
            this.coreEdit(tor);
            this._coreCreated=start;
        },
        coreStartAccess(enabled) {
            if(this.coreLogin)this.coreLoginMode(false);
            this.coreResetAccess(enabled);
        },
        coreResetAccess(enabled) {
            this.coreEndImport();
            const o=this.coreForm.Options;
            if(this.coreForm.Kind!=='vpn')return;
            o.profile=o.extra='';
            this.coreAccess=enabled && this.coreAccessKind?{allowTGRegistration:false,refreshSubscription:false,locations:{},source:'',username:'',password:'',secret:'',relay:'',protonManual:false,protonAlternate:'',udpPort:null,labels:{},servers:[],loading:false,search:'',updated:''}:null;
        },
        coreLoginMode(enabled) {
            const a=this.coreLogin;
            this.coreLogin=null;
            clearTimeout(this._loginPoll);
            clearTimeout(this._loginExpiry);
            if(a) {
                a.url=a.email=a.password=a.answer=a.code='';
                if(a.id)this.coreLoginRequest(a,{ID:a.id,Cancel:true}).catch(()=>{});
                a.id='';
            }
            const kind=this.coreLoginKind;
            if(this.corePlanMethod && !this.coreEditing && (a||enabled)){
                this.coreForm.Options.country=this.coreForm.Options.city='';
            }
            if(this.coreAccess && kind==='proton' && !this.corePlanMethod){
                this.coreAccess.username=this.coreAccess.password='';
                this.coreForm.Options.extra='';
            }else if(this.coreAccess && (a || kind))this.coreResetAccess(true);
            if(!enabled || !this.coreLoginSecure || !kind)return;
            this.coreEndImport();
            const {Kind,Version}=this.coreForm;
            const wind=kind==='windscribe', instance={Kind,Version};
            if(this.corePlanMethod && this.coreEditing)Object.assign(instance,{Name:this.coreForm.Name,Port:this.coreForm.Port});
            if(Kind==='vpn')instance.Options={provider:kind,method:this.coreForm.Options.method};
            this.coreForm.Options.profile='';
            this.coreLogin={kind,wind,keep:false,sync:false,hours:6,browser:['nord','surfshark'].includes(kind),instance,id:'',url:'',step:'',email:'',password:'',answer:'',code:'',captcha:'',loading:false};
            if(this.corePlanMethod || kind==='nord' && instance.Options.method==='wireguard')this.coreResetAccess(true);
        },
        coreLoginRequest(a,Login) {
            return coreRequest({Action:a.kind+'Login',Confirm:true,Instance:a.instance,Login});
        },
        coreAuthorizationURL(kind,address) {
            try {
                const url=new URL(address);
                if(url.protocol!=='https:' || url.username || url.password || url.port)return '';
                if(kind==='nord' && url.hostname==='api.nordvpn.com' && /^\/v1\/users\/oauth\/login-redirect$/.test(url.pathname) && /^\?attempt=[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(url.search))return url.href;
                if(kind==='surfshark' && /(^|[.])surfshark[.]com$/.test(url.hostname))return url.href;
            }catch{}
            return '';
        },
        coreExchangeValid(answer) {
            const prefix='nordvpn://login?';
            if(answer.startsWith(prefix)){
                if(answer.length>1024 || answer.includes('#'))return false;
                const params=new URLSearchParams(answer.slice(prefix.length));
                if(params.getAll('exchange_token').length!==1 || params.getAll('action').length>1)return false;
                for(const [key,value] of params)if(key!=='exchange_token' && (key!=='action'||value!=='login'))return false;
                answer=params.get('exchange_token');
            }
            return /^[A-Za-z0-9+/_-]{40,200}={0,2}$/.test(answer);
        },
        corePlanSignIn() {
            const login=this.coreLogin;
            if(!this.corePlanLogin || this.coreEditing || !login.wind || login.id)return this.coreLoginSignIn();
            if(!this.coreForm.Name.trim())return this.$message.error(this.ct('Enter the profile name first.','ابتدا نام پروفایل را وارد کنید.'));
            this.$confirm({title:this.ct('Register a WireGuard device?','دستگاه WireGuard ثبت شود؟'),
                content:this.coreAccessHelp(), okText:this.ct('Sign in','ورود'),cancelText:this.ct('Cancel','انصراف'),
                onOk:()=>{if(this.coreLogin===login)return this.coreLoginSignIn();}});
        },
        async coreLoginSignIn() {
            const a=this.coreLogin;
            if(!a || a.loading || a.step==='done' || !this.coreLoginSecure)return;
            if(this.corePlanLogin && !a.id){
                if(!this.coreForm.Name.trim())return this.$message.error(this.ct('Enter the profile name first.','ابتدا نام پروفایل را وارد کنید.'));
                Object.assign(a.instance,{Name:this.coreForm.Name,Port:Number(this.coreForm.Port||0)});
            }
            const login=a.id?{ID:a.id}:{};
            if(!a.id && this.coreCanKeepSession && a.keep){
                login.KeepSession=true;
                login.SyncHours=a.sync?a.hours:0;
            }
            if(!a.browser && (!a.id || a.wind)) {
                if(!a.email || !a.password || a.step==='need_totp' && !a.code)return;
                login.Email=a.email;
                login.Password=a.password;
                if((a.wind || a.kind==='proton') && a.code)login.Code=a.code;
            }
            if(a.step==='need_captcha' || !a.wind && a.id && a.step!=='working'){
                login.Answer=['need_email_link','approve'].includes(a.step)?'confirmed':a.answer.trim();
                if(!login.Answer)return;
                if(a.kind==='surfshark' && a.step==='need_totp' && !/^[0-9]{6}$/.test(login.Answer)){
                    a.answer='';
                    return this.$message.error(this.ct('Enter the six-digit authenticator code.','کد شش‌رقمی برنامهٔ احراز هویت را وارد کنید.'));
                }
                if(a.step==='exchange' && !this.coreExchangeValid(login.Answer)){
                    a.answer='';
                    return this.$message.error(this.ct('Enter the one-time exchange code or nordvpn://login link.','کد یک‌بارمصرف یا نشانی nordvpn://login را وارد کنید.'));
                }
            }
            if(!a.id) {
                this._loginExpiry=setTimeout(()=>{
                    if(this.coreLogin!==a)return;
                    this.coreLoginMode(true);
                    this.$message.error(this.ct('Sign-in expired. Try again.','مهلت ورود به پایان رسید. دوباره تلاش کنید.'));
                },240000);
            }
            if(!a.wind)a.email='';
            a.password=a.answer=a.code='';
            a.loading=true;
            try {
                const {ID,Step,Captcha,URL:address}=JSON.parse((await this.coreLoginRequest(a,login)).obj);
                if(this.coreLogin!==a) {
                    if(ID && ID!==login.ID)this.coreLoginRequest(a,{ID,Cancel:true}).catch(()=>{});
                    return;
                }
                if(!ID || !a.wind && a.id && a.id!==ID)throw Error();
                a.id=ID;
                const steps={
                    nord:['exchange','done'],surfshark:['approve','need_totp','done'],proton:['done'],
                    windscribe:['need_totp','need_captcha','done'],
                    firefox:['need_totp','need_captcha','working','need_email_code','need_email_link','need_unblock_code','done'],
                }[a.kind];
                if(!steps.includes(Step))throw Error();
                if(Step==='approve' || Step==='exchange'){
                    a.url=this.coreAuthorizationURL(a.kind,address||a.url);
                    if(!a.url)throw Error();
                }else a.url='';
                if(Step==='need_captcha' && (typeof Captcha!=='string' || Captcha.length>524288 ||
                    (a.wind?!/^[\t\r\n -~]+$/.test(Captcha):!/^data:image\/(png|jpeg);base64,[A-Za-z0-9+/]+=*$/.test(Captcha))))throw Error();
                a.captcha=Step==='need_captcha'?Captcha:'';
                a.step=Step;
                if(Step==='working')this._loginPoll=setTimeout(()=>{if(this.coreLogin===a)this.coreLoginSignIn();},1500);
                if(Step==='done'){
                    a.email='';
                    if(a.instance.Kind==='firefox')await this.coreLoadCountries();
                    else if(a.kind!=='proton' || !this.coreAccess.updated && !this.coreAccess.relay)await this.coreLoadRelays();
                }
            }catch(e){
                if(this.coreLogin===a){
                    this.coreLoginMode(true);
                    this.$message.error(e.message||this.ct('Sign-in failed.','ورود ناموفق بود.'));
                }
            }finally{a.loading=false;}
        },
        async coreLoadCountries() {
            const form=this.coreForm, login=this.coreLogin;
            const options={method:form.Options.method};
            if(form.Kind==='vpn')options.provider=form.Options.provider;
            if(this.coreLocationLoading)return;
            this.coreLocationLoading=true;
            try {
                const msg=await coreRequest({Action:'providerRelays',Confirm:true,Instance:{Kind:form.Kind,Options:options}});
                if(this.coreForm===form && this.coreLogin===login)this.coreCountries=JSON.parse(msg.obj);
            }catch(e){if(this.coreForm===form)this.$message.error(e.message);}
            finally{if(this.coreForm===form)this.coreLocationLoading=false;}
        },
        coreLocationChange(key,value){
            const o=this.coreForm.Options;
            o[key]=value;
            if(key==='country')o.city='';
            this.coreAccess.relay=this.coreAccess.search='';
        },
        coreToggleProtonRelay() {
            const a=this.coreAccess;
            [a.relay,a.protonAlternate]=[a.protonAlternate,a.relay];
            a.protonManual=!a.protonManual;
            a.search='';
        },
        coreRelayLabel(host) {
            const row=this.coreAccess.locations?.[host];
            return [this.coreAccess.labels?.[host],row?.Country,row?.City,host].filter(Boolean).join(' · ');
        },
        coreCountryName(code) {
            try{return new Intl.DisplayNames([LanguageManager.getLanguage()],{type:'region'}).of(code);}catch{return '';}
        },
        async coreLoadRelays() {
            const a=this.coreAccess, {provider,method}=this.coreForm.Options;
            if(!a || a.loading)return;
            a.loading=true;
            try {
                const command={Action:'providerRelays',Confirm:true,Instance:{Kind:'vpn',Options:{provider,method}}};
                if(['nord','torguard','proton','windscribe'].includes(provider) && this.coreAccessKind==='service')command.Format='locations';
                if(this.coreLogin && (provider!=='proton'||this.corePlanLogin)){
                    if(this.coreLogin.step!=='done')return;
                    command.Instance=this.coreLogin.instance;
                    command.Login={ID:this.coreLogin.id};
                }
                const secret=a.secret;
                if(this.coreAccessKind==='subscription')command.Access={Secret:secret.trim()};
                const msg=await coreRequest(command);
                if(this.coreAccess!==a||command.Access && secret!==a.secret)return;
                let list=JSON.parse(msg.obj);
                if(provider==='mullvad')list=list.filter(r=>r.Methods.includes(method));
                const detailed=list[0]?.Host && (command.Format==='locations'||provider==='mullvad');
                if(detailed){
                    a.locations=Object.fromEntries(list.filter(r=>r.Country||r.City).map(r=>[r.Host,r]));
                    a.labels=Object.fromEntries(list.map(r=>[r.Host,r.Label]));
                    list=list.map(r=>r.Host);
                }
                if(this.corePlanLogin && (!detailed || list.some(h=>typeof h!=='string'||!h))){
                    a.servers=[]; a.relay=''; a.locations={}; a.updated='';
                    return this.$message.error(this.ct('No authorized servers available. Sign in again.','سرور مجاز پیدا نشد. دوباره وارد شوید.'));
                }
                if(provider==='proton' && !this.corePlanLogin){
                    if(!Array.isArray(list)||!list.length)return this.$message.error(this.ct('No compatible relay','مقصد سازگار پیدا نشد'));
                    if(!a.updated){
                        a.protonAlternate=a.relay;
                        if(!list.includes(a.relay))a.relay='';
                    }
                }
                a.servers=!detailed && provider==='windscribe'?list.flatMap(s=>[s+'/udp',s+'/tcp']):list;
                if(provider==='vpngate')a.labels=Object.fromEntries(list.map(c=>[c,this.coreCountryName(c)]));
                a.search='';
                a.updated=new Date().toLocaleTimeString();
                if(!a.protonManual&&a.relay&&!a.servers.includes(a.relay)&&!(provider==='nord'&&/^auto(\/(tcp|udp))?$/.test(a.relay))){
                    this.$message.warning(this.ct('Previous server no longer listed. Check selection.','سرور قبلی در فهرست نیست. انتخاب را بررسی کنید.'));
                }
                if(!a.servers.length)this.$message.error(this.ct('No compatible relay','مقصد سازگار پیدا نشد'));
            }catch(e){if(this.coreAccess===a)this.$message.error(e.message);}
            finally{a.loading=false;}
        },
        coreAccessHelp() {
            if(this.coreAccessKind==='public')return this.ct('No account or password. Auto uses the relays of the project itself, in Japan. Volunteers run the relays of a chosen country, so these can be slow or disappear. Whoever runs a relay can see traffic that is not encrypted, and VPN Gate logs your server address and the site names for three months or more.','حساب و رمز نمی‌خواهد. گزینهٔ Auto سرورهای خود پروژه در ژاپن را به کار می‌برد. اگر کشور انتخاب کنید، سرورها را افراد داوطلب اداره می‌کنند و ممکن است کند باشند یا قطع شوند. گردانندهٔ سرور می‌تواند ترافیک رمزنشده را ببیند و VPN Gate نشانی سرور شما و نام سایت‌ها را سه ماه یا بیشتر نگه می‌دارد.');
            if(this.coreForm.Options.method==='ikev2')return this.ct('Start the isolated IKEv2 Compose tunnel first. Enter only the local SOCKS credentials and 127.0.0.1:11080. TCP only.','ابتدا تونل مستقل IKEv2 را با Compose راه‌اندازی کنید. فقط نام کاربری و رمز SOCKS محلی و آدرس 127.0.0.1:11080 را وارد کنید. فقط TCP.');
            if(this.corePlanLogin){
                const notice=this.coreEditing
                    ?this.ct('Sign in with the same account to update permitted servers and reuse the device key. Keep the existing location for routes pinned to a country or city.','برای به‌روزرسانی سرورهای مجاز و استفاده از کلید فعلی با همان حساب وارد شوید. برای مسیرهای وابسته به کشور یا شهر، موقعیت فعلی را حفظ کنید.')
                    :this.coreLogin.wind
                        ?this.ct('Signing in through WSNet registers a WireGuard device and may consume a key slot even if you cancel. Remove unused keys at Windscribe. Personal use only.','ورود با WSNet یک دستگاه WireGuard ثبت می‌کند. حتی در صورت لغو ممکن است یک جایگاه کلید مصرف شود. کلیدهای اضافی را در Windscribe حذف کنید. فقط برای استفادهٔ شخصی.')
                        :this.ct('Saving registers a persistent WireGuard certificate that may count toward the Proton device limit. Revoke unused certificates at Proton.','ذخیرهٔ پروفایل یک گواهی ماندگار WireGuard ثبت می‌کند که ممکن است سهمیهٔ دستگاه Proton را مصرف کند. گواهی‌های اضافی را در Proton لغو کنید.');
                if(this.coreCanKeepSession && this.coreLogin.keep)return notice+' '+this.ct('Only use a trusted panel. This host receives your password and 2FA code. Saving keeps connection keys, the server list and a reusable session with account access. Sign out before replacing the session or deleting this profile.','فقط از پنل مورد اعتماد استفاده کنید. این میزبان رمز و کد دومرحله‌ای شما را دریافت می‌کند. با ذخیره، کلیدهای اتصال، فهرست سرورها و نشستی با دسترسی به حساب نگهداری می‌شوند. پیش از تعویض نشست یا حذف پروفایل از حساب خارج شوید.');
                return notice+' '+this.ct('Only use a trusted panel. This host receives your password and 2FA code. Saving keeps connection keys and the plan server list. The login session is temporary. Sign in again to update the list.','فقط از پنل مورد اعتماد استفاده کنید. این میزبان رمز و کد دومرحله‌ای شما را دریافت می‌کند. کلیدهای اتصال و فهرست سرورهای پلن ذخیره می‌شوند. نشست ورود موقت است. برای به‌روزرسانی فهرست دوباره وارد شوید.');
            }
            if(this.coreLogin?.kind==='nord' && this.coreForm.Options.method==='wireguard')return this.ct('Experimental NordLynx-compatible WireGuard. Browser approval authorizes importing your VPN device key into this panel. Choose a listed server.','WireGuard سازگار با NordLynx و آزمایشی است. با تأیید مرورگر، کلید دستگاه VPN در پنل وارد می‌شود. از فهرست سرور انتخاب کنید.');
            if(this.coreLogin?.kind==='proton')return this.ct('Experimental. Only use a trusted panel. This host receives your Proton account password and optional 2FA code for temporary account access. It requests session revocation after retrieving OpenVPN credentials. Saving keeps those credentials, never your Proton password. The public Gluetun list loads without login data.','آزمایشی است. فقط از پنل مورد اعتماد استفاده کنید. سرور پنل برای دسترسی موقت به حساب، رمز Proton و در صورت نیاز کد دومرحله‌ای شما را دریافت می‌کند. پس از دریافت اطلاعات OpenVPN، درخواست لغو نشست می‌فرستد. فقط اطلاعات OpenVPN ذخیره می‌شود و رمز Proton نگهداری نمی‌شود. فهرست عمومی Gluetun بدون ارسال اطلاعات ورود دریافت می‌شود.');
            if(this.coreLogin?.browser)return this.ct('Experimental browser sign-in. Enter your password only on the provider website. Never paste cookies or account tokens. Saving keeps generated OpenVPN credentials.','ورود آزمایشی با مرورگر. رمز خود را فقط در سایت ارائه‌دهنده وارد کنید. کوکی یا توکن حساب را اینجا وارد نکنید. با ذخیرهٔ پروفایل، اطلاعات تولیدشدهٔ OpenVPN نگهداری می‌شود.');
            if(this.coreLogin?.wind)return this.ct('Personal use only. The WSNet helper receives your login details. Windscribe may suspend accounts for data center use, sharing or automation. Saving keeps generated OpenVPN credentials.','فقط برای استفادهٔ شخصی. ابزار WSNet اطلاعات ورود را دریافت می‌کند. Windscribe ممکن است حساب را به دلیل استفاده در مرکز داده، اشتراک‌گذاری یا خودکارسازی تعلیق کند. با ذخیرهٔ پروفایل، اطلاعات تولیدشدهٔ OpenVPN نگهداری می‌شود.');
            if(this.coreAccessKind==='service' && this.coreForm.Options.provider==='windscribe')return this.ct('Sign in and complete 2FA on Windscribe. Select Get credentials in the OpenVPN generator. Enter only the generated OpenVPN username and password.','در سایت Windscribe وارد شوید و تأیید دومرحله‌ای را انجام دهید. در بخش OpenVPN روی Get credentials بزنید و فقط نام کاربری و رمز تولیدشده را وارد کنید.');
            if(this.coreAccessKind==='gateway')return this.ct('Complete login and 2FA in Windscribe. Use only a preconfigured isolated gateway, active only while connected. Keep it private. Enter the loopback address and port.','ورود و تأیید دومرحله‌ای را در برنامهٔ Windscribe انجام دهید. فقط از درگاه ایزوله‌ای استفاده کنید که هنگام قطع VPN خاموش شود و دسترسی عمومی نداشته باشد. نشانی محلی و پورت را وارد کنید.');
            if(this.coreAccessKind==='device')return this.ct('Personal use only. Confirming registers one new Mullvad device. The account number is used once. Remove unused devices in your Mullvad account.','فقط برای استفادهٔ شخصی. تأیید شما یک دستگاه تازه در Mullvad ثبت می‌کند. شمارهٔ حساب فقط برای همین درخواست است. دستگاه اضافی را در حساب خود حذف کنید.');
            if(this.coreForm.Options.provider==='torguard' && this.coreAccessKind==='service'){
                const hint=this.ct('Use the VPN username and password from the TorGuard app. Billing credentials may differ. Complete website 2FA on TorGuard only.','نام کاربری و رمز VPN برنامهٔ TorGuard را وارد کنید. مشخصات حساب مالی ممکن است فرق کند. تأیید دومرحله‌ای سایت را فقط در TorGuard انجام دهید.');
                if(this.coreForm.Options.method==='wireguard' && this.coreAccess?.allowTGRegistration)
                    return hint+this.ct(' VPN credentials are saved encrypted. Auto and Anti-403 can register up to three additional keys per 10 minutes per account while running. Check device limits and remove unused keys at TorGuard.','اطلاعات ورود VPN رمزگذاری و ذخیره می‌شود. در زمان اجرای پنل، Auto و Anti-403 می‌توانند برای هر حساب حداکثر سه کلید اضافی در ۱۰ دقیقه ثبت کنند. محدودیت دستگاه و حذف کلیدهای اضافی را در TorGuard بررسی کنید.');
                return this.coreForm.Options.method==='wireguard'?hint+this.ct(' Confirmation registers a WireGuard key. The password is not saved.',' با تأیید شما کلید WireGuard ثبت می‌شود. رمز ذخیره نمی‌شود.'):hint;
            }
            if(this.coreAccessKind==='subscription')return this.ct('Authorize in the provider portal and paste the HTTPS subscription URL. By default only the retrieved links are saved.','در سایت سرویس وارد شوید و لینک HTTPS اشتراک را وارد کنید. در حالت پیش‌فرض فقط لینک‌های دریافتی ذخیره می‌شوند.');
            return this.ct('Complete login and 2FA with your provider. Use only service credentials for this protocol. Never enter your website password or a verification code. Saving does not verify connectivity.','ورود و تأیید دومرحله‌ای را در سایت ارائه‌دهنده انجام دهید. فقط اطلاعات اتصال مخصوص این پروتکل را وارد کنید. رمز سایت و کد تأیید را وارد نکنید. ذخیره، اتصال را تأیید نمی‌کند.');
        },
        coreAccessDraft(draft,a) {
            const {username,password}=a, relay=a.relay.trim(), secret=a.secret.trim();
            const o=draft.Options;
            const location=a.locations?.[relay];
            if(location&&!a.protonManual && !(this.corePlanLogin && this.coreEditing)){
                if(o.country&&o.country!==location.Country||o.city&&o.city!==location.City)return null;
                if(location.Country)o.country=location.Country;
                if(location.City)o.city=location.City;
            }
            if(o.provider==='nord'&&Object.keys(a.locations||{}).length&&(o.country||o.city)&&(!relay||relay.startsWith('auto')))return null;
            if(a.loading || (a.updated && !a.protonManual && relay && !a.servers.includes(relay) &&
                !(o.provider==='nord' && /^auto(\/(tcp|udp))?$/.test(relay))))return null;
            switch(this.coreAccessKind) {
                case 'public':return {Relay:relay};
                case 'device':
                    if(!/^[0-9]{16}$/.test(secret.replaceAll(' ','')))return null;
                    return {Relay:o.method==='lwo' && a.udpPort?relay+':'+a.udpPort:relay,Secret:secret};
                case 'service':
                    if(a.source && !this.coreLogin){
                        const src=this.coreAccountSources.find(i=>i.Name===a.source);
                        if(!src || !relay && o.provider!=='nord')return null;
                        o.account=src.Options.account||src.Name;
                        delete o.extra;
                        return {Relay:relay,Source:a.source};
                    }
                    if(this.coreLogin){
                        delete o.extra;
                        if(this.corePlanLogin){
                            if(!a.servers.length || (relay && !a.servers.includes(relay)) || this.coreLogin.instance.Name!==draft.Name)return null;
                            if(this.coreEditing)return false;
                            if(!relay && (o.country || o.city))return null;
                            return {Relay:relay};
                        }
                        return relay && (o.provider==='proton' || a.servers.includes(relay))?{Relay:relay}:null;
                    }
                    if(!username||!password||o.provider!=='nord'&&!relay)return null;
                    o.extra=JSON.stringify({username,password});
                    if(o.provider==='torguard' && o.method==='wireguard' && a.allowTGRegistration)return {Relay:relay,AllowTGRegistration:true};
                    return {Relay:relay};
                case 'subscription':
                    if(!secret.startsWith('https://'))return null;
                    return {Secret:secret,Relay:relay,...(a.refreshSubscription?{RefreshSubscription:true}:{})};
                case 'gateway':
                    if(!relay)return null;
                    o.profile=JSON.stringify({server:relay});
                    return false;
                case 'endpoint':
                    if(!relay||!!username!==!!password)return null;
                    if(o.method==='ikev2' && (!username||!/^127[.]0[.]0[.]1:[0-9]{4,5}$/.test(relay)))return null;
                    if(o.method==='openconnect'){
                        if(!username||!relay.startsWith('https://'))return null;
                        o.profile=JSON.stringify({server:relay});
                        o.extra=JSON.stringify({username,password});
                    }else o.profile=JSON.stringify({server:relay,username,password});
                    return false;
                default:return null;
            }
        },
        coreCancelForm() {
            this.coreLoginMode(false);
            this.coreAccess=null;
            this.coreCountries=[];
            this.coreLocationSearch='';
            this.coreLocationLoading=false;
            this.coreEndImport();
            this.coreForm=null;
            this.coreProviderID='';
            this._coreCreated=null;
            this.coreFileBusy=false;
        },
        coreChangeMethod(value) {
            if(!this.coreEditing&&!this.coreBusy&&value!==this.coreForm.Options.method){
                const o=this.coreForm.Options;
                this.coreEndImport();
                this.coreLoginMode(false);
                o.method=value;
                o.profile='';
                if('extra' in o)o.extra='';
                this.coreStartAccess(!!this.coreAccessKind);
            }
        },
        coreEndImport(state='') {
            clearTimeout(this._coreWatchTimer);
            this._coreWatch=null;
            this.coreWaiting=state;
        },
        coreWatchType(p,method) {
            if(typeof window==='undefined'||!window.isSecureContext||!window.showDirectoryPicker||!p?.Portal||p.ID==='vpngate')return '';
            if(p.Kind==='firefox')return '.json';
            if(['openvpn','stealth','wstunnel'].includes(method))return '.ovpn';
            return ['wireguard','wg-tcp','lwo','udp2tcp','shadowsocks','wg-socks','quic'].includes(method)?'.conf':'';
        },
        async coreWaitForExport() {
            const form=this.coreForm, method=form.Options.method, ext=this.coreWatchType(this.coreProvider,form.Options.method);
            if(!ext||this.coreFileBusy)return;
            this.coreEndImport('select');
            const started=Date.now(), watch=this._coreWatch={};
            const current=()=>this._coreWatch===watch && form===this.coreForm;
            try{
                const dir=await window.showDirectoryPicker({mode:'read'});
                // Only watch an explicitly selected, empty folder for one new export.
                for await(const entry of dir.values()) {
                    if(current())this.coreEndImport('folder');
                    return;
                }
                if(!current())return;
                this.coreWaiting='waiting';
                const poll=async()=>{
                    if(!current())return;
                    try{
                        if(Date.now()-started>=600000)return this.coreEndImport('expired');
                        let selected;
                        for await(const entry of dir.values()){
                            if(!current())return;
                            if(entry.kind!=='file'||!entry.name.toLowerCase().endsWith(ext))continue;
                            if(selected)return this.coreEndImport('folder');
                            selected=entry;
                        }
                        if(!current())return;
                        if(!selected){
                            this._coreWatchTimer=setTimeout(poll,1500);
                            return;
                        }
                        const file=await selected.getFile();
                        if(!current())return;
                        this.coreEndImport();
                        this.$confirm({title:this.ct('Import the new profile?','پروفایل تازه وارد شود؟'),
                            content:this.ct('Check that the file is your intended export.','بررسی کنید این همان خروجی موردنظر شماست.')+' '+file.name,
                            onOk:()=>{if(form===this.coreForm && method===form.Options.method && this.coreWatchType(this.coreProvider,form.Options.method)===ext && !this._coreWatch)
                                return this.coreReadProfile({target:{files:[file]}},'profile');}});
                    }catch{if(current())this.coreEndImport('folder');}
                };
                await poll();
            }catch(e){if(current())this.coreEndImport(e.name==='AbortError'?'':'folder');}
        },
        async coreReadProfile(event,key) {
            const file=event.target.files?.[0], form=this.coreForm;
            event.target.value='';
            if(!file||!form||this.coreFileBusy)return;
            if(key==='profile')this.coreEndImport();
            const method=form.Options.method;
            this.coreFileBusy=true;
            form.Options[key]='';
            try {
                const limit=key==='extra'||form.Kind==='firefox'?16384:131072;
                if(!file.size||file.size>limit)throw Error();
                const data=new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer());
                if(!data.trim()||data.includes('\0'))throw Error();
                if(this.coreForm===form && method===form.Options.method)form.Options[key]=data;
            }catch{
                this.$message.error(this.ct('Choose a nonempty UTF-8 text file within the size limit.','فایل متنی UTF-8 غیرخالی با اندازهٔ مجاز انتخاب کنید.'));
            }finally{if(this.coreForm===form)this.coreFileBusy=false;}
        },
        coreSaveProvider(i) {
            const p=this.coreProviderFor(i), o=i.Options;
            const login=this.coreLogin;
            if(login && (login.step!=='done'||!login.id||login.loading||!this.coreLoginKind))
                return this.$message.error(this.ct('Complete sign-in first.','ابتدا ورود را تکمیل کنید.'));
            if(this.coreFileBusy||this.coreAccess?.loading||!p||!p.Methods.includes(o.method)||(!this.coreEditing&&!this.coreAccess&&!login&&!o.profile.trim()))
                return this.$message.error(this.ct('Choose a supported protocol and profile.','پروتکل و پروفایل معتبر انتخاب کنید.'));
            if(i.Kind==='firefox' && o.profile){
                try{
                    const obj=JSON.parse(o.profile);
                    if(!obj.refresh_token||Object.keys(obj).some(k=>!['refresh_token','access_token','obtained_at','expires_in','scope'].includes(k)))throw Error();
                }catch{return this.$message.error(this.ct('Use only the Arman token export.','فقط فایل توکن خروجی Arman را وارد کنید.'));}
            }
            const action=this.coreEditing?'edit':'create';
            const draft={...i,Port:Number(i.Port||0),Options:{...o}};
            if(login)delete draft.Options.profile;
            delete draft.Options.plan;
            const form=this.coreAccess, method=o.method;
            const access=form?this.coreAccessDraft(draft,form):false;
            if(access===null)return this.$message.error(this.ct('Check the service credentials and selected server.','اطلاعات اتصال و سرور را بررسی کنید.'));
            this.$confirm({
                title:p.Title+' · '+o.method+' · '+i.Name,
                content:this.corePlanLogin && this.coreEditing
                    ? (login.keep?this.coreAccessHelp()+' ':'')+this.ct('Update the allowed server list for this profile? Its device key and original connection stay unchanged.','فهرست سرورهای مجاز این پروفایل به‌روز شود؟ کلید دستگاه و اتصال اصلی تغییر نمی‌کنند.')
                    : (form?this.coreAccessHelp()+' ':'')+this.ct('Store this private profile on the panel host? Backups can include its keys. Running instances restart when edited.','پروفایل خصوصی روی میزبان پنل ذخیره شود؟ نسخهٔ پشتیبان ممکن است کلیدها را داشته باشد. ویرایش، نمونهٔ روشن را بازراه‌اندازی می‌کند.'),
                okText:this.ct('Confirm','تأیید'),cancelText:this.ct('Cancel','انصراف'),
                onOk:async()=>{
                    if(this.coreForm!==i||this.coreAccess!==form||this.coreLogin!==login||method!==o.method)return;
                    const operation=login && this.coreEditing?'providerRefresh':access||login?'providerCreate':action;
                    const ok=await this.coreSend(operation,draft,true,access,login?{ID:login.id}:null);
                    if(this.coreForm===i && form===this.coreAccess && login===this.coreLogin){
                        if(ok && login)login.id='';
                        if(ok)this.coreFormSaved(draft.Name);
                        else if(login)this.coreLoginMode(true);
                        else if(form)form.password=form.secret='';
                    }
                },
            });
        },
        coreFormSaved(name) {
            const done=this._coreCreated;
            this.coreCancelForm();
            if(done)done(name);
        },
        coreVersion(v) {
            if(this.coreForm.Version!==v)this.coreLoginMode(false);
            this.coreForm.Version = v;
            if (CoreOutbound.psiphonOnly(this.coreForm.Kind,v)) this.coreForm.Options.mode = 'psiphon';
        },
        coreLimited(kind,v) {return CoreOutbound.psiphonOnly(kind,v);},
        coreEdit(core,i) {
            this.coreCancelForm();
            try {
                this.coreForwards = core.Kind === 'paqet' ? PaqetForwards.read(i?.Options?.forward) : [];
            } catch {
                return this.$message.error(this.ct('Invalid saved forwarding rules.','قوانین ذخیره‌شدهٔ انتقال پورت معتبر نیستند.'));
            }
            this.coreEditing = !!i;
            this.coreForm = CoreOutbound.draft(core,i);
        },
        async coreHostInfo(i,profile) {
            const username=profile?window.prompt(this.ct('Client username','نام کاربر')):'';
            if(profile && !username)return;
            try {
                const reply=await fetch(basePath+'panel/api/cores',{method:'POST',credentials:'same-origin',mode:'same-origin',
                    headers:{'Content-Type':'application/json','X-Requested-With':'XMLHttpRequest','X-CSRF-Token':document.querySelector('meta[name="csrf-token"]')?.content||''},
                    body:JSON.stringify({Action:profile?'hostProfile':'hostStatus',Instance:{Name:i.Name,Options:{username}}})});
                const msg=await reply.json();
                if(!msg.success)throw Error(msg.msg);
                if(!profile){this.coreResult=JSON.stringify(JSON.parse(msg.obj),null,2);return;}
                const url=URL.createObjectURL(new Blob([msg.obj],{type:'application/octet-stream'}));
                const a=document.createElement('a');a.href=url;a.download=i.Name+(i.Kind==='ipsec'?'.txt':'.ovpn');a.click();
                setTimeout(()=>URL.revokeObjectURL(url),2000);
            } catch(e){this.$message.error(e.message);}
        },
        coreLaunch(action,i) {
            if (i.Kind !== 'tor') return this.coreSend(action,{Name:i.Name});
            this.coreTorPreview(i, () => this.coreSend(action,{
                Name:i.Name,Kind:i.Kind,Port:i.Port,Options:{exitCountry:i.Options.exitCountry},
            },true));
        },
        coreTorRandom() {
            const countries = 'AT BE BG BR CA CH CZ DE DK EE ES FI FR GB HR HU IE IN IT JP LV NL NO PL PT RO RS SE SG SK UA US'.split(' ');
            this.coreForm.Options.exitCountry = countries[Math.floor(Math.random() * countries.length)];
        },
        coreTorPreview(i,apply) {
            const country = i.Options.exitCountry || this.ct('automatic','خودکار');
            this.$confirm({
                title: 'Tor · ' + i.Name,
                content: 'SOCKS5 127.0.0.1:' + (i.Port || this.ct('automatic','خودکار')) +
                    ' · ' + this.ct('Exit country','کشور خروجی') + ' ' + country +
                    this.ct('. A running client will restart. System Tor stays unchanged.',
                        '؛ کلاینت روشن دوباره راه‌اندازی می‌شود. سرویس Tor سیستم تغییری نمی‌کند.'),
                okText:this.ct('Confirm','تأیید'), cancelText:this.ct('Cancel','انصراف'), onOk:apply,
            });
        },
        async coreSubmit() {
            const i = this.coreForm;
            if (!i || !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,39}$/.test(i.Name)) {
                return this.$message.error(this.ct('Use 1–40 letters or digits, with optional internal - or _.','نام را با حروف انگلیسی یا عدد شروع کنید. حداکثر ۴۰ نویسه شامل خط تیره و زیرخط.'));
            }
            if(['vpn','firefox'].includes(i.Kind))return this.coreSaveProvider(i);
            if(i.Kind==='gost'){
                const draft={...i,Port:Number(i.Port),Options:Object.fromEntries(this.coreFields.map(f=>[f.Key,i.Options[f.Key]]))};
                const action=this.coreEditing?'edit':'create';
                try {
                    const msg=await coreRequest({Action:'gostPreview',Instance:draft});
                    const impact=JSON.parse(msg.obj)._impact;
                    if(impact) draft.Options._impact=impact;
                    const effects={
                        live:this.ct('Existing streams stay open','ارتباط‌های باز حفظ می‌شوند'),
                        restart:this.ct('Restart will close existing connections','راه‌اندازی مجدد، اتصال‌های فعلی را قطع می‌کند'),
                        save:this.ct('Save without starting','ذخیره بدون اجرا'),
                        start:this.ct('Start with new settings','اجرا با تنظیمات جدید'),
                    };
                    return this.$confirm({
                        title:'GOST · '+draft.Name+' · '+(effects[impact?.split(' ')[0]]||this.ct('Review changes','بررسی تغییرات')),
                        content:this.$createElement('pre',{attrs:{dir:'ltr'},style:{maxHeight:'45vh',overflow:'auto'}},[msg.obj]),
                        onOk:async()=>{if(await this.coreSend(action,draft,true)) this.coreForm=null;},
                    });
                } catch(e){return this.$message.error(e.message);}
            }
            if (this.coreDNS(i.Kind) && i.Kind.endsWith('-server') && i.Options.listen && !['127.0.0.1','::1'].includes(i.Options.listen)) {
                const draft={...i,Port:Number(i.Port),Options:{...i.Options}};
                const action=this.coreEditing?'edit':'create';
                return this.$confirm({
                    title: i.Name+' · UDP '+i.Options.listen+' / '+i.Port,
                    content:this.ct('Remote clients may reach the local service. Confirm it requires authentication and enforces usage limits.','کلاینت راه دور به سرویس محلی دسترسی خواهد داشت. تأیید کنید که احراز هویت و محدودیت مصرف در مقصد فعال است.')+' 127.0.0.1:'+i.Options.targetPort,
                    onOk: async ()=>{if(await this.coreSend(action,draft,true)) this.coreForm=null;},
                });
            }
            if (i.Kind === 'paqet' && i.Options.role === 'server') {
                if (!i.Port) return this.$message.error(this.ct('Choose a server port','پورت سرور را انتخاب کنید'));
                i.Options.peer = '';
                i.Options.forward = '';
            } else if (i.Kind === 'paqet') {
                const problem = PaqetForwards.problem(this.coreForwards,Number(i.Port),this.ct);
                if (problem) return this.$message.error(problem);
                i.Options.forward = JSON.stringify(this.coreForwards);
            }
            if (i.Kind === 'aether' && !i.Options.mode.includes('psiphon')) i.Options.country = '';
            if (i.Kind === 'tor') {
                i.Options.exitCountry = (i.Options.exitCountry || '').trim().toUpperCase();
                if (i.Options.exitCountry === 'XX') this.coreTorRandom();
                const draft = {...i,Port:Number(i.Port || 0),Options:{...i.Options}};
                const action = this.coreEditing ? 'edit':'create';
                return this.coreTorPreview(draft, async () => {
                    if (await this.coreSend(action,draft,true)) this.coreFormSaved(draft.Name);
                });
            }
            if (await this.coreSend(this.coreEditing ? 'edit':'create',{...i,Port:Number(i.Port || 0)})) this.coreFormSaved(i.Name);
        },
        coreConfirm(action,i,label) {
            const target = action === 'disconnect' ? i.Email : [i.Name || i.Kind, i.Version].join(' ');
            const warning = {
                maintenanceOn:this.ct('Stop managed services in this scope and pause automatic recovery. The panel stays available.','سرویس‌های این محدوده و بازیابی خودکارشان متوقف می‌شوند. دسترسی به پنل برقرار می‌ماند.'),
                maintenanceOff:this.ct('Enabled services may start again.','سرویس‌های فعال ممکن است دوباره شروع به کار کنند.'),
                disconnect:this.ct('Restart this inbound to close all flows for the assigned user? The client may reconnect.','برای قطع جریان‌های فعال کاربر، این ورودی دوباره راه‌اندازی شود؟ کاربر می‌تواند دوباره متصل شود.'),
                install:this.ct('Download and verify this release?','این نسخه دریافت و اعتبارسنجی شود؟'),
                wsnetInstall:this.ct('Install or verify the selected WSNet helper and use it for future Windscribe sign-ins? Existing profiles stay unchanged.','ابزار WSNet انتخاب‌شده نصب یا بررسی شود و برای ورودهای بعدی Windscribe به کار برود؟ پروفایل‌های فعلی تغییر نمی‌کنند.'),
                wsnetRollback:this.ct('Restore the previous WSNet helper for future Windscribe sign-ins? Existing profiles stay unchanged.','برای ورودهای بعدی Windscribe به نسخهٔ قبلی WSNet برگردید؟ پروفایل‌های فعلی تغییر نمی‌کنند.'),
                uninstall:this.ct('Remove the installed files?','فایل‌های نصب حذف شوند؟'),
                revokeVPN:this.ct('Stop and block this account and all linked OpenVPN profiles locally. Edit the source with new service credentials to allow starting again.','این حساب و همهٔ پروفایل‌های وابسته در پنل متوقف و مسدود می‌شوند. برای فعال‌سازی، اطلاعات اتصال جدید را در پروفایل اصلی ثبت کنید.'),
                start:this.ct('Start this profile for every route that uses it?','این پروفایل برای همهٔ مسیرهای وابسته روشن شود؟'),
                stop:this.ct('Stop this profile for every route that uses it?','این پروفایل برای همهٔ مسیرهای وابسته متوقف شود؟'),
                delete:this.ct('Delete all local data for this instance?','تمام داده‌های محلی این نمونه حذف شود؟'),
                apply:this.ct('Change the host firewall using the previewed rules?','قوانین پیش‌نمایش روی فایروال میزبان اعمال شوند؟'),
                removeRules:this.ct('Remove these rules from the host firewall?','قوانین این نمونه از فایروال میزبان حذف شوند؟'),
            };
            this.$confirm({
                title:label + ' · ' + target,
                content:warning[action] || this.ct('A running instance will restart.','نمونهٔ روشن دوباره راه‌اندازی می‌شود.'),
                okText:label,cancelText:this.ct('Cancel','انصراف'),
                onOk:() => this.coreSend(action,i,true),
            });
        },
        async coreSend(action,i,confirmed=false,access=null,login=null) {
            if (this.coreBusy) return false;
            this.coreBusy = true;
            this.coreResult = '';
            try {
                const command = action === 'disconnect' ? {Inbound:{id:i.Inbound},Email:i.Email}
                    : action === 'connection' ? {Connection:i} : {Instance:i};
                if(access)command.Access=access;
                if(login)command.Login=login;
                const msg = await coreRequest({Action:action,Confirm:confirmed,...command});
                if (action === 'disconnect') await this.coreDetails('flows');
                if (action === 'preview') this.corePreview = {name:i.Name,text:msg.obj,instance:i};
                else {
                    this.corePreview = null;
                    if (msg.obj && action !== 'connection') this.coreResult = String(msg.obj);
                    else this.$message.success(this.ct('Done','انجام شد'));
                }
                return true;
            } catch (e) {
                this.$message.error(e.message || this.ct('Request failed','درخواست ناموفق بود'),8);
                return false;
            } finally {
                await this.coreRefresh();
                this.coreBusy = false;
            }
        },
        coreLink(i) { return CoreOutbound.inspect(this.corePending,i); },
        coreLinkLabel(i) {
            return {
                add:this.ct('Add outbound','افزودن خروجی'), remove:this.ct('Remove outbound','حذف خروجی'),
                invalid:this.ct('Check Xray template','قالب را بررسی کنید'), conflict:this.ct('Tag in use','تگ تکراری'),
                linked:this.ct('In use by Xray','در حال استفاده'),
            }[this.coreLink(i)];
        },
        coreSmartGroup() {
            return ExitList.subs(this.corePending).some(e => e.tag === ExitList.smartTag && e.source.tags);
        },
        // to a group of exits, or back to the listener. The way that carries traffic now is
        // only switched off after the other one works.
        async coreMoveSmart(back) {
            const config = this.coreData.Connection.Config, tag = ExitList.smartTag;
            if (!this.nothingUnsaved()) return this.$message.warning(this.ct('Save or discard your other Xray changes first.','اول تغییرات دیگر Xray را ذخیره کنید یا کنار بگذارید.'),8);
            // the id clients hold comes from the server: without it the move would cut them off
            if (!await this.loadExits()) return;
            const id = ExitList.claimId(this.templateSettings, this.exitInfo.exits, tag);
            const plan = back ? ExitList.groupToSmart(this.templateSettings, config.Port)
                : ExitList.smartToGroup(this.templateSettings, config, this.coreData.Instances, id,
                    ExitList.nameOf(this.templateSettings, tag) || this.ct('Smart connection','اتصال هوشمند'));
            if (plan.error) return this.$message.error(plan.error === 'core'
                ? `${plan.core}: ` + this.ct('its outbound cannot be made. Check this core and its port.','خروجی این هسته ساخته نمی‌شود. خود هسته و پورتش را بررسی کنید.')
                : this.ct('Another outbound or balancer depends on smart-connection. Change that first.','یک خروجی یا بالانسر دیگر به smart-connection وابسته است. اول آن را تغییر دهید.'),8);
            this.$confirm({
                title: back ? this.ct('Go back to the local listener?','به درگاه محلی برگردد؟') : this.ct('Move to a group of exits?','به گروه خروجی تبدیل شود؟'),
                content: h => h('div', { class: 'exit-lines', style: { whiteSpace: 'pre-line' } }, back ? this.ct('The rules and users that have this exit keep it. UDP stops working through it.','قانون‌ها و کاربرانی که این خروجی را دارند آن را نگه می‌دارند. UDP دیگر از آن رد نمی‌شود.')
                    + '\n' + this.ct('Only the cores of the smart connection are used again, other members of the group are dropped.','فقط هسته‌های اتصال هوشمند دوباره به کار می‌روند و عضوهای دیگر گروه کنار گذاشته می‌شوند.')
                    : this.ct('The rules and users that have this exit keep it, and UDP works if the cores carry it. Other programs that use','قانون‌ها و کاربرانی که این خروجی را دارند آن را نگه می‌دارند و UDP هم اگر هسته‌ها پشتیبانی کنند کار می‌کند. برنامه‌های دیگری که از')
                    + ` \u2068127.0.0.1:${config.Port}\u2069 ` + this.ct('directly stop working. You can go back later.','مستقیم استفاده می‌کنند از کار می‌افتند. بعداً می‌توانید برگردید.')
                    + (this.exitInfo.testLimitMB ? '\n' + this.ct('The panel also tests speed through the cores, up to this many MB a day:','پنل سرعت را هم از راه هسته‌ها می‌سنجد، روزانه حداکثر این تعداد مگابایت:') + ` \u2068${this.exitInfo.testLimitMB}\u2069` : '')
                    + (plan.first ? '\n' + this.ct('The group stays the server default. First in the list of outbounds is now:','گروه پیش‌فرض سرور می‌ماند. اولین خروجی فهرست از این پس:') + ` \u2068${plan.first}\u2069` : '')),
                class: this.themeSwitcher.currentTheme,
                okText: this.ct('Continue','ادامه'), cancelText: this.ct('Cancel','انصراف'),
                // in a block: the dialog would wait for a message that is returned
                onOk: async () => {
                    if (back && !config.Enabled && !await this.coreSend('connection',{...config,Enabled:true},true)) return;
                    const before = this.xraySetting;
                    this.templateSettings = plan.template;
                    if (!await this.updateXraySetting()) { this.xraySetting = before; return; }
                    // the choice first, so that it also holds when only a restart can apply the group.
                    // An empty one takes back what an earlier move fixed.
                    if (!back) {
                        const loaded = await this.loadExits();
                        const pin = config.Auto ? { key: '' } : loaded && this.exitInfo.subs.find(s => s.id === id)?.members.find(m => m.name === 'core-' + config.Preferred);
                        if (!pin || !(await HttpUtil.post('/panel/xray/exits/choose', { id, key: pin.key })).success) {
                            this.$message.warning(this.ct('The group is saved but not applied: its choice of core could not be stored. The local listener stays on. Choose the core or automatic in the list of exits, then apply.','گروه ذخیره شد ولی اعمال نشد، چون انتخاب هسته‌اش ثبت نشد. درگاه محلی روشن می‌ماند. در فهرست خروجی‌ها هسته یا حالت خودکار را انتخاب و بعد اعمال کنید.'),12);
                            return;
                        }
                    }
                    if (!await this.applyLive()) {
                        this.$message.warning(back
                        ? this.ct('Saved. Restart Xray to use the local listener again.','ذخیره شد. برای استفادهٔ دوباره از درگاه محلی، Xray را ری‌استارت کنید.')
                        : this.ct('Saved. Restart Xray to use the group, then switch the local listener off on this page.','ذخیره شد. برای استفاده از گروه، Xray را ری‌استارت کنید و بعد درگاه محلی را در همین صفحه خاموش کنید.'),12);
                        return;
                    }
                    await this.loadExits();
                    if (!back) await this.coreSend('connection',{...config,Enabled:false},true);
                },
            });
        },
        coreToggleLink(i) {
            const t = JSON.parse(this.xraySetting);
            if (!CoreOutbound.change(t,i)) return;
            this.templateSettings = t;
            this.selectedOutbounds = [];
            this.$message.info(this.ct('Template edited. Save Xray settings, then apply or restart.','قالب تغییر کرد. تنظیمات Xray را ذخیره و سپس اعمال یا راه‌اندازی مجدد کنید.'),6);
        },
    },
};
if (typeof module !== 'undefined') module.exports = {XrayNavigation, CoreOutbound, CoreConnection, PaqetForwards, CoreManagerMixin};
