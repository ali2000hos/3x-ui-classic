// Only edit the pending Xray template. Never save, restart or rewrite routes here.
const CoreOutbound = {
    inspect(template, instance) {
        const tag = 'core-' + instance.Name;
        if (!Array.isArray(template?.outbounds) || !template.outbounds.length) return 'invalid';
        const found = template.outbounds.filter(o => o.tag === tag);
        if (!found.length) return 'add';
        const o = found[0];
        const peers = o.settings?.servers;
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
        if (!instance.Proxy) return false;
        const mode = this.inspect(template, instance);
        const tag = 'core-' + instance.Name;
        if (mode === 'add') {
            template.outbounds.push({tag, protocol:'socks',settings:{servers:[{address:'127.0.0.1',port:instance.Port}]}});
        } else if (mode === 'remove') {
            template.outbounds = template.outbounds.filter(o => o.tag !== tag);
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
            Port:instance?.Port || 0, AutoRestart:instance?.AutoRestart ?? true, Options:options,
        };
    },
};

const CoreManagerMixin = {
    data() {
        return {
            coreFA:LanguageManager.getLanguage().startsWith('fa'), coreActive:false,
            coreData:{Cores:[],Instances:[]}, coreXray:{}, coreBusy:false, coreFetching:false,
            coreForm:null, coreEditing:false, coreLog:'', corePreview:null, coreResult:'',
            coreError:'', coreSequence:0,
        };
    },
    beforeDestroy() { clearInterval(this.coreTimer); },
    computed:{
        corePending() {
            try {return JSON.parse(this.xraySetting);} catch {return null;}
        },
        coreFields() {
            if (!this.coreForm) return [];
            const i = this.coreForm;
            const fa = {
                role:['نقش'], interface:['رابط شبکه'], localIP:['آدرس رابط','IPv4 یا IPv6 بدون پورت'],
                gatewayMAC:['آدرس MAC دروازه'], peer:['سرور','IP:port یا [IPv6]:port'],
                key:['کلید مشترک','کلید تصادفی مشترک بین ۱۶ تا ۲۵۶ بایت'],
                conn:['تعداد اتصال‌ها','بین ۱ تا ۲۵۶، پیش‌فرض ۱'], mtu:['MTU در KCP','بین ۵۷۶ تا ۱۵۰۰، پیش‌فرض ۱۳۵۰'],
                mode:i.Kind === 'aether'?['حالت اتصال','در ترکیب X-over-Y خروجی نهایی X است.']:['حالت KCP'],
                exitCountry:['کشور خروجی Tor','کد دوحرفی مثل DE، مقدار XX برای قرعه‌کشی یک‌باره یا خالی برای انتخاب خودکار'],
                country:['کشور سایفون','کد دوحرفی مانند DE، خالی برای انتخاب خودکار'],
                psiphonMode:['نوع اتصال سایفون','فقط برای حالت‌های سایفون'],
                family:['نسخهٔ IP وارپ','پیش‌فرض IPv4 است.'],
            };
            return (this.coreBy(i.Kind)?.Fields || []).filter(f => {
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
        coreBy(kind) {
            // A restored instance can outlive its driver. Keep stop, events and deletion available.
            return this.coreData.Cores.find(c => c.Kind === kind) ||
                {Kind:kind,Title:kind,Missing:true,Installed:[],Fields:[],Network:false};
        },
        coreStatus(i) {
            if (this.coreBy(i.Kind).Missing) return this.ct('Driver unavailable','هسته پشتیبانی نمی‌شود');
            if (!i.Enabled) return this.ct('Stopped','متوقف');
            if (!i.Running) return i.Retry ? this.ct('Retry scheduled','تلاش مجدد') : this.ct('Offline','قطع');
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
                const [msg,status] = await Promise.all([
                    HttpUtil.get('/panel/api/cores'),HttpUtil.get('/panel/api/server/status'),
                ]);
                if (seq !== this.coreSequence) return;
                if (!msg.success || !msg.obj) {
                    this.coreError = msg.msg || this.ct('Unable to load cores','دریافت اطلاعات ناموفق بود');
                    return;
                }
                this.coreError = '';
                const x = msg.obj;
                x.Cores.sort((a,b) => a.Kind.localeCompare(b.Kind));
                x.Instances.sort((a,b) => a.Name.localeCompare(b.Name));
                this.coreData = x;
                this.coreXray = status.obj?.xray || {};
            } finally { if (seq === this.coreSequence) this.coreFetching = false; }
        },
        coreVersion(v) {
            this.coreForm.Version = v;
            if (CoreOutbound.psiphonOnly(this.coreForm.Kind,v)) this.coreForm.Options.mode = 'psiphon';
        },
        coreLimited(kind,v) {return CoreOutbound.psiphonOnly(kind,v);},
        coreEdit(core,i) {
            this.coreEditing = !!i;
            this.coreForm = CoreOutbound.draft(core,i);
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
            if (i.Kind === 'paqet' && i.Options.role === 'server') {
                if (!i.Port) return this.$message.error(this.ct('Choose a server port','پورت سرور را انتخاب کنید'));
                i.Options.peer = '';
            }
            if (i.Kind === 'aether' && !i.Options.mode.includes('psiphon')) i.Options.country = '';
            if (i.Kind === 'tor') {
                i.Options.exitCountry = (i.Options.exitCountry || '').trim().toUpperCase();
                if (i.Options.exitCountry === 'XX') this.coreTorRandom();
                const draft = {...i,Port:Number(i.Port || 0),Options:{...i.Options}};
                const action = this.coreEditing ? 'edit':'create';
                return this.coreTorPreview(draft, async () => {
                    if (await this.coreSend(action,draft,true)) this.coreForm = null;
                });
            }
            if (await this.coreSend(this.coreEditing ? 'edit':'create',{...i,Port:Number(i.Port || 0)})) this.coreForm = null;
        },
        coreConfirm(action,i,label) {
            const target = [i.Name || i.Kind, i.Version].join(' ');
            const warning = {
                install:this.ct('Download and verify this release?','این نسخه دریافت و اعتبارسنجی شود؟'),
                uninstall:this.ct('Remove the installed files?','فایل‌های نصب حذف شوند؟'),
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
        async coreSend(action,i,confirmed=false) {
            if (this.coreBusy) return false;
            this.coreBusy = true;
            this.coreResult = '';
            try {
                // Global Axios setup serializes objects as forms. Keep this request JSON.
                const response = await fetch(basePath + 'panel/api/cores', {
                    method:'POST',credentials:'same-origin',mode:'same-origin',
                    headers:{'Content-Type':'application/json','X-Requested-With':'XMLHttpRequest',
                        'X-CSRF-Token':document.querySelector('meta[name="csrf-token"]')?.content || ''},
                    body:JSON.stringify({Action:action,Instance:i,Confirm:confirmed}),
                });
                const msg = await response.json();
                if (!response.ok || !msg.success) throw new Error(msg.msg || response.statusText);
                if (action === 'preview') this.corePreview = {name:i.Name,text:msg.obj,instance:i};
                else {
                    this.corePreview = null;
                    if (msg.obj) this.coreResult = String(msg.obj);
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
        coreToggleLink(i) {
            const t = JSON.parse(this.xraySetting);
            if (!CoreOutbound.change(t,i)) return;
            this.templateSettings = t;
            this.selectedOutbounds = [];
            this.$message.info(this.ct('Template edited. Save Xray settings, then apply or restart.','قالب تغییر کرد. تنظیمات Xray را ذخیره و سپس اعمال یا راه‌اندازی مجدد کنید.'),6);
        },
    },
};
if (typeof module !== 'undefined') module.exports = {CoreOutbound, CoreManagerMixin};
