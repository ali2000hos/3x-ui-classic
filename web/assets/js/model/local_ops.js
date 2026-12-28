const LocalOpsMixin = {
    data() {
        return {localView:null,localPolicy:null,localBackup:null,localProof:null,localBusy:false,localError:'',localMessage:'',localSection:'sites'};
    },
    computed:{
        localWarning(){ return this.ct('Danger: a plaintext archive exposes passwords, tokens and private keys to anyone with the file.','خطر! هرکس فایل بدون رمز را داشته باشد به رمزها، توکن‌ها و کلیدهای خصوصی موجود در آن دسترسی خواهد داشت.'); },
        localValidProof(){return this.localProof && this.localProof.input===JSON.stringify(this.localPolicy);}
    },
    methods:{
        async localLoad(reset=false){
            try {
                const r=await HttpUtil.get('/panel/api/local');
                if(!r.success) throw Error(r.msg);
                if(this.localView?.Revision!==r.obj.Revision)this.localProof=null;
                this.localView=r.obj;this.localError='';
                if(reset || !this.localPolicy){this.localPolicy=JSON.parse(JSON.stringify(r.obj.Policy));this.localProof=null;}
                if(reset===true || !this.localBackup)this.localBackup={...r.obj.Schedule.Plan};
            }catch(e){this.localError=e.message;}
        },
        localConfirm(title,fn){
            this.$confirm({title,okText:this.ct('Confirm','تأیید'),cancelText:this.ct('Cancel','انصراف'),onOk:fn});
        },
        localAdd(){
            const s={Domain:'',Routes:[],AutoRenew:false,LandingPage:false,HTTP3:false};
            this.localRoute(s);
            this.localPolicy.Sites.push(s);
        },
        localCountries(r,text){
            const value=text.toUpperCase().replace(/،/g,',').replace(/\s/g,'');
            r.Countries=value?value.split(','):[];
        },
        localRoute(s){
            const t=(this.localView.Targets||[]).find(t=>!s.Routes.some(x=>x.Target===t.ID));
            if(t)s.Routes.push({Target:t.ID,BasicAuth:false,PortPrefix:false,FilterUA:false,BlockedUA:'',CDN:false,Countries:[]});
        },
        localOpenPorts(site){
            return [...new Set((this.localView.Targets||[]).filter(t=>t.Exposed && site.Routes.some(r=>r.Target===t.ID)).map(t=>t.Port))].join(', ');
        },
        localType(r){return (this.localView.Targets||[]).find(t=>t.ID===r.Target)?.Protocol;},
        localChangeTarget(r){r.BasicAuth=false;r.PortPrefix=false;r.FilterUA=false;r.BlockedUA='';},
        localTarget(t){return [t.Label,t.Protocol,'127.0.0.1:'+t.Port,t.Path,t.Domain].filter(Boolean).join(' · ');},
        localCertificate(domain){return (this.localValidProof?this.localProof.Certificates:this.localView.Certificates).find(c=>c.Domain===domain);},
        localExpiry(c){return c.Problem || new Date(c.Expires*1000).toLocaleDateString(this.coreFA?'fa-IR':'en-GB');},
        localAsk(action,domain=''){
            if(action==='preview')return this.localSend(action);
            const titles={
                apply:this.ct('Apply this configuration and reload Nginx? Confirming automatic renewal accepts the ACME terms.','این تنظیمات روی Nginx اعمال و بارگذاری شود؟ تأیید تمدید خودکار به معنی پذیرش شرایط ACME است.'),
                rollback:this.localView.PreviousDomains?.length ?
                    this.ct('Restore the previous domains? ','دامنه‌های قبلی بازگردانی شوند؟ ')+this.localView.PreviousDomains.join(', ') :
                    this.ct('Remove all managed routes and restore the empty configuration?','همهٔ مسیرهای تحت مدیریت پنل حذف و تنظیمات خالی قبلی بازیابی شود؟'),
                issue:this.ct('Accept Let’s Encrypt terms and request a certificate for ','شرایط Let’s Encrypt را می‌پذیرید و برای این دامنه گواهی درخواست می‌کنید؟ ')+domain,
                refresh:this.ct('Fetch the official Cloudflare IP lists?','فهرست رسمی IPهای Cloudflare دریافت شود؟'),
                backup:this.ct('Create a backup now? Retention applies immediately.','بکاپ ساخته شود؟ تعداد نسخه‌های نگهداری‌شده بلافاصله اعمال می‌شود.'),
                schedule:this.ct('Save the backup schedule?','تنظیمات بکاپ ذخیره شود؟')
            };
            const unsafe=['backup','schedule'].includes(action)&&!this.localBackup.Encrypted;
            this.localConfirm((unsafe?this.localWarning+' ':'')+titles[action],()=>this.localSend(action,domain,unsafe));
        },
        async localRequest(path,body){
            const r=await fetch(basePath+'panel/api/local'+path,{method:'POST',credentials:'same-origin',mode:'same-origin',
                headers:{'Content-Type':'application/json','X-Requested-With':'XMLHttpRequest','X-CSRF-Token':document.querySelector('meta[name="csrf-token"]')?.content||''},
                body:JSON.stringify(body)});
            if(!r.ok||r.redirected)throw Error('HTTP '+r.status);
            return r;
        },
        async localSend(action,domain='',unsafe=false){
            if(this.localBusy)return;
            this.localBusy=true;this.localError='';this.localMessage='';
            try{
                const input=JSON.stringify(this.localPolicy);
                const plan={...this.localBackup}; if(!plan.Encrypted)plan.Recipient='';
                const body={Action:action,Domain:domain,Policy:this.localPolicy,Backup:plan,Confirm:action!=='preview',AcceptRisk:unsafe,
                    Token:action==='rollback'?this.localView.Revision:this.localProof?.Token||''};
                const msg=await (await this.localRequest('',body)).json();
                if(!msg.success)throw Error(msg.msg||'Request failed');
                if(action==='preview'){this.localProof={...msg.obj,input};return;}
                if(action==='refresh')this.localProof=null;
                await this.localLoad(action==='rollback'||action==='apply'?'sites':false);
                if(action==='issue' && input===JSON.stringify(this.localPolicy)){
                    const result=await (await this.localRequest('',{Action:'preview',Policy:this.localPolicy})).json();
                    if(!result.success)throw Error(result.msg);
                    this.localProof={...result.obj,input};
                }
                this.localMessage=this.ct('Done','انجام شد')+(action==='backup'?' · '+msg.obj:'');
            }catch(e){this.localError=e.message;}
            finally{this.localBusy=false;}
        },
        localDownload(file){
            const run=async()=>{
                this.localBusy=true;this.localError='';
                try{
                    const r=await this.localRequest('/download',{Name:file.Name,AcceptRisk:!file.Encrypted});
                    if(!r.headers.get('Content-Disposition')?.startsWith('attachment'))throw Error('Expected backup');
                    const url=URL.createObjectURL(await r.blob()), el=document.createElement('a');
                    el.href=url;el.download=file.Name;document.body.appendChild(el);el.click();el.remove();
                    setTimeout(()=>URL.revokeObjectURL(url),60000);
                }catch(e){this.localError=e.message;}finally{this.localBusy=false;}
            };
            if(!file.Encrypted)this.localConfirm(this.localWarning,run);else return run();
        },
    }
};
