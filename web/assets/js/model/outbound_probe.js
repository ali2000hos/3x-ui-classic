// Keep full per-outbound results only in the open settings view.
const OutboundProbeMixin = {
    data() {
        return {
            outboundTestStates:{}, testMode:'full', testingAll:false,
            probeProgress:null, probeNow:Date.now(), probePair:[],
        };
    },
    beforeDestroy() {
        this.stopProbes();
        clearInterval(this.probeTimer);
    },
    methods:{
        probeWait(index) {
            const until = this.outboundTestStates[index]?.until || 0;
            return Math.max(0, Math.ceil((until - this.probeNow) / 1000));
        },
        probeCountdown() {
            this.probeNow = Date.now();
            if (this.probeTimer) return;
            this.probeTimer = setInterval(() => {
                this.probeNow = Date.now();
                if (!Object.values(this.outboundTestStates).some(s => s.until > this.probeNow)) {
                    clearInterval(this.probeTimer);
                    this.probeTimer = null;
                }
            }, 1000);
        },
        stopProbes() {
            this.probeAbort?.abort();
        },
        testAllOutbounds() {
            const indexes = (this.templateSettings?.outbounds || []).map((_,i) => i);
            return this.runProbes(indexes);
        },
        testOutbound(index) {
            return this.runProbes([index]);
        },
        runProbes(indexes, compare = false) {
            if (this.testingAll || !this.templateSettings?.outbounds) return;
            const template = this.xraySetting;
            const mode = this.testMode;
            const target = this.oldOutboundTestUrl;
            const outbounds = this.templateSettings.outbounds;
            const queue = [...new Set(indexes)].filter(i => {
                const ob = outbounds[i];
                return ob && !this.isOutboundUntestable(ob) && !['loopback','dns'].includes(ob.protocol) &&
                    !this.probeWait(i) && (mode !== 'tcp' || this.tcpTestable(ob));
            });
            if (!queue.length || (compare && queue.length !== 2)) {
                return this.$message.warning(this.ct('Choose available routes for this mode.', 'مسیرهای آماده و سازگار با این حالت را انتخاب کنید.'));
            }
            const start = () => {
                if (this.testingAll || this.xraySetting !== template || mode !== this.testMode || target !== this.oldOutboundTestUrl) return;
                return this.probeBatch(queue, compare, mode, target, template, outbounds);
            };
            if (mode === 'upload') {
                if (!target || target === 'https://www.google.com/generate_204' || this.outboundTestUrl !== target) {
                    return this.$message.warning(this.ct('Save your own upload test URL first.', 'ابتدا آدرس آزمایش آپلود خودتان را ذخیره کنید.'));
                }
                let host;
                try { host = new URL(target).host; } catch (_) {
                    return this.$message.warning(this.ct('Invalid test URL.', 'نشانی آزمون معتبر نیست.'));
                }
                return this.$confirm({
                    title:this.ct('Send a test upload?', 'ارسال آزمایشی انجام شود؟'),
                    content:host + ' · ' + this.ct('Each route sends a 64 KiB POST to the saved test URL. Only use an endpoint you control that accepts test uploads.',
                        'هر مسیر ۶۴ کیبی‌بایت با POST به نشانی ذخیره‌شده می‌فرستد. فقط از مقصد تحت کنترل خودتان با پشتیبانی از آپلود آزمایشی استفاده کنید.'),
                    onOk:() => { start(); },
                });
            }
            return start();
        },
        async probeBatch(queue, compare, mode, target, template, outbounds) {
            const ctrl = this.probeAbort = new AbortController();
            this.testingAll = true;
            const progress = this.probeProgress = {total:queue.length, completed:0, failed:0, cancelled:false};
            this.probePair = [];
            const pair = compare ? queue.slice() : [];
            const results = [];
            const allOutbounds = JSON.stringify(outbounds);
            const worker = async () => {
                while (queue.length && !ctrl.signal.aborted && this.xraySetting === template) {
                    const i = queue.shift();
                    const state = {testing:true, result:this.outboundTestResult(i), until:0};
                    this.$set(this.outboundTestStates,i,state);
                    let result;
                    try {
                        // HttpUtil logs the complete failing request, which contains proxy credentials.
                        const {data} = await axios.post('/panel/xray/testOutbound', {
                            outbound:JSON.stringify(outbounds[i]), allOutbounds, mode, expectedURL:target,
                        }, {signal:ctrl.signal});
                        if (data?.success && data.obj) result = data.obj;
                    } catch (_) {
                        // A stopped request retains the previous completed result.
                    } finally {
                        state.testing = false;
                    }
                    if (ctrl.signal.aborted || this.xraySetting !== template) return;
                    result = result || {success:false, category:'http', error:'http', retryAfter:5};
                    state.result = {...result, mode};
                    if (result.retryAfter > 0) {
                        state.until = Date.now() + result.retryAfter * 1000;
                        this.probeCountdown();
                    }
                    results.push(result);
                    progress.completed++;
                    if (!result.success) progress.failed++;
                }
            };
            try {
                await Promise.all([worker(),worker()]);
                progress.cancelled = ctrl.signal.aborted || template !== this.xraySetting;
                if (!progress.cancelled) this.probePair = pair;
                if (results.length) this.saveProbeSummary(mode,progress,results);
            } finally {
                this.probeAbort = null;
                this.testingAll = false;
            }
        },
        saveProbeSummary(mode, progress, results) {
            const errors = {};
            let delay = 0, first = 0, bytes = 0;
            for (const r of results) {
                if (r.success) {
                    delay += r.delay || 0;
                    first += r.firstByteMs || 0;
                    bytes += r.bytes || 0;
                } else {
                    const key = r.category || 'http';
                    errors[key] = (errors[key] || 0) + 1;
                }
            }
            const passed = progress.completed - progress.failed;
            const avg = sum => passed ? Math.round(sum / passed) : 0;
            try {
                sessionStorage.setItem('xui.outboundQuality.v1', JSON.stringify({
                    ...progress, mode, passed, errors, bytes, avgMs:avg(delay), avgFirstByteMs:avg(first), at:Date.now(),
                }));
            } catch (_) { /* Private browsing may disable storage. */ }
        },
    },
};
if (typeof module !== 'undefined') module.exports = OutboundProbeMixin;
