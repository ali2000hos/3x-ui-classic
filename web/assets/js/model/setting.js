// The rule lists of subJsonRules: one rule per outbound and field, block rules first.
const SubJsonRules = {
    parse(text) {
        const rules = text ? JSON.parse(text) : [];
        return Array.isArray(rules) ? rules : [];
    },
    get(text, tag, field) {
        return this.parse(text).find(r => r.outboundTag === tag && r[field])?.[field] ?? [];
    },
    set(text, tag, field, values) {
        let rules = this.parse(text);
        const rule = rules.find(r => r.outboundTag === tag && r[field]);
        if (values.length === 0) {
            rules = rules.filter(r => r !== rule);
        } else if (rule) {
            rule[field] = [...values];
        } else {
            const added = { type: "field", outboundTag: tag, [field]: [...values] };
            tag === "block" ? rules.unshift(added) : rules.push(added);
        }
        return rules.length || tag !== "block" ? JSON.stringify(rules) : "";
    },
    hasTag(text, tag) {
        return this.parse(text).some(r => r.outboundTag === tag);
    },
    // switching "direct" keeps the block rules
    toggleDirect(text, on, defaults) {
        const others = this.parse(text).filter(r => r.outboundTag !== "direct");
        const rules = on ? others.concat(defaults) : others;
        return rules.length ? JSON.stringify(rules) : "";
    },
};

// A public template never contains names, rule sources, keys or client endpoints.
function shareProfileDefaults(text) {
    const profiles = JSON.parse(text || '[]');
    if (!Array.isArray(profiles) || !profiles.length || profiles.length > 32) throw Error('Check the profile list');
    function clientTemplate(t) {
        const safe = {};
        for (const [k,min,max] of [['mixedPort',1024,65535],['httpPort',1024,65535],['socksPort',1024,65535],['connIdle',10,86400],['keepAlive',5,3600]]) {
            if (Number.isInteger(t?.[k]) && t[k]>=min && t[k]<=max) safe[k]=t[k];
        }
        if (['on','off'].includes(t?.sniffing)) safe.sniffing=t.sniffing;
        if (['info','warn','error'].includes(t?.logLevel)) safe.logLevel=t.logLevel;
        for (const k of ['tcpConcurrent','unifiedDelay']) if (typeof t?.[k]==='boolean') safe[k]=t[k];
        return Object.keys(safe).length ? safe : undefined;
    }
    return profiles.map((p, index) => ({
        template: clientTemplate(p.template),
        name: 'Template ' + (index + 1), explicitOnly: true,
        strategy: ['leastPing','leastLoad','roundRobin','random'].includes(p.strategy) ? p.strategy : '',
        fakeDNS: p.fakeDNS === true,
        filters: ['ads','malware','phishing','mining','adult','udp443'].filter(f => Array.isArray(p.filters) && p.filters.includes(f)),
        warp: ['warp','warp-pro','wow'].includes(p.warp) ? p.warp : '',
    }));
}

// The one balancer of subJsonBalancer, edited field by field. No strategy is off.
const SubJsonBalancer = {
    parse(text) {
        return text ? JSON.parse(text) : {};
    },
    set(text, key, value) {
        const balancer = { ...this.parse(text), [key]: value };
        return balancer.strategy ? JSON.stringify(balancer) : "";
    },
    // "remark=weight" tags to the weights map and back
    weights(text) {
        return Object.entries(this.parse(text).weights || {}).map(([k, v]) => `${k}=${v}`);
    },
    setWeights(text, tags) {
        const weights = {};
        tags.forEach(tag => {
            const at = tag.lastIndexOf("=");
            const value = Number(tag.slice(at + 1));
            if (at > 0 && value > 0) weights[tag.slice(0, at).trim()] = value;
        });
        return this.set(text, "weights", weights);
    },
};

class AllSetting {

    constructor(data) {
        this.webListen = "";
        this.ipLimitAllowlist = "";
        this.webDomain = "";
        this.webPort = 2053;
        this.webCertFile = "";
        this.webKeyFile = "";
        this.webBasePath = "/";
        this.sessionMaxAge = 360;
        this.pageSize = 25;
        this.expireDiff = 0;
        this.trafficDiff = 0;
        this.remarkModel = "-ieo";
        this.datepicker = "gregorian";
        this.tgBotEnable = false;
        this.tgBotToken = "";
        this.tgBotProxy = "";
        this.tgBotAPIServer = "";
        this.tgBotChatId = "";
        this.tgRunTime = "@daily";
        this.tgBotBackup = false;
        this.tgBotLoginNotify = true;
        this.tgCpu = 80;
        this.tgMemory = 0;
        this.tgLang = "en-US";
        this.trustedProxies = "";
        this.loginMaxFailures = 0;
        this.webHstsDays = 0;
        this.webMaxConnsPerIP = 0;
        this.subRateLimit = 0;
        this.webStrictOrigin = false;
        this.tgBotRestrictUnknown = false;
        this.subJsonLocalOnly = false;
        this.mcpEnabled = false;
        this.webSecurityHeaders = false;
        this.twoFactorEnable = false;
        this.twoFactorToken = "";
        this.xrayTemplateConfig = "";
        this.subEnable = true;
        this.subJsonEnable = false;
        this.subTitle = "";
        this.subSupportUrl = "";
        this.subProfileUrl = "";
        this.subAnnounce = "";
        this.subPageStyle = "";
        this.subThemeDir = "";
        this.subEnableRouting = true;
        this.subRoutingRules = "";
        this.subIncyEnableRouting = false;
        this.subIncyRoutingRules = "";
        this.subIncyHeaders = "";
        this.subListen = "";
        this.subPort = 2096;
        this.subPath = "/sub/";
        this.subJsonPath = "/json/";
        this.subClashEnable = true;
        this.subClashPath = "/clash/";
        this.subDomain = "";
        this.externalTrafficInformEnable = false;
        this.externalTrafficInformURI = "";
        this.externalTrafficInformEvery = 0;
        this.restartXrayOnClientDisable = true;
        this.periodicResetKeepUsage = false;
        this.publicIpRefreshMinutes = 0;
        this.publicIpv6Disabled = false;
        this.publicIpv4Override = "";
        this.publicIpv6Override = "";
        this.subExcludeInbounds = "";
        this.subTrackLastFetch = false;
        this.subCertFile = "";
        this.subKeyFile = "";
        this.subUpdates = 12;
        this.subEncrypt = true;
        this.subShowInfo = true;
        this.subInfoNode = false;
        this.subExpireInclusive = false;
        this.subRemarkTemplate = "";
        this.subHappHeaders = "";
        this.happLinkEnable = false;
        this.subHideSettings = false;
        this.subHideProfileUrl = false;
        this.subURI = "";
        this.subJsonURI = "";
        this.subClashURI = "";
        this.subClashLegacyPath = "";
        this.subClashUserAgentRegex = "";
        this.subJsonUserAgentRegex = "";
        this.subJsonFragment = "";
        this.subJsonNoises = "";
        this.subJsonMux = "";
        this.subJsonRules = "";
        this.subJsonBalancer = "";
        this.subSIP022 = true;
        this.subJsonProfiles = "";
        this.subJsonDns = "";
        this.subJsonFinalMask = "";
        this.subClashRules = "";

        this.timeLocation = "Local";
        this.smtpHost = "";
        this.smtpPort = 587;
        this.smtpUsername = "";
        this.smtpPassword = "";
        this.smtpFrom = "";
        this.smtpTo = "";
        this.smtpEncryption = "starttls";
        this.smtpEvents = "";
        this.webhookUrl = "";
        this.webhookEvents = "";
        this.discordBotToken = "";
        this.discordChannelId = "";
        this.discordEvents = "";
        this.trafficAlertMB = 0;
        this.trafficAlertMinutes = 60;
        this.outboundDownThreshold = 0;
        this.tgBotInvite = false;
        this.panelOutbound = "";

        // LDAP settings
        this.ldapEnable = false;
        this.ldapHost = "";
        this.ldapPort = 389;
        this.ldapUseTLS = false;
        this.ldapInsecureTLS = false;
        this.ldapBindDN = "";
        this.ldapPassword = "";
        this.ldapBaseDN = "";
        this.ldapUserFilter = "(objectClass=person)";
        this.ldapUserAttr = "mail";
        this.ldapVlessField = "vless_enabled";
        this.ldapSyncCron = "@every 1m";
        this.ldapFlagField = "";
        this.ldapTruthyValues = "true,1,yes,on";
        this.ldapInvertFlag = false;
        this.ldapInboundTags = "";
        this.ldapAutoCreate = false;
        this.ldapAutoDelete = false;
        this.ldapDefaultTotalGB = 0;
        this.ldapDefaultExpiryDays = 0;
        this.ldapDefaultLimitIP = 0;

        if (data == null) {
            return
        }
        ObjectUtil.cloneProps(this, data);
    }

    equals(other) {
        return ObjectUtil.equals(this, other);
    }
}
// Both editors use the same setting. Only replace fields the administrator touched.
const SubscriptionProfilesMixin = {
    data: () => ({ profileIndex: 0, profileRemarks: [] }),
    computed: {
        profileList() {
            const object = v => v && typeof v === 'object' && !Array.isArray(v);
            const strings = v => v == null || Array.isArray(v) && v.every(x => typeof x === 'string');
            try {
                const list = JSON.parse(this.allSetting.subJsonProfiles?.trim() || '[]', (_, v) => {
                    if (typeof v === 'number' && !(Math.abs(v) <= Number.MAX_SAFE_INTEGER)) throw Error();
                    return v;
                });
                if (Array.isArray(list) && list.length <= 32 && list.every(p => object(p)
                    && [p.inbounds, p.filters, p.warpEndpoints].every(strings)
                    && [p.weights, p.fragment, p.test, p.warpTest, p.template].every(v => v == null || object(v))
                    && (p.rules == null || Array.isArray(p.rules) && p.rules.every(r => object(r) && strings(r.ip) && strings(r.domain))))) {
                    return list;
                }
            } catch { /* Keep malformed input in the advanced editor. */ }
            return null;
        },
        currentProfile() {
            return this.profileList?.[this.profileIndex];
        },
        profileHops() {
            const names = this.currentProfile?.inbounds;
            return names?.length ? names : this.profileRemarks;
        },
        profileWeights() {
            return [...new Set([...this.profileHops, ...Object.keys(this.currentProfile?.weights || {})])];
        },
    },
    methods: {
        profileText(en, fa) { return this.lang.startsWith('fa') ? fa : en; },
        writeProfiles(list, index) {
            this.profileIndex = index;
            this.allSetting.subJsonProfiles = JSON.stringify(list, null, 2);
        },
        addSubProfile() {
            const list = this.profileList;
            if (!list || list.length >= 32) return;
            let i = 1;
            while (list.some(p => p.name === 'Profile ' + i)) i++;
            this.writeProfiles([...list, {name:'Profile '+i, explicitOnly:true, inbounds:[], strategy:'leastPing', filters:[], fakeDNS:false}], list.length);
        },
        moveProfile(step) {
            const list = this.profileList.slice();
            const [p] = list.splice(this.profileIndex, 1);
            if (step) list.splice(this.profileIndex + step, 0, p);
            this.writeProfiles(list, Math.max(0, Math.min(this.profileIndex + step, list.length - 1)));
        },
        setProfile(patch) {
            const list = this.profileList.slice();
            list[this.profileIndex] = { ...this.currentProfile, ...patch };
            this.writeProfiles(list, this.profileIndex);
        },
        setProfileOption(section, field, value) {
            const options = { ...this.currentProfile[section], [field]: value == null || value === '' ? undefined : value };
            this.setProfile({ [section]: Object.values(options).some(v => v !== undefined) ? options : undefined });
        },
        editProfileRule(index, patch, step = 0) {
            const rules = (this.currentProfile.rules || []).slice();
            if (patch) rules[index] = { ...rules[index], ...patch };
            else {
                const [rule] = rules.splice(index, 1);
                if (step) rules.splice(index + step, 0, rule);
            }
            this.setProfile({ rules });
        },
    },
};
