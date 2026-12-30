class DBInbound {

    constructor(data) {
        this.id = 0;
        this.revision = '';
        this.userId = 0;
        this.up = 0;
        this.down = 0;
        this.total = 0;
        this.allTime = 0;
        this.remark = "";
        this.enable = true;
        this.expiryTime = 0;
        this.trafficReset = "never";
        this.lastTrafficResetTime = 0;
        this.trafficResetDay = 1;
        this.keepClientUsage = false;
        this.excludeFromSub = false;
        this.subSortIndex = 0;
        this.vpnProfile = '';
        this.clearVPN = false;

        this.listen = "";
        this.port = 0;
        this.protocol = "";
        this.storedProtocol = "";
        this.settings = "";
        this.streamSettings = "";
        this.tag = "";
        this.sniffing = "";
        this.clientStats = ""
        if (data == null) {
            return;
        }
        ObjectUtil.cloneProps(this, data);
        // the forms know one name per protocol; saving puts the stored one back
        this.storedProtocol ||= this.protocol;
        this.protocol = PROTOCOL_ALIASES[this.protocol] ?? this.protocol;
    }

    get totalGB() {
        return NumberFormatter.toFixed(this.total / SizeFormatter.ONE_GB, 2);
    }

    set totalGB(gb) {
        this.total = NumberFormatter.toFixed(gb * SizeFormatter.ONE_GB, 0);
    }

    get isVMess() {
        return this.protocol === Protocols.VMESS;
    }

    get isVLess() {
        return this.protocol === Protocols.VLESS;
    }

    get isTrojan() {
        return this.protocol === Protocols.TROJAN;
    }

    get isSS() {
        return this.protocol === Protocols.SHADOWSOCKS;
    }

    get isMixed() {
        return this.protocol === Protocols.MIXED;
    }

    get isHTTP() {
        return this.protocol === Protocols.HTTP;
    }

    get isWireguard() {
        return this.protocol === Protocols.WIREGUARD;
    }

    get address() {
        let address = location.hostname;
        if (!ObjectUtil.isEmpty(this.listen) && this.listen !== "0.0.0.0") {
            address = this.listen;
        }
        return address;
    }

    get _expiryTime() {
        if (this.expiryTime === 0) {
            return null;
        }
        return moment(this.expiryTime);
    }

    set _expiryTime(t) {
        if (t == null) {
            this.expiryTime = 0;
        } else {
            this.expiryTime = t.valueOf();
        }
    }

    get isExpiry() {
        return this.expiryTime < new Date().getTime();
    }

    invalidateCache() {
        this._cachedInbound = null;
        this._clientStatsMap = null;
    }

    toInbound() {
        if (this._cachedInbound) {
            return this._cachedInbound;
        }

        let settings = {};
        if (!ObjectUtil.isEmpty(this.settings)) {
            settings = JSON.parse(this.settings);
        }

        let streamSettings = {};
        if (!ObjectUtil.isEmpty(this.streamSettings)) {
            streamSettings = JSON.parse(this.streamSettings);
        }

        let sniffing = {};
        if (!ObjectUtil.isEmpty(this.sniffing)) {
            sniffing = JSON.parse(this.sniffing);
        }

        const config = {
            port: this.port,
            listen: this.listen,
            protocol: this.protocol,
            settings: settings,
            streamSettings: streamSettings,
            tag: this.tag,
            sniffing: sniffing,
            clientStats: this.clientStats,
        };

        this._cachedInbound = Inbound.fromJson(config);
        return this._cachedInbound;
    }

    getClientStats(email) {
        if (!this._clientStatsMap) {
            this._clientStatsMap = new Map();
            if (this.clientStats && Array.isArray(this.clientStats)) {
                for (const stats of this.clientStats) {
                    this._clientStatsMap.set(stats.email, stats);
                }
            }
        }
        return this._clientStatsMap.get(email);
    }

    isMultiUser() {
        switch (this.protocol) {
            case Protocols.SINGBOX: return this.toInbound().settings.hasUser;
            case Protocols.VMESS:
            case Protocols.VLESS:
            case Protocols.TROJAN:
            case Protocols.HYSTERIA:
            case Protocols.AMNEZIAWG:
            case Protocols.WIREGUARD:
            case Protocols.MASQUE:
            case Protocols.MIERU:
            case Protocols.TRUSTTUNNEL:
            case Protocols.TUIC:
            case Protocols.MTPROTO:
                return true;
            case Protocols.SHADOWSOCKS:
                return this.toInbound().isSSMultiUser;
            default:
                return false;
        }
    }

    hasLink() {
        switch (this.protocol) {
            case Protocols.SINGBOX: return this.toInbound().settings.hasLink;
            case Protocols.VMESS:
            case Protocols.VLESS:
            case Protocols.TROJAN:
            case Protocols.SHADOWSOCKS:
            case Protocols.HYSTERIA:
            case Protocols.AMNEZIAWG:
            case Protocols.WIREGUARD:
            case Protocols.MASQUE:
            case Protocols.MIERU:
            case Protocols.TRUSTTUNNEL:
            case Protocols.TUIC:
            case Protocols.MTPROTO:
                return true;
            default:
                return false;
        }
    }
}
// A choice contains public labels and an instance name, never a provider credential.
class VPNChoice {
    constructor(saved='') {
        this.provider = this.method = this.account = this.country = this.city = this.server = '';
        this.failover = false;
        this.anti403 = false;
        this.dynamic = false;
        if (saved) {
            const values=JSON.parse(saved);
            for (const k of Object.keys(this)) if (typeof values[k]===typeof this[k]) this[k]=values[k];
        }
    }

    toJSON() {
        const value={...this};
        if (!value.anti403) delete value.anti403;
        if (!value.dynamic) delete value.dynamic;
        return value;
    }

    options(instances, field) {
        const choices=new Set();
        for (const i of instances || []) {
            const o=i.Options || {};
            const method=i.Kind==='aether' ? o.mode || 'masque-h3' : o.method;
            const provider=i.Kind==='aether' ? (method==='psiphon'?'psiphon':'warp') :
                i.Kind==='firefox'?'firefox':i.Kind==='vpn'?o.provider:'';
            if (!provider || provider!==this.provider || this.method!==method) continue;
            const legacy=o.account||i.Name;
            const row={account:(!i.PlanServers||i.PlanPublic) && this.account===legacy?legacy:o.accountID||legacy,country:o.country,city:o.city,server:i.Name};
            for (const k of Object.keys(row)) {
                if (field===k) {
                    if (row[k]) choices.add(row[k]);
                    break;
                }
                if (this[k] && this[k]!==row[k]) break;
            }
        }
        return [...choices].sort();
    }

    canUseCatalog(instances) {
        if (!this.account || this.country) return false;
        const sources=(instances||[]).filter(i=>i.DynamicVPN && !i.Options?.revoked);
        return this.options(sources,'account').includes(this.account);
    }

    choose(key, value, instances) {
        const keys=['provider','method','account','country','city','server','failover'];
        for (const k of keys.slice(keys.indexOf(key)+1)) this[k]=k==='failover'?false:'';
        if (keys.indexOf(key)<=keys.indexOf('country')) this.anti403=key==='country' && value==='@anti403';
        this[key]=this.anti403 && key==='country'?'':value;
        if (this.anti403) this.failover=true;
        const accounts=this.options(instances,'account');
        if (!this.account && accounts.length===1) this.account=accounts[0];
        this.dynamic=!this.city && !this.server && this.canUseCatalog(instances);
    }

    valid(instances) {
        if (this.dynamic) return !this.city && !this.server && this.canUseCatalog(instances);
        const servers=this.options(instances,'server');
        return !!this.account && (this.server ? servers.includes(this.server) : servers.length>0);
    }
}
