const Protocols = {
    VMESS: 'vmess',
    VLESS: 'vless',
    TROJAN: 'trojan',
    SHADOWSOCKS: 'shadowsocks',
    WIREGUARD: 'wireguard',
    AMNEZIAWG: 'amneziawg',
    HYSTERIA: 'hysteria',
    MIXED: 'mixed',
    HTTP: 'http',
    TUNNEL: 'tunnel',
    TUN: 'tun',
    MASQUE: 'masque',
    TUIC: 'tuic',
    TRUSTTUNNEL: 'trusttunnel',
    MIERU: 'mieru',
    SINGBOX: 'sing-box',
    MTPROTO: 'mtproto',
};

// other names the core and older panels store
const PROTOCOL_ALIASES = { hysteria2: 'hysteria', socks: 'mixed', 'dokodemo-door': 'tunnel' };

const SSMethods = {
    CHACHA20_POLY1305: 'chacha20-poly1305',
    CHACHA20_IETF_POLY1305: 'chacha20-ietf-poly1305',
    XCHACHA20_IETF_POLY1305: 'xchacha20-ietf-poly1305',
    BLAKE3_AES_128_GCM: '2022-blake3-aes-128-gcm',
    BLAKE3_AES_256_GCM: '2022-blake3-aes-256-gcm',
    BLAKE3_CHACHA20_POLY1305: '2022-blake3-chacha20-poly1305',
};

const TLS_FLOW_CONTROL = {
    VISION: "xtls-rprx-vision",
    VISION_UDP443: "xtls-rprx-vision-udp443",
};

const TLS_VERSION_OPTION = {
    TLS10: "1.0",
    TLS11: "1.1",
    TLS12: "1.2",
    TLS13: "1.3",
};

const TLS_CIPHER_OPTION = {
    AES_128_GCM: "TLS_AES_128_GCM_SHA256",
    AES_256_GCM: "TLS_AES_256_GCM_SHA384",
    CHACHA20_POLY1305: "TLS_CHACHA20_POLY1305_SHA256",
    ECDHE_ECDSA_AES_128_CBC: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    ECDHE_ECDSA_AES_256_CBC: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    ECDHE_RSA_AES_128_CBC: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    ECDHE_RSA_AES_256_CBC: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    ECDHE_ECDSA_AES_128_GCM: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    ECDHE_ECDSA_AES_256_GCM: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    ECDHE_RSA_AES_128_GCM: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    ECDHE_RSA_AES_256_GCM: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    ECDHE_ECDSA_CHACHA20_POLY1305: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    ECDHE_RSA_CHACHA20_POLY1305: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
};

const UTLS_FINGERPRINT = {
    UTLS_CHROME: "chrome",
    UTLS_FIREFOX: "firefox",
    UTLS_SAFARI: "safari",
    UTLS_IOS: "ios",
    UTLS_android: "android",
    UTLS_EDGE: "edge",
    UTLS_360: "360",
    UTLS_QQ: "qq",
    UTLS_RANDOM: "random",
    UTLS_RANDOMIZED: "randomized",
    UTLS_RONDOMIZEDNOALPN: "randomizednoalpn",
    UTLS_UNSAFE: "unsafe",
};

const ALPN_OPTION = {
    H3: "h3",
    H2: "h2",
    HTTP1: "http/1.1",
};

const SNIFFING_OPTION = {
    HTTP: "http",
    TLS: "tls",
    QUIC: "quic",
    FAKEDNS: "fakedns"
};

const USAGE_OPTION = {
    ENCIPHERMENT: "encipherment",
    VERIFY: "verify",
    ISSUE: "issue",
};

const DOMAIN_STRATEGY_OPTION = {
    AS_IS: "AsIs",
    USE_IP: "UseIP",
    USE_IPV6V4: "UseIPv6v4",
    USE_IPV6: "UseIPv6",
    USE_IPV4V6: "UseIPv4v6",
    USE_IPV4: "UseIPv4",
    FORCE_IP: "ForceIP",
    FORCE_IPV6V4: "ForceIPv6v4",
    FORCE_IPV6: "ForceIPv6",
    FORCE_IPV4V6: "ForceIPv4v6",
    FORCE_IPV4: "ForceIPv4",
};

const TCP_CONGESTION_OPTION = {
    BBR: "bbr",
    CUBIC: "cubic",
    RENO: "reno",
};

const USERS_SECURITY = {
    AES_128_GCM: "aes-128-gcm",
    CHACHA20_POLY1305: "chacha20-poly1305",
    AUTO: "auto",
    NONE: "none",
    ZERO: "zero",
};

const MODE_OPTION = {
    AUTO: "auto",
    PACKET_UP: "packet-up",
    STREAM_UP: "stream-up",
    STREAM_ONE: "stream-one",
};

Object.freeze(Protocols);
Object.freeze(SSMethods);
Object.freeze(TLS_FLOW_CONTROL);
Object.freeze(TLS_VERSION_OPTION);
Object.freeze(TLS_CIPHER_OPTION);
Object.freeze(UTLS_FINGERPRINT);
Object.freeze(ALPN_OPTION);
Object.freeze(SNIFFING_OPTION);
Object.freeze(USAGE_OPTION);
Object.freeze(DOMAIN_STRATEGY_OPTION);
Object.freeze(TCP_CONGESTION_OPTION);
Object.freeze(USERS_SECURITY);
Object.freeze(MODE_OPTION);

class XrayCommonClass {

    static toJsonArray(arr) {
        return arr.map(obj => obj.toJson());
    }

    static fromJson() {
        return new XrayCommonClass();
    }

    toJson() {
        return this;
    }

    toString(format = true) {
        return format ? JSON.stringify(this.toJson(), null, 2) : JSON.stringify(this.toJson());
    }

    static toHeaders(v2Headers) {
        let newHeaders = [];
        if (v2Headers) {
            Object.keys(v2Headers).forEach(key => {
                let values = v2Headers[key];
                if (typeof (values) === 'string') {
                    newHeaders.push({ name: key, value: values });
                } else {
                    for (let i = 0; i < values.length; ++i) {
                        newHeaders.push({ name: key, value: values[i] });
                    }
                }
            });
        }
        return newHeaders;
    }

    static toV2Headers(headers, arr = true) {
        let v2Headers = {};
        for (let i = 0; i < headers.length; ++i) {
            let name = headers[i].name;
            let value = headers[i].value;
            if (ObjectUtil.isEmpty(name) || ObjectUtil.isEmpty(value)) {
                continue;
            }
            if (!(name in v2Headers)) {
                v2Headers[name] = arr ? [value] : value;
            } else {
                if (arr) {
                    v2Headers[name].push(value);
                } else {
                    v2Headers[name] = value;
                }
            }
        }
        return v2Headers;
    }
}

class TcpStreamSettings extends XrayCommonClass {
    constructor(
        acceptProxyProtocol = false,
        type = 'none',
        request = new TcpStreamSettings.TcpRequest(),
        response = new TcpStreamSettings.TcpResponse(),
    ) {
        super();
        this.acceptProxyProtocol = acceptProxyProtocol;
        this.type = type;
        this.request = request;
        this.response = response;
    }

    static fromJson(json = {}) {
        let header = json.header;
        if (!header) {
            header = {};
        }
        return new TcpStreamSettings(json.acceptProxyProtocol,
            header.type,
            TcpStreamSettings.TcpRequest.fromJson(header.request),
            TcpStreamSettings.TcpResponse.fromJson(header.response),
        );
    }

    toJson() {
        return {
            acceptProxyProtocol: this.acceptProxyProtocol,
            header: {
                type: this.type,
                request: this.type === 'http' ? this.request.toJson() : undefined,
                response: this.type === 'http' ? this.response.toJson() : undefined,
            },
        };
    }
}

TcpStreamSettings.TcpRequest = class extends XrayCommonClass {
    constructor(
        version = '1.1',
        method = 'GET',
        path = ['/'],
        headers = [],
    ) {
        super();
        this.version = version;
        this.method = method;
        this.path = path.length === 0 ? ['/'] : path;
        this.headers = headers;
    }

    addPath(path) {
        this.path.push(path);
    }

    removePath(index) {
        this.path.splice(index, 1);
    }

    addHeader(name, value) {
        this.headers.push({ name: name, value: value });
    }

    removeHeader(index) {
        this.headers.splice(index, 1);
    }

    static fromJson(json = {}) {
        return new TcpStreamSettings.TcpRequest(
            json.version,
            json.method,
            json.path,
            XrayCommonClass.toHeaders(json.headers),
        );
    }

    toJson() {
        return {
            version: this.version,
            method: this.method,
            path: ObjectUtil.clone(this.path),
            headers: XrayCommonClass.toV2Headers(this.headers),
        };
    }
};

TcpStreamSettings.TcpResponse = class extends XrayCommonClass {
    constructor(
        version = '1.1',
        status = '200',
        reason = 'OK',
        headers = [],
    ) {
        super();
        this.version = version;
        this.status = status;
        this.reason = reason;
        this.headers = headers;
    }

    addHeader(name, value) {
        this.headers.push({ name: name, value: value });
    }

    removeHeader(index) {
        this.headers.splice(index, 1);
    }

    static fromJson(json = {}) {
        return new TcpStreamSettings.TcpResponse(
            json.version,
            json.status,
            json.reason,
            XrayCommonClass.toHeaders(json.headers),
        );
    }

    toJson() {
        return {
            version: this.version,
            status: this.status,
            reason: this.reason,
            headers: XrayCommonClass.toV2Headers(this.headers),
        };
    }
};

class KcpStreamSettings extends XrayCommonClass {
    constructor(
        mtu = 1350,
        tti = 20,
        uplinkCapacity = 5,
        downlinkCapacity = 20,
        cwndMultiplier = 1,
        maxSendingWindow = 2097152,
    ) {
        super();
        this.mtu = mtu;
        this.tti = tti;
        this.upCap = uplinkCapacity;
        this.downCap = downlinkCapacity;
        this.cwndMultiplier = cwndMultiplier;
        this.maxSendingWindow = maxSendingWindow;
    }

    static fromJson(json = {}) {
        return new KcpStreamSettings(
            json.mtu,
            json.tti,
            json.uplinkCapacity,
            json.downlinkCapacity,
            json.cwndMultiplier,
            json.maxSendingWindow,
        );
    }

    toJson() {
        return {
            mtu: this.mtu,
            tti: this.tti,
            uplinkCapacity: this.upCap,
            downlinkCapacity: this.downCap,
            cwndMultiplier: this.cwndMultiplier,
            maxSendingWindow: this.maxSendingWindow,
        };
    }
}

class WsStreamSettings extends XrayCommonClass {
    constructor(
        acceptProxyProtocol = false,
        path = '/',
        host = '',
        headers = [],
        heartbeatPeriod = 0,
    ) {
        super();
        this.acceptProxyProtocol = acceptProxyProtocol;
        this.path = path;
        this.host = host;
        this.headers = headers;
        this.heartbeatPeriod = heartbeatPeriod;
    }

    addHeader(name, value) {
        this.headers.push({ name: name, value: value });
    }

    removeHeader(index) {
        this.headers.splice(index, 1);
    }

    static fromJson(json = {}) {
        return new WsStreamSettings(
            json.acceptProxyProtocol,
            json.path,
            json.host,
            XrayCommonClass.toHeaders(json.headers),
            json.heartbeatPeriod,
        );
    }

    toJson() {
        return {
            acceptProxyProtocol: this.acceptProxyProtocol,
            path: this.path,
            host: this.host,
            headers: XrayCommonClass.toV2Headers(this.headers, false),
            heartbeatPeriod: this.heartbeatPeriod,
        };
    }
}

class GrpcStreamSettings extends XrayCommonClass {
    constructor(
        serviceName = "",
        authority = "",
        multiMode = false,
    ) {
        super();
        this.serviceName = serviceName;
        this.authority = authority;
        this.multiMode = multiMode;
    }

    static fromJson(json = {}) {
        return new GrpcStreamSettings(
            json.serviceName,
            json.authority,
            json.multiMode
        );
    }

    toJson() {
        return {
            serviceName: this.serviceName,
            authority: this.authority,
            multiMode: this.multiMode,
        }
    }
}

class HTTPUpgradeStreamSettings extends XrayCommonClass {
    constructor(
        acceptProxyProtocol = false,
        path = '/',
        host = '',
        headers = []
    ) {
        super();
        this.acceptProxyProtocol = acceptProxyProtocol;
        this.path = path;
        this.host = host;
        this.headers = headers;
    }

    addHeader(name, value) {
        this.headers.push({ name: name, value: value });
    }

    removeHeader(index) {
        this.headers.splice(index, 1);
    }

    static fromJson(json = {}) {
        return new HTTPUpgradeStreamSettings(
            json.acceptProxyProtocol,
            json.path,
            json.host,
            XrayCommonClass.toHeaders(json.headers),
        );
    }

    toJson() {
        return {
            acceptProxyProtocol: this.acceptProxyProtocol,
            path: this.path,
            host: this.host,
            headers: XrayCommonClass.toV2Headers(this.headers, false),
        };
    }
}

class xHTTPStreamSettings extends XrayCommonClass {
    constructor(
        path = '/',
        host = '',
        headers = [],
        scMaxBufferedPosts = 30,
        scMaxEachPostBytes = '', // empty: the core's own default
        scStreamUpServerSecs = "20-80",
        noSSEHeader = false,
        xPaddingBytes = "100-1000",
        mode = MODE_OPTION.AUTO,
        xPaddingObfsMode = false,
        xPaddingKey = '',
        xPaddingHeader = '',
        xPaddingPlacement = '',
        xPaddingMethod = '',
        uplinkHTTPMethod = '',
        sessionPlacement = '',
        sessionKey = '',
        seqPlacement = '',
        seqKey = '',
        uplinkDataPlacement = '',
        uplinkDataKey = '',
        uplinkChunkSize = 0,
        h2Params = {},
        sessionIDTable = '',
        sessionIDLength = '',
        serverMaxHeaderBytes = 0,
        xmux = undefined,
        downloadSettings = undefined,
    ) {
        super();
        this.downloadSettings = xhttpDownloadForm(downloadSettings);
        // client-side only: it goes into links and subscriptions, never into the listener
        this.xmux = xmux;
        this.serverMaxHeaderBytes = serverMaxHeaderBytes;
        this.sessionIDTable = sessionIDTable;
        this.sessionIDLength = sessionIDLength;
        this.h2Params = h2Params || {}; // the core also takes null
        this.path = path;
        this.host = host;
        this.headers = headers;
        this.scMaxBufferedPosts = scMaxBufferedPosts;
        this.scMaxEachPostBytes = scMaxEachPostBytes;
        this.scStreamUpServerSecs = scStreamUpServerSecs;
        this.noSSEHeader = noSSEHeader;
        this.xPaddingBytes = xPaddingBytes;
        this.mode = mode;
        this.xPaddingObfsMode = xPaddingObfsMode;
        this.xPaddingKey = xPaddingKey;
        this.xPaddingHeader = xPaddingHeader;
        this.xPaddingPlacement = xPaddingPlacement;
        this.xPaddingMethod = xPaddingMethod;
        this.uplinkHTTPMethod = uplinkHTTPMethod;
        this.sessionPlacement = sessionPlacement;
        this.sessionKey = sessionKey;
        this.seqPlacement = seqPlacement;
        this.seqKey = seqKey;
        this.uplinkDataPlacement = uplinkDataPlacement;
        this.uplinkDataKey = uplinkDataKey;
        this.uplinkChunkSize = uplinkChunkSize;
    }

    addHeader(name, value) {
        this.headers.push({ name: name, value: value });
    }

    removeHeader(index) {
        this.headers.splice(index, 1);
    }

    get xmuxSwitch() {
        return this.xmux != undefined;
    }

    set xmuxSwitch(value) {
        this.xmux = value ? {
            maxConcurrency: '', maxConnections: 3, cMaxReuseTimes: 0,
            hMaxRequestTimes: '600-900', hMaxReusableSecs: '1800-3000', hKeepAlivePeriod: 0,
        } : undefined;
    }

    // the keys that are filled in, or undefined
    get sharedXmux() {
        const entries = Object.entries(this.xmux ?? {}).filter(([, v]) => v !== '' && v !== null && v !== undefined);
        const xmux = Object.fromEntries(entries);
        // the core refuses the two together
        if (/[1-9]/.test(xmux.maxConcurrency ?? '')) delete xmux.maxConnections;
        return entries.length > 0 ? xmux : undefined;
    }

    get sharedDownload() {
        return xhttpDownloadJson(this.downloadSettings, this, true);
    }

    // the server advertises this HTTP/2 frame size; the core wants a whole number
    get maxReadFrameSize() {
        return this.h2Params.MaxReadFrameSize;
    }

    set maxReadFrameSize(size) {
        const rest = { ...this.h2Params };
        delete rest.MaxReadFrameSize;
        this.h2Params = Number.isInteger(size) ? { ...rest, MaxReadFrameSize: size } : rest;
    }

    static fromJson(json = {}) {
        json = xhttpJson(json);
        return keepUnknown(new xHTTPStreamSettings(
            json.path,
            json.host,
            XrayCommonClass.toHeaders(json.headers),
            json.scMaxBufferedPosts,
            json.scMaxEachPostBytes,
            json.scStreamUpServerSecs,
            json.noSSEHeader,
            json.xPaddingBytes,
            json.mode,
            json.xPaddingObfsMode,
            json.xPaddingKey,
            json.xPaddingHeader,
            json.xPaddingPlacement,
            json.xPaddingMethod,
            json.uplinkHTTPMethod,
            json.sessionPlacement,
            json.sessionKey,
            json.seqPlacement,
            json.seqKey,
            json.uplinkDataPlacement,
            json.uplinkDataKey,
            json.uplinkChunkSize,
            json.h2Params,
            json.sessionIDTable,
            json.sessionIDLength,
            json.serverMaxHeaderBytes,
            json.xmux,
            json.downloadSettings,
        ), json, [...XHTTP_CHECKED, 'xmux.maxConnections']);
    }

    toJson() {
        return {
            path: this.path,
            host: this.host,
            headers: XrayCommonClass.toV2Headers(this.headers, false),
            scMaxBufferedPosts: this.scMaxBufferedPosts,
            scMaxEachPostBytes: this.scMaxEachPostBytes || undefined,
            scStreamUpServerSecs: this.scStreamUpServerSecs,
            noSSEHeader: this.noSSEHeader,
            xPaddingBytes: this.xPaddingBytes,
            mode: this.mode,
            xPaddingObfsMode: this.xPaddingObfsMode,
            xPaddingKey: this.xPaddingKey,
            xPaddingHeader: this.xPaddingHeader,
            xPaddingPlacement: this.xPaddingPlacement,
            xPaddingMethod: this.xPaddingMethod,
            uplinkHTTPMethod: this.uplinkHTTPMethod,
            sessionPlacement: this.sessionPlacement,
            sessionKey: this.sessionKey,
            seqPlacement: this.seqPlacement,
            seqKey: this.seqKey,
            uplinkDataPlacement: this.uplinkDataPlacement,
            uplinkDataKey: this.uplinkDataKey,
            uplinkChunkSize: this.uplinkChunkSize,
            h2Params: Object.keys(this.h2Params).length > 0 ? this.h2Params : undefined,
            serverMaxHeaderBytes: this.serverMaxHeaderBytes > 0 ? this.serverMaxHeaderBytes : undefined,
            xmux: this.sharedXmux,
            downloadSettings: this.sharedDownload,
            ...xhttpSessionId(this.sessionIDTable, this.sessionIDLength),
        };
    }
}

class HysteriaStreamSettings extends XrayCommonClass {
    constructor(
        protocol,
        version = 2,
        auth = '',
        udpIdleTimeout = 60,
        masquerade,
    ) {
        super(protocol);
        this.version = version;
        this.auth = auth;
        this.udpIdleTimeout = udpIdleTimeout;
        this.masquerade = masquerade;
    }

    static fromJson(json = {}) {
        return new HysteriaStreamSettings(
            json.protocol,
            json.version ?? 2,
            json.auth ?? '',
            json.udpIdleTimeout ?? 60,
            json.masquerade ? HysteriaMasquerade.fromJson(json.masquerade) : undefined,
        );
    }

    toJson() {
        return {
            protocol: this.protocol,
            version: this.version,
            auth: this.auth,
            udpIdleTimeout: this.udpIdleTimeout,
            masquerade: this.masqueradeSwitch ? this.masquerade.toJson() : undefined,
        };
    }

    get masqueradeSwitch() {
        return this.masquerade != undefined;
    }

    set masqueradeSwitch(value) {
        this.masquerade = value ? new HysteriaMasquerade() : undefined;
    }
};

class HysteriaMasquerade extends XrayCommonClass {
    constructor(
        type = 'proxy',
        dir = '',
        url = '',
        rewriteHost = false,
        insecure = false,
        content = '',
        headers = [],
        statusCode = 0,
    ) {
        super();
        this.type = type;
        this.dir = dir;
        this.url = url;
        this.rewriteHost = rewriteHost;
        this.insecure = insecure;
        this.content = content;
        this.headers = headers;
        this.statusCode = statusCode;
    }

    addHeader(name, value) {
        this.headers.push({ name: name, value: value });
    }

    removeHeader(index) {
        this.headers.splice(index, 1);
    }

    static fromJson(json = {}) {
        return new HysteriaMasquerade(
            json.type,
            json.dir,
            json.url,
            json.rewriteHost,
            json.insecure,
            json.content,
            XrayCommonClass.toHeaders(json.headers),
            json.statusCode,
        );
    }

    toJson() {
        return {
            type: this.type,
            dir: this.dir,
            url: this.url,
            rewriteHost: this.rewriteHost,
            insecure: this.insecure,
            content: this.content,
            headers: XrayCommonClass.toV2Headers(this.headers, false),
            statusCode: this.statusCode,
        };
    }
};
class TlsStreamSettings extends XrayCommonClass {
    constructor(
        serverName = '',
        minVersion = TLS_VERSION_OPTION.TLS12,
        maxVersion = TLS_VERSION_OPTION.TLS13,
        cipherSuites = '',
        rejectUnknownSni = false,
        disableSystemRoot = false,
        enableSessionResumption = false,
        certificates = [new TlsStreamSettings.Cert()],
        alpn = [ALPN_OPTION.H2, ALPN_OPTION.HTTP1],
        echServerKeys = '',
        settings = new TlsStreamSettings.Settings(),
        curvePreferences = [],
    ) {
        super();
        this.curvePreferences = Array.isArray(curvePreferences) ? curvePreferences : [];
        this.sni = serverName;
        this.minVersion = minVersion;
        this.maxVersion = maxVersion;
        this.cipherSuites = cipherSuites;
        this.rejectUnknownSni = rejectUnknownSni;
        this.disableSystemRoot = disableSystemRoot;
        this.enableSessionResumption = enableSessionResumption;
        this.certs = certificates;
        this.alpn = alpn;
        this.echServerKeys = echServerKeys;
        this.settings = settings;
    }

    addCert() {
        this.certs.push(new TlsStreamSettings.Cert());
    }

    removeCert(index) {
        this.certs.splice(index, 1);
    }

    static fromJson(json = {}) {
        let certs;
        let settings;
        if (!ObjectUtil.isEmpty(json.certificates)) {
            certs = json.certificates.map(cert => TlsStreamSettings.Cert.fromJson(cert));
        }

        if (!ObjectUtil.isEmpty(json.settings)) {
            settings = TlsStreamSettings.Settings.fromJson(json.settings);
        }
        return new TlsStreamSettings(
            json.serverName,
            json.minVersion,
            json.maxVersion,
            json.cipherSuites,
            json.rejectUnknownSni,
            json.disableSystemRoot,
            json.enableSessionResumption,
            certs,
            json.alpn,
            json.echServerKeys,
            settings,
            json.curvePreferences,
        );
    }

    toJson() {
        return {
            serverName: this.sni,
            minVersion: this.minVersion,
            maxVersion: this.maxVersion,
            cipherSuites: this.cipherSuites,
            rejectUnknownSni: this.rejectUnknownSni,
            disableSystemRoot: this.disableSystemRoot,
            enableSessionResumption: this.enableSessionResumption,
            certificates: TlsStreamSettings.toJsonArray(this.certs),
            alpn: this.alpn,
            echServerKeys: this.echServerKeys,
            curvePreferences: this.curvePreferences.length > 0 ? this.curvePreferences : undefined,
            settings: this.settings,
        };
    }
}

TlsStreamSettings.Cert = class extends XrayCommonClass {
    constructor(
        useFile = true,
        certificateFile = '',
        keyFile = '',
        certificate = '',
        key = '',
        oneTimeLoading = false,
        usage = USAGE_OPTION.ENCIPHERMENT,
        buildChain = false,
        ocspStapling = 0,
    ) {
        super();
        this.ocspStapling = ocspStapling;
        this.useFile = useFile;
        this.certFile = certificateFile;
        this.keyFile = keyFile;
        this.cert = Array.isArray(certificate) ? certificate.join('\n') : certificate;
        this.key = Array.isArray(key) ? key.join('\n') : key;
        this.oneTimeLoading = oneTimeLoading;
        this.usage = usage;
        this.buildChain = buildChain
    }

    static fromJson(json = {}) {
        // the core reads the file when both are given; a certificate for "verify" has no key
        const useFile = !!json.certificateFile || !json.certificate;
        return keepUnknown(new TlsStreamSettings.Cert(
            useFile,
            useFile ? json.certificateFile : '',
            useFile ? json.keyFile : '',
            useFile ? '' : json.certificate,
            useFile ? '' : json.key,
            json.oneTimeLoading,
            json.usage,
            json.buildChain,
            json.ocspStapling,
        ), json, ['certificate', 'key'], 'useFile');
    }

    toJson() {
        if (this.useFile) {
            return {
                certificateFile: this.certFile,
                keyFile: this.keyFile,
                oneTimeLoading: this.oneTimeLoading,
                usage: this.usage,
                buildChain: this.buildChain,
                ocspStapling: this.ocspStapling > 0 ? this.ocspStapling : undefined,
            };
        } else {
            return {
                certificate: this.cert.split('\n'),
                key: this.key ? this.key.split('\n') : [],
                oneTimeLoading: this.oneTimeLoading,
                usage: this.usage,
                buildChain: this.buildChain,
                ocspStapling: this.ocspStapling > 0 ? this.ocspStapling : undefined,
            };
        }
    }
};

TlsStreamSettings.Settings = class extends XrayCommonClass {
    constructor(
        fingerprint = UTLS_FINGERPRINT.UTLS_CHROME,
        echConfigList = '',
        pinnedPeerCertSha256 = '',
        verifyPeerCertByName = '',
    ) {
        super();
        this.fingerprint = fingerprint;
        this.echConfigList = echConfigList;
        // for clients only; an upstream 3.x database holds a list
        this.pinnedPeerCertSha256 = Array.isArray(pinnedPeerCertSha256) ? pinnedPeerCertSha256.join(',') : pinnedPeerCertSha256;
        this.verifyPeerCertByName = verifyPeerCertByName;
    }
    static fromJson(json = {}) {
        return new TlsStreamSettings.Settings(
            json.fingerprint,
            json.echConfigList,
            json.pinnedPeerCertSha256,
            json.verifyPeerCertByName,
        );
    }
    toJson() {
        return {
            fingerprint: this.fingerprint,
            echConfigList: this.echConfigList,
            pinnedPeerCertSha256: this.pinnedPeerCertSha256 || undefined,
            verifyPeerCertByName: this.verifyPeerCertByName || undefined,
        };
    }
};


class RealityStreamSettings extends XrayCommonClass {
    constructor(
        show = false,
        xver = 0,
        target = '',
        serverNames = '',
        privateKey = '',
        minClientVer = '',
        maxClientVer = '',
        maxTimediff = 0,
        shortIds = RandomUtil.randomShortIds(),
        mldsa65Seed = '',
        settings = new RealityStreamSettings.Settings(),
        limitFallbackUpload = undefined,
        limitFallbackDownload = undefined,
    ) {
        super();
        // throttle for connections that fail REALITY and are passed on to the target; 0 = no limit
        this.limitFallbackUpload = { afterBytes: 0, bytesPerSec: 0, burstBytesPerSec: 0, ...limitFallbackUpload };
        this.limitFallbackDownload = { afterBytes: 0, bytesPerSec: 0, burstBytesPerSec: 0, ...limitFallbackDownload };
        // If target/serverNames are not provided, use random values
        if (!target && !serverNames) {
            const randomTarget = typeof getRandomRealityTarget !== 'undefined'
                ? getRandomRealityTarget()
                : { target: 'www.amazon.com:443', sni: 'www.amazon.com,amazon.com' };
            target = randomTarget.target;
            serverNames = randomTarget.sni;
        }
        this.show = show;
        this.xver = xver;
        this.target = target;
        this.serverNames = Array.isArray(serverNames) ? serverNames.join(",") : serverNames;
        this.privateKey = privateKey;
        this.minClientVer = minClientVer;
        this.maxClientVer = maxClientVer;
        this.maxTimediff = maxTimediff;
        this.shortIds = Array.isArray(shortIds) ? shortIds.join(",") : shortIds;
        this.mldsa65Seed = mldsa65Seed;
        this.settings = settings;
    }

    static fromJson(json = {}) {
        let settings;
        if (!ObjectUtil.isEmpty(json.settings)) {
            settings = new RealityStreamSettings.Settings(
                json.settings.publicKey,
                json.settings.fingerprint,
                json.settings.serverName,
                json.settings.spiderX,
                json.settings.mldsa65Verify,
                json.settings.fallbackTargets,
            );
        }
        return new RealityStreamSettings(
            json.show,
            json.xver,
            json.target ?? json.dest, // "dest" is the older name
            json.serverNames,
            json.privateKey,
            json.minClientVer,
            json.maxClientVer,
            json.maxTimediff ?? json.maxTimeDiff,
            json.shortIds,
            json.mldsa65Seed,
            settings,
            json.limitFallbackUpload,
            json.limitFallbackDownload,
        );
    }

    toJson() {
        return {
            show: this.show,
            xver: this.xver,
            target: this.target,
            serverNames: this.serverNames.split(","),
            privateKey: this.privateKey,
            minClientVer: this.minClientVer,
            maxClientVer: this.maxClientVer,
            maxTimediff: this.maxTimediff,
            shortIds: this.shortIds.split(","),
            mldsa65Seed: this.mldsa65Seed,
            limitFallbackUpload: this.limitFallbackUpload.bytesPerSec > 0 ? this.limitFallbackUpload : undefined,
            limitFallbackDownload: this.limitFallbackDownload.bytesPerSec > 0 ? this.limitFallbackDownload : undefined,
            settings: this.settings,
        };
    }
}

RealityStreamSettings.Settings = class extends XrayCommonClass {
    constructor(
        publicKey = '',
        fingerprint = UTLS_FINGERPRINT.UTLS_CHROME,
        serverName = '',
        spiderX = '/',
        mldsa65Verify = '',
        fallbackTargets = undefined,
    ) {
        super();
        this.fallbackTargets = fallbackTargets; // the form's list; unset until used
        this.publicKey = publicKey;
        this.fingerprint = fingerprint;
        this.serverName = serverName;
        this.spiderX = spiderX;
        this.mldsa65Verify = mldsa65Verify;
    }
    static fromJson(json = {}) {
        return new RealityStreamSettings.Settings(
            json.publicKey,
            json.fingerprint,
            json.serverName,
            json.spiderX,
            json.mldsa65Verify,
            json.fallbackTargets,
        );
    }
    toJson() {
        return {
            fallbackTargets: this.fallbackTargets,
            publicKey: this.publicKey,
            fingerprint: this.fingerprint,
            serverName: this.serverName,
            spiderX: this.spiderX,
            mldsa65Verify: this.mldsa65Verify
        };
    }
};

class SockoptStreamSettings extends XrayCommonClass {
    constructor(
        acceptProxyProtocol = false,
        tcpFastOpen = false,
        mark = 0,
        tproxy = "off",
        tcpMptcp = false,
        penetrate = false,
        domainStrategy = DOMAIN_STRATEGY_OPTION.USE_IP,
        tcpMaxSeg = 1440,
        dialerProxy = "",
        tcpKeepAliveInterval = 0,
        tcpKeepAliveIdle = 300,
        tcpUserTimeout = 10000,
        tcpcongestion = TCP_CONGESTION_OPTION.BBR,
        V6Only = false,
        tcpWindowClamp = 600,
        interfaceName = "",
        trustedXForwardedFor = [],
    ) {
        super();
        this.acceptProxyProtocol = acceptProxyProtocol;
        this.tcpFastOpen = tcpFastOpen;
        this.mark = mark;
        this.tproxy = tproxy;
        this.tcpMptcp = tcpMptcp;
        this.penetrate = penetrate;
        this.domainStrategy = domainStrategy;
        this.tcpMaxSeg = tcpMaxSeg;
        this.dialerProxy = dialerProxy;
        this.tcpKeepAliveInterval = tcpKeepAliveInterval;
        this.tcpKeepAliveIdle = tcpKeepAliveIdle;
        this.tcpUserTimeout = tcpUserTimeout;
        this.tcpcongestion = tcpcongestion;
        this.V6Only = V6Only;
        this.tcpWindowClamp = tcpWindowClamp;
        this.interfaceName = interfaceName;
        this.trustedXForwardedFor = trustedXForwardedFor;
    }

    static fromJson(json = {}) {
        if (Object.keys(json).length === 0) return undefined;
        return keepUnknown(new SockoptStreamSettings(
            json.acceptProxyProtocol,
            json.tcpFastOpen,
            json.mark,
            json.tproxy,
            json.tcpMptcp,
            json.penetrate,
            json.domainStrategy,
            json.tcpMaxSeg,
            json.dialerProxy,
            json.tcpKeepAliveInterval,
            json.tcpKeepAliveIdle,
            json.tcpUserTimeout,
            json.tcpcongestion ?? json.tcpCongestion,
            json.V6Only ?? json.v6only,
            json.tcpWindowClamp,
            json.interface,
            json.trustedXForwardedFor || [],
        ), json, ['tcpCongestion', 'v6only']);
    }

    toJson() {
        const result = {
            acceptProxyProtocol: this.acceptProxyProtocol,
            tcpFastOpen: this.tcpFastOpen,
            mark: this.mark,
            tproxy: this.tproxy,
            tcpMptcp: this.tcpMptcp,
            penetrate: this.penetrate,
            domainStrategy: this.domainStrategy,
            tcpMaxSeg: this.tcpMaxSeg,
            dialerProxy: this.dialerProxy,
            tcpKeepAliveInterval: this.tcpKeepAliveInterval,
            tcpKeepAliveIdle: this.tcpKeepAliveIdle,
            tcpUserTimeout: this.tcpUserTimeout,
            tcpcongestion: this.tcpcongestion,
            V6Only: this.V6Only,
            tcpWindowClamp: this.tcpWindowClamp,
            interface: this.interfaceName,
        };
        if (this.trustedXForwardedFor && this.trustedXForwardedFor.length > 0) {
            result.trustedXForwardedFor = this.trustedXForwardedFor;
        }
        return result;
    }
}

class UdpMask extends XrayCommonClass {
    constructor(type = 'salamander', settings = {}) {
        super();
        this.type = type;
        this.settings = this._getDefaultSettings(type, settings);
    }

    _getDefaultSettings(type, settings = {}) {
        switch (type) {
            case 'salamander':
                return { password: settings.password || '', packetSize: settings.packetSize || '' };
            case 'mkcp-aes128gcm':
                return { password: settings.password || '' };
            case 'realm':
                return {
                    ...settings,
                    url: settings.url || '',
                    stunServers: Array.isArray(settings.stunServers) ? settings.stunServers : [],
                    tlsConfig: { serverName: '', ...settings.tlsConfig },
                };
            case 'header-dns':
                return { domain: settings.domain || '' };
            case 'mkcp-legacy':
                return { header: settings.header || '', value: settings.value || '' };
            case 'xdns':
                return { domains: Array.isArray(settings.domains) ? settings.domains : [] };
            case 'xicmp':
                return { dgram: settings.dgram === true, ips: Array.isArray(settings.ips) ? settings.ips : [] };
            case 'mkcp-original':
            case 'header-dtls':
            case 'header-srtp':
            case 'header-utp':
            case 'header-wechat':
            case 'header-wireguard':
                return {};
            case 'header-custom':
                return {
                    client: Array.isArray(settings.client) ? settings.client : [],
                    server: Array.isArray(settings.server) ? settings.server : [],
                };
            case 'noise':
                return {
                    reset: settings.reset ?? 0,
                    noise: Array.isArray(settings.noise) ? settings.noise : [],
                };
            default:
                return settings;
        }
    }

    static fromJson(json = {}) {
        return keepUnknown(new UdpMask(
            json.type || 'salamander',
            json.settings || {}
        ), json, [], 'type');
    }

    toJson() {
        const cleanItem = item => {
            const out = { ...item };
            if (out.type === 'array') {
                delete out.packet;
            } else {
                delete out.rand;
                delete out.randRange;
            }
            return out;
        };

        let settings = this.settings;
        if (this.type === 'noise' && settings && Array.isArray(settings.noise)) {
            settings = { ...settings, noise: settings.noise.map(cleanItem) };
        } else if (this.type === 'header-custom' && settings) {
            settings = {
                ...settings,
                client: Array.isArray(settings.client) ? settings.client.map(cleanItem) : settings.client,
                server: Array.isArray(settings.server) ? settings.server.map(cleanItem) : settings.server,
            };
        }

        if (this.type === 'salamander' && !settings.packetSize) {
            settings = { password: settings.password };
        } else if (this.type === 'realm' && !settings.tlsConfig?.serverName) {
            settings = { ...settings, tlsConfig: undefined };
        }

        return {
            type: this.type,
            settings: (settings && Object.keys(settings).length > 0) ? settings : undefined
        };
    }
}

class TcpMask extends XrayCommonClass {
    constructor(type = 'fragment', settings = {}) {
        super();
        this.type = type;
        this.settings = this._getDefaultSettings(type, settings);
    }

    _getDefaultSettings(type, settings = {}) {
        switch (type) {
            case 'fragment':
                return {
                    packets: settings.packets ?? 'tlshello',
                    length: settings.length ?? '100-200',
                    delay: settings.delay ?? '',
                    maxSplit: settings.maxSplit ?? '',
                    lengths: Array.isArray(settings.lengths) ? settings.lengths : [],
                    delays: Array.isArray(settings.delays) ? settings.delays : [],
                };
            case 'sudoku':
                return {
                    password: settings.password ?? '',
                    ascii: settings.ascii ?? '',
                    customTable: settings.customTable ?? '',
                    customTables: Array.isArray(settings.customTables) ? settings.customTables : [],
                    paddingMin: settings.paddingMin ?? 0,
                    paddingMax: settings.paddingMax ?? 0,
                };
            case 'header-custom':
                return {
                    clients: Array.isArray(settings.clients) ? settings.clients : [],
                    servers: Array.isArray(settings.servers) ? settings.servers : [],
                };
            default:
                return settings;
        }
    }

    static fromJson(json = {}) {
        return keepUnknown(new TcpMask(
            json.type || 'fragment',
            json.settings || {}
        ), json, [], 'type');
    }

    toJson() {
        const cleanItem = item => {
            const out = { ...item };
            if (out.type === 'array') {
                delete out.packet;
            } else {
                delete out.rand;
                delete out.randRange;
            }
            return out;
        };

        let settings = this.settings;
        if (this.type === 'header-custom' && settings) {
            const cleanGroup = group => Array.isArray(group) ? group.map(cleanItem) : group;
            settings = {
                ...settings,
                clients: Array.isArray(settings.clients) ? settings.clients.map(cleanGroup) : settings.clients,
                servers: Array.isArray(settings.servers) ? settings.servers.map(cleanGroup) : settings.servers,
            };
        }

        if (this.type === 'fragment') {
            settings = { ...settings };
            // the core refuses a zero length
            if (!(settings.lengths?.length > 0) && !(parseInt(settings.length) > 0)) settings.length = '100-200';
            for (const key of ['lengths', 'delays']) {
                if (!(settings[key]?.length > 0)) delete settings[key];
            }
        }

        return {
            type: this.type,
            settings: (settings && Object.keys(settings).length > 0) ? settings : undefined
        };
    }
}

class QuicParams extends XrayCommonClass {
    constructor(
        congestion = 'bbr',
        debug = false,
        brutalUp = '',
        brutalDown = '',
        udpHop = undefined,
        initStreamReceiveWindow = 8388608,
        maxStreamReceiveWindow = 8388608,
        initConnectionReceiveWindow = 20971520,
        maxConnectionReceiveWindow = 20971520,
        maxIdleTimeout = 30,
        keepAlivePeriod = 5,
        disablePathMTUDiscovery = false,
        maxIncomingStreams = 1024,
    ) {
        super();
        this.congestion = congestion;
        this.debug = debug;
        this.brutalUp = brutalUp;
        this.brutalDown = brutalDown;
        this.udpHop = udpHop;
        this.initStreamReceiveWindow = initStreamReceiveWindow;
        this.maxStreamReceiveWindow = maxStreamReceiveWindow;
        this.initConnectionReceiveWindow = initConnectionReceiveWindow;
        this.maxConnectionReceiveWindow = maxConnectionReceiveWindow;
        this.maxIdleTimeout = maxIdleTimeout;
        this.keepAlivePeriod = keepAlivePeriod;
        this.disablePathMTUDiscovery = disablePathMTUDiscovery;
        this.maxIncomingStreams = maxIncomingStreams;
    }

    get hasUdpHop() {
        return this.udpHop != null;
    }

    set hasUdpHop(value) {
        this.udpHop = value ? (this.udpHop || { ports: '20000-50000', interval: '5-10' }) : undefined;
    }

    static fromJson(json = {}) {
        if (!json || Object.keys(json).length === 0) return undefined;
        return new QuicParams(
            json.congestion,
            json.debug,
            json.brutalUp,
            json.brutalDown,
            json.udpHop ? { ports: json.udpHop.ports, interval: json.udpHop.interval } : undefined,
            json.initStreamReceiveWindow,
            json.maxStreamReceiveWindow,
            json.initConnectionReceiveWindow,
            json.maxConnectionReceiveWindow,
            json.maxIdleTimeout,
            json.keepAlivePeriod,
            json.disablePathMTUDiscovery,
            json.maxIncomingStreams,
        );
    }

    toJson() {
        const result = { congestion: this.congestion };
        if (this.debug) result.debug = this.debug;
        if (['brutal', 'force-brutal'].includes(this.congestion)) {
            if (this.brutalUp) result.brutalUp = this.brutalUp;
            if (this.brutalDown) result.brutalDown = this.brutalDown;
        }
        if (this.udpHop) result.udpHop = { ports: this.udpHop.ports, interval: this.udpHop.interval };
        if (this.initStreamReceiveWindow > 0) result.initStreamReceiveWindow = this.initStreamReceiveWindow;
        if (this.maxStreamReceiveWindow > 0) result.maxStreamReceiveWindow = this.maxStreamReceiveWindow;
        if (this.initConnectionReceiveWindow > 0) result.initConnectionReceiveWindow = this.initConnectionReceiveWindow;
        if (this.maxConnectionReceiveWindow > 0) result.maxConnectionReceiveWindow = this.maxConnectionReceiveWindow;
        if (this.maxIdleTimeout !== 30 && this.maxIdleTimeout > 0) result.maxIdleTimeout = this.maxIdleTimeout;
        if (this.keepAlivePeriod > 0) result.keepAlivePeriod = this.keepAlivePeriod;
        if (this.disablePathMTUDiscovery) result.disablePathMTUDiscovery = this.disablePathMTUDiscovery;
        if (this.maxIncomingStreams > 0) result.maxIncomingStreams = this.maxIncomingStreams;
        return result;
    }
}

class FinalMaskStreamSettings extends XrayCommonClass {
    constructor(tcp = [], udp = [], quicParams = undefined) {
        super();
        this.tcp = Array.isArray(tcp) ? tcp.map(t => t instanceof TcpMask ? t : TcpMask.fromJson(t)) : [];
        this.udp = Array.isArray(udp) ? udp.map(u => u instanceof UdpMask ? u : UdpMask.fromJson(u)) : [UdpMask.fromJson(udp)];
        this.quicParams = quicParams instanceof QuicParams ? quicParams : (quicParams ? QuicParams.fromJson(quicParams) : undefined);
    }

    get enableQuicParams() {
        return this.quicParams != null;
    }

    set enableQuicParams(value) {
        this.quicParams = value ? (this.quicParams || new QuicParams()) : undefined;
    }

    static fromJson(json = {}) {
        return new FinalMaskStreamSettings(
            json.tcp || [],
            json.udp || [],
            json.quicParams ? QuicParams.fromJson(json.quicParams) : undefined,
        );
    }

    toJson() {
        const result = {};
        if (this.tcp && this.tcp.length > 0) {
            result.tcp = this.tcp.map(t => t.toJson());
        }
        if (this.udp && this.udp.length > 0) {
            result.udp = this.udp.map(udp => udp.toJson());
        }
        if (this.quicParams) {
            result.quicParams = this.quicParams.toJson();
        }
        return result;
    }
}

class StreamSettings extends XrayCommonClass {
    constructor(network = 'tcp',
        security = 'none',
        externalProxy = [],
        tlsSettings = new TlsStreamSettings(),
        realitySettings = new RealityStreamSettings(),
        tcpSettings = new TcpStreamSettings(),
        kcpSettings = new KcpStreamSettings(),
        wsSettings = new WsStreamSettings(),
        grpcSettings = new GrpcStreamSettings(),
        httpupgradeSettings = new HTTPUpgradeStreamSettings(),
        xhttpSettings = new xHTTPStreamSettings(),
        hysteriaSettings = new HysteriaStreamSettings(),
        finalmask = new FinalMaskStreamSettings(),
        sockopt = undefined,
        xdriveSettings = xdriveForm(),
        masqueSettings = {},
    ) {
        super();
        this.xdrive = xdriveSettings;
        this.masque = {path:'', ...masqueSettings};
        this.network = network;
        this.security = security;
        this.externalProxy = externalProxy;
        this.tls = tlsSettings;
        this.reality = realitySettings;
        this.tcp = tcpSettings;
        this.kcp = kcpSettings;
        this.ws = wsSettings;
        this.grpc = grpcSettings;
        this.httpupgrade = httpupgradeSettings;
        this.xhttp = xhttpSettings;
        this.hysteria = hysteriaSettings;
        this.finalmask = finalmask;
        this.sockopt = sockopt;
    }

    addTcpMask(type = 'fragment') {
        this.finalmask.tcp.push(new TcpMask(type));
    }

    delTcpMask(index) {
        if (this.finalmask.tcp) {
            this.finalmask.tcp.splice(index, 1);
        }
    }

    addUdpMask(type = 'salamander') {
        this.finalmask.udp.push(new UdpMask(type));
    }

    delUdpMask(index) {
        if (this.finalmask.udp) {
            this.finalmask.udp.splice(index, 1);
        }
    }

    get hasFinalMask() {
        const hasTcp = this.finalmask.tcp && this.finalmask.tcp.length > 0;
        const hasUdp = this.finalmask.udp && this.finalmask.udp.length > 0;
        const hasQuicParams = this.finalmask.quicParams != null;
        return hasTcp || hasUdp || hasQuicParams;
    }

    get isTls() {
        return this.security === "tls";
    }

    set isTls(isTls) {
        if (isTls) {
            this.security = 'tls';
        } else {
            this.security = 'none';
        }
    }

    //for Reality
    get isReality() {
        return this.security === "reality";
    }

    set isReality(isReality) {
        if (isReality) {
            this.security = 'reality';
        } else {
            this.security = 'none';
        }
    }

    get sockoptSwitch() {
        return this.sockopt != undefined;
    }

    set sockoptSwitch(value) {
        this.sockopt = value ? new SockoptStreamSettings() : undefined;
    }

    // tcp, ws and httpupgrade carry their own acceptProxyProtocol next to sockopt's
    get _proxyTransport() {
        return ['tcp', 'ws', 'httpupgrade'].includes(this.network) ? this[this.network] : undefined;
    }

    // how the inbound learns the visitor's address behind a CDN or relay
    get realIpPreset() {
        if (this.sockopt?.acceptProxyProtocol || this._proxyTransport?.acceptProxyProtocol) return 'relay';
        return this.sockopt?.trustedXForwardedFor?.length > 0 ? 'cdn' : 'off';
    }

    set realIpPreset(preset) {
        const relay = preset === 'relay';
        const headers = preset === 'cdn' ? this.sockopt.trustedXForwardedFor : [];
        if (preset === 'cdn' && !headers.includes('CF-Connecting-IP')) headers.push('CF-Connecting-IP');
        this.sockopt.trustedXForwardedFor = headers;
        this.sockopt.acceptProxyProtocol = relay;
        if (this._proxyTransport) this._proxyTransport.acceptProxyProtocol = relay;
    }

    static fromJson(json = {}) {
        const stored = json;
        json = streamJson(json);
        const form = new StreamSettings(
            json.network,
            json.security,
            json.externalProxy,
            TlsStreamSettings.fromJson(json.tlsSettings),
            RealityStreamSettings.fromJson(json.realitySettings),
            TcpStreamSettings.fromJson(json.tcpSettings),
            KcpStreamSettings.fromJson(json.kcpSettings),
            WsStreamSettings.fromJson(json.wsSettings),
            GrpcStreamSettings.fromJson(json.grpcSettings),
            HTTPUpgradeStreamSettings.fromJson(json.httpupgradeSettings),
            xHTTPStreamSettings.fromJson(json.xhttpSettings),
            HysteriaStreamSettings.fromJson(json.hysteriaSettings),
            FinalMaskStreamSettings.fromJson(json.finalmask),
            SockoptStreamSettings.fromJson(json.sockopt),
            xdriveForm(json.xdriveSettings),
            json.masqueSettings,
        );
        Object.defineProperty(form, 'stored', { value: stored });
        return keepUnknown(form, json, [...STREAM_CHECKED, 'xhttpSettings.xmux.maxConnections', 'realitySettings.dest',
            'realitySettings.maxTimeDiff', 'sockopt.tcpCongestion', 'sockopt.v6only']);
    }

    toJson() {
        const network = this.network;
        return {
            network: network,
            security: this.security,
            externalProxy: this.externalProxy,
            tlsSettings: this.isTls ? this.tls.toJson() : undefined,
            realitySettings: this.isReality ? this.reality.toJson() : undefined,
            tcpSettings: network === 'tcp' ? this.tcp.toJson() : undefined,
            kcpSettings: network === 'kcp' ? this.kcp.toJson() : undefined,
            wsSettings: network === 'ws' ? this.ws.toJson() : undefined,
            grpcSettings: network === 'grpc' ? this.grpc.toJson() : undefined,
            httpupgradeSettings: network === 'httpupgrade' ? this.httpupgrade.toJson() : undefined,
            xhttpSettings: network === 'xhttp' ? this.xhttp.toJson() : undefined,
            masqueSettings: network === 'masque' ? this.masque : undefined,
            hysteriaSettings: network === 'hysteria' ? this.hysteria.toJson() : undefined,
            finalmask: this.hasFinalMask ? this.finalmask.toJson() : undefined,
            xdriveSettings: network === 'xdrive' ? xdriveJson(this.xdrive) : undefined,
            sockopt: this.sockopt != undefined ? this.sockopt.toJson() : undefined,
        };
    }
}

class Sniffing extends XrayCommonClass {
    constructor(
        enabled = false,
        destOverride = ['http', 'tls', 'quic', 'fakedns'],
        metadataOnly = false,
        routeOnly = false,
        ipsExcluded = [],
        domainsExcluded = []) {
        super();
        this.enabled = enabled;
        this.destOverride = Array.isArray(destOverride) && destOverride.length > 0 ? destOverride : ['http', 'tls', 'quic', 'fakedns'];
        this.metadataOnly = metadataOnly;
        this.routeOnly = routeOnly;
        this.ipsExcluded = Array.isArray(ipsExcluded) ? ipsExcluded : [];
        this.domainsExcluded = Array.isArray(domainsExcluded) ? domainsExcluded : [];
    }

    static fromJson(json = {}) {
        let destOverride = ObjectUtil.clone(json.destOverride);
        if (ObjectUtil.isEmpty(destOverride) || ObjectUtil.isArrEmpty(destOverride) || ObjectUtil.isEmpty(destOverride[0])) {
            destOverride = ['http', 'tls', 'quic', 'fakedns'];
        }
        return new Sniffing(
            !!json.enabled,
            destOverride,
            json.metadataOnly,
            json.routeOnly,
            json.ipsExcluded || [],
            json.domainsExcluded || [],
        );
    }

    toJson() {
        return {
            enabled: this.enabled,
            destOverride: this.destOverride,
            metadataOnly: this.metadataOnly,
            routeOnly: this.routeOnly,
            ipsExcluded: this.ipsExcluded.length > 0 ? this.ipsExcluded : undefined,
            domainsExcluded: this.domainsExcluded.length > 0 ? this.domainsExcluded : undefined,
        };
    }
}

// wildcard, loopback and unix socket listeners are not addresses a client can dial
const isDialableListen = listen => !!listen && !['0.0.0.0', '::', '::0', '::1', 'localhost'].includes(listen)
    && !listen.startsWith('127.') && listen[0] !== '/' && listen[0] !== '@';

class Inbound extends XrayCommonClass {
    constructor(
        port = RandomUtil.randomInteger(10000, 60000),
        listen = '',
        protocol = Protocols.VLESS,
        settings = null,
        streamSettings = new StreamSettings(),
        tag = '',
        sniffing = new Sniffing(),
        clientStats = '',
    ) {
        super();
        this.port = port;
        this.listen = listen;
        this._protocol = protocol;
        this.settings = ObjectUtil.isEmpty(settings) ? Inbound.Settings.getSettings(protocol) : settings;
        this.stream = streamSettings;
        this.tag = tag;
        this.sniffing = sniffing;
        this.clientStats = clientStats;
    }
    getClientStats() {
        return this.clientStats;
    }

    get clients() {
        switch (this.protocol) {
            case Protocols.VMESS: return this.settings.vmesses;
            case Protocols.VLESS: return this.settings.vlesses;
            case Protocols.TROJAN: return this.settings.trojans;
            case Protocols.SHADOWSOCKS: return this.isSSMultiUser ? this.settings.shadowsockses : null;
            case Protocols.HYSTERIA: return this.settings.hysterias;
            case Protocols.AMNEZIAWG:
            case Protocols.WIREGUARD: return this.settings.clients;
            case Protocols.MASQUE: return this.settings.clients;
            case Protocols.TUIC: return this.settings.tuics;
            case Protocols.MIERU:
            case Protocols.TRUSTTUNNEL: return this.settings.clients;
            case Protocols.SINGBOX: return this.settings.clients;
            case Protocols.MTPROTO: return this.settings.mtprotos;
            default: return null;
        }
    }

    get protocol() {
        return this._protocol;
    }

    set protocol(protocol) {
        this._protocol = protocol;
        this.settings = Inbound.Settings.getSettings(protocol);
        this.stream = new StreamSettings();
        if (protocol === Protocols.TROJAN) {
            this.tls = false;
        }
        if (protocol === Protocols.MASQUE) {
            this.stream.network = 'masque';
            this.stream.security = 'tls';
            this.stream.tls.alpn = ['h3'];
        }
        if (protocol === Protocols.HYSTERIA) {
            this.stream.network = 'hysteria';
            this.stream.security = 'tls';
            // Hysteria runs over QUIC and must not inherit TCP TLS ALPN defaults.
            this.stream.tls.alpn = [ALPN_OPTION.H3];
        }
    }

    get network() {
        return this.stream.network;
    }

    set network(network) {
        this.stream.network = network;
    }

    get isTcp() {
        return this.network === "tcp";
    }

    get isWs() {
        return this.network === "ws";
    }

    get isKcp() {
        return this.network === "kcp";
    }

    get isGrpc() {
        return this.network === "grpc";
    }

    get isHttpupgrade() {
        return this.network === "httpupgrade";
    }

    get isXHTTP() {
        return this.network === "xhttp";
    }

    // Shadowsocks
    get method() {
        switch (this.protocol) {
            case Protocols.SHADOWSOCKS:
                return this.settings.method;
            default:
                return "";
        }
    }
    get isSSMultiUser() {
        return this.method != SSMethods.BLAKE3_CHACHA20_POLY1305;
    }
    newShadowsocksClient() {
        // An emptied inbound has no first client to copy the method from.
        const method = this.settings.shadowsockses[0]?.method ?? (this.isSS2022 ? '' : this.settings.method);
        return new Inbound.ShadowsocksSettings.Shadowsocks(method, RandomUtil.randomShadowsocksPassword(this.settings.method));
    }

    get isSS2022() {
        return this.method.substring(0, 4) === "2022";
    }

    get serverName() {
        if (this.stream.isTls) return this.stream.tls.sni;
        if (this.stream.isReality) return this.stream.reality.serverNames;
        return "";
    }

    getHeader(obj, name) {
        for (const header of obj.headers) {
            if (header.name.toLowerCase() === name.toLowerCase()) {
                return header.value;
            }
        }
        return "";
    }

    get host() {
        if (this.isTcp) {
            return this.getHeader(this.stream.tcp.request, 'host');
        } else if (this.isWs) {
            return this.stream.ws.host?.length > 0 ? this.stream.ws.host : this.getHeader(this.stream.ws, 'host');
        } else if (this.isHttpupgrade) {
            return this.stream.httpupgrade.host?.length > 0 ? this.stream.httpupgrade.host : this.getHeader(this.stream.httpupgrade, 'host');
        } else if (this.isXHTTP) {
            return this.stream.xhttp.host?.length > 0 ? this.stream.xhttp.host : this.getHeader(this.stream.xhttp, 'host');
        }
        return null;
    }

    get path() {
        if (this.isTcp) {
            return this.stream.tcp.request.path[0];
        } else if (this.isWs) {
            return this.stream.ws.path;
        } else if (this.isHttpupgrade) {
            return this.stream.httpupgrade.path;
        } else if (this.isXHTTP) {
            return this.stream.xhttp.path;
        }
        return null;
    }

    get serviceName() {
        return this.stream.grpc.serviceName;
    }

    isExpiry(index) {
        let exp = this.clients[index].expiryTime;
        return exp > 0 ? exp < new Date().getTime() : false;
    }

    canEnableTls() {
        if ([Protocols.MASQUE, Protocols.HYSTERIA].includes(this.protocol)) return true;
        if (![Protocols.VMESS, Protocols.VLESS, Protocols.TROJAN, Protocols.SHADOWSOCKS].includes(this.protocol)) return false;
        return ["tcp", "ws", "http", "grpc", "httpupgrade", "xhttp"].includes(this.network);
    }

    //this is used for xtls-rprx-vision
    canEnableTlsFlow() {
        if (this.protocol !== Protocols.VLESS) return false;
        if (this.network === "tcp") return this.stream.security === 'tls' || this.stream.security === 'reality';
        // over XHTTP, VLESS encryption takes the place of the outer TLS layer
        return this.network === "xhttp" && [this.settings.encryption, this.settings.decryption].some(v => v && v !== 'none');
    }

    // Vision seed applies only when vision flow is selected
    canEnableVisionSeed() {
        if (!this.canEnableTlsFlow()) return false;
        const clients = this.settings?.vlesses;
        if (!Array.isArray(clients)) return false;
        return clients.some(c => c?.flow === TLS_FLOW_CONTROL.VISION || c?.flow === TLS_FLOW_CONTROL.VISION_UDP443);
    }

    canEnableReality() {
        // Shadowsocks: raw TCP only, REALITY would leave its separate UDP port unprotected
        if (this.protocol === Protocols.SHADOWSOCKS) return this.network === "tcp" && this.settings.network === "tcp";
        if (![Protocols.VLESS, Protocols.TROJAN].includes(this.protocol)) return false;
        return ["tcp", "http", "grpc", "xhttp"].includes(this.network);
    }

    canEnableStream() {
        return [Protocols.VMESS, Protocols.VLESS, Protocols.TROJAN, Protocols.SHADOWSOCKS, Protocols.MASQUE, Protocols.HYSTERIA].includes(this.protocol);
    }

    reset() {
        this.port = RandomUtil.randomInteger(10000, 60000);
        this.listen = '';
        this.protocol = Protocols.VMESS;
        this.settings = Inbound.Settings.getSettings(Protocols.VMESS);
        this.stream = new StreamSettings();
        this.tag = '';
        this.sniffing = new Sniffing();
    }

    // share links are built by the server (sub/subService.go); only WireGuard stays here

    getWireguardTxt(address, port, remark, peerId) {
        // a line break inside a value would add directives, and wg-quick runs PostUp as root
        const line = v => String(v ?? '').replace(/[\r\n]+/g, ' ');
        const peer = typeof peerId === 'object' ? peerId : this.settings.peers[peerId];
        const psk = peer.psk || peer.preSharedKey;
        let txt = `[Interface]\n`
        txt += `PrivateKey = ${line(peer.privateKey)}\n`
        txt += `Address = ${line(peer.allowedIPs.join(", "))}\n`
        txt += `DNS = 1.1.1.1, 1.0.0.1\n`
        if (this.settings.mtu) {
            txt += `MTU = ${line(this.settings.mtu)}\n`
        }
        txt += `\n# ${line(remark)}\n`
        txt += `[Peer]\n`
        txt += `PublicKey = ${line(this.settings.pubKey)}\n`
        txt += `AllowedIPs = ${line(peer.clientAllowedIPs || '0.0.0.0/0, ::/0')}\n`
        txt += `Endpoint = ${line(address)}:${port}`
        if (psk) {
            txt += `\nPresharedKey = ${line(psk)}`
        }
        if (peer.keepAlive) {
            txt += `\nPersistentKeepalive = ${line(peer.keepAlive)}\n`
        }
        return txt;
    }

    getWireguardLink(address, port, remark, peerId) {
        const peer = this.settings?.peers?.[peerId];
        if (!peer) return '';

        const link = `wireguard://${address}:${port}`;
        const url = new URL(link);
        url.username = peer.privateKey || '';

        if (this.settings?.pubKey) {
            url.searchParams.set("publickey", this.settings.pubKey);
        }
        if (Array.isArray(peer.allowedIPs) && peer.allowedIPs.length > 0 && peer.allowedIPs[0]) {
            url.searchParams.set("address", peer.allowedIPs.join(","));
        }
        if (this.settings?.mtu) {
            url.searchParams.set("mtu", this.settings.mtu);
        }

        url.hash = encodeURIComponent(remark);
        return url.toString();
    }

    genWireguardClientConfig(client, remark = '') {
        const addr = isDialableListen(this.listen) ? this.listen : location.hostname;
        return this.getWireguardTxt(addr, this.port, remark + '-' + client.email, client);
    }

    genWireguardLinks(remark = '', remarkModel = '-ieo') {
        const addr = isDialableListen(this.listen) ? this.listen : location.hostname;
        const separationChar = remarkModel.charAt(0);
        let links = [];
        this.settings.peers.forEach((p, index) => {
            links.push(this.getWireguardLink(addr, this.port, remark + separationChar + (index + 1), index));
        });
        return links.join('\r\n');
    }

    genWireguardConfigs(remark = '', remarkModel = '-ieo') {
        const addr = isDialableListen(this.listen) ? this.listen : location.hostname;
        const separationChar = remarkModel.charAt(0);
        let links = [];
        this.settings.peers.forEach((p, index) => {
            links.push(this.getWireguardTxt(addr, this.port, remark + separationChar + (index + 1), index));
        });
        return links.join('\r\n');
    }

    // what is saved as streamSettings, if anything
    streamToJson() {
        return this.canEnableStream() ? this.stream.toJson() : sockoptStream(this.stream);
    }

    static fromJson(json = {}) {
        return new Inbound(
            json.port,
            json.listen,
            json.protocol,
            Inbound.Settings.fromJson(json.protocol, json.settings),
            StreamSettings.fromJson(json.streamSettings),
            json.tag,
            Sniffing.fromJson(json.sniffing),
            json.clientStats
        )
    }

    toJson() {
        return {
            port: this.port,
            listen: this.listen,
            protocol: this.protocol,
            settings: this.settings instanceof XrayCommonClass ? this.settings.toJson() : this.settings,
            streamSettings: this.streamToJson(),
            tag: this.tag,
            sniffing: this.sniffing.toJson(),
            clientStats: this.clientStats
        };
    }
}

Inbound.Settings = class extends XrayCommonClass {
    constructor(protocol) {
        super();
        this.protocol = protocol;
    }

    static getSettings(protocol) {
        switch (protocol) {
            case Protocols.VMESS: return new Inbound.VmessSettings(protocol);
            case Protocols.VLESS: return new Inbound.VLESSSettings(protocol);
            case Protocols.TROJAN: return new Inbound.TrojanSettings(protocol);
            case Protocols.SHADOWSOCKS: return new Inbound.ShadowsocksSettings(protocol);
            case Protocols.TUNNEL: return new Inbound.TunnelSettings(protocol);
            case Protocols.MIXED: return new Inbound.MixedSettings(protocol);
            case Protocols.HTTP: return new Inbound.HttpSettings(protocol);
            case Protocols.AMNEZIAWG: return new Inbound.AmneziaWGSettings();
            case Protocols.WIREGUARD: return new Inbound.WireguardSettings(protocol);
            case Protocols.TUN: return new Inbound.TunSettings(protocol);
            case Protocols.HYSTERIA: return new Inbound.HysteriaSettings(protocol);
            case Protocols.MASQUE: return new Inbound.MasqueSettings();
            case Protocols.TUIC: return new Inbound.TuicSettings(protocol);
            case Protocols.MIERU: return new Inbound.MieruSettings();
            case Protocols.TRUSTTUNNEL: return new Inbound.TrustSettings();
            case Protocols.SINGBOX: return new Inbound.SingSettings();
            case Protocols.MTPROTO: return new Inbound.MtprotoSettings(protocol);
            default: return null;
        }
    }

    static fromJson(protocol, json) {
        const form = Inbound.Settings.formFromJson(protocol, json);
        // names a form reads and saves under another one
        const renamed = {
            [Protocols.TUNNEL]: ['rewriteAddress', 'rewritePort', 'allowedNetwork'],
            [Protocols.TUN]: ['MTU', 'Gateway', 'DNS'],
            [Protocols.MIXED]: ['users'],
            [Protocols.HTTP]: ['users'],
        }[protocol];
        return form && keepUnknown(form, json, renamed);
    }

    static formFromJson(protocol, json) {
        switch (protocol) {
            case Protocols.VMESS: return Inbound.VmessSettings.fromJson(json);
            case Protocols.VLESS: return Inbound.VLESSSettings.fromJson(json);
            case Protocols.TROJAN: return Inbound.TrojanSettings.fromJson(json);
            case Protocols.SHADOWSOCKS: return Inbound.ShadowsocksSettings.fromJson(json);
            case Protocols.TUNNEL: return Inbound.TunnelSettings.fromJson(json);
            case Protocols.MIXED: return Inbound.MixedSettings.fromJson(json);
            case Protocols.HTTP: return Inbound.HttpSettings.fromJson(json);
            case Protocols.AMNEZIAWG: return Inbound.AmneziaWGSettings.fromJson(json);
            case Protocols.WIREGUARD: return Inbound.WireguardSettings.fromJson(json);
            case Protocols.TUN: return Inbound.TunSettings.fromJson(json);
            case Protocols.HYSTERIA: return Inbound.HysteriaSettings.fromJson(json);
            case Protocols.MASQUE: return new Inbound.MasqueSettings(json);
            case Protocols.TUIC: return Inbound.TuicSettings.fromJson(json);
            case Protocols.MIERU: return new Inbound.MieruSettings(json);
            case Protocols.TRUSTTUNNEL: return new Inbound.TrustSettings(json);
            case Protocols.SINGBOX: return new Inbound.SingSettings(json);
            case Protocols.MTPROTO: return Inbound.MtprotoSettings.fromJson(json);
            default: return null;
        }
    }

    toJson() {
        return {};
    }
};

// the protocols whose clients can be given destinations (util/destination on the server)
const EXIT_PROTOCOLS = [Protocols.VLESS, Protocols.VMESS, Protocols.TROJAN, Protocols.HYSTERIA];
// Shadowsocks only since its 2022 edition, where every client has a key of its own
const hasExits = inbound => EXIT_PROTOCOLS.includes(inbound.protocol) ||
    inbound.protocol === Protocols.SHADOWSOCKS && inbound.isSS2022 && inbound.isSSMultiUser;

// Checkbox rows for the destinations block. Rows outside the search are only hidden, and
// gone ids get a row too: a-checkbox-group drops every value that has no mounted checkbox.
function exitRows(list, ticked, search) {
    const query = search.trim().toLowerCase();
    const known = new Set(list.map(e => e.id));
    return [
        ...list.map(e => ({ id: e.id, name: e.name, tag: e.tag === e.name ? '' : e.tag,
            shown: `${e.name}\n${e.tag}`.toLowerCase().includes(query) })),
        ...ticked.filter(id => !known.has(id)).map(id => ({ id, name: id, tag: '', shown: true, removed: true })),
    ];
}

// a client's own "some places through one exit" rows, as a deep copy
function geoList(list) {
    return (list || []).map(r => ({ match: [...(r.match || [])], exit: r.exit || '' }));
}

/** Shared user-quota fields and UI helpers for multi-user protocol clients. */
Inbound.ClientBase = class extends XrayCommonClass {
    constructor(
        email = RandomUtil.randomLowerAndNum(8),
        limitIp = 0,
        totalGB = 0,
        expiryTime = 0,
        enable = true,
        tgId = '',
        subId = RandomUtil.randomLowerAndNum(16),
        comment = '',
        reset = 0,
        created_at = undefined,
        updated_at = undefined,
        extra = {},
    ) {
        super();
        this.sessionLimit = extra.sessionLimit || 0;
        this.resetMax = extra.resetMax || 0;
        this.resetDay = extra.resetDay || 0;
        this.resetWeekday = extra.resetWeekday || 0;
        this.trafficReset = extra.trafficReset || '';
        this.trafficResetDay = extra.trafficResetDay || 0;
        this.email = email;
        this.limitIp = limitIp;
        this.totalGB = totalGB;
        this.expiryTime = expiryTime;
        this.enable = enable;
        this.tgId = tgId;
        this.subId = subId;
        this.comment = comment;
        this.reset = reset;
        this.created_at = created_at;
        this.updated_at = updated_at;
        this.exits = [...(extra.exits || [])];
        this.geo = geoList(extra.geo);
    }

    static commonArgsFromJson(json = {}) {
        return [
            json.email,
            json.limitIp,
            json.totalGB,
            json.expiryTime,
            json.enable,
            json.tgId,
            json.subId,
            json.comment,
            json.reset,
            json.created_at,
            json.updated_at,
            json, // fields added later are read from here by name
        ];
    }

    _clientBaseToJson() {
        return {
            email: this.email,
            limitIp: this.limitIp,
            ...(this.sessionLimit ? {sessionLimit:this.sessionLimit} : {}),
            totalGB: this.totalGB,
            expiryTime: this.expiryTime,
            enable: this.enable,
            tgId: this.tgId,
            subId: this.subId,
            comment: this.comment,
            reset: this.reset,
            // left out while unused, so stored clients stay as they were
            ...(this.resetMax && { resetMax: this.resetMax }),
            ...(this.resetDay && { resetDay: this.resetDay }),
            ...(this.resetWeekday && { resetWeekday: this.resetWeekday }),
            ...(this.trafficReset && { trafficReset: this.trafficReset }),
            ...(this.trafficResetDay && { trafficResetDay: this.trafficResetDay }),
            ...(this.exits.length && { exits: [...this.exits] }),
            // a row nobody filled in is dropped, a half filled one is refused by the server
            ...(this.geo.some(r => r.match.length || r.exit) && { geo: geoList(this.geo).filter(r => r.match.length || r.exit) }),
            created_at: this.created_at,
            updated_at: this.updated_at,
        };
    }

    get _expiryTime() {
        if (this.expiryTime === 0 || this.expiryTime === '') {
            return null;
        }
        if (this.expiryTime < 0) {
            return this.expiryTime / -86400000;
        }
        return moment(this.expiryTime);
    }

    set _expiryTime(t) {
        if (t == null || t === '') {
            this.expiryTime = 0;
        } else {
            this.expiryTime = t.valueOf();
        }
    }

    get _totalGB() {
        return NumberFormatter.toFixed(this.totalGB / SizeFormatter.ONE_GB, 2);
    }

    set _totalGB(gb) {
        this.totalGB = NumberFormatter.toFixed(gb * SizeFormatter.ONE_GB, 0);
    }
};

Inbound.VmessSettings = class extends Inbound.Settings {
    constructor(protocol,
        vmesses = [new Inbound.VmessSettings.VMESS()]) {
        super(protocol);
        this.vmesses = vmesses;
    }

    indexOfVmessById(id) {
        return this.vmesses.findIndex(VMESS => VMESS.id === id);
    }

    addVmess(VMESS) {
        if (this.indexOfVmessById(VMESS.id) >= 0) {
            return false;
        }
        this.vmesses.push(VMESS);
    }

    delVmess(VMESS) {
        const i = this.indexOfVmessById(VMESS.id);
        if (i >= 0) {
            this.vmesses.splice(i, 1);
        }
    }

    static fromJson(json = {}) {
        return new Inbound.VmessSettings(
            Protocols.VMESS,
            (json.clients || []).map(client => Inbound.VmessSettings.VMESS.fromJson(client)),
        );
    }

    toJson() {
        return {
            clients: Inbound.VmessSettings.toJsonArray(this.vmesses),
        };
    }
};

Inbound.VmessSettings.VMESS = class extends Inbound.ClientBase {
    constructor(
        id = RandomUtil.randomUUID(),
        security = USERS_SECURITY.AUTO,
        email, limitIp, totalGB, expiryTime, enable, tgId, subId, comment, reset, created_at, updated_at, extra,
    ) {
        super(email, limitIp, totalGB, expiryTime, enable, tgId, subId, comment, reset, created_at, updated_at, extra);
        this.id = id;
        this.security = security;
    }

    static fromJson(json = {}) {
        return keepUnknown(new Inbound.VmessSettings.VMESS(
            json.id,
            json.security,
            ...Inbound.ClientBase.commonArgsFromJson(json),
        ), json);
    }

    toJson() {
        return {
            id: this.id,
            security: this.security,
            ...this._clientBaseToJson(),
        };
    }
};

Inbound.VLESSSettings = class extends Inbound.Settings {
    constructor(
        protocol,
        vlesses = [new Inbound.VLESSSettings.VLESS()],
        decryption = "none",
        encryption = "none",
        fallbacks = [],
        selectedAuth = undefined,
        testseed = [900, 500, 900, 256],
    ) {
        super(protocol);
        this.vlesses = vlesses;
        this.decryption = decryption;
        this.encryption = encryption;
        this.fallbacks = fallbacks;
        this.selectedAuth = selectedAuth;
        this.testseed = testseed;
    }

    addFallback() {
        this.fallbacks.push(new Inbound.VLESSSettings.Fallback());
    }

    delFallback(index) {
        this.fallbacks.splice(index, 1);
    }

    static fromJson(json = {}) {
        // Ensure testseed is always initialized as an array
        let testseed = [900, 500, 900, 256];
        if (json.testseed && Array.isArray(json.testseed) && json.testseed.length >= 4) {
            testseed = json.testseed;
        }

        const obj = new Inbound.VLESSSettings(
            Protocols.VLESS,
            (json.clients || []).map(client => Inbound.VLESSSettings.VLESS.fromJson(client)),
            json.decryption,
            json.encryption,
            Inbound.VLESSSettings.Fallback.fromJson(json.fallbacks || []),
            json.selectedAuth,
            testseed
        );
        return obj;
    }


    toJson() {
        const json = {
            clients: Inbound.VLESSSettings.toJsonArray(this.vlesses),
        };

        if (this.decryption) {
            json.decryption = this.decryption;
        }

        if (this.encryption) {
            json.encryption = this.encryption;
        }

        if (this.fallbacks && this.fallbacks.length > 0) {
            json.fallbacks = Inbound.VLESSSettings.toJsonArray(this.fallbacks);
        }
        if (this.selectedAuth) {
            json.selectedAuth = this.selectedAuth;
        }

        // Only include testseed if at least one client has a flow set
        const hasFlow = this.vlesses && this.vlesses.some(vless => vless.flow && vless.flow !== '');
        if (hasFlow && this.testseed && this.testseed.length >= 4) {
            json.testseed = this.testseed;
        }

        return json;
    }
};

Inbound.VLESSSettings.VLESS = class extends Inbound.ClientBase {
    constructor(
        id = RandomUtil.randomUUID(),
        flow = '',
        reverseTag = '',
        email, limitIp, totalGB, expiryTime, enable, tgId, subId, comment, reset, created_at, updated_at, extra,
    ) {
        super(email, limitIp, totalGB, expiryTime, enable, tgId, subId, comment, reset, created_at, updated_at, extra);
        this.id = id;
        this.flow = flow;
        this.reverseTag = reverseTag;
    }

    static fromJson(json = {}) {
        return keepUnknown(new Inbound.VLESSSettings.VLESS(
            json.id,
            json.flow,
            json.reverse?.tag ?? '',
            ...Inbound.ClientBase.commonArgsFromJson(json),
        ), json, ['reverse.sniffing']);
    }

    toJson() {
        const json = {
            id: this.id,
            flow: this.flow,
            ...this._clientBaseToJson(),
        };
        // null says "remove"; the server keeps the tag when an edit does not mention it
        json.reverse = this.reverseTag ? { tag: this.reverseTag } : null;
        return json;
    }
};

Inbound.VLESSSettings.Fallback = class extends XrayCommonClass {
    constructor(name = "", alpn = '', path = '', dest = '', xver = 0) {
        super();
        this.name = name;
        this.alpn = alpn;
        this.path = path;
        this.dest = dest;
        this.xver = xver;
    }

    toJson() {
        let xver = this.xver;
        if (!Number.isInteger(xver)) {
            xver = 0;
        }
        return {
            name: this.name,
            alpn: this.alpn,
            path: this.path,
            dest: this.dest,
            xver: xver,
        }
    }

    static fromJson(json = []) {
        const fallbacks = [];
        for (let fallback of json) {
            fallbacks.push(keepUnknown(new Inbound.VLESSSettings.Fallback(
                fallback.name,
                fallback.alpn,
                fallback.path,
                fallback.dest,
                fallback.xver,
            ), fallback))
        }
        return fallbacks;
    }
};

Inbound.TrojanSettings = class extends Inbound.Settings {
    constructor(protocol,
        trojans = [new Inbound.TrojanSettings.Trojan()],
        fallbacks = [],) {
        super(protocol);
        this.trojans = trojans;
        this.fallbacks = fallbacks;
    }

    addFallback() {
        this.fallbacks.push(new Inbound.TrojanSettings.Fallback());
    }

    delFallback(index) {
        this.fallbacks.splice(index, 1);
    }

    static fromJson(json = {}) {
        return new Inbound.TrojanSettings(
            Protocols.TROJAN,
            (json.clients || []).map(client => Inbound.TrojanSettings.Trojan.fromJson(client)),
            Inbound.TrojanSettings.Fallback.fromJson(json.fallbacks || []),);
    }

    toJson() {
        return {
            clients: Inbound.TrojanSettings.toJsonArray(this.trojans),
            fallbacks: Inbound.TrojanSettings.toJsonArray(this.fallbacks)
        };
    }
};

Inbound.TrojanSettings.Trojan = class extends Inbound.ClientBase {
    constructor(
        password = RandomUtil.randomSeq(10),
        email, limitIp, totalGB, expiryTime, enable, tgId, subId, comment, reset, created_at, updated_at, extra,
    ) {
        super(email, limitIp, totalGB, expiryTime, enable, tgId, subId, comment, reset, created_at, updated_at, extra);
        this.password = password;
    }

    toJson() {
        return {
            password: this.password,
            ...this._clientBaseToJson(),
        };
    }

    static fromJson(json = {}) {
        return keepUnknown(new Inbound.TrojanSettings.Trojan(
            json.password,
            ...Inbound.ClientBase.commonArgsFromJson(json),
        ), json);
    }
};

Inbound.TrojanSettings.Fallback = class extends XrayCommonClass {
    constructor(name = "", alpn = '', path = '', dest = '', xver = 0) {
        super();
        this.name = name;
        this.alpn = alpn;
        this.path = path;
        this.dest = dest;
        this.xver = xver;
    }

    toJson() {
        let xver = this.xver;
        if (!Number.isInteger(xver)) {
            xver = 0;
        }
        return {
            name: this.name,
            alpn: this.alpn,
            path: this.path,
            dest: this.dest,
            xver: xver,
        }
    }

    static fromJson(json = []) {
        const fallbacks = [];
        for (let fallback of json) {
            fallbacks.push(keepUnknown(new Inbound.TrojanSettings.Fallback(
                fallback.name,
                fallback.alpn,
                fallback.path,
                fallback.dest,
                fallback.xver,
            ), fallback))
        }
        return fallbacks;
    }
};

Inbound.ShadowsocksSettings = class extends Inbound.Settings {
    constructor(protocol,
        method = SSMethods.BLAKE3_AES_256_GCM,
        password = RandomUtil.randomShadowsocksPassword(),
        network = 'tcp,udp',
        shadowsockses = [new Inbound.ShadowsocksSettings.Shadowsocks()],
        ivCheck = false,
    ) {
        super(protocol);
        this.method = method;
        this.password = password;
        this.network = network;
        this.shadowsockses = shadowsockses;
        this.ivCheck = ivCheck;
    }

    static fromJson(json = {}) {
        return new Inbound.ShadowsocksSettings(
            Protocols.SHADOWSOCKS,
            json.method,
            json.password,
            json.network,
            (json.clients || []).map(client => Inbound.ShadowsocksSettings.Shadowsocks.fromJson(client)),
            json.ivCheck,
        );
    }

    toJson() {
        return {
            method: this.method,
            password: this.password,
            network: this.network,
            clients: Inbound.ShadowsocksSettings.toJsonArray(this.shadowsockses),
            ivCheck: this.ivCheck,
        };
    }
};

Inbound.ShadowsocksSettings.Shadowsocks = class extends Inbound.ClientBase {
    constructor(
        method = '',
        password = RandomUtil.randomShadowsocksPassword(),
        email, limitIp, totalGB, expiryTime, enable, tgId, subId, comment, reset, created_at, updated_at, extra,
    ) {
        super(email, limitIp, totalGB, expiryTime, enable, tgId, subId, comment, reset, created_at, updated_at, extra);
        this.method = method;
        this.password = password;
    }

    toJson() {
        return {
            method: this.method,
            password: this.password,
            ...this._clientBaseToJson(),
        };
    }

    static fromJson(json = {}) {
        return keepUnknown(new Inbound.ShadowsocksSettings.Shadowsocks(
            json.method,
            json.password,
            ...Inbound.ClientBase.commonArgsFromJson(json),
        ), json);
    }
};

Inbound.HysteriaSettings = class extends Inbound.Settings {
    constructor(protocol, version = 2, hysterias = [new Inbound.HysteriaSettings.Hysteria()]) {
        super(protocol);
        this.version = version;
        this.hysterias = hysterias;
    }

    static fromJson(json = {}) {
        return new Inbound.HysteriaSettings(
            Protocols.HYSTERIA,
            json.version ?? 2,
            (json.clients || []).map(client => Inbound.HysteriaSettings.Hysteria.fromJson(client)),
        );
    }

    toJson() {
        return {
            version: this.version,
            clients: Inbound.HysteriaSettings.toJsonArray(this.hysterias),
        };
    }
};

Inbound.HysteriaSettings.Hysteria = class extends Inbound.ClientBase {
    constructor(
        auth = RandomUtil.randomSeq(10),
        email, limitIp, totalGB, expiryTime, enable, tgId, subId, comment, reset, created_at, updated_at, extra,
    ) {
        super(email, limitIp, totalGB, expiryTime, enable, tgId, subId, comment, reset, created_at, updated_at, extra);
        this.auth = auth;
    }

    toJson() {
        return {
            auth: this.auth,
            ...this._clientBaseToJson(),
        };
    }

    static fromJson(json = {}) {
        return keepUnknown(new Inbound.HysteriaSettings.Hysteria(
            json.auth,
            ...Inbound.ClientBase.commonArgsFromJson(json),
        ), json);
    }
};

Inbound.TuicSettings = class extends Inbound.Settings {
    constructor(protocol, json = {}) {
        super(protocol);
        const { clients, ...options } = json;
        this.options = { certificate: '', private_key: '', sni: '', congestion_control: 'bbr',
            alpn: ['h3'], zero_rtt_handshake: false, ...options };
        this.tuics = clients ? clients.map(c => Inbound.TuicSettings.Client.fromJson(c)) :
            [new Inbound.TuicSettings.Client()];
    }

    static fromJson(json = {}) {
        return new Inbound.TuicSettings(Protocols.TUIC, json);
    }

    toJson() {
        return { ...this.options, clients: this.tuics.map(c => c.toJson()) };
    }
};

Inbound.TuicSettings.Client = class extends Inbound.ClientBase {
    constructor(id = RandomUtil.randomUUID(), password = RandomUtil.randomSeq(32), ...args) {
        super(...args);
        this.id = id;
        this.password = password;
    }

    static fromJson(json = {}) {
        return keepUnknown(new Inbound.TuicSettings.Client(json.id || json.uuid, json.password,
            ...Inbound.ClientBase.commonArgsFromJson(json)), json, ['uuid']);
    }

    toJson() {
        return { id: this.id, password: this.password, ...this._clientBaseToJson() };
    }
};

Inbound.MasqueSettings = class extends Inbound.Settings {
    constructor(json = {}) {
        super(Protocols.MASQUE);
        this.clients = json.clients ? json.clients.map(c => Inbound.TuicSettings.Client.fromJson(c)) :
            [new Inbound.TuicSettings.Client()];
        this.address = json.address ?? ['10.14.0.1/24', 'fd14::1/64'];
        this.mtu = json.mtu;
    }

    toJson() {
        return { clients: this.clients.map(c => c.toJson()), address: this.address, mtu: this.mtu || undefined };
    }
};

// Each instance owns one native graph and one account at most.
Inbound.SingSettings = class extends Inbound.Settings {
    static shared = ['socks','http','shadowsocks','snell','vmess','trojan','naive','shadowtls','vless','anytls','hysteria','hysteria2','tuic'];
    static unmanaged = ['tun','redirect','tproxy','cloudflared','direct'];
    static inboundTypes = ['mixed',...this.shared,...this.unmanaged];
    static templates = {
        outbounds:['direct','block','selector','urltest','ssh','tor','bridge',...this.shared],
        endpoints:['openconnect','openvpn-client','tailscale','wireguard'],
        services:['derp','resolved','hysteria-realm'],
        http_clients:['go'],
        certificate_providers:['acme','cloudflare-origin-ca'],
        'route.rule_set':['inline','remote'],
        'route.rules':['default','logical'],
        'dns.rules':['default','logical'],
        dns:['udp','tcp','tls','https','quic','h3','local','hosts','mdns','dhcp','fakeip','resolved','tailscale','openconnect','openvpn'],
    };
    constructor(json = {}) {
        super(Protocols.SINGBOX);
        const {clients, config, version, previous, apiPort, ...other} = json;
        this.extra = other;
        this.version = version || '1.14.12';
        this.previous = previous || '';
        this.apiPort = apiPort || RandomUtil.randomInteger(20000,60000);
        this.write(config ?? {inbounds:[{type:'mixed'}],outbounds:[{type:'direct',tag:'direct'}]});
        this.clients = clients ? clients.map(c => keepUnknown(new Inbound.SingSettings.Client(c), c, ['uuid', 'auth'])) :
            this.hasUser ? [this.newClient()] : [];
    }
    write(config) {this.draft = JSON.stringify(config,null,2);}
    get graph() {
        try {
            const c=JSON.parse(this.draft,(_,v)=>{
                if (Number.isInteger(v) && !Number.isSafeInteger(v)) throw Error();
                return v;
            });
            const object=v=>v && typeof v==='object' && !Array.isArray(v);
            const typed=v=>object(v) && typeof v.type==='string' && v.type!=='';
            const list=(v,test=object)=>v===undefined || Array.isArray(v) && v.every(test);
            return Array.isArray(c?.inbounds) && c.inbounds.length===1 && typed(c.inbounds[0])
                && ['outbounds','endpoints','services','certificate_providers'].every(k=>list(c[k],typed))
                && list(c.http_clients)
                && (c.route==null || object(c.route) && list(c.route.rules) && list(c.route.rule_set))
                && (c.dns==null || object(c.dns) && list(c.dns.rules) && list(c.dns.servers,typed))
                ? c : null;
        } catch {return null;}
    }
    get type() {return this.graph?.inbounds[0].type;}
    get hasUser() {return !!this.type && !Inbound.SingSettings.unmanaged.includes(this.type);}
    get hasLink() {
        const input = this.graph?.inbounds[0];
        if (!input || input.tls?.reality?.enabled && !['vless','trojan'].includes(input.type)
            || input.tls?.ech?.enabled && (!input.tls.ech.key || !['vless','trojan','vmess','hysteria2'].includes(input.type))
            || input.obfs && !(input.type==='hysteria' || input.type==='hysteria2' && input.obfs.type==='salamander')) return false;
        if (['mixed','socks'].includes(input.type)) return !input.tls?.enabled && !input.transport?.type;
        if (input.type==='naive' && [].concat(input.network)[0]==='udp') return false;
        if (['naive','hysteria'].includes(input.type)) return !!input.tls?.enabled && !input.transport?.type;
        if (['anytls','tuic','hysteria2'].includes(input.type)) return !!input.tls?.enabled && !input.transport?.type;
        return ['vless','vmess','trojan','shadowsocks'].includes(input.type)
            && (!input.transport?.type || ['ws','grpc'].includes(input.transport.type));
    }
    password() {
        const method = this.graph?.inbounds[0].method;
        return method?.startsWith('2022-') ? RandomUtil.randomShadowsocksPassword(method) : RandomUtil.randomSeq(32);
    }
    newClient() {return new Inbound.SingSettings.Client({password:this.password()});}
    useType(type) {
        const c = this.graph;
        if (!c || this.type===type) return;
        const entry={type};
        if (['anytls','trojan','hysteria','hysteria2','tuic','naive'].includes(type))
            entry.tls={enabled:true,certificate_path:'',key_path:''};
        if (type==='hysteria') Object.assign(entry,{up_mbps:100,down_mbps:100});
        if (type==='snell') Object.assign(entry,{version:6,psk:RandomUtil.randomSeq(32)});
        if (type==='shadowsocks') entry.method='aes-256-gcm';
        if (type==='shadowtls') Object.assign(entry,{version:3,handshake:{server:'',server_port:443}});
        if (type==='tun') Object.assign(entry,{address:['172.19.0.1/30'],auto_route:false,dns_mode:'disabled'});
        if (type==='cloudflared') entry.token='';
        if (type==='direct') Object.assign(entry,{override_address:'127.0.0.1',override_port:0});
        c.inbounds=[entry];
        this.write(c);
    }
    nodes(c=this.graph) {
        if (!c) return [];
        const nodes=[];
        const add=(path,row,mutable=false)=>{
            if (!row || typeof row!=='object' || Array.isArray(row) || path.length>40) return;
            const key=path.join('.');
            const named=mutable && (path.length===2 || ['servers','rule_set'].includes(path.at(-2)));
            const tag=named && typeof row.tag==='string'?row.tag:'';
            const type=row.type || row.engine || '';
            const append=[];
            if (row.type==='logical' || row.type==='inline') append.push('rules','logical');
            if (row.type==='wireguard') append.push('peers');
            if (row.type==='hysteria-realm') append.push('users');
            nodes.push({row,path,key,tag,named,mutable,type,append,label:[key,type,tag].filter(Boolean).join(' · ')});
            for (const child of ['rules','peers','users','rule_set','servers']) {
                if (child==='users' && row.type!=='hysteria-realm' || child==='servers' && key!=='dns') continue;
                if (Array.isArray(row[child])) row[child].forEach((item,i)=>add([...path,child,i],item,true));
            }
        };
        add(['inbounds',0],c.inbounds[0]);
        add(['dns'],c.dns ?? {});
        add(['route'],c.route ?? {});
        for (const k of ['outbounds','endpoints','services','http_clients','certificate_providers']) {
            if (Array.isArray(c[k])) c[k].forEach((row,i)=>add([k,i],row,true));
        }
        return nodes;
    }
    // Only typed tag references may be rewritten. A hostname, user or header may match a tag.
    dependencies(tag,c=this.graph) {
        const refs=[];
        if (!tag) return refs;
        function visit(obj,path) {
            if (!obj || typeof obj!=='object' || path.length>40) return;
            for (const [k,v] of Object.entries(obj)) {
                if (['headers','extra_headers','predefined'].includes(k)) continue;
                const ref=['final','outbound','outbounds','download_detour','detour','rule_set','route_address_set',
                    'route_exclude_address_set','endpoint','verify_client_endpoint','domain_resolver','default_domain_resolver',
                    'stun_domain_resolver','http_client','default_http_client','service','certificate_provider'].includes(k)
                    || k==='default' && obj.type==='selector'
                    || k==='server' && (path.includes('rules') || String(path.at(-1)).endsWith('domain_resolver'));
                if (ref && v===tag) refs.push([...path,k]);
                if (ref && Array.isArray(v)) v.forEach((value,i)=>{if(value===tag) refs.push([...path,k,i]);});
                visit(v,[...path,k]);
            }
        }
        visit(c,[]);
        return refs;
    }
    editNode(key,action,arg) {
        const c=this.graph;
        const nodes=this.nodes(c);
        const node=nodes.find(n=>n.key===key);
        if (!node?.mutable) return;
        const {row,path,tag}=node;
        const list=path.slice(0,-1).reduce((o,k)=>o[k],c);
        const i=path.at(-1);
        let selected=key;
        if (action==='rename') {
            if (!node.named || !arg || arg!==arg.trim() || /[\r\n\0]/.test(arg) || new TextEncoder().encode(arg).length>255
                || nodes.some(n=>n!==node && (n.tag===arg || tag && tag===n.tag))) return;
            for (const ref of this.dependencies(tag,c)) ref.slice(0,-1).reduce((o,k)=>o[k],c)[ref.at(-1)]=arg;
            row.tag=arg;
        } else if (action==='delete') {
            if (this.dependencies(tag,c).length) return;
            list.splice(i,1);
            selected=nodes[0].key;
        } else if (action==='up' || action==='down') {
            const j=i+(action==='up'?-1:1);
            if (j<0 || j>=list.length) return;
            [list[j],list[i]]=[list[i],list[j]];
            selected=[...path.slice(0,-1),j].join('.');
        } else if(node.append.includes(action)) {
            const k=action==='logical'?'rules':action;
            const children=row[k] ??= [];
            if (!Array.isArray(children)) return;
            selected=[...path,k,children.length].join('.');
            children.push(action==='logical'?{type:'logical',mode:'and',rules:[{},{}]}:{});
        } else return;
        this.write(c);
        return selected;
    }
    formFields(node,nodes) {
        const {path,row,type,key}=node;
        const section=path[0];
        const fields=[];
        const tags=(...sections)=>nodes.filter(n=>sections.includes(n.path.slice(0,-1).join('.')) && n.tag && n!==node).map(n=>n.tag);
        const outputs=tags('outbounds','endpoints'),dns=tags('dns.servers'),http=tags('http_clients');
        const field=(name,kind='text',options)=>{
            const parts=name.split('.');
            const value=parts.reduce((o,k)=>o?.[k],row);
            if (kind!=='cert' && kind!=='hosts' && value && typeof value==='object' && (!Array.isArray(value) || !['list','multiple','ports','pem'].includes(kind)
                || value.some(v=>!['string','number'].includes(typeof v)))) return;
            if (fields.some(f=>f.name===name)) return;
            fields.push({path:[...path,...parts],label:row.tag || type,key:parts.at(-1),name,kind,options,value});
        };
        const add=(names,kind,options)=>names.split(' ').forEach(name=>field(name,kind,options));
        const pick=(name,options)=>field(name,'pick',options);
        const resolver=(name='domain_resolver',obj=row)=>pick(name+(obj?.[name.split('.').at(-1)]?.server!==undefined?'.server':''),dns);
        const dnsStrategies=['prefer_ipv4','prefer_ipv6','ipv4_only','ipv6_only'];
        const sub=path.at(-2);
        if (key==='dns') {
            pick('final',dns);pick('strategy',dnsStrategies);
            add('reverse_mapping disable_cache disable_expire','flag');
            field('cache_capacity','number');add('timeout client_subnet');
        } else if (key==='route') {
            pick('final',outputs);resolver('default_domain_resolver');pick('default_http_client',http);
            add('find_process find_neighbor auto_detect_interface','flag');field('default_interface');
        } else if (sub==='rules') {
            const inline=path.includes('rule_set');
            const dnsRule=section==='dns';
            if(type==='logical') pick('mode',['and','or']);
            else {
                add('domain domain_suffix domain_keyword domain_regex ip_cidr source_ip_cidr port_range source_port_range process_name','list');
                add('port source_port','ports');
                field('network','multiple',['tcp','udp']);
                if(dnsRule || inline) field('query_type','list');
                if(!inline) {
                    add('protocol auth_user inbound','list');
                    add('ip_is_private source_ip_is_private','flag');
                    pick('ip_version',[4,6]);
                    field('rule_set','multiple',tags('route.rule_set'));
                }
            }
            field('invert','flag');
            if (path.length===3 || row.action) {
                pick('action',dnsRule?['route','evaluate','respond','route-options','reject','predefined']:['route','route-options','reject','hijack-dns','sniff','resolve']);
                if (row.action==='reject') pick('method',['default','drop','reply']);
                if (row.action==='sniff') field('sniffer','list');
                if (row.action==='resolve' || dnsRule && ['route','evaluate',undefined].includes(row.action)) pick('server',dns);
                if (row.action==='resolve') pick('strategy',dnsStrategies);
                if (row.action==='predefined') {field('rcode');add('answer ns extra','list');}
                if (!dnsRule && (!row.action || row.action==='route')) pick('outbound',outputs);
                if (['resolve','sniff','evaluate'].includes(row.action)) field('timeout');
                if (row.action==='route-options') {
                    if(dnsRule) {field('disable_cache','flag');field('rewrite_ttl','number');}
                    else {field('override_address');field('override_port','number');field('udp_timeout');}
                }
            }
        } else if(sub==='rule_set') {
            if(type==='remote') {add('url update_interval');pick('format',['binary','source']);pick('http_client',http);}
        } else if(sub==='peers') {
            add('address public_key');field('pre_shared_key','secret');field('allowed_ips','list');add('port persistent_keepalive_interval','number');
        } else if(sub==='users') {
            field('name');field('token','secret');field('max_realms','number');
        } else if(section==='certificate_providers') {
            field('domain','list');pick('http_client',http);
            if(type==='acme') {
                add('email provider default_server_name');pick('key_type',['ed25519','p256','p384','rsa2048','rsa4096']);
                add('disable_http_challenge disable_tls_alpn_challenge','flag');
                add('alternative_http_port alternative_tls_port','number');
                pick('dns01_challenge.provider',['cloudflare','alidns','acmedns']);
                if(row.dns01_challenge?.provider==='cloudflare') add('dns01_challenge.api_token dns01_challenge.zone_token','secret');
                if(row.dns01_challenge?.provider==='alidns') {field('dns01_challenge.region_id');add('dns01_challenge.access_key_id dns01_challenge.access_key_secret dns01_challenge.security_token','secret');}
                if(row.dns01_challenge?.provider==='acmedns') {add('dns01_challenge.username dns01_challenge.subdomain dns01_challenge.server_url');field('dns01_challenge.password','secret');}
            } else {
                add('api_token origin_ca_key','secret');pick('request_type',['origin-rsa','origin-ecc']);pick('requested_validity',[7,30,90,365,730,1095,5475]);
            }
        } else if (section==='http_clients') {
            pick('version',[1,2,3]);field('disable_version_fallback','flag');pick('detour',outputs);resolver();field('connect_timeout');
        } else if (section==='dns') {
            if (['tls','quic','https','h3','tcp','udp'].includes(type)) {
                field('server');field('server_port','number');resolver();pick('detour',outputs);
            }
            if(['tls','quic','https','h3'].includes(type)) field('tls.server_name');
            if(['https','h3'].includes(type)) {field('path');pick('method',['GET','POST']);}
            if(type==='hosts') field('predefined','hosts');
            if(type==='local') field('prefer_go','flag');
            if(type==='dhcp') field('interface');
            if(type==='mdns') field('interface','list');
            if(type==='fakeip') add('inet4_range inet6_range');
            if(type==='resolved') pick('service',tags('services').filter(t=>nodes.some(n=>n.tag===t && n.type==='resolved')));
            if(['tailscale','openvpn','openconnect'].includes(type)) {
                pick('endpoint',nodes.filter(n=>n.path[0]==='endpoints' && n.type===(type==='openvpn'?'openvpn-client':type)).map(n=>n.tag));
                add('accept_default_resolvers accept_search_domain','flag');
            }
        } else if(section==='endpoints') {
            if(type==='wireguard') {
                field('address','list');field('private_key','secret');add('listen_port mtu workers','number');field('udp_timeout');
            }
            if(type==='tailscale') {
                add('hostname control_url');field('auth_key','secret');field('ephemeral','flag');field('advertise_tags','list');add('listen_port relay_server_port','number');
            }
            if(type==='openconnect' || type==='openvpn-client') {
                add('server username');field('password','secret');field('mtu','number');
                if(type==='openconnect') {
                    pick('flavor',['anyconnect','gp','fortinet','f5','pulse','nc']);add('auth_group user_agent');field('cookie','secret');
                    add('no_udp ipv6_disabled','flag');field('dtls_local_port','number');
                } else {
                    field('server_port','number');pick('mode',['tls','static_key']);pick('network',['udp','tcp','udp4','tcp4','udp6','tcp6']);
                    add('cipher auth');add('address data_ciphers routes','list');field('route_no_pull','flag');
                    if(row.mode==='static_key') {field('static_key','secret');pick('key_direction',['client','server']);field('peer_address');}
                    else {field('tls.server_name');add('tls.certificate tls.client_certificate','pem');field('tls.client_key','secret');}
                }
            }
            pick('detour',outputs);resolver();
        } else if(section==='services') {
            field('listen');field('listen_port','number');
            if(type==='derp') {
                field('verify_client_endpoint','multiple',nodes.filter(n=>n.path[0]==='endpoints' && n.type==='tailscale').map(n=>n.tag));
                field('verify_client_url','list');field('home');field('mesh_psk','secret');
                if(typeof row.stun==='number') field('stun','number');
                else {field('stun.enabled','flag');field('stun.listen');field('stun.listen_port','number');}
            }
        } else if(section==='outbounds') {
            if (type==='selector' || type==='urltest') {
                field('outbounds','multiple',outputs);
                if(type==='selector') pick('default',Array.isArray(row.outbounds)?row.outbounds:[]);
                else {add('url interval idle_timeout');field('tolerance','number');}
                field('interrupt_exist_connections','flag');
            } else if(type==='tor') field('instance','tor');
            else if(type==='bridge') {add('interface bridge_name');field('acknowledge_network_changes','flag');}
            else if(type!=='block') {
                if(type!=='direct') {field('server');field('server_port','number');pick('detour',outputs);}
                resolver();field('connect_timeout');
                if(type==='ssh') {field('user');field('host_key','list');field('private_key','pem');field('private_key_passphrase','secret');}
                if(type==='socks') pick('version',['4','4a','5']);
                if(type==='vless') pick('flow',['xtls-rprx-vision']);
            }
        } else if(type==='direct') {
            field('override_address');field('override_port','number');pick('network',['tcp','udp']);
        } else if(type==='cloudflared') {
            field('token','secret');field('ha_connections','number');pick('protocol',['auto','quic','http2','h2mux']);
            field('post_quantum','flag');pick('edge_ip_version',[0,4,6]);pick('datagram_version',['v2','v3']);add('grace_period region');
            add('control_dialer.detour tunnel_dialer.detour','pick',outputs);
        } else if(type==='tun') {field('address','list');field('mtu','number');}
        else if(type==='shadowtls') {field('handshake.server');field('handshake.server_port','number');}

        if(section==='inbounds' || section==='outbounds') {
            for(const name of ['username','user','method','uuid','password','auth_str','psk','userkey','up_mbps','down_mbps']) {
                if (typeof row[name]==='string') field(name,['username','user','method'].includes(name)?'text':'secret');
                else if (typeof row[name]==='number') field(name,'number');
            }
            if(type==='hysteria2') {
                add('realm.server_url realm.realm_id');field('realm.token','secret');field('realm.stun_servers','list');
                pick('realm.http_client',http);
                if(section==='inbounds') resolver('realm.stun_domain_resolver',row.realm);
            }
        }
        const server=section==='inbounds' || section==='services';
        if (['vless','vmess','http','mixed'].includes(type) || row.tls && type!=='openvpn-client') {
            field('tls.enabled','flag');
            if(row.tls?.enabled) {
                field('tls.server_name');field('tls.alpn','list');
                if (server && !row.tls.reality?.enabled && !row.tls.certificate && !row.tls.key) {
                    if(!row.tls.certificate_provider) {add('tls.certificate_path tls.key_path');field('tls','cert');}
                    if(!row.tls.certificate_path && !row.tls.key_path) pick('tls.certificate_provider',tags('certificate_providers'));
                }
            }
        }
        return fields;
    }
    get fields() {
        const nodes=this.nodes();
        return nodes.flatMap(n=>this.formFields(n,nodes));
    }
    setHost(path,domain,addresses) {
        const name=domain.trim();
        const c=this.graph;
        const obj=path.slice(0,-1).reduce((o,k)=>o?.[k],c);
        if (!name || name!==domain || /[\s\0]/.test(name) || obj?.type!=='hosts' || !Array.isArray(addresses)) return false;
        const entries=new Map(Object.entries(obj.predefined || {}));
        if (addresses.length) entries.set(name,addresses);
        else entries.delete(name);
        obj.predefined=Object.fromEntries(entries);
        this.write(c);
        return true;
    }
    setOption(path,value) {
        const c=this.graph;
        if (!c) return;
        let obj=c;
        const parents=[];
        for (const key of path.slice(0,-1)) {
            if (Object.hasOwn(Object.prototype,key)) return;
            parents.push([obj,key]);
            obj=obj[key] ??= {};
            if (typeof obj!=='object') return;
        }
        const key=path.at(-1);
        if(Object.hasOwn(Object.prototype,key)) return;
        if (value==null) {
            delete obj[key];
            for (const [parent,k] of parents.reverse()) {
                if (Array.isArray(parent) || Object.keys(parent[k]).length) break;
                delete parent[k];
            }
        } else obj[key]=value;
        this.write(c);
    }
    append(section,type) {
        const c=this.graph;
        if (!c || !Inbound.SingSettings.templates[section]?.includes(type)) return;
        const path=section==='dns'?['dns','servers']:section.split('.');
        const parent=path.length===1 ? c : (c[path[0]] ??= {});
        const list=parent[path.at(-1)] ??= [];
        if (!Array.isArray(list)) return;
        const tags=new Set(this.nodes(c).map(n=>n.tag));
        let n=1;
        while(tags.has(type+'-'+n)) n++;
        const item={type,tag:type+'-'+n};
        if(section==='outbounds'){
            if(['selector','urltest'].includes(type)) item.outbounds=list.map(o=>o.tag);
            else if(type==='tor') item.instance='';
            else if(type==='bridge') item.acknowledge_network_changes=false;
            else if (!['direct','block'].includes(type)) Object.assign(item,{server:'',server_port:type==='ssh'?22:443});
            if(type==='ssh') item.user='';
            if(['socks','http','naive'].includes(type)) item.username='';
            if(['vless','vmess','tuic'].includes(type)) item.uuid='';
            if(['socks','http','naive','shadowsocks','tuic','hysteria2','shadowtls','trojan','anytls','ssh'].includes(type)) item.password='';
            if(['anytls','hysteria2','tuic','hysteria','trojan','naive','shadowtls'].includes(type)) item.tls={enabled:true,server_name:''};
            if(type==='shadowsocks') item.method='aes-256-gcm';
            if(type==='snell') Object.assign(item,{version:6,psk:'',userkey:''});
            if(type==='shadowtls') item.version=3;
            if(type==='hysteria') Object.assign(item,{up_mbps:100,down_mbps:100,auth_str:''});
            if(type==='urltest') Object.assign(item,{url:'https://www.gstatic.com/generate_204',interval:'3m'});
        } else if(section==='dns') {
            if(['udp','tcp','tls','https','quic','h3'].includes(type)) item.server='';
            if(['https','h3'].includes(type)) item.path='/dns-query';
            if(type==='fakeip') Object.assign(item,{inet4_range:'198.18.0.0/15',inet6_range:'fc00::/18'});
        } else if(type==='openconnect') Object.assign(item,{server:'',username:'',password:''});
        else if(type==='openvpn-client') Object.assign(item,{server:'',server_port:1194,mode:'tls',tls:{certificate:[]}});
        else if(type==='wireguard') Object.assign(item,{address:[],private_key:'',peers:[{address:'',port:51820,allowed_ips:[],public_key:''}]});
        else if(type==='tailscale') Object.assign(item,{ephemeral:true,hostname:'',auth_key:''});
        else if(type==='derp') Object.assign(item,{listen:'127.0.0.1',listen_port:8443,tls:{enabled:true,certificate_path:'',key_path:''}});
        else if(section==='http_clients') {delete item.type;item.engine='go';}
        else if(section==='certificate_providers') {
            item.domain=[];
            if(type==='acme') Object.assign(item,{disable_http_challenge:true,disable_tls_alpn_challenge:true});
        }
        else if(section==='route.rule_set') Object.assign(item,type==='inline'?{rules:[{}]}:{url:'',format:'binary'});
        else if(section.endsWith('.rules')) {
            delete item.tag;
            if(type==='logical') Object.assign(item,{mode:'and',rules:[{},{}]});
        }
        else if(type==='resolved') Object.assign(item,{listen:'127.0.0.1',listen_port:5353});
        else if(type==='hysteria-realm') Object.assign(item,{listen:'127.0.0.1',listen_port:8444,tls:{enabled:true},users:[{}]});
        list.push(item);
        this.write(c);
        return [...path,list.length-1].join('.');
    }
    toJson() {
        const {version,previous,apiPort}=this;
        return {...this.extra,version,previous,apiPort,config:this.graph,clients:this.hasUser?this.clients.map(c=>c.toJson()):[]};
    }
};

Inbound.SingSettings.Client = class extends Inbound.TuicSettings.Client {
    constructor(c) {
        super(c.id || c.uuid,c.password || c.auth,...Inbound.ClientBase.commonArgsFromJson(c));
        this.flow=c.flow;
    }
    toJson() {return {...super.toJson(),...(this.flow?{flow:this.flow}:{})};}
};

Inbound.MieruSettings = class extends Inbound.Settings {
    constructor(json = {}) {
        super(Protocols.MIERU);
        this.clients = json.clients ? json.clients.map(c => Inbound.TuicSettings.Client.fromJson(c)) : [new Inbound.TuicSettings.Client()];
        this.address = json.address || '';
        this.protocol = json.protocol || 'TCP';
        this.version = json.version || 'v3.41.0';
        this.previous = json.previous || '';
    }
    toJson() {
        const {address,protocol,version,previous}=this;
        return {address,protocol,version,previous,clients:this.clients.map(c=>c.toJson())};
    }
};

Inbound.TrustSettings = class extends Inbound.Settings {
    constructor(json = {}) {
        super(Protocols.TRUSTTUNNEL);
        this.clients = json.clients ? json.clients.map(c => Inbound.TuicSettings.Client.fromJson(c)) : [new Inbound.TuicSettings.Client()];
        this.hostname = json.hostname || '';
        this.address = json.address || '';
        this.certificate = json.certificate || '';
        this.privateKey = json.privateKey || '';
        this.protocol = json.protocol || 'both';
        this.version = json.version || 'v1.3.1';this.previous=json.previous||'';
        this.metricsPort = json.metricsPort || (20000 + Math.floor(Math.random()*20000));
    }
    toJson() {
        const {hostname,address,certificate,privateKey,protocol,version,metricsPort}=this;
        return {hostname,address,certificate,privateKey,protocol,version,previous:this.previous,metricsPort,clients:this.clients.map(c=>c.toJson())};
    }
};

// Telegram MTProto (FakeTLS). A client's id is its secret.
Inbound.MtprotoSettings = class extends Inbound.Settings {
    constructor(protocol, mtprotos, json = {}) {
        super(protocol);
        this.fakeTlsDomain = json.fakeTlsDomain ?? 'www.cloudflare.com';
        this.mtprotos = mtprotos ?? [new Inbound.MtprotoSettings.Mtproto(
            Inbound.MtprotoSettings.newSecret(this.fakeTlsDomain))];
        this.domainFronting = { ip: '', port: 0, proxyProtocol: false, ...json.domainFronting };
        this.proxyProtocolListener = json.proxyProtocolListener ?? false;
        this.preferIp = json.preferIp ?? '';
        this.debug = json.debug ?? false;
        this.routeThroughXray = json.routeThroughXray ?? false;
        this.routeXrayPort = json.routeXrayPort || RandomUtil.randomInteger(10000, 60000);
    }

    // "ee", 16 random bytes and the domain the connection pretends to visit
    static newSecret(domain) {
        const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
        return 'ee' + hex(crypto.getRandomValues(new Uint8Array(16)))
            + hex(new TextEncoder().encode((domain || 'www.cloudflare.com').trim()));
    }

    static fromJson(json = {}) {
        return new Inbound.MtprotoSettings(
            Protocols.MTPROTO,
            (json.clients || []).map(client => Inbound.MtprotoSettings.Mtproto.fromJson(client)),
            json,
        );
    }

    toJson() {
        return {
            fakeTlsDomain: this.fakeTlsDomain,
            clients: Inbound.MtprotoSettings.toJsonArray(this.mtprotos),
            domainFronting: this.domainFronting,
            proxyProtocolListener: this.proxyProtocolListener,
            preferIp: this.preferIp,
            debug: this.debug,
            routeThroughXray: this.routeThroughXray,
            routeXrayPort: this.routeThroughXray ? this.routeXrayPort : undefined,
        };
    }
};

Inbound.MtprotoSettings.Mtproto = class extends Inbound.ClientBase {
    constructor(
        id = Inbound.MtprotoSettings.newSecret(),
        email, limitIp, totalGB, expiryTime, enable, tgId, subId, comment, reset, created_at, updated_at, extra,
    ) {
        super(email, limitIp, totalGB, expiryTime, enable, tgId, subId, comment, reset, created_at, updated_at, extra);
        this.id = id;
    }

    toJson() {
        return {
            id: this.id,
            ...this._clientBaseToJson(),
        };
    }

    static fromJson(json = {}) {
        return keepUnknown(new Inbound.MtprotoSettings.Mtproto(
            json.id,
            ...Inbound.ClientBase.commonArgsFromJson(json),
        ), json);
    }
};

Inbound.TunnelSettings = class extends Inbound.Settings {
    constructor(
        protocol,
        address,
        port,
        portMap = [],
        network = 'tcp,udp',
        followRedirect = false
    ) {
        super(protocol);
        this.address = address;
        this.port = port;
        this.portMap = portMap;
        this.network = network;
        this.followRedirect = followRedirect;
    }

    static fromJson(json = {}) {
        return new Inbound.TunnelSettings(
            Protocols.TUNNEL,
            // the core's newer names, as pasted or imported JSON may carry them
            json.address ?? json.rewriteAddress,
            json.port ?? json.rewritePort,
            XrayCommonClass.toHeaders(json.portMap),
            json.network ?? json.allowedNetwork,
            json.followRedirect,
        );
    }

    toJson() {
        return {
            address: this.address,
            port: this.port,
            portMap: XrayCommonClass.toV2Headers(this.portMap, false),
            network: this.network,
            followRedirect: this.followRedirect,
        };
    }
};

Inbound.MixedSettings = class extends Inbound.Settings {
    constructor(protocol, auth = 'password', accounts = [new Inbound.MixedSettings.SocksAccount()], udp = false, ip = '127.0.0.1') {
        super(protocol);
        this.auth = auth;
        this.accounts = accounts;
        this.udp = udp;
        this.ip = ip;
    }

    addAccount(account) {
        this.accounts.push(account);
    }

    delAccount(index) {
        this.accounts.splice(index, 1);
    }

    static fromJson(json = {}) {
        // the core takes "users" too, and lets everyone in unless told otherwise
        const auth = json.auth ?? 'noauth';
        let accounts;
        if (auth === 'password') {
            accounts = (json.accounts ?? json.users ?? []).map(
                account => Inbound.MixedSettings.SocksAccount.fromJson(account)
            )
        }
        return new Inbound.MixedSettings(
            Protocols.MIXED,
            auth,
            accounts,
            json.udp,
            json.ip,
        );
    }

    toJson() {
        return {
            auth: this.auth,
            accounts: this.auth === 'password' ? this.accounts.map(account => account.toJson()) : undefined,
            udp: this.udp,
            ip: this.ip,
        };
    }
};
Inbound.MixedSettings.SocksAccount = class extends XrayCommonClass {
    constructor(user = RandomUtil.randomSeq(10), pass = RandomUtil.randomSeq(10)) {
        super();
        this.user = user;
        this.pass = pass;
    }

    static fromJson(json = {}) {
        return keepUnknown(new Inbound.MixedSettings.SocksAccount(json.user, json.pass), json);
    }
};

Inbound.HttpSettings = class extends Inbound.Settings {
    constructor(
        protocol,
        accounts = [new Inbound.HttpSettings.HttpAccount()],
        allowTransparent = false,
    ) {
        super(protocol);
        this.accounts = accounts;
        this.allowTransparent = allowTransparent;
    }

    addAccount(account) {
        this.accounts.push(account);
    }

    delAccount(index) {
        this.accounts.splice(index, 1);
    }

    static fromJson(json = {}) {
        return new Inbound.HttpSettings(
            Protocols.HTTP,
            (json.accounts ?? json.users ?? []).map(account => Inbound.HttpSettings.HttpAccount.fromJson(account)),
            json.allowTransparent,
        );
    }

    toJson() {
        return {
            accounts: Inbound.HttpSettings.toJsonArray(this.accounts),
            allowTransparent: this.allowTransparent,
        };
    }
};

Inbound.HttpSettings.HttpAccount = class extends XrayCommonClass {
    constructor(user = RandomUtil.randomSeq(10), pass = RandomUtil.randomSeq(10)) {
        super();
        this.user = user;
        this.pass = pass;
    }

    static fromJson(json = {}) {
        return keepUnknown(new Inbound.HttpSettings.HttpAccount(json.user, json.pass), json);
    }
};

Inbound.WireguardSettings = class extends XrayCommonClass {
    constructor(
        protocol,
        mtu = 1420,
        secretKey = Wireguard.generateKeypair().privateKey,
        peers = [new Inbound.WireguardSettings.Peer()],
        noKernelTun = false,
        clients = []
    ) {
        super(protocol);
        this.mtu = mtu;
        this.secretKey = secretKey;
        this.pubKey = secretKey.length > 0 ? Wireguard.generateKeypair(secretKey).publicKey : '';
        this.peers = peers;
        this.noKernelTun = noKernelTun;
        this.clients = clients;
    }

    // a hand-made peer becomes a full client with the same keys and address
    peerToClient(index) {
        const peer = this.peers[index];
        const client = new Inbound.WireguardSettings.Client();
        Object.assign(client, {
            privateKey: peer.privateKey || '',
            publicKey: peer.publicKey || '',
            preSharedKey: peer.psk || '',
            allowedIPs: [...(peer.allowedIPs || [])],
            keepAlive: peer.keepAlive || 0,
            clientAllowedIPs: peer.clientAllowedIPs || '',
            comment: peer.comment || '',
        });
        this.clients.push(client);
        this.peers.splice(index, 1);
    }

    addPeer() {
        // after a peer is deleted, counting peers would hand out an address that is still in use
        const used = new Set([...this.peers, ...this.clients].flatMap(p => p.allowedIPs || []).map(ip => ip.split('/')[0]));
        let host = 2;
        while (used.has('10.0.0.' + host)) host++;
        this.peers.push(new Inbound.WireguardSettings.Peer(null, null, '', ['10.0.0.' + host]));
    }

    delPeer(index) {
        this.peers.splice(index, 1);
    }

    static fromJson(json = {}) {
        return new Inbound.WireguardSettings(
            Protocols.WIREGUARD,
            json.mtu,
            json.secretKey,
            (json.peers || []).map(peer => Inbound.WireguardSettings.Peer.fromJson(peer)),
            json.noKernelTun,
            (json.clients || []).map(client => Inbound.WireguardSettings.Client.fromJson(client)),
        );
    }

    toJson() {
        return {
            mtu: this.mtu ?? undefined,
            secretKey: this.secretKey,
            peers: Inbound.WireguardSettings.Peer.toJsonArray(this.peers),
            noKernelTun: this.noKernelTun,
            clients: this.clients.length > 0 ? Inbound.WireguardSettings.toJsonArray(this.clients) : undefined,
        };
    }
};

// The server fills in the key pair and AWG parameters on first save.
Inbound.AmneziaWGSettings = class extends Inbound.Settings {
    constructor(server = {}, clients = [new Inbound.WireguardSettings.Client()]) {
        super(Protocols.AMNEZIAWG);
        this.server = { kernelMode: false, externalInterface: '', subnetIp: '10.0.0.0', subnetCidr: 24, primaryDns: '', secondaryDns: '', mtu: 0, ...server };
        this.clients = clients;
    }

    static fromJson(json = {}) {
        return new Inbound.AmneziaWGSettings(json.server,
            (json.clients || []).map(c => Inbound.WireguardSettings.Client.fromJson(c)));
    }

    toJson() {
        return { server: this.server, clients: this.clients.map(c => c.toJson()) };
    }
};

// a full panel user of a WireGuard inbound
Inbound.WireguardSettings.Client = class extends Inbound.ClientBase {
    constructor(
        id = RandomUtil.randomUUID(),
        keys, preSharedKey = '', allowedIPs = [], keepAlive = 0, clientAllowedIPs = '',
        email, limitIp, totalGB, expiryTime, enable, tgId, subId, comment, reset, created_at, updated_at, extra,
    ) {
        super(email, limitIp, totalGB, expiryTime, enable, tgId, subId, comment, reset, created_at, updated_at, extra);
        this.id = id;
        // a new client gets its own pair; a stored one keeps what it has
        const pair = keys || Wireguard.generateKeypair();
        this.privateKey = pair.privateKey || '';
        this.publicKey = pair.publicKey || '';
        this.preSharedKey = preSharedKey;
        this.allowedIPs = allowedIPs; // empty: the panel picks a free address
        this.keepAlive = keepAlive;
        this.clientAllowedIPs = clientAllowedIPs;
    }

    get address() {
        return this.allowedIPs.join(', ');
    }

    set address(value) {
        this.allowedIPs = value.split(',').map(v => v.trim()).filter(v => v);
    }

    toJson() {
        return {
            id: this.id,
            privateKey: this.privateKey,
            publicKey: this.publicKey,
            preSharedKey: this.preSharedKey,
            allowedIPs: this.allowedIPs,
            keepAlive: this.keepAlive || 0,
            clientAllowedIPs: this.clientAllowedIPs,
            ...this._clientBaseToJson(),
        };
    }

    static fromJson(json = {}) {
        return keepUnknown(new Inbound.WireguardSettings.Client(
            json.id,
            { privateKey: json.privateKey, publicKey: json.publicKey },
            json.preSharedKey,
            [...(json.allowedIPs || [])],
            json.keepAlive,
            json.clientAllowedIPs,
            ...Inbound.ClientBase.commonArgsFromJson(json),
        ), json);
    }
};

Inbound.WireguardSettings.Peer = class extends XrayCommonClass {
    constructor(privateKey, publicKey, psk = '', allowedIPs = ['10.0.0.2/32'], keepAlive = 0, comment = '', clientAllowedIPs = '') {
        super();
        this.privateKey = privateKey
        this.publicKey = publicKey;
        if (!this.publicKey) {
            [this.publicKey, this.privateKey] = Object.values(Wireguard.generateKeypair())
        }
        this.psk = psk;
        allowedIPs.forEach((a, index) => {
            if (a.length > 0 && !a.includes('/')) allowedIPs[index] += '/32';
        })
        this.allowedIPs = allowedIPs;
        this.keepAlive = keepAlive;
        this.comment = comment;
        this.clientAllowedIPs = clientAllowedIPs;
    }

    static fromJson(json = {}) {
        return keepUnknown(new Inbound.WireguardSettings.Peer(
            json.privateKey,
            json.publicKey,
            json.preSharedKey,
            json.allowedIPs,
            json.keepAlive,
            json.comment,
            json.clientAllowedIPs
        ), json);
    }

    toJson() {
        this.allowedIPs.forEach((a, index) => {
            if (a.length > 0 && !a.includes('/')) this.allowedIPs[index] += '/32';
        });
        return {
            privateKey: this.privateKey,
            publicKey: this.publicKey,
            preSharedKey: this.psk.length > 0 ? this.psk : undefined,
            allowedIPs: this.allowedIPs,
            keepAlive: this.keepAlive ?? undefined,
            // the panel's own notes; the core ignores keys it does not know
            comment: this.comment || undefined,
            clientAllowedIPs: this.clientAllowedIPs || undefined,
        };
    }
};

Inbound.TunSettings = class extends Inbound.Settings {
    constructor(
        protocol,
        name = 'xray0',
        mtu = 1500,
        gateway = [],
        dns = [],
        userLevel = 0,
        autoSystemRoutingTable = [],
        autoOutboundsInterface = 'auto',
        desc = '',
        guid = '',
        autoSystemDnsToGateway = false,
        autoSystemWfpBlockLeak = []
    ) {
        super(protocol);
        this.name = name;
        this.mtu = mtu;
        this.gateway = Array.isArray(gateway) ? gateway : [];
        this.dns = Array.isArray(dns) ? dns : [];
        this.userLevel = userLevel;
        this.autoSystemRoutingTable = Array.isArray(autoSystemRoutingTable) ? autoSystemRoutingTable : [];
        this.autoOutboundsInterface = autoOutboundsInterface;
        this.desc = desc;
        this.guid = guid;
        this.autoSystemDnsToGateway = autoSystemDnsToGateway;
        this.autoSystemWfpBlockLeak = Array.isArray(autoSystemWfpBlockLeak) ? autoSystemWfpBlockLeak : [];
    }

    static fromJson(json = {}) {
        return new Inbound.TunSettings(
            Protocols.TUN,
            json.name ?? 'xray0',
            [json.mtu ?? json.MTU ?? 1500].flat()[0], // 2.9 saved an [IPv4, IPv6] pair
            json.gateway ?? json.Gateway ?? [],
            json.dns ?? json.DNS ?? [],
            json.userLevel ?? 0,
            json.autoSystemRoutingTable ?? [],
            Object.prototype.hasOwnProperty.call(json, 'autoOutboundsInterface') ? json.autoOutboundsInterface : 'auto',
            json.desc,
            json.guid,
            json.autoSystemDnsToGateway,
            json.autoSystemWfpBlockLeak
        );
    }

    toJson() {
        return {
            name: this.name || 'xray0',
            mtu: this.mtu || 1500,
            gateway: this.gateway,
            dns: this.dns,
            userLevel: this.userLevel || 0,
            autoSystemRoutingTable: this.autoSystemRoutingTable,
            autoOutboundsInterface: this.autoOutboundsInterface,
            desc: this.desc || undefined,
            guid: this.guid || undefined,
            autoSystemDnsToGateway: this.autoSystemDnsToGateway || undefined,
            autoSystemWfpBlockLeak: this.autoSystemWfpBlockLeak.length > 0 ? this.autoSystemWfpBlockLeak : undefined,
        };
    }
};
