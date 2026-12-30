class Msg {
    constructor(success = false, msg = "", obj = null) {
        this.success = success;
        this.msg = msg;
        this.obj = obj;
    }
}

class HttpUtil {
    static _handleMsg(msg) {
        if (!(msg instanceof Msg) || msg.msg === "") {
            return;
        }
        const messageType = msg.success ? 'success' : 'error';
        Vue.prototype.$message[messageType](msg.msg);
    }

    static _respToMsg(resp) {
        if (!resp || !resp.data) {
            return new Msg(false, 'No response data');
        }
        const { data } = resp;
        if (data == null) {
            return new Msg(true);
        }
        if (typeof data === 'object' && 'success' in data) {
            return new Msg(data.success, data.msg, data.obj);
        }
        return typeof data === 'object' ? data : new Msg(false, 'unknown data:', data);
    }

    static async get(url, params, options = {}) {
        try {
            const resp = await axios.get(url, { params, ...options });
            const msg = this._respToMsg(resp);
            this._handleMsg(msg);
            return msg;
        } catch (error) {
            console.error('GET request failed:', error);
            const errorMsg = new Msg(false, error.response?.data?.message || error.message || 'Request failed');
            this._handleMsg(errorMsg);
            return errorMsg;
        }
    }

    static async post(url, data, options = {}) {
        try {
            const resp = await axios.post(url, data, options);
            const msg = this._respToMsg(resp);
            this._handleMsg(msg);
            return msg;
        } catch (error) {
            console.error('POST request failed:', error);
            const errorMsg = new Msg(false, error.response?.data?.message || error.message || 'Request failed');
            this._handleMsg(errorMsg);
            return errorMsg;
        }
    }

    static async postWithModal(url, data, modal, options) {
        if (modal) {
            modal.loading(true);
        }
        const msg = await this.post(url, data, options);
        if (modal) {
            modal.loading(false);
            if (msg instanceof Msg && msg.success) {
                modal.close();
            }
        }
        return msg;
    }
}

class PromiseUtil {
    static async sleep(timeout) {
        await new Promise(resolve => {
            setTimeout(resolve, timeout)
        });
    }
}

class RandomUtil {
    static getSeq({ type = "default", hasNumbers = true, hasLowercase = true, hasUppercase = true } = {}) {
        let seq = '';

        switch (type) {
            case "hex":
                seq += "0123456789abcdef";
                break;
            default:
                if (hasNumbers) seq += "0123456789";
                if (hasLowercase) seq += "abcdefghijklmnopqrstuvwxyz";
                if (hasUppercase) seq += "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
                break;
        }

        return seq;
    }

    static randomInteger(min, max) {
        const range = max - min + 1;
        const randomBuffer = new Uint32Array(1);
        window.crypto.getRandomValues(randomBuffer);
        return Math.floor((randomBuffer[0] / (0xFFFFFFFF + 1)) * range) + min;
    }

    static randomSeq(count, options = {}) {
        const seq = this.getSeq(options);
        const seqLength = seq.length;
        const randomValues = new Uint32Array(count);
        window.crypto.getRandomValues(randomValues);
        return Array.from(randomValues, v => seq[v % seqLength]).join('');
    }

    static randomShortIds() {
        const lengths = [2, 4, 6, 8, 10, 12, 14, 16].sort(() => Math.random() - 0.5);

        return lengths.map(len => this.randomSeq(len, { type: "hex" })).join(',');
    }

    static randomLowerAndNum(len) {
        return this.randomSeq(len, { hasUppercase: false });
    }

    static randomUUID() {
        if (window.location.protocol === "https:") {
            return window.crypto.randomUUID();
        } else {
            return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'
                .replace(/[xy]/g, function (c) {
                    const randomValues = new Uint8Array(1);
                    window.crypto.getRandomValues(randomValues);
                    let randomValue = randomValues[0] % 16;
                    let calculatedValue = (c === 'x') ? randomValue : (randomValue & 0x3 | 0x8);
                    return calculatedValue.toString(16);
                });
        }
    }

    static randomShadowsocksPassword(method = SSMethods.BLAKE3_AES_256_GCM) {
        let length = 32;

        if ([SSMethods.BLAKE3_AES_128_GCM].includes(method)) {
            length = 16;
        }

        const array = new Uint8Array(length);

        window.crypto.getRandomValues(array);

        return Base64.alternativeEncode(String.fromCharCode(...array));
    }

    static randomBase64(length = 16) {
        const array = new Uint8Array(length);
        window.crypto.getRandomValues(array);
        return Base64.alternativeEncode(String.fromCharCode(...array));
    }

    static randomBase32String(length = 16) {
        const array = new Uint8Array(length);

        window.crypto.getRandomValues(array);

        const base32Chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        let result = '';
        let bits = 0;
        let buffer = 0;

        for (let i = 0; i < array.length; i++) {
            buffer = (buffer << 8) | array[i];
            bits += 8;

            while (bits >= 5) {
                bits -= 5;
                result += base32Chars[(buffer >>> bits) & 0x1F];
            }
        }

        if (bits > 0) {
            result += base32Chars[(buffer << (5 - bits)) & 0x1F];
        }

        return result;
    }
}

class ObjectUtil {
    static getPropIgnoreCase(obj, prop) {
        for (const name in obj) {
            if (!obj.hasOwnProperty(name)) {
                continue;
            }
            if (name.toLowerCase() === prop.toLowerCase()) {
                return obj[name];
            }
        }
        return undefined;
    }

    static deepSearch(obj, key) {
        if (obj instanceof Array) {
            for (let i = 0; i < obj.length; ++i) {
                if (this.deepSearch(obj[i], key)) {
                    return true;
                }
            }
        } else if (obj instanceof Object) {
            for (let name in obj) {
                if (!obj.hasOwnProperty(name)) {
                    continue;
                }
                if (this.deepSearch(obj[name], key)) {
                    return true;
                }
            }
        } else {
            return this.isEmpty(obj) ? false : obj.toString().toLowerCase().indexOf(key.toLowerCase()) >= 0;
        }
        return false;
    }

    static isEmpty(obj) {
        return obj === null || obj === undefined || obj === '';
    }

    static isArrEmpty(arr) {
        return !this.isEmpty(arr) && arr.length === 0;
    }

    static copyArr(dest, src) {
        dest.splice(0);
        for (const item of src) {
            dest.push(item);
        }
    }

    static clone(obj) {
        let newObj;
        if (obj instanceof Array) {
            newObj = [];
            this.copyArr(newObj, obj);
        } else if (obj instanceof Object) {
            newObj = {};
            for (const key of Object.keys(obj)) {
                newObj[key] = obj[key];
            }
        } else {
            newObj = obj;
        }
        return newObj;
    }

    static deepClone(obj) {
        let newObj;
        if (obj instanceof Array) {
            newObj = [];
            for (const item of obj) {
                newObj.push(this.deepClone(item));
            }
        } else if (obj instanceof Object) {
            newObj = {};
            for (const key of Object.keys(obj)) {
                newObj[key] = this.deepClone(obj[key]);
            }
        } else {
            newObj = obj;
        }
        return newObj;
    }

    static cloneProps(dest, src, ...ignoreProps) {
        if (dest == null || src == null) {
            return;
        }
        const ignoreEmpty = this.isArrEmpty(ignoreProps);
        for (const key of Object.keys(src)) {
            if (!src.hasOwnProperty(key)) {
                continue;
            } else if (!dest.hasOwnProperty(key)) {
                continue;
            } else if (src[key] === undefined) {
                continue;
            }
            if (ignoreEmpty) {
                dest[key] = src[key];
            } else {
                let ignore = false;
                for (let i = 0; i < ignoreProps.length; ++i) {
                    if (key === ignoreProps[i]) {
                        ignore = true;
                        break;
                    }
                }
                if (!ignore) {
                    dest[key] = src[key];
                }
            }
        }
    }

    static delProps(obj, ...props) {
        for (const prop of props) {
            if (prop in obj) {
                delete obj[prop];
            }
        }
    }

    static execute(func, ...args) {
        if (!this.isEmpty(func) && typeof func === 'function') {
            func(...args);
        }
    }

    static orDefault(obj, defaultValue) {
        if (obj == null) {
            return defaultValue;
        }
        return obj;
    }

    static equals(a, b) {
        // shallow, symmetric comparison so newly added fields also affect equality
        const aKeys = Object.keys(a);
        const bKeys = Object.keys(b);
        if (aKeys.length !== bKeys.length) return false;
        for (const key of aKeys) {
            if (!Object.prototype.hasOwnProperty.call(b, key)) return false;
            if (a[key] !== b[key]) return false;
        }
        return true;
    }
}

class Wireguard {
    static gf(init) {
        var r = new Float64Array(16);
        if (init) {
            for (var i = 0; i < init.length; ++i)
                r[i] = init[i];
        }
        return r;
    }

    static pack(o, n) {
        var b, m = this.gf(), t = this.gf();
        for (var i = 0; i < 16; ++i)
            t[i] = n[i];
        this.carry(t);
        this.carry(t);
        this.carry(t);
        for (var j = 0; j < 2; ++j) {
            m[0] = t[0] - 0xffed;
            for (var i = 1; i < 15; ++i) {
                m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
                m[i - 1] &= 0xffff;
            }
            m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
            b = (m[15] >> 16) & 1;
            m[14] &= 0xffff;
            this.cswap(t, m, 1 - b);
        }
        for (var i = 0; i < 16; ++i) {
            o[2 * i] = t[i] & 0xff;
            o[2 * i + 1] = t[i] >> 8;
        }
    }

    static carry(o) {
        var c;
        for (var i = 0; i < 16; ++i) {
            o[(i + 1) % 16] += (i < 15 ? 1 : 38) * Math.floor(o[i] / 65536);
            o[i] &= 0xffff;
        }
    }

    static cswap(p, q, b) {
        var t, c = ~(b - 1);
        for (var i = 0; i < 16; ++i) {
            t = c & (p[i] ^ q[i]);
            p[i] ^= t;
            q[i] ^= t;
        }
    }

    static add(o, a, b) {
        for (var i = 0; i < 16; ++i)
            o[i] = (a[i] + b[i]) | 0;
    }

    static subtract(o, a, b) {
        for (var i = 0; i < 16; ++i)
            o[i] = (a[i] - b[i]) | 0;
    }

    static multmod(o, a, b) {
        var t = new Float64Array(31);
        for (var i = 0; i < 16; ++i) {
            for (var j = 0; j < 16; ++j)
                t[i + j] += a[i] * b[j];
        }
        for (var i = 0; i < 15; ++i)
            t[i] += 38 * t[i + 16];
        for (var i = 0; i < 16; ++i)
            o[i] = t[i];
        this.carry(o);
        this.carry(o);
    }

    static invert(o, i) {
        var c = this.gf();
        for (var a = 0; a < 16; ++a)
            c[a] = i[a];
        for (var a = 253; a >= 0; --a) {
            this.multmod(c, c, c);
            if (a !== 2 && a !== 4)
                this.multmod(c, c, i);
        }
        for (var a = 0; a < 16; ++a)
            o[a] = c[a];
    }

    static clamp(z) {
        z[31] = (z[31] & 127) | 64;
        z[0] &= 248;
    }

    static generatePublicKey(privateKey) {
        var r, z = new Uint8Array(32);
        var a = this.gf([1]),
            b = this.gf([9]),
            c = this.gf(),
            d = this.gf([1]),
            e = this.gf(),
            f = this.gf(),
            _121665 = this.gf([0xdb41, 1]),
            _9 = this.gf([9]);
        for (var i = 0; i < 32; ++i)
            z[i] = privateKey[i];
        this.clamp(z);
        for (var i = 254; i >= 0; --i) {
            r = (z[i >>> 3] >>> (i & 7)) & 1;
            this.cswap(a, b, r);
            this.cswap(c, d, r);
            this.add(e, a, c);
            this.subtract(a, a, c);
            this.add(c, b, d);
            this.subtract(b, b, d);
            this.multmod(d, e, e);
            this.multmod(f, a, a);
            this.multmod(a, c, a);
            this.multmod(c, b, e);
            this.add(e, a, c);
            this.subtract(a, a, c);
            this.multmod(b, a, a);
            this.subtract(c, d, f);
            this.multmod(a, c, _121665);
            this.add(a, a, d);
            this.multmod(c, c, a);
            this.multmod(a, d, f);
            this.multmod(d, b, _9);
            this.multmod(b, e, e);
            this.cswap(a, b, r);
            this.cswap(c, d, r);
        }
        this.invert(c, c);
        this.multmod(a, a, c);
        this.pack(z, a);
        return z;
    }

    static generatePresharedKey() {
        var privateKey = new Uint8Array(32);
        window.crypto.getRandomValues(privateKey);
        return privateKey;
    }

    static generatePrivateKey() {
        var privateKey = this.generatePresharedKey();
        this.clamp(privateKey);
        return privateKey;
    }

    static encodeBase64(dest, src) {
        var input = Uint8Array.from([(src[0] >> 2) & 63, ((src[0] << 4) | (src[1] >> 4)) & 63, ((src[1] << 2) | (src[2] >> 6)) & 63, src[2] & 63]);
        for (var i = 0; i < 4; ++i)
            dest[i] = input[i] + 65 +
                (((25 - input[i]) >> 8) & 6) -
                (((51 - input[i]) >> 8) & 75) -
                (((61 - input[i]) >> 8) & 15) +
                (((62 - input[i]) >> 8) & 3);
    }

    static keyToBase64(key) {
        var i, base64 = new Uint8Array(44);
        for (i = 0; i < 32 / 3; ++i)
            this.encodeBase64(base64.subarray(i * 4), key.subarray(i * 3));
        this.encodeBase64(base64.subarray(i * 4), Uint8Array.from([key[i * 3 + 0], key[i * 3 + 1], 0]));
        base64[43] = 61;
        return String.fromCharCode.apply(null, base64);
    }

    // Xray also takes hex, URL-safe and unpadded keys; anything else gives no bytes
    static keyFromBase64(encoded) {
        if (/^[0-9a-f]{64}$/i.test(encoded)) return Uint8Array.from(encoded.match(/../g), b => parseInt(b, 16));
        let binaryStr = '';
        try {
            binaryStr = atob(encoded.replace(/-/g, '+').replace(/_/g, '/'));
        } catch {}
        const bytes = new Uint8Array(binaryStr.length);
        for (let i = 0; i < binaryStr.length; i++) {
            bytes[i] = binaryStr.charCodeAt(i);
        }
        return bytes;
    }

    static generateKeypair(secretKey = '') {
        var privateKey = secretKey.length > 0 ? this.keyFromBase64(secretKey) : this.generatePrivateKey();
        return {
            publicKey: privateKey.length === 32 ? this.keyToBase64(this.generatePublicKey(privateKey)) : '',
            privateKey: secretKey.length > 0 ? secretKey : this.keyToBase64(privateKey)
        };
    }
}

// The "warp" outbound with an address the scan found. The scan ran with this MTU and Final
// Mask, so all three belong together.
function warpWithEndpoint(outbound, { endpoint, mask }) {
    const next = JSON.parse(JSON.stringify(outbound));
    next.settings.mtu = 1280;
    next.settings.peers[0].endpoint = endpoint;
    next.streamSettings = { ...next.streamSettings, finalmask: mask };
    return JSON.parse(JSON.stringify(next));
}

// What QRious draws correctly: it takes one byte per character and silently cuts the text
// at the size of the largest code. Empty when the text does not fit.
function qrText(value) {
    const bytes = unescape(encodeURIComponent(value));
    return bytes.length > 2953 ? '' : bytes;
}

class ClipboardManager {
    static copyText(content = "") {
        // !! here old way of copying is used because not everyone can afford https connection
        return new Promise((resolve) => {
            try {
                const textarea = window.document.createElement('textarea');

                textarea.style.fontSize = '12pt';
                textarea.style.border = '0';
                textarea.style.padding = '0';
                textarea.style.margin = '0';
                textarea.style.position = 'absolute';
                textarea.style.left = '-9999px';
                textarea.style.top = `${window.pageYOffset || document.documentElement.scrollTop}px`;
                textarea.setAttribute('readonly', '');
                textarea.value = content;

                window.document.body.appendChild(textarea);

                textarea.select();
                window.document.execCommand("copy");

                window.document.body.removeChild(textarea);

                resolve(true)
            } catch {
                resolve(false)
            }
        })
    }
}

class Base64 {
    static encode(content = "", safe = false) {
        if (safe) {
            return Base64.encode(content)
                .replace(/\+/g, '-')
                .replace(/=/g, '')
                .replace(/\//g, '_')
        }

        return window.btoa(
            String.fromCharCode(...new TextEncoder().encode(content))
        )
    }

    static alternativeEncode(content) {
        return window.btoa(
            content
        )
    }

    static decode(content = "") {
        return new TextDecoder()
            .decode(
                Uint8Array.from(window.atob(content), c => c.charCodeAt(0))
            )
    }
}

class SizeFormatter {
    static ONE_KB = 1024;
    static ONE_MB = this.ONE_KB * 1024;
    static ONE_GB = this.ONE_MB * 1024;
    static ONE_TB = this.ONE_GB * 1024;
    static ONE_PB = this.ONE_TB * 1024;

    static sizeFormat(size) {
        if (size <= 0) return "0 B";
        if (size < this.ONE_KB) return size.toFixed(0) + " B";
        if (size < this.ONE_MB) return (size / this.ONE_KB).toFixed(2) + " KB";
        if (size < this.ONE_GB) return (size / this.ONE_MB).toFixed(2) + " MB";
        if (size < this.ONE_TB) return (size / this.ONE_GB).toFixed(2) + " GB";
        if (size < this.ONE_PB) return (size / this.ONE_TB).toFixed(2) + " TB";
        return (size / this.ONE_PB).toFixed(2) + " PB";
    }

    // bytes (per second) written as bits, as line speeds are
    static bitFormat(bytes) {
        let bits = bytes > 0 ? bytes * 8 : 0;
        if (bits < 1000) return bits.toFixed(0) + " bit";
        const units = ["Kbit", "Mbit", "Gbit", "Tbit"];
        let i = -1;
        do {
            bits /= 1000;
            i++;
        } while (bits >= 1000 && i < units.length - 1);
        return bits.toFixed(2) + " " + units[i];
    }
}

class CPUFormatter {
    static cpuSpeedFormat(speed) {
        return speed > 1000 ? (speed / 1000).toFixed(2) + " GHz" : speed.toFixed(2) + " MHz";
    }

    static cpuCoreFormat(cores) {
        return cores === 1 ? "1 Core" : cores + " Cores";
    }
}

class TimeFormatter {
    static formatSecond(second) {
        if (second < 60) return second.toFixed(0) + 's';
        if (second < 3600) return (second / 60).toFixed(0) + 'm';
        if (second < 3600 * 24) return (second / 3600).toFixed(0) + 'h';
        let day = Math.floor(second / 3600 / 24);
        let remain = ((second / 3600) - (day * 24)).toFixed(0);
        return day + 'd' + (remain > 0 ? ' ' + remain + 'h' : '');
    }
}

class NumberFormatter {
    static addZero(num) {
        return num < 10 ? "0" + num : num;
    }

    static toFixed(num, n) {
        n = Math.pow(10, n);
        return Math.floor(num * n) / n;
    }
}

class Utils {
    static debounce(fn, delay) {
        let timeoutID = null;
        return function () {
            clearTimeout(timeoutID);
            let args = arguments;
            let that = this;
            timeoutID = setTimeout(() => fn.apply(that, args), delay);
        };
    }
}

class CookieManager {
    static getCookie(cname) {
        let name = cname + '=';
        let ca = document.cookie.split(';');
        for (let c of ca) {
            c = c.trim();
            if (c.indexOf(name) === 0) {
                return decodeURIComponent(c.substring(name.length, c.length));
            }
        }
        return '';
    }

    static setCookie(cname, cvalue, exdays) {
        let expires = '';
        if (exdays) {
            const d = new Date();
            d.setTime(d.getTime() + exdays * 24 * 60 * 60 * 1000);
            expires = 'expires=' + d.toUTCString() + ';';
        }
        document.cookie = cname + '=' + encodeURIComponent(cvalue) + ';' + expires + 'path=/';
    }
}

class ColorUtils {
    static usageColor(data, threshold, total) {
        switch (true) {
            case data === null: return "purple";
            case total < 0: return "green";
            case total == 0: return "purple";
            case data < total - threshold: return "green";
            case data < total: return "orange";
            default: return "red";
        }
    }

    static clientUsageColor(clientStats, trafficDiff) {
        switch (true) {
            case !clientStats || clientStats.total == 0: return "#7a316f";
            case clientStats.up + clientStats.down < clientStats.total - trafficDiff: return "#008771";
            case clientStats.up + clientStats.down < clientStats.total: return "#f37b24";
            default: return "#cf3c3c";
        }
    }

    static userExpiryColor(threshold, client, isDark = false) {
        if (!client.enable) return isDark ? '#2c3950' : '#bcbcbc';
        let now = new Date().getTime(), expiry = client.expiryTime;
        switch (true) {
            case expiry === null: return "#7a316f";
            case expiry < 0: return "#008771";
            case expiry == 0: return "#7a316f";
            case now < expiry - threshold: return "#008771";
            case now < expiry: return "#f37b24";
            default: return "#cf3c3c";
        }
    }
}

class ArrayUtils {
    static doAllItemsExist(array1, array2) {
        return array1.every(item => array2.includes(item));
    }
}

class URLBuilder {
    static buildURL({ host, port, isTLS, base, path }) {
        if (!host || host.length === 0) host = window.location.hostname;
        if (!port || port.length === 0) port = window.location.port;
        if (isTLS === undefined) isTLS = window.location.protocol === "https:";

        const protocol = isTLS ? "https:" : "http:";
        port = String(port);
        if (port === "" || (isTLS && port === "443") || (!isTLS && port === "80")) {
            port = "";
        } else {
            port = `:${port}`;
        }

        return `${protocol}//${host}${port}${base}${path}`;
    }
}

class LanguageManager {
    static supportedLanguages = [
        {
            name: "العربية",
            value: "ar-EG",
            icon: "🇪🇬",
        },
        {
            name: "English",
            value: "en-US",
            icon: "🇺🇸",
        },
        {
            name: "فارسی",
            value: "fa-IR",
            icon: "🇮🇷",
        },
        {
            name: "简体中文",
            value: "zh-CN",
            icon: "🇨🇳",
        },
        {
            name: "繁體中文",
            value: "zh-TW",
            icon: "🇹🇼",
        },
        {
            name: "日本語",
            value: "ja-JP",
            icon: "🇯🇵",
        },
        {
            name: "Русский",
            value: "ru-RU",
            icon: "🇷🇺",
        },
        {
            name: "Tiếng Việt",
            value: "vi-VN",
            icon: "🇻🇳",
        },
        {
            name: "Español",
            value: "es-ES",
            icon: "🇪🇸",
        },
        {
            name: "Indonesian",
            value: "id-ID",
            icon: "🇮🇩",
        },
        {
            name: "Український",
            value: "uk-UA",
            icon: "🇺🇦",
        },
        {
            name: "Türkçe",
            value: "tr-TR",
            icon: "🇹🇷",
        },
        {
            name: "Português",
            value: "pt-BR",
            icon: "🇧🇷",
        },
        {
            name: "Slovenčina",
            value: "sk-SK",
            icon: "🇸🇰",
        }
    ]

    static getLanguage() {
        let lang = CookieManager.getCookie("lang");

        if (!lang) {
            if (window.navigator) {
                lang = window.navigator.language || window.navigator.userLanguage;

                const simularLangs = [
                    ["ar", this.supportedLanguages[0].value],
                    ["fa", this.supportedLanguages[2].value],
                    ["ja", this.supportedLanguages[5].value],
                    ["ru", this.supportedLanguages[6].value],
                    ["vi", this.supportedLanguages[7].value],
                    ["es", this.supportedLanguages[8].value],
                    ["id", this.supportedLanguages[9].value],
                    ["uk", this.supportedLanguages[10].value],
                    ["tr", this.supportedLanguages[11].value],
                    ["pt", this.supportedLanguages[12].value],
                    ["sk", this.supportedLanguages[13].value],
                ]

                simularLangs.forEach((pair) => {
                    if (lang === pair[0]) {
                        lang = pair[1];
                    }
                });

                if (LanguageManager.isSupportLanguage(lang)) {
                    CookieManager.setCookie("lang", lang);
                } else {
                    CookieManager.setCookie("lang", "en-US");
                    window.location.reload();
                }
            } else {
                CookieManager.setCookie("lang", "en-US");
                window.location.reload();
            }
        }

        return lang;
    }

    static setLanguage(language) {
        if (!LanguageManager.isSupportLanguage(language)) {
            language = "en-US";
        }

        CookieManager.setCookie("lang", language);
        window.location.reload();
    }

    static isSupportLanguage(language) {
        const languageFilter = LanguageManager.supportedLanguages.filter((lang) => {
            return lang.value === language
        })

        return languageFilter.length > 0;
    }
}

const MediaQueryMixin = {
    data() {
        return {
            isMobile: window.innerWidth <= 768,
        };
    },
    methods: {
        updateDeviceType() {
            this.isMobile = window.innerWidth <= 768;
        },
    },
    mounted() {
        window.addEventListener('resize', this.updateDeviceType);
    },
    beforeDestroy() {
        window.removeEventListener('resize', this.updateDeviceType);
    },
}

class FileManager {
    static downloadTextFile(content, filename = 'file.txt', options = { type: "text/plain" }) {
        let link = window.document.createElement('a');

        link.download = filename;
        link.style.border = '0';
        link.style.padding = '0';
        link.style.margin = '0';
        link.style.position = 'absolute';
        link.style.left = '-9999px';
        link.style.top = `${window.pageYOffset || window.document.documentElement.scrollTop}px`;
        link.href = URL.createObjectURL(new Blob([content], options));
        link.click();

        URL.revokeObjectURL(link.href);

        link.remove();
    }
}

class IntlUtil {
    static formatDate(date) {
        const language = LanguageManager.getLanguage()

        let intlOptions = {
            year: "numeric",
            month: "numeric",
            day: "numeric",
            hour: "numeric",
            minute: "numeric",
            second: "numeric"
        }

        const intl = new Intl.DateTimeFormat(
            language,
            intlOptions
        )

        return intl.format(new Date(date))
    }
    static formatRelativeTime(date) {
        const language = LanguageManager.getLanguage()
        const now = new Date()

        // Handle delayed start (negative expiryTime values)
        const diff = date < 0
            ? Math.round(date / (1000 * 60 * 60 * 24))
            : Math.round((date - now) / (1000 * 60 * 60 * 24))
        const formatter = new Intl.RelativeTimeFormat(language, { numeric: 'auto' })

        return formatter.format(diff, 'day');
    }
}

// The sessionIDTable/sessionIDLength pair of XHTTP, or {} when the core would refuse it
// (and then not start): fewer than 2^31 possible ids, a zero length, or odd characters.
function xhttpSessionId(table, length) {
    const predefined = {
        ALPHABET: 26, Alphabet: 52, BASE36: 36, Base62: 62, HEX: 16,
        alphabet: 26, base36: 36, hex: 16, number: 10,
    };
    const range = /^(\d{1,3})(?:-(\d{1,3}))?$/.exec(String(length ?? '').trim());
    if (!table || !/^[A-Za-z0-9._~-]+$/.test(table) || !range) return {};
    const ends = [Number(range[1]), Number(range[2] ?? range[1])];
    const from = Math.min(...ends), to = Math.max(...ends);
    if (from <= 0) return {};
    const size = Object.prototype.hasOwnProperty.call(predefined, table) ? predefined[table] : table.length;
    let room = 0;
    for (let k = from; k <= to && room < 2 ** 31; k++) room += size ** k;
    return room >= 2 ** 31 ? { sessionIDTable: table, sessionIDLength: String(length).trim() } : {};
}

// A form shows only part of what the core reads. After this its toJson() also gives back what
// the stored json held and the form does not, so opening and saving loses nothing.
// ignore: names the form reads under another name or drops on purpose, "a.b" for nested ones.
// key: give back only while this field keeps its value (another mask type has other settings).
function keepUnknown(form, json, ignore = [], key = undefined) {
    const object = v => !!v && typeof v === 'object' && !Array.isArray(v);
    const empty = v => v === null || v === undefined || v === '' || (typeof v === 'object' && Object.keys(v).length === 0);
    const toJson = form.toJson, kind = form[key], lost = [];
    const compare = (was, now, path) => {
        for (const [name, value] of Object.entries(was)) {
            const at = [...path, name];
            if (empty(value) || ignore.includes(at.join('.'))) continue;
            if (now[name] === undefined) lost.push([at, value]);
            else if (object(value) && object(now[name])) compare(value, now[name], at);
        }
    };
    compare(json ?? {}, toJson.call(form), []);
    if (lost.length === 0) return form;
    // not enumerable: Vue and {...form} must not see it
    Object.defineProperty(form, 'toJson', { value() {
        const out = { ...toJson.call(this) };
        if (this[key] !== kind) return out;
        for (const [path, value] of lost) {
            let parent = out;
            for (const name of path.slice(0, -1)) {
                if (parent) parent = object(parent[name]) ? parent[name] = { ...parent[name] } : undefined;
            }
            if (parent && parent[path.at(-1)] === undefined) parent[path.at(-1)] = value;
        }
        return out;
    } });
    return form;
}

// "extra" replaces every XHTTP setting beside it except these three, as in the core. The
// session fields have two names; the forms use the older one.
function xhttpJson(json) {
    json = json ?? {};
    if (json.extra && typeof json.extra === 'object') json = { ...json.extra, path: json.path, host: json.host, mode: json.mode };
    const { extra, sessionIDPlacement, sessionIDKey, ...xhttp } = json;
    if (sessionIDPlacement !== undefined) xhttp.sessionPlacement = sessionIDPlacement;
    if (sessionIDKey !== undefined) xhttp.sessionKey = sessionIDKey;
    return xhttp;
}

// The core knows several names for a transport and its settings; the forms know one.
function streamJson(json) {
    const { method, rawSettings, splithttpSettings, ...stream } = json ?? {};
    const network = method ?? stream.network;
    if (network) stream.network = { raw: 'tcp', splithttp: 'xhttp', mkcp: 'kcp', websocket: 'ws' }[network] ?? network;
    if (rawSettings) stream.tcpSettings = rawSettings;
    if (stream.xhttpSettings ?? splithttpSettings) stream.xhttpSettings = xhttpJson(stream.xhttpSettings ?? splithttpSettings);
    return stream;
}

// left out when the core would refuse them
const XHTTP_CHECKED = ['downloadSettings', 'sessionIDTable', 'sessionIDLength'];
const STREAM_CHECKED = ['tlsSettings.allowInsecure', ...XHTTP_CHECKED.map(name => 'xhttpSettings.' + name)];

// A protocol without a transport form edits sockopt only; the rest goes back as it was stored.
function sockoptStream(stream) {
    const { sockopt, ...stored } = stream?.stored ?? {};
    if (stream?.sockopt) stored.sockopt = stream.sockopt.toJson();
    return Object.keys(stored).length > 0 ? stored : undefined;
}

// XHTTP downloadSettings: a second endpoint for the download half. The form edits
// every nested key, so they all exist once it is switched on.
function xhttpDownloadError(upload) {
    const d = upload?.downloadSettings;
    if (!d) return '';
    if (upload.mode === 'stream-one') return 'XHTTP separate download requires auto, packet-up or stream-up.';
    const hostOK = value => {
        if (typeof value !== 'string' || !value || value.length > 253) return false;
        if (value.includes(':')) {
            if (!/^[a-fA-F0-9:.]+$/.test(value)) return false;
            try { return !!new URL('http://[' + value + ']').hostname; } catch { return false; }
        }
        if (/^[\d.]+$/.test(value)) return value.split('.').length === 4 && value.split('.').every(p => /^\d{1,3}$/.test(p) && +p <= 255 && String(+p) === p);
        return value.replace(/\.$/, '').split('.').every(p => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(p));
    };
    if (!hostOK(d.address)) return 'XHTTP download requires a hostname or IP address without a port.';
    if (!Number.isInteger(d.port) || d.port < 1 || d.port > 65535) return 'XHTTP download port must be 1–65535.';
    if (!['none','tls','reality'].includes(d.security)) return 'Invalid XHTTP download security.';
    if (/[\r\n\x00]/.test((d.xhttpSettings?.host || '') + (d.xhttpSettings?.path || ''))) return 'Invalid XHTTP download host or path.';
    if (d.security === 'tls' && d.tlsSettings.serverName && !hostOK(d.tlsSettings.serverName)) return 'Invalid download SNI.';
    if (d.security === 'reality') {
        const r = d.realitySettings;
        if (!hostOK(r.serverName) || !/^[a-zA-Z0-9_-]{43}$/.test(r.publicKey) || !/^(?:[a-fA-F0-9]{2}){0,8}$/.test(r.shortId)) return 'Check download REALITY SNI, public key and short ID.';
    }
    return '';
}

function xhttpDownloadForm(ds) {
    if (!ds || typeof ds !== 'object') return undefined;
    return {
        ...ds,
        address: ds.address ?? '',
        port: ds.port ?? 443,
        security: ds.security || (ds.address ? 'none' : 'tls'),
        xhttpSettings: { path: '', host: '', ...(ds.xhttpSettings ?? ds.splithttpSettings) },
        tlsSettings: { serverName: '', fingerprint: '', alpn: [], ...ds.tlsSettings },
        realitySettings: {
            serverName: '', fingerprint: 'chrome', publicKey: ds.realitySettings?.password ?? '', shortId: '',
            ...ds.realitySettings, password: undefined,
        },
    };
}

// What is saved: nothing until the core can dial it. The server checks download requests
// against its own session, sequence and padding rules, so those are copied from the upload
// side; on an inbound (isServer) they replace whatever the download side had.
function xhttpDownloadJson(ds, upload, isServer) {
    if (!ds || !ds.address || !ds.port || upload.mode === 'stream-one') return undefined;
    const filled = o => Object.fromEntries(Object.entries(o)
        .filter(([, v]) => v !== '' && v !== null && v !== undefined && !(Array.isArray(v) && v.length === 0)));
    const xhttp = { ...ds.xhttpSettings };
    const rules = {
        xPaddingBytes: upload.xPaddingBytes,
        xPaddingObfsMode: upload.xPaddingObfsMode || undefined,
        xPaddingKey: upload.xPaddingKey,
        xPaddingHeader: upload.xPaddingHeader,
        xPaddingPlacement: upload.xPaddingPlacement,
        xPaddingMethod: upload.xPaddingMethod,
        sessionIDPlacement: upload.sessionPlacement,
        sessionIDKey: upload.sessionKey,
        seqPlacement: upload.seqPlacement,
        seqKey: upload.seqKey,
        ...xhttpSessionId(upload.sessionIDTable, upload.sessionIDLength),
    };
    for (const key of [...Object.keys(rules), 'sessionIDTable', 'sessionIDLength']) {
        if (rules[key]) xhttp[key] = rules[key];
        else if (isServer) delete xhttp[key];
    }
    xhttp.path = xhttp.path || upload.path;
    xhttp.host = xhttp.host || upload.host;
    const security = ds.security || 'none';
    return {
        ...ds,
        network: 'xhttp',
        splithttpSettings: undefined,
        security: security,
        xhttpSettings: filled(xhttp),
        tlsSettings: security === 'tls' ? filled(ds.tlsSettings ?? {}) : undefined,
        realitySettings: security === 'reality' ? filled(ds.realitySettings ?? {}) : undefined,
    };
}

// echConfigList may also be "domain+resolver": the client then fetches the key over DNS
const ECH_DOH_PRESETS = [
    'https://1.1.1.1/dns-query', 'https://dns.google/dns-query',
    'https://dns.alidns.com/dns-query', 'udp://1.1.1.1',
].map(resolver => `cloudflare-ech.com+${resolver}`);

// XDRIVE moves the traffic through shared storage (Google Drive, S3, a folder) instead of a
// connection. Both ends carry the same service, folder and secrets.
const XDRIVE_TUNING = ['segmentBytes', 'flushIntervalMs', 'pollIntervalMs', 'maxPollIntervalMs',
    'sessionTtlSeconds', 'concurrency', 'eagerWindowMs', 'holeTimeoutMs'];

// keys the form has no field for (xmux) are kept as they are
function xdriveForm(json = {}) {
    return {
        ...json,
        service: json.service === 'Google Drive' ? 'google-drive' : (json.service || 'google-drive'),
        remoteFolder: json.remoteFolder ?? '',
        secrets: Array.isArray(json.secrets) ? [...json.secrets] : [],
        s3: { endpoint: '', region: '', bucket: '', pathStyle: true, ...json.s3 },
        template: typeof json.template === 'object' ? JSON.stringify(json.template, null, 2) : (json.template ?? ''),
    };
}

function xdriveTemplate(form) {
    try {
        const value = JSON.parse(form.template);
        return value && typeof value === 'object' ? value : undefined;
    } catch (e) {
        return undefined;
    }
}

function xdriveJson(form) {
    const json = { ...form };
    for (const key of XDRIVE_TUNING) {
        if (!(json[key] > 0)) delete json[key];
    }
    if (json.secrets.length === 0) delete json.secrets;
    json.template = form.service === 'template' ? xdriveTemplate(form) : undefined;
    json.s3 = form.service === 's3'
        ? Object.fromEntries(Object.entries(form.s3).filter(([, v]) => v !== ''))
        : undefined;
    return json;
}

// what the core would refuse to start with: one bad stream keeps the whole config from loading.
// auth is VLESS "decryption" on an inbound, "encryption" on an outbound.
function xdriveError(form, protocol, auth) {
    if (protocol !== 'vless') return 'The core runs XDRIVE with VLESS only';
    if (!auth || auth === 'none') return 'XDRIVE needs VLESS Encryption: generate keys in the VLESS settings';
    switch (form.service) {
        case 'google-drive':
            return form.secrets.length === 3 ? '' : 'XDRIVE Google Drive needs 3 secrets: Client ID, Client Secret, Refresh Token';
        case 'template':
            return xdriveTemplate(form) ? '' : 'XDRIVE template must be a JSON object';
        case 's3':
            if (!/^https?:\/\/[^@?#\s]+$/.test(form.s3.endpoint)) return 'XDRIVE S3 needs an http(s) endpoint URL';
            if (!form.s3.bucket || form.s3.bucket.includes('/')) return 'XDRIVE S3 needs a bucket name';
            return form.secrets.length === 2 || form.secrets.length === 3 ? '' : 'XDRIVE S3 needs 2 or 3 secrets: Access Key ID, Secret Access Key, Session Token';
        case 'local':
            return form.remoteFolder ? '' : 'XDRIVE local needs a folder';
        default:
            return 'XDRIVE: unknown service';
    }
}
