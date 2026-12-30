(function () {
  // Vue app for Subscription page
  const el = document.getElementById('subscription-data');
  if (!el) return;
  const textarea = document.getElementById('subscription-links');
  const rawLinks = (textarea?.value || '').split('\n').filter(Boolean);

  const data = {
    sId: el.getAttribute('data-sid') || '',
    enabled: (el.getAttribute('data-enabled') || '').toLowerCase() === 'true',
    subUrl: el.getAttribute('data-sub-url') || '',
    subJsonUrl: el.getAttribute('data-subjson-url') || '',
    subClashUrl: el.getAttribute('data-subclash-url') || '',
    download: el.getAttribute('data-download') || '',
    upload: el.getAttribute('data-upload') || '',
    used: el.getAttribute('data-used') || '',
    total: el.getAttribute('data-total') || '',
    remained: el.getAttribute('data-remained') || '',
    expireMs: (parseInt(el.getAttribute('data-expire') || '0', 10) || 0) * 1000,
    lastOnlineMs: (parseInt(el.getAttribute('data-lastonline') || '0', 10) || 0),
    downloadByte: parseInt(el.getAttribute('data-downloadbyte') || '0', 10) || 0,
    uploadByte: parseInt(el.getAttribute('data-uploadbyte') || '0', 10) || 0,
    totalByte: parseInt(el.getAttribute('data-totalbyte') || '0', 10) || 0,
    datepicker: el.getAttribute('data-datepicker') || 'gregorian',
    pageBrand: el.getAttribute('data-brand') || '',
    announce: el.getAttribute('data-announce') || '',
    isOnline: el.getAttribute('data-isonline') === 'true',
  };

  // Normalize lastOnline to milliseconds if it looks like seconds
  if (data.lastOnlineMs && data.lastOnlineMs < 10_000_000_000) {
    data.lastOnlineMs *= 1000;
  }

  function copy(text) {
    ClipboardManager.copyText(text).then(ok => {
      const messageType = ok ? 'success' : 'error';
      Vue.prototype.$message[messageType](ok ? el.getAttribute('data-copied') : 'Copy failed');
    });
  }

  function open(url) {
    window.location.href = url;
  }

  // Empty when the text does not fit in a QR code.
  function qrImage(value) {
    try {
      return new QRious({ value, size: 480 }).toDataURL();
    } catch (e) {
      return '';
    }
  }

  const schemes = { vless: 'VLESS', vmess: 'VMess', trojan: 'Trojan', ss: 'Shadowsocks', hysteria2: 'Hysteria2', hy2: 'Hysteria2',
    hysteria: 'Hysteria', tuic: 'TUIC', wireguard: 'WireGuard', wg: 'WireGuard', vpn: 'AmneziaWG', tt: 'TrustTunnel',
    tg: 'Telegram', mieru: 'Mieru', mierus: 'Mieru', anytls: 'AnyTLS', masque: 'MASQUE', 'naive+https': 'NaiveProxy', socks: 'SOCKS', socks5: 'SOCKS' };

  // The protocol and the name an app would show for a link.
  function describeLink(link, idx) {
    const scheme = link.split(':', 1)[0].toLowerCase();
    const protocol = schemes[scheme] || scheme;
    let name = '';
    try {
      name = scheme === 'vmess' ? JSON.parse(Base64.decode(link.slice(8))).ps : decodeURIComponent(link.split('#')[1] || '');
    } catch (e) { /* a name is optional */ }
    return { link, protocol, name: name || `${protocol} ${idx + 1}` };
  }

  const app = new Vue({
    delimiters: ['[[', ']]'],
    el: '#app',
    data: {
      themeSwitcher,
      app: data,
      links: rawLinks,
      exportProfiles: JSON.parse(el.getAttribute('data-export-profiles') || '[]') || [],
      exportProfile: '',
      dohProfiles: JSON.parse(el.getAttribute('data-doh-profiles') || '[]') || [],
      exportFormat: 'zip',
      lang: '',
      platform: 'android',
      subFormat: 'links',
      qrOpen: false,
      search: '',
      protocol: '',
      page: 1,
      pageSize: 8,
      picked: null,
      nowMs: Date.now(),
      viewportWidth: (typeof window !== 'undefined' ? window.innerWidth : 1024),
    },
    created() {
      this.lang = LanguageManager.getLanguage();
      // an iPad calls itself a Mac
      if (/iPhone|iPad|iPod/.test(navigator.userAgent) || /Mac/.test(navigator.userAgent) && navigator.maxTouchPoints > 1) this.platform = 'ios';
    },
    mounted() {
      this._clock = setInterval(() => { this.nowMs = Date.now(); }, 30000);
      this._onResize = () => { this.viewportWidth = window.innerWidth; };
      window.addEventListener('resize', this._onResize);
    },
    beforeDestroy() {
      clearInterval(this._clock);
      if (this._onResize) window.removeEventListener('resize', this._onResize);
    },
    computed: {
      rtl() { return /^(fa|ar)/.test(this.lang); },
      configs() { return this.links.map(describeLink); },
      protocols() { return [...new Set(this.configs.map(c => c.protocol))].sort(); },
      shown() {
        const query = this.search.trim().toLowerCase();
        return this.configs.filter(c => (!this.protocol || c.protocol === this.protocol) && `${c.name} ${c.protocol}`.toLowerCase().includes(query));
      },
      subFormats() {
        const formats = { links: this.app.subUrl };
        if (this.app.subJsonUrl) formats.JSON = this.app.subJsonUrl;
        if (this.app.subClashUrl) formats['Clash / Mihomo'] = this.app.subClashUrl;
        return formats;
      },
      // An app without a url takes the copied link.
      apps() {
        const url = this.app.subUrl;
        const v2box = { name: 'V2Box', url: `v2box://install-sub?url=${encodeURIComponent(url)}&name=${encodeURIComponent(this.app.sId)}` };
        const shared = [{ name: 'Happ', url: `happ://add/${url}` }, { name: 'Incy', url: `incy://add/${url}` },
          { name: 'V2RayTun' }, { name: 'NPV Tunnel' }];
        return {
          android: [{ name: 'v2rayNG', url: `v2rayng://install-config?url=${encodeURIComponent(url)}` }, v2box, ...shared, { name: 'sing-box' }],
          ios: [{ name: 'Shadowrocket', url: this.shadowrocketUrl }, { name: 'Streisand', url: `streisand://import/${encodeURIComponent(url)}` }, v2box, ...shared],
        };
      },
      exportUrl() {
        const url = new URL(this.app.subUrl, window.location.href);
        url.searchParams.set('export', this.exportFormat);
        if (this.exportProfile) url.searchParams.set('profile', this.exportProfile);
        return url.href;
      },
      isMobile() {
        return this.viewportWidth < 576;
      },
      isUnlimited() {
        return !this.app.totalByte;
      },
      expired() { return this.app.expireMs > 0 && this.app.expireMs <= this.nowMs; },
      exhausted() { return this.app.totalByte > 0 && this.app.uploadByte + this.app.downloadByte >= this.app.totalByte; },
      usedPercent() {
        return this.app.totalByte > 0 ? Math.min(100, Math.floor(100 * (this.app.uploadByte + this.app.downloadByte) / this.app.totalByte)) : 0;
      },
      isActive() { return this.app.enabled && !this.expired && !this.exhausted; },
      shadowrocketUrl() {
        const rawUrl = this.app.subUrl + '?flag=shadowrocket';
        // Shadowrocket reads the URL-safe alphabet without padding
        const base64Url = btoa(rawUrl).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
        const remark = encodeURIComponent(this.app.sId || 'Subscription');
        return `shadowrocket://add/sub/${base64Url}?remark=${remark}`;
      },
    },
    methods: {
      copy,
      open,
      downloadLinks() {
        const url = URL.createObjectURL(new Blob([this.shown.map(c => c.link).join('\n') + '\n'], { type: 'text/plain' }));
        const a = document.createElement('a');
        a.href = url;
        a.download = (this.app.sId || 'subscription').replace(/[^\w.-]+/g, '_') + '.txt';
        a.click();
        URL.revokeObjectURL(url);
      },
      qrImage,
      say(en, fa) { return this.lang.startsWith('fa') ? fa : en; },
    },
  });
})();
