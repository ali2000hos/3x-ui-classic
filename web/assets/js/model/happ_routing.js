// The routing profile behind a happ://routing link, after upstream's happRoutingEditor.ts.
// Fields this editor does not know are kept as they are.
const happRouting = {
    LISTS: ['DirectSites', 'DirectIp', 'ProxySites', 'ProxyIp', 'BlockSites', 'BlockIp'],
    PRESETS: {
        iran: { DirectSites: ['geosite:category-ir', 'domain:ir'], DirectIp: ['geoip:ir', 'geoip:private'] },
        ads: { BlockSites: ['geosite:category-ads-all'] },
    },

    // returns {profile, mode}, or null when the text is not a profile
    load(input) {
        const source = String(input ?? '').trim();
        if (!source) {
            const profile = { Name: 'Custom Rules', GlobalProxy: 'true', DomainStrategy: 'IPIfNonMatch' };
            happRouting.LISTS.forEach(k => profile[k] = []);
            return { profile, mode: 'onadd' };
        }
        let json = source, mode = 'onadd';
        try {
            if (!source.startsWith('{')) {
                const match = /^happ:\/\/routing\/(onadd|add)\/([A-Za-z0-9+/_-]+={0,2})$/.exec(source);
                if (!match) return null;
                mode = match[1];
                const binary = atob(match[2].replace(/-/g, '+').replace(/_/g, '/'));
                // strict: broken bytes must not silently change names or rules
                json = new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(binary, c => c.charCodeAt(0)));
            }
            const profile = JSON.parse(json);
            const listsOk = profile && !Array.isArray(profile) && typeof profile === 'object' &&
                happRouting.LISTS.every(k => profile[k] == null ||
                    (Array.isArray(profile[k]) && profile[k].every(v => typeof v === 'string')));
            return listsOk ? { profile, mode } : null;
        } catch (e) {
            return null;
        }
    },

    build(profile, mode = 'onadd') {
        const bytes = new TextEncoder().encode(JSON.stringify(profile));
        return `happ://routing/${mode}/` + btoa(Array.from(bytes, b => String.fromCharCode(b)).join(''));
    },

    // one rule per line: commas can belong to a regexp rule
    lines(text) {
        return String(text).split(/\r?\n/).map(v => v.trim()).filter(Boolean);
    },

    // the textarea values with a preset's rules added once
    withPreset(texts, name) {
        const out = { ...texts };
        Object.entries(happRouting.PRESETS[name]).forEach(([key, rules]) => {
            out[key] = [...new Set([...happRouting.lines(out[key] ?? ''), ...rules])].join('\n');
        });
        return out;
    },
};
