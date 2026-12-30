// "Some places go through one exit": the rows of a client's list and of the server's list.
// Places are read exactly like geoRules in web/service/exits.go.
const GeoRules = (() => {
    const PREFIX = '~geo';

    function isAddress(s) {
        if (/^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/.test(s)) return true;
        if (!s.includes(':') || !/^[0-9a-f:.]+$/i.test(s)) return false;
        try { new URL(`http://[${s}]`); return true; } catch { return false; }
    }

    function isNetwork(s) {
        const [address, bits, more] = s.split('/');
        return more === undefined && /^(0|[1-9]\d{0,2})$/.test(bits || '') && isAddress(address)
            && Number(bits) <= (address.includes(':') ? 128 : 32);
    }

    const isName = s => /^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/i.test(s);

    // which of the two rules of a row the place belongs to
    function kind(place) {
        const s = place.trim();
        if (!s) return null;
        const prefix = s.includes(':') ? s.split(':')[0] : '';
        return isNetwork(s) || isAddress(s) || prefix === 'geoip' || prefix === 'ext-ip' ? 'ip' : 'domain';
    }

    function toCore(place) {
        const s = place.trim();
        if (kind(s) === 'ip') return s.replace('ext-ip:', 'ext:');
        return s.includes(':') ? s : 'domain:' + s;
    }

    // why the place cannot work, as a key of the texts, or null
    function placeError(place) {
        const s = place.trim();
        if (!s) return 'empty';
        if (s.startsWith('regexp:')) return s.length > 7 ? null : 'incomplete';
        if (/[\s,،]/.test(s)) return 'space';
        if (isAddress(s) || isNetwork(s)) return null;
        if (s.includes('://')) return 'url';
        const colon = s.indexOf(':');
        if (colon >= 0) {
            const prefix = s.slice(0, colon), rest = s.slice(colon + 1);
            if (prefix === 'geoip') return /^!?[a-z0-9_!@.-]+$/i.test(rest) ? null : 'incomplete';
            if (prefix === 'geosite') return /^[a-z0-9_!@.-]+$/i.test(rest) ? null : 'incomplete';
            if (['ext', 'ext-domain', 'ext-ip'].includes(prefix)) {
                const [file, code, more] = rest.split(':');
                if (!file || !code || more !== undefined) return 'ext';
                return prefix !== 'ext-ip' && /geoip/i.test(file) ? 'extIp' : null;
            }
            if (['domain', 'full'].includes(prefix)) return isName(rest) ? null : 'name';
            if (['keyword', 'dotless'].includes(prefix)) return rest ? null : 'incomplete';
            return /^[0-9a-f:./]+$/i.test(s) ? 'address' : 'prefix';
        }
        if (s.includes('/')) return /^[\d.]+\//.test(s) ? 'address' : 'url';
        if (/^\d+(\.\d+)+$/.test(s)) return 'address';
        if (/[^\x20-\x7e]/.test(s)) return 'ascii';
        return isName(s) ? null : 'name';
    }

    const usesAddresses = rows => rows.some(row => row.match.some(place => kind(place) === 'ip'));

    const complete = (row, exits) => !!targetOf(row.exit, exits, '?') && row.match.length > 0 && !row.match.some(placeError);
    const untouched = row => !row.exit && !row.match.length;

    const blackholes = outbounds => outbounds.filter(o => o.tag && o.protocol === 'blackhole').map(o => o.tag);

    // the rules of one row: names and addresses apart, a rule with both would need both to match
    function rulesOf(row, n, target) {
        const places = row.match.filter(place => !placeError(place));
        return [['domain', 'd'], ['ip', 'i']].map(([field, letter]) => {
            const list = places.filter(place => kind(place) === field).map(toCore);
            return list.length ? { type: 'field', ruleTag: `${PREFIX}-${n}-${letter}`, [field]: list, ...target } : null;
        }).filter(rule => rule);
    }

    function targetOf(exit, exits, blocked) {
        if (exit === 'block') return { outboundTag: blocked };
        const found = exits.find(e => e.id === exit);
        return found ? { [found.balancer ? 'balancerTag' : 'outboundTag']: found.tag } : null;
    }

    // what a place of a stored rule looks like in a row
    function shown(field, value) {
        if (typeof value !== 'string') return '';
        if (field === 'ip') return value.startsWith('ext:') ? 'ext-ip:' + value.slice(4) : value;
        const name = value.startsWith('domain:') ? value.slice(7) : '';
        return isName(name) && kind(name) === 'domain' ? name : value;
    }

    const same = (a, b) => {
        const sorted = o => JSON.stringify(o, (k, v) => v && typeof v === 'object' && !Array.isArray(v)
            ? Object.fromEntries(Object.entries(v).sort()) : v);
        return sorted(a) === sorted(b);
    };

    // A rule is shown in a row only when writing the row gives exactly that rule back.
    // Every other ~geo rule was edited by hand: it is listed as custom and never touched.
    function read(rules = [], exits = [], outbounds = []) {
        const rows = [], custom = [], managed = new Set();
        const blocked = blackholes(outbounds)[0];
        const geo = rules.filter(r => String(r.ruleTag || '').startsWith(PREFIX));
        for (let i = 0; i < rules.length; i++) {
            const first = rules[i];
            if (!geo.includes(first)) continue;
            const [, n, letter] = /^~geo-(\d+)-([di])$/.exec(first.ruleTag) || [];
            const group = [first];
            if (letter === 'd' && rules[i + 1]?.ruleTag === `${PREFIX}-${n}-i`) group.push(rules[i + 1]);
            const exit = first.outboundTag && first.outboundTag === blocked ? 'block'
                : exits.find(e => first[e.balancer ? 'balancerTag' : 'outboundTag'] === e.tag)?.id;
            const target = exit && targetOf(exit, exits, blocked);
            const row = {
                match: group.flatMap(r => ['domain', 'ip'].flatMap(f => Array.isArray(r[f]) ? r[f].map(v => shown(f, v)) : [])),
                exit,
            };
            if (n && target && same(rulesOf(row, n, target), group)) {
                rows.push(row);
                group.forEach(r => managed.add(r));
                i += group.length - 1;
            } else {
                custom.push(first);
            }
        }
        return { rows, custom, managed };
    }

    // Puts the rows into the template, in their order, right after the api rule and the block
    // rules at the top. Rows without a place or a way out are left out.
    function write(template, rows, exits) {
        template.outbounds = template.outbounds || [];
        template.routing = template.routing || {};
        const { custom, managed } = read(template.routing.rules, exits, template.outbounds);
        const kept = (template.routing.rules || []).filter(r => !managed.has(r));
        const taken = new Set(custom.map(r => /^~geo-(\d+)-/.exec(r.ruleTag)?.[1]));

        let blocked = blackholes(template.outbounds)[0];
        const built = [];
        let n = 0;
        for (const row of rows) {
            let target = targetOf(row.exit, exits, blocked || '?');
            if (!target || !row.match.some(place => !placeError(place))) continue;
            if (row.exit === 'block' && !blocked) {
                blocked = 'blocked';
                for (let i = 2; template.outbounds.some(o => o.tag === blocked); i++) blocked = 'blocked-' + i;
                template.outbounds.push({ tag: blocked, protocol: 'blackhole' }); // never first: that is the default
                target = { outboundTag: blocked };
            }
            do n++; while (taken.has(String(n)));
            built.push(...rulesOf(row, n, target));
        }

        const blocks = blackholes(template.outbounds);
        let at = 0;
        while (at < kept.length && kept[at].ruleTag !== '~default' && (kept[at].outboundTag === 'api'
            || blocks.includes(kept[at].outboundTag) || custom.includes(kept[at]))) at++;
        kept.splice(at, 0, ...built);
        template.routing.rules = kept;
        return template;
    }

    return { kind, placeError, usesAddresses, complete, untouched, read, write };
})();
