// The 2.9 Reverse tab on top of the VLESS reverse proxy: a portal is a "reverse" tag on a
// client (database), a bridge is a "reverse" tag on a VLESS outbound (template). Each tunnel
// owns one plain routing rule, so hand-made rules with the same tag are left alone.
const ReverseTunnel = {
    exitTag: 'reverse-exit',

    // ownIps keeps tunnel users away from this server's own public address.
    newExit(ownIps = []) {
        // The core blocks all tunnel traffic unless a freedom outbound allows it.
        return {
            tag: ReverseTunnel.exitTag,
            protocol: 'freedom',
            settings: { finalRules: [{ action: 'block', ip: ['geoip:private', ...ownIps] }, { action: 'allow' }] },
        };
    },

    // A freedom exit without an allow rule passes nothing.
    exitPasses(outbound) {
        if (outbound.protocol !== 'freedom') return true;
        const settings = outbound.settings || {};
        return (settings.firewall || settings.finalRules || []).some(r => r.action === 'allow');
    },

    ruleIndex(rules, type, tag) {
        return rules.findIndex(r => Object.keys(r).every(k => ['type', 'inboundTag', 'outboundTag'].includes(k)) &&
            (type === 'bridge' ? String([r.inboundTag].flat()) === tag : r.outboundTag === tag));
    },

    // Replaces the tunnel's rule, or adds it after the leading api and blocking rules.
    setRule(template, type, tag, rule) {
        const rules = (template.routing ??= {}).rules ??= [];
        let at = ReverseTunnel.ruleIndex(rules, type, tag);
        if (at >= 0) return rules.splice(at, 1, rule);
        const blocked = template.outbounds.filter(o => o.protocol === 'blackhole').map(o => o.tag);
        at = 0;
        while (at < rules.length && (rules[at].outboundTag === 'api' || blocked.includes(rules[at].outboundTag))) at++;
        rules.splice(at, 0, rule);
    },

    removeRule(template, type, tag) {
        const at = ReverseTunnel.ruleIndex(template.routing?.rules || [], type, tag);
        if (at >= 0) template.routing.rules.splice(at, 1);
    },

    rows(template, inbounds) {
        if (!template) return [];
        const rules = template.routing?.rules || [];
        const rule = (type, tag) => rules[ReverseTunnel.ruleIndex(rules, type, tag)] || {};
        const rows = [];
        for (const o of template.outbounds) {
            const tag = o.settings?.reverse?.tag;
            if (o.protocol !== 'vless' || !tag) continue;
            rows.push({
                type: 'bridge', tag, connection: o.tag, exit: rule('bridge', tag).outboundTag || '',
                address: o.settings.address, port: o.settings.port,
            });
        }
        const portals = new Map(); // a tag may be named like a property every object has
        for (const inbound of inbounds) {
            if (inbound.protocol !== 'vless') continue;
            for (const client of inbound.clients) {
                const tag = client.reverse?.tag;
                if (!tag) continue;
                if (!portals.has(tag)) {
                    portals.set(tag, { type: 'portal', tag, clients: [], inbounds: [rule('portal', tag).inboundTag || []].flat() });
                    rows.push(portals.get(tag));
                }
                portals.get(tag).clients.push({ email: client.email, inboundId: inbound.id, pending: client.pending });
            }
        }
        return rows.map(row => ({ key: row.type + ':' + row.tag, ...row }));
    },

    tagTaken(template, inbounds, rows, tag) {
        // a balancer selector is a prefix, so it would also pick up the portal
        if ((template.routing?.balancers || []).some(b => (b.selector || []).some(s => tag.startsWith(s)))) return true;
        return [
            'api', ReverseTunnel.exitTag, template.dns?.tag,
            ...template.outbounds.map(o => o.tag),
            ...(template.inbounds || []).map(i => i.tag),
            ...(template.routing?.balancers || []).map(b => b.tag),
            ...inbounds.map(i => i.tag),
            ...rows.map(r => r.tag),
        ].includes(tag);
    },

    // A name for the outbound a pasted link becomes; an earlier tunnel may have left the first one.
    connectionTag(template, tag) {
        let name = 'tunnel-' + tag;
        for (let n = 2; template.outbounds.some(o => o.tag === name); n++) name = `tunnel-${tag}-${n}`;
        return name;
    },

    // Rules are in the template and clients in the database. A client change therefore waits on
    // the page until the template is saved: { action: add|convert|delete, inboundId, email, tag }.
    withChanges(inbounds, changes) {
        return inbounds.map(inbound => {
            let clients = inbound.clients;
            for (const { action, inboundId, email, tag } of changes) {
                if (inboundId !== inbound.id) continue;
                clients = clients.filter(c => c.email !== email);
                if (action !== 'delete') clients.push({ email, reverse: { tag }, pending: true });
            }
            return { ...inbound, clients };
        });
    },

    // The changes once the portal is gone: those still waiting are dropped, and only clients
    // the server has are deleted.
    withoutPortal(inbounds, changes, tag) {
        changes = changes.filter(c => c.tag !== tag || c.action === 'delete');
        for (const inbound of inbounds) {
            for (const { email, reverse } of inbound.clients) {
                const change = { action: 'delete', inboundId: inbound.id, email, tag };
                if (reverse?.tag === tag && !changes.some(c => Object.keys(change).every(k => c[k] === change[k]))) changes.push(change);
            }
        }
        return changes;
    },

    // Safe to repeat: the server may have done it although its answer was lost.
    async applyChange({ action, inboundId, email, tag, client }) {
        const msg = await HttpUtil.get(`/panel/api/inbounds/get/${inboundId}`);
        if (!msg.success) return false;
        const stored = (JSON.parse(msg.obj.settings || '{}').clients || [])
            .find(c => (c.email || '') === email && (action !== 'delete' || c.reverse?.tag === tag));
        const post = async (url, data) => (await HttpUtil.post('/panel/api/inbounds/' + url, data)).success;
        if (action === 'delete') return !stored || post(inboundId + '/delClient', { clientId: stored.id });
        if (stored?.reverse?.tag === tag) return true;
        if (action === 'add') return post('addClient', { id: inboundId, settings: JSON.stringify({ clients: [client] }) });
        // another admin may have given the client to a tunnel since this page was opened
        return !!stored && !stored.reverse?.tag && post('updateClient', {
            id: inboundId, clientId: stored.id, settings: JSON.stringify({ clients: [{ ...stored, enable: true, reverse: { tag } }] }),
        });
    },
};
