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
            (type === 'bridge' ? (r.inboundTag || []).length === 1 && r.inboundTag[0] === tag : r.outboundTag === tag));
    },

    // Replaces the tunnel's rule, or adds it after the leading api and blocking rules.
    setRule(template, type, tag, rule) {
        const rules = template.routing.rules;
        let at = ReverseTunnel.ruleIndex(rules, type, tag);
        if (at >= 0) return rules.splice(at, 1, rule);
        const blocked = template.outbounds.filter(o => o.protocol === 'blackhole').map(o => o.tag);
        at = 0;
        while (at < rules.length && (rules[at].outboundTag === 'api' || blocked.includes(rules[at].outboundTag))) at++;
        rules.splice(at, 0, rule);
    },

    removeRule(template, type, tag) {
        const at = ReverseTunnel.ruleIndex(template.routing.rules, type, tag);
        if (at >= 0) template.routing.rules.splice(at, 1);
    },

    rows(template, inbounds) {
        if (!template) return [];
        const rules = template.routing.rules;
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
        const portals = {};
        for (const inbound of inbounds) {
            if (inbound.protocol !== 'vless') continue;
            for (const client of JSON.parse(inbound.settings).clients || []) {
                const tag = client.reverse?.tag;
                if (!tag) continue;
                if (!portals[tag]) {
                    portals[tag] = { type: 'portal', tag, clients: [], inbounds: rule('portal', tag).inboundTag || [] };
                    rows.push(portals[tag]);
                }
                portals[tag].clients.push({ id: client.id, email: client.email, inboundId: inbound.id, inbound: inbound.tag });
            }
        }
        return rows.map(row => ({ key: row.type + ':' + row.tag, ...row }));
    },

    tagTaken(template, inbounds, rows, tag) {
        // a balancer selector is a prefix, so it would also pick up the portal
        if ((template.routing.balancers || []).some(b => (b.selector || []).some(s => tag.startsWith(s)))) return true;
        return [
            'api', ReverseTunnel.exitTag, template.dns?.tag,
            ...template.outbounds.map(o => o.tag),
            ...(template.inbounds || []).map(i => i.tag),
            ...(template.routing.balancers || []).map(b => b.tag),
            ...inbounds.map(i => i.tag),
            ...rows.map(r => r.tag),
        ].includes(tag);
    },
};
