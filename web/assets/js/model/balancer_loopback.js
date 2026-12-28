// The core takes only an outbound as a balancer's fallback. To fall back to another
// balancer, a loopback outbound sends the traffic through routing again, where its own
// rule picks that balancer.
const BalancerLoopback = {
    prefix: '_bl_',

    target(tag) {
        return (tag || '').startsWith(BalancerLoopback.prefix) ? tag.slice(BalancerLoopback.prefix.length) : '';
    },

    // Makes the loopbacks and their rules match the balancers. Returns 'cycle' or 'taken'
    // when the fallbacks cannot work; the template must then be thrown away.
    sync(template) {
        const { prefix, target } = BalancerLoopback;
        const routing = template.routing;
        const balancers = routing.balancers || [];
        const byTag = new Map(balancers.map(b => [b.tag, b]));
        for (const b of balancers) {
            if (target(b.fallbackTag) && !byTag.has(target(b.fallbackTag))) b.fallbackTag = '';
        }
        for (const b of balancers) {
            const seen = new Set();
            for (let next = b; next; next = byTag.get(target(next.fallbackTag))) {
                if (seen.has(next)) return 'cycle';
                seen.add(next);
            }
        }
        const wanted = new Set(balancers.map(b => b.fallbackTag).filter(t => target(t)));
        const ours = o => o.protocol === 'loopback' && !!target(o.tag) && o.settings?.inboundTag === o.tag;
        const stale = new Set(template.outbounds.filter(o => ours(o) && !wanted.has(o.tag)).map(o => o.tag));
        // also the rules of a loopback that is already gone
        const ownRule = r => (r.inboundTag || []).length === 1 && !!target(r.inboundTag[0]) &&
            r.balancerTag !== undefined && Object.keys(r).every(k => ['type', 'inboundTag', 'balancerTag'].includes(k));
        template.outbounds = template.outbounds.filter(o => !stale.has(o.tag));
        routing.rules = (routing.rules || []).filter(r => !(ownRule(r) && !wanted.has(r.inboundTag[0])));
        for (const tag of wanted) {
            // selectors match by prefix, so one could pick the loopback itself
            if (balancers.some(b => (b.selector || []).some(s => tag.startsWith(s)))) return 'taken';
            const outbound = template.outbounds.find(o => o.tag === tag);
            if (outbound && !ours(outbound)) return 'taken';
            if (!outbound) template.outbounds.push({ tag, protocol: 'loopback', settings: { inboundTag: tag } });
            const rule = { type: 'field', inboundTag: [tag], balancerTag: target(tag) };
            const at = routing.rules.findIndex(r => ownRule(r) && r.inboundTag[0] === tag);
            if (at >= 0) {
                routing.rules[at] = rule;
                continue;
            }
            const general = routing.rules.findIndex(r => !(r.inboundTag || []).length);
            routing.rules.splice(general < 0 ? routing.rules.length : general, 0, rule);
        }
        return null;
    },
};
