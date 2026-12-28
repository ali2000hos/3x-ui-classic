// What deleting outbounds does to the rest of the template. Works on a copy and refuses
// anything that would touch the reverse tunnel or make a chained outbound dial directly.
const OutboundCleanup = {
    // Deleting a balancer: rules left without a destination go with it, because the core
    // does not start with one. Refused while tunnel traffic reaches the balancer.
    planBalancer(template, tag) {
        const next = JSON.parse(JSON.stringify(template));
        const bridges = template.outbounds.map(o => o.settings?.reverse?.tag).filter(t => t);
        const isBridgeRule = r => [].concat(r.inboundTag || []).some(t => bridges.includes(t));
        const balancers = next.routing.balancers || [];
        const bridged = new Set((next.routing.rules || []).filter(r => isBridgeRule(r) && r.balancerTag).map(r => r.balancerTag));
        for (const from of bridged) {
            const fallback = balancers.find(b => b.tag === from)?.fallbackTag || '';
            if (fallback.startsWith('_bl_')) bridged.add(fallback.slice(4));
        }
        if (bridged.has(tag)) return { error: 'tunnel' };

        const changed = [];
        const rules = [];
        for (const [index, rule] of (next.routing.rules || []).entries()) {
            if (rule.balancerTag !== tag) {
                rules.push(rule);
                continue;
            }
            delete rule.balancerTag;
            const keeps = rule.outboundTag || '';
            if (keeps) rules.push(rule);
            // the rules of the loopback outbounds are rebuilt by BalancerLoopback
            if (![].concat(rule.inboundTag || []).some(t => t.startsWith('_bl_'))) {
                changed.push({ label: rule.ruleTag || '#' + (index + 1), keeps });
            }
        }
        if (next.routing.rules) next.routing.rules = rules;
        next.routing.balancers = balancers.filter(b => b.tag !== tag);
        if (!next.routing.balancers.length) delete next.routing.balancers;
        const fallbacks = balancers.filter(b => b.fallbackTag === '_bl_' + tag).map(b => b.tag);
        return { template: next, rules: changed, balancers: [], fallbacks, newDefault: '' };
    },

    plan(template, tags, reverseTags = []) {
        const next = JSON.parse(JSON.stringify(template));
        const gone = new Set(tags);
        const outbounds = next.outbounds.filter(o => !gone.has(o.tag));
        const rules = next.routing?.rules || [];
        const balancers = next.routing?.balancers || [];
        const bridges = template.outbounds.map(o => o.settings?.reverse?.tag).filter(t => t);
        const isBridgeRule = r => [].concat(r.inboundTag || []).some(t => bridges.includes(t));
        const refuse = error => ({ error });

        if (template.outbounds.some(o => gone.has(o.tag) && o.settings?.reverse?.tag)) return refuse('tunnel');
        if (outbounds.length === 0) return refuse('all');
        if (outbounds.some(o => gone.has(o.streamSettings?.sockopt?.dialerProxy) || gone.has(o.proxySettings?.tag))) {
            return refuse('chain');
        }

        // selectors and tags match by prefix
        const left = [...outbounds.map(o => o.tag || ''), ...reverseTags];
        const picks = (selectors, list) => list.some(t => selectors.some(s => t.startsWith(s)));
        const stale = s => gone.has(s) && !left.some(t => t.startsWith(s));
        const before = template.outbounds.map(o => o.tag || '');
        const removedBalancers = [];
        const keptBalancers = [];
        for (const balancer of balancers) {
            const selector = balancer.selector || [];
            if (picks(selector, before) && !picks(selector, left)) removedBalancers.push(balancer.tag);
            else keptBalancers.push(balancer);
        }
        // the balancers tunnel traffic can reach, through fallbacks to other balancers too
        const bridged = new Set(rules.filter(r => isBridgeRule(r) && r.balancerTag).map(r => r.balancerTag));
        for (const tag of bridged) {
            const fallback = balancers.find(b => b.tag === tag)?.fallbackTag || '';
            if (fallback.startsWith('_bl_')) bridged.add(fallback.slice(4));
        }
        const fallbacks = [];
        for (const balancer of keptBalancers) {
            balancer.selector = (balancer.selector || []).filter(s => !stale(s));
            const fallback = balancer.fallbackTag || '';
            if (gone.has(fallback) || (fallback.startsWith('_bl_') && removedBalancers.includes(fallback.slice(4)))) {
                if (bridged.has(balancer.tag)) return refuse('tunnel');
                balancer.fallbackTag = '';
                fallbacks.push(balancer.tag);
            }
        }

        const changed = [];
        const keptRules = [];
        for (const [index, rule] of rules.entries()) {
            const losesOut = gone.has(rule.outboundTag);
            const losesBalancer = removedBalancers.includes(rule.balancerTag);
            if (!losesOut && !losesBalancer) {
                keptRules.push(rule);
                continue;
            }
            if (isBridgeRule(rule)) return refuse('tunnel');
            if (losesOut) delete rule.outboundTag;
            if (losesBalancer) delete rule.balancerTag;
            const keeps = rule.outboundTag || rule.balancerTag || '';
            if (keeps) keptRules.push(rule);
            changed.push({ label: rule.ruleTag || '#' + (index + 1), keeps });
        }

        next.outbounds = outbounds;
        if (next.routing?.rules) next.routing.rules = keptRules;
        if (next.routing?.balancers) {
            next.routing.balancers = keptBalancers;
            if (!keptBalancers.length) delete next.routing.balancers;
        }
        for (const section of ['observatory', 'burstObservatory']) {
            const subject = next[section]?.subjectSelector;
            if (!subject?.some(stale)) continue;
            next[section].subjectSelector = subject.filter(s => !stale(s));
            if (!next[section].subjectSelector.length) delete next[section];
        }
        const newDefault = gone.has(template.outbounds[0]?.tag) ? outbounds[0].tag : '';
        return { template: next, rules: changed, balancers: removedBalancers, fallbacks, newDefault };
    },
};
