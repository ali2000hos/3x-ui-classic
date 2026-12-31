// The exit list: exits with several members (a subscription, or a group of other exits), the
// server default and what a change does to the ids
// that clients hold. Nothing here changes a template that has none of these and no ~default.
const ExitList = {
    defaultTagName: '~default',

    subs: template => (template?.exits || []).filter(e => e.source?.url || e.source?.tags),
    stubTags: template => new Set(ExitList.subs(template).map(e => e.tag)),
    newId: () => Array.from(crypto.getRandomValues(new Uint8Array(4)), b => b.toString(16).padStart(2, '0')).join(''),

    defaultRule: template => (template?.routing?.rules || []).find(r => r.ruleTag === ExitList.defaultTagName && r.enabled !== false),

    // kind: 'outbound', 'balancer' (subscriptions and groups too) or 'portal'
    isDefault(template, tag, kind) {
        const rule = ExitList.defaultRule(template);
        if (rule) return (kind === 'balancer' ? rule.balancerTag : rule.outboundTag) === tag;
        return kind === 'outbound' && template?.outbounds?.[0]?.tag === tag;
    },

    defaultTag(template) {
        const rule = ExitList.defaultRule(template);
        return rule ? rule.balancerTag || rule.outboundTag : template?.outbounds?.[0]?.tag;
    },

    clearDefault(template) {
        const rules = template.routing?.rules;
        if (rules) template.routing.rules = rules.filter(r => r.ruleTag !== ExitList.defaultTagName);
    },

    setDefault(template, tag, kind) {
        ExitList.clearDefault(template);
        if (kind === 'outbound') {
            const at = template.outbounds.findIndex(o => o.tag === tag);
            if (at > 0) template.outbounds.unshift(...template.outbounds.splice(at, 1));
            return;
        }
        const routing = template.routing ??= {};
        (routing.rules ??= []).push({
            type: 'field', ruleTag: ExitList.defaultTagName, network: 'tcp,udp',
            [kind === 'balancer' ? 'balancerTag' : 'outboundTag']: tag,
        });
    },

    // Before every save: each subscription and group has its stub, and nothing stands behind the
    // default rule. An older version sees only the stubs, so they must lead to an outbound that
    // blocks: a balancer that finds none uses the default one.
    normalize(template) {
        const stubs = ExitList.stubTags(template);
        if (stubs.size) {
            const outbounds = template.outbounds ??= [];
            const blocks = o => o.protocol === 'blackhole' && o.tag && outbounds.every(x => x === o || !x.tag?.startsWith(o.tag));
            let block = outbounds.find(o => o.tag === 'blocked' && blocks(o)) || outbounds.find(blocks);
            if (!block) outbounds.push(block = { tag: 'exit-block-' + ExitList.newId(), protocol: 'blackhole' });
            const balancers = (template.routing ??= {}).balancers ??= [];
            for (const tag of stubs) {
                const stub = balancers.find(b => b.tag === tag);
                stub ? stub.selector = [block.tag] : balancers.push({ tag, selector: [block.tag] });
            }
        }
        const rules = template.routing?.rules;
        const at = rules ? rules.findIndex(r => r.ruleTag === ExitList.defaultTagName) : -1;
        if (at >= 0) rules.push(...rules.splice(at, 1));
    },

    tagError(template, tag, taken = []) {
        if (!tag || new TextEncoder().encode(tag).length > 64 || /[\/~]/.test(tag)) return true;
        const balancers = template.routing?.balancers || [];
        const used = [...template.outbounds.map(o => o.tag), ...balancers.map(b => b.tag),
            ...balancers.map(b => b.fallbackTag), ...taken];
        // members of a subscription are called tag/key, so nothing else may be
        return used.includes(tag) || used.some(t => t?.startsWith(tag + '/')) || ExitList.selected(template, tag);
    },

    selected(template, tag) {
        const lists = [...(template.routing?.balancers || []), template.observatory, template.burstObservatory]
            .map(s => s?.selector || s?.subjectSelector || []);
        return lists.flatMap(l => typeof l === 'string' ? l.split(',') : l).some(s => s && tag.startsWith(s));
    },

    // the form asks for a name only; the tag comes from it
    newTag(template, name, taken, id) {
        const base = name.replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48) || 'exit';
        // the entry of a deleted exit still has the id its clients hold: a new exit must not get it
        taken = [...taken, ...(template.exits || []).map(e => e.tag)];
        return [base, base + '-2', base + '-3', base + '-4', 'exit-' + id, 'x' + id]
            .find(tag => !ExitList.tagError(template, tag, taken)) || '';
    },

    // source: { url, hours } or { tags, ordered }
    putSub(template, { id, tag, name, source, isDefault }) {
        const entry = { id, tag, name, source };
        const exits = template.exits ??= [];
        const at = exits.findIndex(e => e.id === id);
        at < 0 ? exits.push(entry) : exits.splice(at, 1, entry);
        ExitList.normalize(template);
        if (isDefault) ExitList.setDefault(template, tag, 'balancer');
        else if (ExitList.isDefault(template, tag, 'balancer')) ExitList.clearDefault(template);
    },

    // a plan like OutboundCleanup's; leaveGroups takes the exit out of the groups
    removeSub(template, tag) {
        const plan = OutboundCleanup.planBalancer(template, tag);
        if (!plan.error) plan.template.exits = plan.template.exits.filter(e => e.tag !== tag);
        return plan;
    },

    plainWay: o => o.protocol === 'freedom' && !o.streamSettings?.sockopt && !o.sendThrough,

    // outbounds a group can choose from: not one that blocks, and the plain way out of this
    // server, which would always be the fastest, only where the order decides
    groupable: (outbounds, ordered) => outbounds.filter(o => o.tag && !['blackhole', 'dns', 'loopback'].includes(o.protocol) &&
        (ordered || !ExitList.plainWay(o))),

    // Outbounds that show the server's own address.
    ownAddress: o => o?.protocol === 'freedom' && !o.streamSettings?.sockopt,

    // The tag of the server default when that is this server itself although there is another
    // way out, else ''.
    directDefault(template, portals) {
        const tag = ExitList.defaultTag(template);
        const outbounds = template?.outbounds || [];
        const other = ExitList.subs(template).length || portals.length ||
            ExitList.groupable(outbounds, true).some(o => !ExitList.ownAddress(o));
        return other && ExitList.ownAddress(outbounds.find(o => o.tag === tag)) ? tag : '';
    },

    // What a balancer of Xray is as a group: { tags, ordered }. Its selectors are beginnings of
    // tags. What it falls back to comes after them, and another balancer there with all it has.
    fromBalancer(template, tag, portals) {
        if (OutboundCleanup.planBalancer(template, tag).error) return { error: 'tunnel' };
        if (/[\/~]/.test(tag) || new TextEncoder().encode(tag).length > 64 || template.outbounds.some(o => o.tag === tag)) return { error: 'tag' };
        const all = template.routing.balancers, exits = ExitList.subs(template);
        const outbounds = ExitList.groupable(template.outbounds, true);
        const known = [...outbounds.filter(o => !ExitList.plainWay(o)).map(o => o.tag), ...portals,
            ...exits.filter(e => e.source.url).map(e => e.tag), ...outbounds.filter(ExitList.plainWay).map(o => o.tag)];
        const tags = [], seen = new Set();
        let ordered = false;
        for (let next = tag; next && !seen.has(next);) {
            seen.add(next);
            const exit = exits.find(e => e.tag === next);
            const balancer = all.find(b => b.tag === next);
            const selector = [].concat(balancer?.selector || []).flatMap(s => s.split(',')).filter(s => s);
            const found = exit ? exit.source.tags || [exit.tag] : known.filter(t => selector.some(s => t.startsWith(s)));
            ordered = ordered || next !== tag && found.length > 0;
            tags.push(...found);
            const fallback = exit ? '' : balancer?.fallbackTag || '';
            next = BalancerLoopback.target(fallback);
            if (known.includes(fallback)) {
                tags.push(fallback);
                ordered = true;
            }
        }
        return { tags: [...new Set(tags)], ordered: ordered || outbounds.some(o => ExitList.plainWay(o) && tags.includes(o.tag)) };
    },

    // Makes room for a group with the tag of the balancer. A rule that has an outboundTag too never
    // reached the balancer, but it would reach the group.
    dropBalancer(template, tag) {
        template.routing.balancers = template.routing.balancers.filter(b => b.tag !== tag);
        for (const r of template.routing.rules || []) if (r.outboundTag && r.balancerTag === tag) delete r.balancerTag;
    },

    // Takes outbounds or portals out of the groups; a group that is empty then goes too.
    // plan: like OutboundCleanup's, changed in place
    leaveGroups(plan, tags) {
        plan.groups = [];
        for (const { tag, name, source } of ExitList.subs(plan.template).filter(e => e.source.tags?.some(t => tags.includes(t)))) {
            const left = source.tags.filter(t => !tags.includes(t));
            const lost = left.length ? source.tags.filter(t => tags.includes(t)) : [];
            if (left.length) {
                plan.template.exits.find(e => e.tag === tag).source.tags = left;
            } else {
                const gone = ExitList.removeSub(plan.template, tag);
                if (gone.error) return gone;
                plan.template = gone.template;
                plan.rules.push(...gone.rules);
            }
            plan.groups.push({ name: name || tag, lost });
        }
        return plan;
    },

    // The stubs select "blocked" only to have something there: deleting that outbound must
    // not take a subscription and its rules with it.
    plan(template, tags, reverseTags) {
        const stubs = ExitList.stubTags(template);
        const all = template.routing?.balancers || [];
        if (!stubs.size) return OutboundCleanup.plan(template, tags, reverseTags);
        const bare = { ...template, routing: { ...template.routing, balancers: all.filter(b => !stubs.has(b.tag)) } };
        const plan = OutboundCleanup.plan(bare, tags, reverseTags);
        if (plan.error) return plan;
        plan.template.routing.balancers = [...(plan.template.routing.balancers || []), ...all.filter(b => stubs.has(b.tag))];
        return ExitList.leaveGroups(plan, tags);
    },

    // saved: the exits of GET /panel/xray/exits
    idOf: (template, saved, tag) => (template?.exits || []).find(e => e.tag === tag)?.id || saved.find(e => e.tag === tag)?.id,

    // The id for a new entry of a tag: the one its clients hold, unless an entry took it along to
    // another tag.
    claimId(template, saved, tag) {
        const id = ExitList.idOf(template, saved, tag);
        return id && !(template.exits || []).some(e => e.id === id && e.tag !== tag) ? id : ExitList.newId();
    },

    // The core also reads these lists as one text, "a,b". The panel works with lists.
    asLists(template) {
        for (const o of [...(template.routing?.balancers || []), template.observatory, template.burstObservatory]) {
            for (const key of ['selector', 'subjectSelector']) if (typeof o?.[key] === 'string') o[key] = o[key].split(',');
        }
    },

    // Gives entries that were written by hand without an id the one that is due, and joins such an
    // entry with the one its tag already has. A tag with two sources is left for the server to refuse.
    fillIds(template, saved) {
        for (const entry of (template.exits || []).filter(e => e.tag && !e.id)) {
            const known = template.exits.find(e => e !== entry && e.tag === entry.tag && e.id);
            if (known && !(known.source && entry.source)) {
                Object.assign(known, entry, { id: known.id });
                template.exits.splice(template.exits.indexOf(entry), 1);
            } else entry.id = known ? ExitList.newId() : ExitList.claimId(template, saved, entry.tag);
        }
    },

    // a renamed outbound or balancer keeps its id, so the clients that have it keep it
    keepId(template, saved, users, from, to) {
        if (!from || !to || from === to) return;
        // the entry of a deleted exit that had the new tag: its id must not come back
        const stale = (template.exits || []).some(e => e.tag === to);
        if (stale) template.exits = template.exits.filter(e => e.tag !== to);
        const entry = (template.exits || []).find(e => e.tag === from);
        if (entry) {
            entry.tag = to;
            return;
        }
        const id = saved.find(e => e.tag === from)?.id;
        if (users[id] && !(template.exits || []).some(e => e.id === id)) (template.exits ??= []).push({ id, tag: to });
        else if (stale) template.exits.push({ id: ExitList.newId(), tag: to });
    },

    // what a client can be given, as in exits() on the server
    canName: outbound => !!outbound.tag && !outbound.tag.startsWith('~') && !outbound.settings?.reverse &&
        !['blackhole', 'dns', 'loopback'].includes(outbound.protocol),

    nameOf: (template, tag) => (template?.exits || []).find(e => e.tag === tag)?.name || '',

    // The name users see for an ordinary outbound. The tag stays, and so does the id that
    // clients already hold.
    setName(template, saved, tag, name) {
        const exits = template.exits ??= [];
        const entry = exits.find(e => e.tag === tag);
        if (entry) {
            entry.name = name;
            return;
        }
        exits.push({ id: ExitList.claimId(template, saved, tag), tag, name });
    },

    // A way straight out of this server. via: '' (the system decides), '4' or '6' (that kind of
    // address for names), or an address of this server. It blocks what "direct" blocks.
    serverOutbound(outbounds, tag, via) {
        const direct = outbounds.find(o => o.tag === 'direct' && o.protocol === 'freedom')?.settings;
        const firewall = direct?.firewall || direct?.finalRules || [{ action: 'block', ip: ['geoip:private'] }];
        const family = via.length > 1 ? (via.includes(':') ? '6' : '4') : via;
        return {
            tag, protocol: 'freedom',
            settings: { firewall: JSON.parse(JSON.stringify(firewall)) },
            ...(family && { targetStrategy: 'ForceIPv' + family }),
            ...(via.length > 1 && { sendThrough: via }),
        };
    },

    // the choices for via; one address of a kind is what the system takes anyway. Names are
    // resolved by the core for these, so its DNS must be allowed to answer with that kind.
    viaChoices(addresses, queryStrategy) {
        const never = { UseIPv4: ':', UseIPv6: '.' }[queryStrategy];
        addresses = addresses.filter(a => !never || !a.includes(never));
        const six = addresses.filter(a => a.includes(':')), four = addresses.filter(a => !a.includes(':'));
        return ['', ...(six.length && four.length ? ['4', '6'] : []), ...(addresses.length > 1 ? [...four, ...six] : [])];
    },

    renameMember(template, from, to) {
        for (const { source } of ExitList.subs(template)) {
            if (source.tags) source.tags = source.tags.map(t => t === from ? to : t);
        }
    },

    // «Smart connection» was one local listener in front of several cores. A group of their
    // outbounds does the same inside Xray, UDP too. Tag and id stay, so clients keep the exit.
    // connection: the listener's settings, instances: the cores, Preferred comes first
    smartTag: 'smart-connection',

    smartToGroup(template, connection, instances, id, name) {
        const tag = ExitList.smartTag;
        const next = JSON.parse(JSON.stringify(template));
        const main = ExitList.isDefault(next, tag, 'outbound');
        // the tag may belong to something the admin made
        if (CoreOutbound.inspect(next, { Smart: true, Port: connection.Port }) === 'conflict') return { error: 'linked' };
        next.outbounds = next.outbounds.filter(o => o.tag !== tag);
        // places where only an outbound can stand, and selectors that would now miss it
        if (ExitList.chained(next, tag) || ExitList.tagError(next, tag)) return { error: 'linked' };
        const tags = [];
        for (const core of [connection.Preferred, ...connection.Candidates.filter(c => c !== connection.Preferred)]) {
            const instance = instances.find(i => i.Name === core);
            const state = instance && CoreOutbound.inspect(next, instance);
            if (!instance?.Proxy || state === 'conflict' || state === 'invalid' ||
                state === 'add' && ExitList.selected(next, 'core-' + core)) return { error: 'core', core };
            if (state === 'add') CoreOutbound.change(next, instance);
            tags.push('core-' + core);
        }
        for (const rule of next.routing?.rules || []) {
            if (rule.outboundTag !== tag) continue;
            delete rule.outboundTag;
            rule.balancerTag = tag;
        }
        ExitList.putSub(next, { id, tag, name, source: { tags }, isDefault: main });
        return { template: next, first: main ? next.outbounds[0].tag : '' };
    },

    groupToSmart(template, port) {
        const tag = ExitList.smartTag;
        const next = JSON.parse(JSON.stringify(template));
        const entry = ExitList.subs(next).find(e => e.tag === tag && e.source.tags);
        if (!entry || next.outbounds.some(o => o.tag === tag) ||
            (next.routing.balancers || []).some(b => (b.fallbackTag || '').endsWith(tag)) || ExitList.selected(next, tag)) return { error: 'linked' };
        const main = ExitList.isDefault(next, tag, 'balancer');
        next.exits.splice(next.exits.indexOf(entry), 1, { id: entry.id, tag, name: entry.name });
        next.outbounds.push({ tag, protocol: 'socks', settings: { address: '127.0.0.1', port } });
        next.routing.balancers = next.routing.balancers.filter(b => b.tag !== tag);
        if (!next.routing.balancers.length) delete next.routing.balancers;
        for (const rule of next.routing.rules || []) {
            if (rule.balancerTag !== tag) continue;
            delete rule.balancerTag;
            rule.outboundTag = tag;
        }
        if (main) ExitList.setDefault(next, tag, 'outbound');
        return { template: next };
    },

    chained: (template, tag) => template.outbounds.some(o => o.streamSettings?.sockopt?.dialerProxy === tag || o.proxySettings?.tag === tag) ||
        ExitList.subs(template).some(e => e.source.tags?.includes(tag)),

    // the exits a change takes away that somebody depends on
    lost(before, after, saved, users) {
        const tags = t => [...t.outbounds.map(o => o.tag), ...(t.routing?.balancers || []).map(b => b.tag), ...ExitList.stubTags(t)];
        const left = new Set(tags(after));
        const main = ExitList.defaultTag(before);
        return [...new Set(tags(before))].filter(tag => tag && !left.has(tag)).map(tag => {
            const user = users[ExitList.idOf(before, saved, tag)];
            return { tag, name: (before.exits || []).find(e => e.tag === tag)?.name || tag, count: user?.count || 0, clients: user?.clients || [], isDefault: tag === main };
        }).filter(e => e.count || e.isDefault);
    },

    // the one in use, then the living by delay and loss, then the unmeasured, then the dead
    sortMembers(members) {
        const rank = m => m.active ? 0 : !m.measured ? 2 : m.alive ? 1 : 3;
        const worth = m => Math.pow(1 - m.loss / 100, 6) / (m.ms + 50);
        return [...members].sort((a, b) => rank(a) - rank(b) || (rank(a) === 1 ? worth(b) - worth(a) : 0));
    },
};
