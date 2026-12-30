// Pure helpers of the inbounds page.

// liveSpeeds turns the per-tick traffic deltas of the "traffic" message into bytes per
// second. Idle rows are left out, so replacing the whole map drops them to nothing.
function liveSpeeds(payload, seconds) {
    const speeds = { inbounds: {}, clients: {} };
    const add = (target, key, up, down) => {
        if (key && (up > 0 || down > 0)) target[key] = { up: up / seconds, down: down / seconds };
    };
    for (const t of (payload && payload.traffics) || []) {
        // the core's traffic entries have no JSON tags
        if (t && t.IsInbound) add(speeds.inbounds, t.Tag, t.Up, t.Down);
    }
    for (const c of (payload && payload.clientTraffics) || []) {
        if (c) add(speeds.clients, c.email, c.up, c.down);
    }
    return speeds;
}

function compareValues(a, b) {
    if (typeof a === 'string' || typeof b === 'string') {
        return String(a || '').localeCompare(String(b || ''), undefined, { numeric: true, sensitivity: 'base' });
    }
    return (a > b) - (a < b);
}

// expiryRank orders expiry times: dates, then delayed starts by their length, then never.
function expiryRank(time, now) {
    if (time > 0) return time;
    return time < 0 ? now - time : Number.MAX_SAFE_INTEGER;
}

// sortableColumns gives every column that has a value getter a controlled sorter.
function sortableColumns(columns, values, sort) {
    return columns.map(column => {
        const value = values[column.key];
        if (!value) return column;
        return {
            ...column,
            sorter: (a, b) => compareValues(value(a), value(b)),
            sortOrder: sort.key === column.key ? sort.order : false,
        };
    });
}

// Search public client fields only. An email is unique within an inbound.
function clientDirectory(inbounds, filters, online, now) {
    const rows = [];
    const query = filters.text.trim().toLowerCase();
    const connected = new Set(online);
    for (const inbound of inbounds) {
        if (filters.id && inbound.id !== filters.id) continue;
        const clients = inbound.toInbound().clients || [];
        const stats = new Map((inbound.clientStats || []).map(s => [s.email, s]));
        for (const client of clients) {
            const { email, comment } = client;
            if (!email || (query && ![email, comment, inbound.remark, inbound.protocol]
                .some(value => value && value.toLowerCase().includes(query)))) continue;
            const stat = stats.get(email);
            const used = stat ? stat.up + stat.down : 0;
            const total = stat?.total ?? client.totalGB;
            const expiry = stat?.expiryTime ?? client.expiryTime;
            const spent = (total > 0 && used >= total) || (expiry > 0 && expiry <= now);
            const enabled = inbound.enable && client.enable && stat?.enable !== false && !spent;
            const active = enabled && connected.has(email);
            if (filters.state === 'active' && !enabled || filters.state === 'disabled' && enabled ||
                filters.state === 'depleted' && !spent || filters.online && !active) continue;
            rows.push({ key: inbound.id + ':' + email, id: stat?.id, inbound, client, email, used, total, expiry,
                source: inbound.remark || inbound.tag, enabled, active, spent });
        }
    }
    return rows;
}

// The common start of the names, unless that says less than two letters.
function commonName(names) {
    let start = names[0];
    for (const name of names) while (!name.startsWith(start)) start = start.slice(0, -1);
    if (!names.includes(start)) start = start.replace(/[-_.\s\d]+$/, '');
    return start.length > 1 || names.length === 1 ? start : '';
}

// One entry per person: the clients of a shared account, else those with the same subscription ID.
// A shared account may join several subscriptions. PanelOverview counts by the same rule.
function clientPeople(rows, accounts) {
    const linked = new Map(), joined = new Map(), people = new Map(), now = Date.now();
    for (const account of accounts) for (const c of account.Clients || []) linked.set(c.InboundID + ':' + c.Email, account);
    for (const { key, client } of rows) {
        if (client.subId && linked.has(key) && !joined.has(client.subId)) joined.set(client.subId, linked.get(key));
    }
    for (const row of rows) {
        const { subId } = row.client;
        const account = linked.get(row.key) || joined.get(subId);
        const key = account ? 'account:' + account.ID : subId ? 'sub:' + subId : row.key;
        if (!people.has(key)) people.set(key, { key, account, rows: [] });
        people.get(key).rows.push(row);
    }
    return [...people.values()].map(({ key, account, rows }) => {
        const subs = [...new Set(rows.map(r => r.client.subId).filter(Boolean))];
        const sum = pick => rows.reduce((n, r) => n + pick(r), 0);
        // as on the subscription page: one unlimited client makes the whole unlimited
        const person = { key, account, rows, subs, email: account?.Name || commonName(rows.map(r => r.email)) || subs[0] || rows[0].email,
            used: sum(r => r.used), total: rows.every(r => r.total > 0) ? sum(r => r.total) : 0,
            expiry: rows.reduce((first, r) => expiryRank(r.expiry, now) < expiryRank(first, now) ? r.expiry : first, 0),
            mixedExpiry: rows.some(r => r.expiry !== rows[0].expiry),
            enabled: rows.some(r => r.enabled), active: rows.some(r => r.active), spent: rows.every(r => r.spent) };
        if (account?.Quota) Object.assign(person, { used: account.Used, total: account.Quota });
        if (account?.Expiry) Object.assign(person, { expiry: account.Expiry, mixedExpiry: false });
        return person;
    });
}

// The rows of the users table. A person with one client is that client's row, any other opens to its clients.
// A search that matches the name of a person keeps all their clients that pass the other filters.
function directoryTree(inbounds, filters, online, now, accounts) {
    const keys = f => new Set(clientDirectory(inbounds, f, online, now).map(r => r.key));
    const query = filters.text.trim().toLowerCase();
    const found = keys(filters), allowed = query ? keys({ ...filters, text: '' }) : found;
    return clientPeople(clientDirectory(inbounds, { text: '' }, online, now), accounts).flatMap(person => {
        const named = [person.email, ...person.subs].some(name => name.toLowerCase().includes(query));
        const children = person.rows.filter(r => (named ? allowed : found).has(r.key));
        if (!children.length) return [];
        if (person.rows.length === 1) return [{ ...person.rows[0], account: person.account, subs: person.subs }];
        return [{ ...person, source: String(person.rows.length), children: children.map(r => ({ ...r, subs: person.subs.length > 1 && r.client.subId ? [r.client.subId] : [] })) }];
    });
}

// All clients that share the subscriptions of a row of the users table, also those a filter hides.
function rowClients(row, people) {
    return row.rows || people.flatMap(p => p.rows).filter(r => r.key === row.key || row.subs.includes(r.client.subId));
}

// Ticking a person ticks the clients shown under them.
function pickPeople(tree, before, keys) {
    const now = new Set(keys);
    for (const { key, children } of tree) {
        if (!children || now.has(key) === before.includes(key)) continue;
        for (const c of children) now.has(key) ? now.add(c.key) : now.delete(c.key);
    }
    return tree.flatMap(r => r.children || [r]).map(r => r.key).filter(key => now.has(key));
}

function sizedColumns(columns, widths) {
    return columns.map(c => {
        const width = Number(widths[c.key]);
        return Number.isFinite(width) && width >= 60 && width <= 640 ? { ...c, width } : c;
    });
}

// A preset is a one-time patch. A saved inbound never references the editor.
function presetStream(record, protocol, network, path) {
    if (!['vless','vmess','trojan','shadowsocks'].includes(protocol) ||
        !['tcp','ws','grpc','xhttp'].includes(network) || record.protocol!==protocol) throw Error('Protocol');
    const stream=JSON.parse(record.streamSettings || '{}');
    if (!record.revision || stream.security!=='tls') throw Error('TLS / revision');
    const alpn=stream.tlsSettings?.alpn || [];
    const required={ws:'http/1.1', grpc:'h2'}[network];
    if (required && alpn.length && !alpn.includes(required)) throw Error('ALPN · '+required);
    const settings=JSON.parse(record.settings);
    if (network!=='tcp' && (settings.clients?.some(c=>c.flow) || settings.fallbacks?.length)) throw Error('Flow / fallback');
    const before=stream.network || 'tcp';
    const old=stream[before+'Settings'];
    const previous=before+' '+(old?.path || old?.serviceName || '');
    const key=network+'Settings';
    if (network!=='tcp') {
        if (network==='grpc' ? !/^[\w.-]{1,128}$/.test(path) : !/^\/[^\s#?]*$/.test(path)) throw Error('Path / serviceName');
        stream[key]={...stream[key],[network==='grpc'?'serviceName':'path']:path};
    }

    stream.network=network;
    return {before:previous, stream};
}

// A hash selects a view or opens a draft. It never submits a change.
function inboundDestination(hash) {
    if(hash.startsWith('#user='))return 'users';
    const key = hash.slice(1);
    if (['users','accounts','sessions','quotas','traffic','diagnostics','add-inbound','add-client',
        'wireguard','amneziawg','sing-box'].includes(key)) return key;
    return '';
}

function clientTargets(inbounds, action) {
    return inbounds.filter(row => row.isMultiUser() && (row.protocol !== 'sing-box' ||
        action === 'export' || (action === 'add' && !row.toInbound().clients.length)));
}

// A repeated email on two listeners is two distinct rows. Never act on hidden selections.
function directoryGroups(rows, keys) {
    const selected = new Set(keys);
    const groups = new Map();
    for (const {key,inbound,email} of rows) {
        if (!selected.has(key)) continue;
        if (!groups.has(inbound.id)) groups.set(inbound.id, []);
        groups.get(inbound.id).push(email);
    }
    return groups;
}
