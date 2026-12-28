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
            rows.push({ key: inbound.id + ':' + email, inbound, client, email, used, expiry,
                source: inbound.remark || inbound.tag, enabled, active, spent });
        }
    }
    return rows;
}

function sizedColumns(columns, widths) {
    return columns.map(c => {
        const width = Number(widths[c.key]);
        return Number.isFinite(width) && width >= 60 && width <= 640 ? { ...c, width } : c;
    });
}
