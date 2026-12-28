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
