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
