// Local scratchpad. Never send input to the panel, storage, console or a remote parser.
function convertConfig(action, input) {
    if (!input || input.length > 1048576) throw Error();
    switch (action) {
        case 'JSON': {
            const value = JSON.parse(input);
            if (!value || typeof value !== 'object') throw Error();
            return JSON.stringify(value, null, 2);
        }
        case 'URL +': return encodeURIComponent(input);
        case 'URL −': return decodeURIComponent(input);
        case 'Base64 +': {
            const bytes = new TextEncoder().encode(input);
            let result = '';
            for (let i=0; i<bytes.length; i+=24576)
                result += btoa(String.fromCharCode(...bytes.subarray(i,i+24576)));
            return result;
        }
        case 'Base64 −': {
            const plain = atob(input.replace(/-/g,'+').replace(/_/g,'/'));
            return new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(plain,c=>c.charCodeAt(0)));
        }
        case 'Link → Xray': {
            const outbounds = input.trim().split(/\r?\n/).filter(s=>s.trim()).map(line=>{
                const link = line.trim();
                const outbound = Outbound.fromLink(link);
                if (!outbound) throw Error();
                const json = outbound.toJson();
                const endpoint = json.settings?.vnext?.[0] || json.settings?.servers?.[0] || json.settings;
                const port = Number(endpoint?.port);
                if (!endpoint?.address || !Number.isInteger(port) || port<1 || port>65535) throw Error();
                return json;
            });
            if (!outbounds.length) throw Error();
            return JSON.stringify({outbounds}, null, 2);
        }
        default: throw Error();
    }
}
