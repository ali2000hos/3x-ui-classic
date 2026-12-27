# Reverse design (static reading only, nothing run)

# Reverse tab on a 2.9.x panel with Xray 26.12.22: findings (static reading only; nothing built or run)

Path prefixes, all under `/private/tmp/claude-501/s/737383085061/scratchpad/x3/`: P = `v2.9.1/`, C = `core-26.12.22/`, P3 = `v3.13.0/`.

## 0. Verdict
- The 2.9.1 tab writes **legacy** `reverse`. 26.12.22 refuses it and the whole core fails to start (`C infra/conf/xray.go:663-664`). The UI can be kept, the generated config cannot.
- 2.9.1 works because it bundles core v26.4.17 (`P DockerInit.sh:30`), which still builds legacy reverse. v26.4.25 already returns a "removed" error.
- 2.9.2 and 2.9.3 still have the tab (`web/html/settings/xray/reverse.html` exists in both tags). 2.9.3 ships 26.4.25, so by code reading its tab breaks the core. 2.9.4 removed the tab (commit b2d32f58).
- "Bug free" is not accurate for the 2.9.1 UI (see 1.3).

## 1. What 2.9.1 generates
UI: `P web/html/settings/xray/reverse.html`, `P web/html/modals/xray_reverse_modal.html`, `P web/html/xray.html:214-219` (columns type/tag/domain), `:695-784` (add/edit/delete), `:1160-1177` (list = `reverse.bridges` + `reverse.portals`). All edits are staged in the template until Save. `P web/service/xray.go` passes template `reverse` through unchanged (`P xray/config.go`, field `Reverse`). Defaults: tag `reverse-N`, type bridge, domain `reverse.xui` (modal `:103-107`).

### 1.1 Bridge
```json
"reverse":{"bridges":[{"tag":"T","domain":"D"}]},
"routing":{"rules":[
 {"type":"field","inboundTag":["T"],"domain":["full:D"],"outboundTag":"<Interconnection outbound>"},
 {"type":"field","inboundTag":["T"],"outboundTag":"<Outbound>"}]}
```
### 1.2 Portal
```json
"reverse":{"portals":[{"tag":"T","domain":"D"}]},
"routing":{"rules":[
 {"type":"field","inboundTag":["<Interconnection inbounds>"],"domain":["full:D"],"outboundTag":"T"},
 {"type":"field","inboundTag":["<Inbounds>"],"outboundTag":"T"}]}
```
Code: modal `ok()` `:62-74`. Rules are appended at the end of the list (`xray.html:709`). The rule editor adds bridge tags to inbound choices and portal tags to outbound choices (`xray_rule_modal.html:200-204`).

### 1.3 Existing UI bugs (do not copy)
- Row keys collide: bridges and portals both use `key = index` (`xray.html:1166,1172`).
- A portal with no inbounds ticked emits `inboundTag:[]`. The core adds no condition for an empty list (`C app/router/config.go:41-43`) and errors "this rule has no effective fields" (`:119`). A bridge with no outbound selected emits an empty `outboundTag`.
- No duplicate tag check; the default `reverse-N` can collide after a delete.
- Edit handles only 2 old rules (`:733-734`), so with 3+ matching rules it appends duplicates.
- Deleting a portal removes every rule targeting the tag, including hand-made ones (`:773-774`).

## 2. Core 26.12.22: VLESS reverse
### 2.1 Keys
- Portal (accepting side): VLESS **inbound** user: `settings.clients[].reverse = {"tag":"X"}` (`users` also accepted). Tag required, `sniffing` not allowed (`C infra/conf/vless.go:88-95`).
- Bridge (dialing side): VLESS **outbound** flat `settings`: `{"address","port","id","encryption":"none","flow","reverse":{"tag":"Y","sniffing":{...}}}` (`vless.go:176-199, 219-240`). Sniffing keys: `enabled, destOverride, domainsExcluded, ipsExcluded, metadataOnly, routeOnly`.
- `vnext` is rejected (`vless.go:242-244`).

### 2.2 Behaviour and constraints
- On A an outbound tagged X is created when the first bridge connects (`C proxy/vless/inbound/inbound.go:174-233`). If a non-reverse outbound already has tag X it errors (`:221-223`).
- Before any bridge connects, traffic routed to X is **dropped**, not sent to the default outbound (`C app/dispatcher/default.go:453-456`). No leak.
- A reverse user **cannot** be used as a normal proxy client (`inbound.go:583-585`), and only a reverse user may open a reverse carrier (`:180-182`). A dedicated tunnel UUID is required.
- Several users, inbounds or connections may share one tag (`Retain`, `inbound.go:220-228`). Each new user stream goes to the active carrier with the fewest connections (`C proxy/vless/reverse/public.go`, `Admit`). So multiple B servers per portal work; there is no weighting or priority.
- The bridge opens carriers itself on a 2 s tick, adds one when the average exceeds 16 active streams (`reverse/intranet.go`), and a carrier drains after 256 total (`public.go`, `heartbeat`). Reverse opens its own mux; do not set `settings.multiplex` for it (`outbound.go:95-118`, `infra/conf/xray.go:267`). Legacy outbound `mux` is ignored with a warning (`xray.go:368-369`).
- Flow: `""` or `xtls-rprx-vision`, matching on both sides (`inbound.go:590-630`). Vision needs raw with TLS/REALITY, or VLESS encryption. With flow empty other transports are fine. xdrive has its own rules (`xray.go:249-298`).
- An unencrypted VLESS outbound to a public address is refused: use TLS, REALITY or VLESS `encryption` (`xray.go:226-238`).
- On B the reverse traffic arrives with `inboundTag = Y`, internal name `vless-reverse` (`C proxy/vless/outbound/outbound.go:95-103`).

### 2.3 Freedom default block (the key trap)
- The key is now **`settings.firewall`**: `[{action:"allow"|"block", network, port, ip, delay, logLevel, reply}]`. `finalRules` is a deprecated alias read only when `firewall` is absent. `ipsBlocked` is removed, only warns (`C infra/conf/freedom.go`, `FreedomConfig` and `Build`; rename commit 7daa8e4b, first tag v26.12.22).
- With no matching rule, `vless-reverse` traffic is **blocked entirely** (`C proxy/freedom/freedom.go:193-221`). The connection hangs, then closes; a warning is logged.
- Explicit rules match before the default. A bare `{"action":"allow"}` on the shared `direct` outbound would also remove the private-IP protection for ordinary users. Use a dedicated exit outbound with block `geoip:private`, then allow.
- `firewall` is ignored when the outbound uses `sockopt.dialerProxy`.

## 3. Design
### 3.1 Mapping
| 2.9.1 | New |
|---|---|
| `bridges[].tag` | `outbounds[i].settings.reverse.tag` (template) |
| bridge "Interconnection" (outbound) | that outbound `i` itself; must be VLESS |
| bridge "Outbound" | rule `inboundTag:[tag]` to the chosen outbound, unchanged |
| `portals[].tag` | `inbounds.settings.clients[].reverse.tag` (DB) |
| portal "Interconnection" (inbounds) | pick VLESS inbound + client, or "create tunnel client" (default) |
| portal "Inbounds" | rule `inboundTag:[...]` to `outboundTag: tag`, unchanged |
| `domain` + domain rule | deleted, no equivalent |

The list stays type / tag / third column; the third becomes server address (bridge) or client email(s) (portal). Derive rows from outbounds having `settings.reverse` and from clients having `reverse`. Do not keep a separate template section. This matches upstream storage.

**Save model.** Portal binding lives in the DB (immediate) while rules live in the template (staged). Add one backend endpoint that writes client + rules together; do not chain two browser calls. Keeping the binding in a panel-only template key and injecting it at generation time would preserve staged Save, but diverges from upstream and hides it from the client editor (not recommended).

**Validation.** Tag unique across static outbounds, balancers and inbound tags; at least one inbound; an outbound selected; bridge outbound is never first in `outbounds` (it would be the default and the server rejects forward use) and is excluded from rule and balancer target lists. Add portal tags to outbound/balancer choices and bridge tags to inbound choices.

**Extra modal fields.** Portal: inbound, client (new or existing, with a warning that it stops working as a normal client). Bridge: existing VLESS outbound or "paste link from server A" (2.9.1 already has `Outbound.fromLink`, `web/assets/js/model/outbound.js:895`), plus exit outbound, default a generated `reverse-exit`.

**Pairing two panel servers.** A creates the tunnel client and shows its normal `vless://` link; paste it on B. The link does not carry the reverse tag, so B sets it. Automatic pairing would be new work.

### 3.2 Panel code that must change (otherwise it fails silently)
1. `P web/service/xray.go:151`: key whitelist strips `reverse`; add it.
2. `P database/model/model.go:121-138`: `Client` has no `Reverse`; add `*ClientReverse`, or struct round-trips drop it.
3. `P web/assets/js/model/inbound.js:2249-2280` (VLESS client) and `outbound.js:1317-1361` (`VLESSSettings`): both drop `reverse` on edit.
4. `P xray/api.go:134+`: `AddUser` builds `vless.Account{Id,Flow,...}` without `Reverse`. `RemoveUser` releases the reverse endpoint, so every re-add loses it. Add it in `AddUser` and in every map passed to it: `web/service/inbound.go:728, 998, 1292, 1893`, `web/job/check_client_ip_job.go:451`.
5. `buildRuntimeInboundForAPI` (`inbound.go:526-583`) has no key whitelist, so live AddInbound keeps `reverse`. No change needed there.
6. **Test outbound**: `P web/service/outbound.go:129-192, 259-332` copies all outbounds into a temporary Xray. That instance would dial A as an extra bridge and could receive live user traffic. Strip `settings.reverse` in `createTestConfig`. Testing the bridge outbound itself will fail (forward use refused); show "n/a". I found no matching strip in upstream 3.13.0's probe code (grep only; unverified).

### 3.3 Live add/remove
- 2.9.1 applies template changes by restart. Keep that for bridges and rules.
- Client changes go through gRPC. In 26.12.22 removing a user cancels its context (`C proxy/vless/validator.go:43,67`; `inbound.go:580`) and releases the endpoint (`:274-277`), so with item 4 the bridge should redial within seconds. Not verified at runtime.
- Upstream's forced restart for inbounds with a reverse client (49773c18) was written for an older core. Keep it as a conservative choice (`UpdateInbound` does Del+Add at `inbound.go:495-520`) until tested.

### 3.4 Limits, reset, subscription, stats
- Tunnel client: force `totalGB=0, expiryTime=0, limitIp=0, reset=0`. Disable/expiry calls `RemoveUser` (`inbound.go:1336-1380`) and kills the tunnel for everyone. Limit-IP removes and re-adds the client (`check_client_ip_job.go:438-458`); upstream skips reverse clients (d9c7c76f). Inbound-level quota or expiry also kills it. `DelDepletedClients` should not be able to reach it.
- Traffic reset re-adds via item 4 sites.
- Exclude reverse clients from subscriptions (`P sub/subService.go:77-85`); their link is useless to end users. Upstream 3.13.0 appears not to do this (no `reverse` in `internal/sub`).
- A: the tunnel client's counter and its inbound counter include all tunnelled traffic (carrier link is wrapped with that user, `inbound.go:657-662`, `app/dispatcher/default.go` `WrapLink`), on top of end users' counters. Label it so. The portal tag probably gets no outbound traffic counter (unverified).
- B: carriers bypass the outbound handler, so the bridge outbound counter is probably empty; user stats only appear if the outbound has `email` (unverified).

### 3.5 Migration of existing templates
Legacy and VLESS reverse do not interoperate, so A and B switch together.
1. Back up the template.
2. Bridge `{T,D}`: find rule `inboundTag:[T]` + `full:D`; its outbound O must be VLESS. **Clone** O as `T-tunnel` with `reverse.tag=T` and the new tunnel UUID (do not mutate O; others may use it). Delete the domain rule. If the second rule targets a freedom outbound, repoint it to a `reverse-exit` clone with the firewall below.
3. Portal `{T,D}`: find the domain rule's `inboundTag`. If it is a VLESS inbound, create a new client with `reverse.tag=T`; its UUID/link must be copied to B by hand. Delete the domain rule.
4. Interconnect over VMess/Trojan/etc.: cannot auto-convert; flag for manual setup.
5. Delete the `reverse` key in all cases, **before** first start on the new core. Also strip it at config generation as a safety net, with a visible warning, so a restored backup does not take the panel's Xray down.

### 3.6 Cannot stay identical
Domain field/column; interconnection becomes a client on A and a VLESS outbound on B; VLESS only; pairing needs a copied link; portal save touches the DB; no "test" for the bridge outbound; tunnel client is not a normal client; old-core version switching (2.9.x can switch core) should be limited to >= 26.12.22, because older cores ignore `firewall`.

### 3.7 Example
Server A (users reach it):
```json
{"inbounds":[{"tag":"inbound-443","port":443,"protocol":"vless",
  "settings":{"decryption":"none","clients":[
    {"id":"TUNNEL_UUID","email":"tunnel-B","flow":"xtls-rprx-vision","reverse":{"tag":"portal-B"}},
    {"id":"USER_UUID","email":"user1","flow":"xtls-rprx-vision"}]},
  "streamSettings":{"network":"raw","security":"reality","realitySettings":{
    "target":"www.example.com:443","serverNames":["www.example.com"],
    "privateKey":"A_PRIVATE_KEY","shortIds":["SHORT_ID"]}}}],
 "routing":{"rules":[{"type":"field","inboundTag":["inbound-443"],"outboundTag":"portal-B"}]}}
```
Here users and the bridge share one inbound. The rule captures only user traffic; the carrier is consumed by VLESS itself. A separate inbound port for the tunnel also works.

Server B (free internet):
```json
{"outbounds":[
  {"tag":"direct","protocol":"freedom","settings":{}},
  {"tag":"tunnel-A","protocol":"vless",
   "settings":{"address":"A_IP","port":443,"id":"TUNNEL_UUID","encryption":"none",
     "flow":"xtls-rprx-vision","reverse":{"tag":"bridge-A"}},
   "streamSettings":{"network":"raw","security":"reality","realitySettings":{
     "serverName":"www.example.com","publicKey":"A_PUBLIC_KEY","shortId":"SHORT_ID","fingerprint":"chrome"}}},
  {"tag":"reverse-exit","protocol":"freedom","settings":{"firewall":[
     {"action":"block","ip":["geoip:private"]},{"action":"allow"}]}}],
 "routing":{"rules":[{"type":"field","inboundTag":["bridge-A"],"outboundTag":"reverse-exit"}]}}
```
These are fragments to merge into the panel template (keep api, stats, policy and the existing rules; put these rules before any catch-all).

## 4. Core upgrade prerequisites (same work item)
- `C go.mod:3` says `go 1.27`; the panel says `go 1.26.2`. Bump Go and `xray-core` to `v1.260327.1-0.20261222153708-cb0b20ee851d` (what `P3 go.mod:34` pins) plus the binary pins. Every core package 2.9.1 imports still exists as a directory; symbols are **not** compile-checked.
- 2.9.1 emits formats this core refuses, which stops Xray entirely: nested `vnext`/`servers` for VMess, Trojan and others (`P outbound.js:1306, 1381-1479`; rejections in `C infra/conf/{vmess,trojan,shadowsocks,socks,http,vless}.go`). Also removed: outbound `proxySettings`, global `transport`, `allowInsecure` (`C infra/conf/xray.go:305,717`, `transport_security.go:363`). `P sub/subJsonService.go:298-349` still emits `vnext` in JSON subscriptions.
- Upstream did this in **b150f374** (v26.12.22 update): `internal/util/outboundcompat/{flatserver,multiplex,upgrade}.go`, `internal/util/streamcompat/refused_values.go`, a one-time seeder, and the same rewrite on save and at config build. Port that logic.

## 5. Upstream commits
Closest to direct application (2.9.x layout; conflicts not tested):
- **b2d32f58** (2.9.4) VLESS reverse in model/forms/`xray.go` whitelist. Take those hunks only, **not** the deletion of the Reverse tab.
- **50603fd4** (2.9.4) reverse tags in the rule dropdown (`GetClientReverseTags`).
- **c718e7ca** (3.0.0) robust tag collection and stale tag removal.
- **a8dff126** (3.0.0) bridge sniffing, optional.

Re-implement (3.x layout):
- **cfa8350d** (3.8.5) keep `reverse` on live re-add. Essential.
- **d9c7c76f** (3.8.5) Limit-IP skips reverse clients.
- **49773c18** (3.5.0) full restart for reverse inbounds.
- **917f9b30** (3.0.0) reverse tags in routing/balancer pickers.
- **8f5a7b94**, **6f6c7fc1** (3.2.7), and `hardenFreedomFinalRules` (`P3 internal/database/db.go:3276`): firewall defaults. Their exact-match migrations target shapes a 2.9.1 template never has, so write your own.
- **b150f374** core update (section 4).
- **d7e1a45f** (3.13.0) testseed for live-added users; **fea6a20f** (3.6.0) runtime-API Shadowsocks crash. Neither is reverse-specific.

Not applicable: **b08fc0c9** (normalized client table).

## 6. Test before trusting
Build against the new core; A+B tunnel with TCP and UDP; client edit, disable, enable and traffic reset while connected; restart of either side; two bridges on one tag; outbound Test with a bridge configured; upgrade of a real 2.9.1 database containing legacy reverse and VMess/Trojan outbounds.

---

# Review of the design (corrections win over the text above)

ADVERSARIAL REVIEW OF THE REVERSE-TAB DESIGN (static reading only; nothing built or run)
Paths are under /private/tmp/claude-501/s/737383085061/scratchpad/x3/. C=core-26.12.22/, P=v2.9.1/.

VERDICT
The core mapping holds: legacy `reverse` is refused, the key is `reverse.tag` on the inbound client and on the flat VLESS outbound, and freedom blocks reverse traffic by default. The design as written still has leak, silent-block and credential-exposure holes. Its example JSON needs rule-order, outbound and sniffing fixes.

A. CORRECTIONS (most severe first)

1. Balancers leak. The "dropped, not sent to default" guarantee holds only for `outboundTag` rules.
 - A balancer sees only live handlers, matched by tag prefix (C app/proxyman/outbound/outbound.go:167-191).
 - Before the first bridge connects (every A restart), or after the tunnel client is removed, the pick is empty and errors (C app/router/balancing.go:95-101).
 - PickRoute then fails and the dispatcher uses A's default outbound (C app/dispatcher/default.go ~458-478). Users exit via A.
 - v1: do not offer portal tags to balancers, and warn when an existing selector prefix-matches one. The alternative is a blackhole `fallbackTag`, but with random or roundrobin that needs an observatory or balancer build fails (C app/router/config.go:128-132).
 - leastPing/leastLoad empty-candidate behaviour not read.

2. A partial `reverse` port turns the tunnel UUID into a normal proxy login.
 - The forward-use block applies only while account.Reverse != nil (C proxy/vless/inbound/inbound.go:584).
 - Any live re-add or save that drops `reverse` leaves B's UUID as an unlimited user on A.
 - AddUser gets two input shapes. P web/service/inbound.go:1292 passes the raw settings map. :728, :998, :1893 build maps from model.Client. P web/job/check_client_ip_job.go ~397-405 marshals model.Client. So both model.Client and AddUser need the field.
 - AddInbound re-marshals clients through []model.Client (P web/service/inbound.go:243-251), so a new inbound loses `reverse`.
 - The server must preserve `reverse` when an update request omits it; do not rely on the JS forms.
 - "Delete portal" must delete the client or rotate its UUID, never just strip `reverse`.
 - DelInboundClient refuses to delete the last client (inbound.go:791, also :2548), so a dedicated tunnel inbound needs inbound deletion or a clear error.

3. Appending rules (2.9.1 behaviour) is wrong on both servers.
 - On B, any earlier rule without inboundTag that sends matches to `direct` (or any freedom without allow) silently blocks that bridge traffic.
 - On A, any earlier direct/warp rule makes those users bypass the tunnel.
 - Insert after the api and block rules, before all other rules.

4. The bridge "Outbound" field must not accept a plain freedom.
 - Choosing `direct`, the 2.9.1 habit, blocks everything: `vless-reverse` default is block-all (C proxy/freedom/freedom.go:193-199).
 - The modal must refuse it or swap in `reverse-exit`. A default value is not enough.
 - `sockopt.dialerProxy` on the exit disables the user rules AND the default block (freedom.go ~226-229, 324-333). The exit is then fully open, private IPs included. The design only said "ignored".
 - A non-freedom exit (WARP, proxy) has no firewall.

5. B template rules need sniffing. The 2.9.1 default `bittorrent` block and any domain rules need `reverse.sniffing`, or they do not apply to bridge traffic (P web/service/config.json; C proxy/vless/outbound/outbound.go ~95-112). Make it default on with routeOnly, not "optional".

6. A must have an outbound. GetReverse waits forever while there is no default handler and no outbounds at all (C proxy/vless/inbound/inbound.go:186-194). The panel template has them; the design's standalone A example did not.

7. Portal tag equal to a static outbound tag (e.g. `direct`): startup succeeds, the carrier fails ("not type PublicEndpoint", inbound.go:221-223), and the portal rule sends users to that static outbound, so they exit via A. Tag-uniqueness validation is a safety requirement.

8. "Flow must match on both sides" is only half true. A-client vision with B flow "" is accepted, because the empty-flow rejection covers TCP and non-XUDP mux, not Rvs. B vision with A-client "" is rejected. Keep them equal anyway. The outbound also accepts `xtls-rprx-vision-udp443`; the inbound does not.

9. Migration: any non-null `reverse`, including `{}` or empty arrays, stops the core (C infra/conf/xray.go:463, 663). Delete the key and strip it at generation.
 - 2.9.1 emits `"reverse":null` and `"transport":null` when absent (P xray/config.go:17,21; util/json_util). By Go JSON semantics the core reads these as unset.
 - Upstream 3.13.0 uses omitempty (v3.13.0/internal/xray/config.go:18,22). Adopt it.

10. Panel dependency: 2.9.1 pins xray-core v1.260327.0 (P go.mod:24), and runtime AddUser/AddInbound use that library. Upgrade it with the binary (v3.13.0/go.mod:34 pins v1.260327.1-0.20261222153708-cb0b20ee851d, go 1.27.5).

B. CHECKED AND HOLDING
- Omitted `network` in a firewall rule matches all networks (freedom.go:142-143).
- Domain targets are resolved and each IP matched, with a post-dial re-check for TCP and a per-packet check for UDP. Block-private then allow is not bypassed by a domain name (freedom.go ~364-440, ~650-700).
- After a bridge disconnects, the portal handler stays (owned by the account) and traffic fails with "empty worker list". No leak for direct rules (reverse/public.go Admit).
- AsAccount copies Reverse (proxy/vless/account.go). The AddUser call-site list is complete.
- The whitelist strips `reverse` at P web/service/xray.go:151. Disabled or depleted clients are excluded there and on restart, so the tunnel stays down.
- Test outbound copies all outbounds (P web/service/outbound.go:261-290) and carriers start at handler construction (outbound.go:113). The temp instance becomes a second bridge. Its unmatched bridge traffic goes to its default outbound, which, if plain freedom, blocks it. Strip `settings.reverse`. No strip found in 3.13.0 (grep only).
- REALITY `publicKey` is still accepted as an alias of `password`.

C. UI CASES THE MAPPING CANNOT EXPRESS
- Bridge over a non-VLESS interconnection (VMess, Trojan, SS, freedom).
- Two bridges sharing one interconnection outbound: one reverse tag per outbound, so clone it.
- Domain column and field.
- Portal interconnection as "just an inbound": it is (inbound, client) pairs, VLESS only.
- Portal tag as a balancer member (see A1).
- Hand-edited rules (several rules, extra matchers such as user, domain or port): show them read-only; never rewrite or delete them.
Supported but the row model must handle them: one portal tag across several inbounds or clients (group by tag, delete all members); several B servers on one tag (no weighting); one tag on two bridge outbounds (row key = tag + outbound, so uniqueness rules must allow it). VMess/Trojan/SS users on A can still be routed into a portal by inboundTag.

D. RESTART AND DISABLE
- A restart: the portal tag is absent until B redials (2 s tick). Direct rules drop traffic meanwhile.
- A silent network break may leave a dead carrier on B until connIdle (default 300 s; outbound.go ~317), and A may still pick it. Code reading only.
- Tunnel client disabled, expired, or inbound disabled: the portal disappears and B retries indefinitely.
- Force totalGB, expiryTime, limitIp and reset to 0, skip it in the limit-IP job, and block disable/delete from bulk actions and the Telegram bot.

E. CORRECTED JSON (merge into the panel template; keep api, stats and policy)

Server A:
```json
{
 "inbounds":[{"tag":"inbound-443","port":443,"protocol":"vless",
  "settings":{"decryption":"none","clients":[
   {"id":"TUNNEL_UUID","email":"tunnel-B","flow":"xtls-rprx-vision","reverse":{"tag":"portal-B"}},
   {"id":"USER_UUID","email":"user1","flow":"xtls-rprx-vision"}]},
  "streamSettings":{"network":"raw","security":"reality","realitySettings":{
   "target":"www.example.com:443","serverNames":["www.example.com"],
   "privateKey":"A_PRIVATE_KEY","shortIds":["0123abcd"]}},
  "sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}}],
 "outbounds":[
  {"tag":"direct","protocol":"freedom","settings":{}},
  {"tag":"blocked","protocol":"blackhole","settings":{}}],
 "routing":{"domainStrategy":"AsIs","rules":[
  {"type":"field","inboundTag":["api"],"outboundTag":"api"},
  {"type":"field","ip":["geoip:private"],"outboundTag":"blocked"},
  {"type":"field","protocol":["bittorrent"],"outboundTag":"blocked"},
  {"type":"field","inboundTag":["inbound-443"],"outboundTag":"portal-B"}]}
}
```

Server B:
```json
{
 "outbounds":[
  {"tag":"direct","protocol":"freedom","settings":{}},
  {"tag":"blocked","protocol":"blackhole","settings":{}},
  {"tag":"tunnel-A","protocol":"vless",
   "settings":{"address":"A_IP","port":443,"id":"TUNNEL_UUID","encryption":"none","flow":"xtls-rprx-vision",
    "reverse":{"tag":"bridge-A","sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}}},
   "streamSettings":{"network":"raw","security":"reality","realitySettings":{
    "serverName":"www.example.com","publicKey":"A_PUBLIC_KEY","shortId":"0123abcd","fingerprint":"chrome"}}},
  {"tag":"reverse-exit","protocol":"freedom","settings":{"firewall":[
   {"action":"block","ip":["geoip:private","B_PUBLIC_IP"]},
   {"action":"allow"}]}}],
 "routing":{"domainStrategy":"AsIs","rules":[
  {"type":"field","inboundTag":["api"],"outboundTag":"api"},
  {"type":"field","ip":["geoip:private"],"outboundTag":"blocked"},
  {"type":"field","protocol":["bittorrent"],"outboundTag":"blocked"},
  {"type":"field","inboundTag":["bridge-A"],"outboundTag":"reverse-exit"}]}
}
```
`B_PUBLIC_IP` (add IPv6 too) stops A's users reaching services bound on B's public address. The bridge outbound must never be first. Replace UUIDs, keys, shortId and domain with real values.

F. ACCEPTANCE TESTS
1. Both configs pass `xray run -test` on 26.12.22.
2. TCP, UDP/QUIC and DNS from a user exit with B's IP.
3. A restarted, B stopped: requests fail; A's IP never appears.
4. Same with the tunnel client disabled, then A restarted: fail, no A exit, B recovers on re-enable.
5. A portal-tag balancer is rejected by UI/API. A pre-existing prefix selector raises a warning.
6. Tunnel UUID used as a normal client is refused after: create inbound, add, edit from client modal, edit from inbound modal, traffic reset, auto-renew, limit-IP cycle, restart.
7. Delete portal: the UUID no longer authenticates, including on a single-client inbound.
8. Disable, delete, bulk and Telegram actions on the tunnel client are blocked or warn.
9. Bridge exit `direct` is refused. A custom direct rule added later does not capture bridge traffic.
10. From a user: 127.0.0.1, a LAN IP, 169.254.169.254, a domain resolving to 127.0.0.1, and B's public IP are all blocked.
11. Bittorrent and domain rules on B apply to tunnelled traffic.
12. Portal or bridge tag equal to `direct`, `blocked` or another tag is rejected.
13. Outbound Test on B under load: no extra carrier on A and no dropped user streams.
14. Upgrade a real 2.9.1 DB with legacy reverse, including `{}` or empty arrays: Xray starts.
15. Restart each side; block the network silently for 10 minutes; measure recovery time.
16. Two B servers on one tag: stop one and traffic continues on the other.

UNVERIFIED
- All runtime behaviour, including compile compatibility of the xray-core bump.
- Not re-checked here: the design's claims about 2.9.2-2.9.4, DockerInit v26.4.17, removed config formats (vnext/servers, proxySettings, allowInsecure), upstream commit hashes, subscription filtering and traffic-counter attribution.
- `geoip:private` in a firewall rule loads geoip.dat (C common/geodata/rule_parser.go:22-24); presence in the deployed asset is assumed, as the default routing already uses it.

