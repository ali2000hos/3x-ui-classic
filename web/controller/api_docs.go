package controller

import (
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
)

// apiDocs describes every route of the panel; the key is the method and the path below
// the base path. The page lists the routes the server really has, and a test keeps
// this table complete.
var apiDocs = map[string]string{
	"GET /panel/api/local":                    "Single-host Nginx sites, certificates, services and backup inventory (admin/full)",
	"POST /panel/api/local":                   "Domains, TLS preview/apply/rollback, Nginx preview, refresh, issue, apply, rollback, schedule or backup (admin/full, confirmed changes)",
	"POST /panel/api/local/download":          "Download a local backup. JSON Name and AcceptRisk for plaintext (admin/full)",
	"GET /panel/api/cores/quality":            "Aggregate connection, DNS and GOST health without identifiers",
	"GET /panel/api/cores/audit":              "Recent redacted administrator events for this actor",
	"GET /panel/api/cores/flows":              "Active sing-box flow counts and process totals for owned inbounds",
	"GET /panel/api/cores":                    "Core Manager (admin/full): installed releases, instance state and redacted events",
	"POST /panel/api/cores":                   "Core Manager (admin/full): JSON Action, Instance, Confirm. Use closeFlow with Inbound.id, FlowID and Confirm for one flow. Use singImport with Source and optional Format=links for preview. Use dnsHealth with Instance.Name and Options.probe (ssh, socks5 or tls:hostname). Confirm nonlocal DNS listeners, external fetches, installation, removal, version and firewall changes.",
	"POST /panel/api/mcp":                     "MCP Streamable HTTP (opt-in). Bearer read: list clients and inbounds, view Xray status. Bearer full: also toggle inbounds and reset client traffic.",
	"GET /":                                   "Login page, or a redirect to the panel",
	"POST /login":                             "Log in: username, password, twoFactorCode. Sets the session cookie",
	"GET /logout":                             "Redirect to the panel (old links); ends nothing",
	"POST /logout":                            "End the session",
	"POST /getTwoFactorEnable":                "Whether the login asks for a two-factor code",
	"GET /panel/":                             "Page: overview",
	"GET /panel/inbounds":                     "Page: inbounds",
	"GET /panel/settings":                     "Page: panel settings",
	"GET /panel/xray":                         "Page: Xray settings",
	"GET /panel/api-docs":                     "Page: this list",
	"POST /panel/setting/tokens":              "Manage named API tokens (secure panel session only)",
	"POST /panel/setting/all":                 "All panel settings",
	"POST /panel/setting/defaultSettings":     "Settings the pages need: certificates, subscription addresses, defaults",
	"POST /panel/setting/update":              "Save panel settings",
	"POST /panel/setting/updateUser":          "Change the username and password",
	"POST /panel/setting/restartPanel":        "Restart the panel",
	"GET /panel/setting/getDefaultJsonConfig": "The default Xray template",

	"GET /panel/xray/getDefaultJsonConfig":   "The default Xray template",
	"GET /panel/xray/getOutboundsTraffic":    "Traffic per outbound",
	"GET /panel/xray/getXrayResult":          "The last output of Xray",
	"GET /panel/xray/geo":                    "Geo files, their categories (file) or the entries of one (file, code, query)",
	"POST /panel/xray/":                      "The stored Xray template, inbound tags and reverse data",
	"POST /panel/xray/update":                "Save the Xray template (xraySetting, outboundTestUrl)",
	"GET /panel/xray/exits":                  "Ways out of the server, who uses them, subscriptions with their configurations and measurements, addresses of this server, daily test traffic",
	"POST /panel/xray/exits/:action":         "refresh (id), check (url; counts the usable configurations), choose (id, key; without key the panel chooses), limit (mb a day for speed tests)",
	"POST /panel/xray/warp/:action":          "WARP account: data, del, config, reg, license, rotate, schedule (days), scan (looks for addresses that work, useLive=true allows the live keys), scanStatus",
	"POST /panel/xray/nord/:action":          "NordVPN account: countries, servers, reg, setKey, data, del",
	"POST /panel/xray/pia/:action":           "PIA: regions, outbound (username, password, region, ca)",
	"POST /panel/xray/resetOutboundsTraffic": "Reset the traffic of one outbound (tag), or all with -alltags-",
	"POST /panel/xray/testOutbound":          "Test an outbound (outbound, allOutbounds, mode)",
	"POST /panel/xray/reverseLink":           "Share link for the bridge side of a reverse tunnel",
	"POST /panel/xray/certPin":               "SHA-256 pin of a server certificate",
	"POST /panel/xray/applyLive":             "Apply outbound and routing changes to the running core without a restart",

	"POST /panel/api/inbounds/health/:id":                     "Check a saved local listener and subscription readiness, without client authentication",
	"GET /panel/api/inbounds/activity":                        "Session counters and hourly protocol traffic. Add flows=1 for owned live sing-box flows with sample timestamps. Flow counts are separate from sessions.",
	"GET /panel/api/inbounds/accounts":                        "Internal accounts owned by this administrator",
	"POST /panel/api/inbounds/accounts":                       "Manage one shared policy or its read-only usage token",
	"GET /panel/api/inbounds/list":                            "All inbounds with client traffic",
	"GET /panel/api/inbounds/exits":                           "Ways out of the server that clients can be given: the ids go into \"exits\" of a client",
	"GET /panel/api/inbounds/options":                         "Inbounds for pickers: tag, protocol, port, remark, client emails and comments",
	"GET /panel/api/inbounds/get/:id":                         "One inbound",
	"GET /panel/api/inbounds/getClientTraffics/:email":        "Traffic of a client by email",
	"GET /panel/api/inbounds/getClientTrafficsById/:id":       "Traffic of a client by ID",
	"GET /panel/api/inbounds/getClientTrafficsByTgId/:tgId":   "Traffic of clients by Telegram ID",
	"GET /panel/api/inbounds/getClientTrafficsBySubId/:subId": "Traffic of clients by subscription ID",
	"POST /panel/api/inbounds/add":                            "Add an inbound",
	"POST /panel/api/inbounds/del/:id":                        "Delete an inbound",
	"POST /panel/api/inbounds/update/:id":                     "Update an inbound",
	"POST /panel/api/inbounds/setEnable/:id":                  "Enable or disable an inbound",
	"POST /panel/api/inbounds/clientIps/:email":               "Addresses recorded for a client",
	"POST /panel/api/inbounds/clearClientIps/:email":          "Forget the addresses of a client",
	"POST /panel/api/inbounds/addClient":                      "Add clients to an inbound",
	"POST /panel/api/inbounds/:id/copyClients":                "Copy clients from another inbound",
	"POST /panel/api/inbounds/:id/delClient/:clientId":        "Delete a client by ID",
	"POST /panel/api/inbounds/updateClient/:clientId":         "Update a client",
	"POST /panel/api/inbounds/:id/delClient":                  "Delete a client by the ID in clientId of the body, which may hold any character",
	"POST /panel/api/inbounds/updateClient":                   "Update a client by the ID in clientId of the body, which may hold any character",
	"POST /panel/api/inbounds/:id/resetClientTraffic/:email":  "Reset the traffic of a client",
	"POST /panel/api/inbounds/:id/resetTraffic":               "Reset the traffic of an inbound",
	"POST /panel/api/inbounds/resetAllTraffics":               "Reset the traffic of all inbounds",
	"POST /panel/api/inbounds/resetAllClientTraffics/:id":     "Reset the traffic of all clients of an inbound",
	"POST /panel/api/inbounds/delDepletedClients/:id":         "Delete depleted clients",
	"POST /panel/api/inbounds/import":                         "Import an inbound",
	"POST /panel/api/inbounds/onlines":                        "Emails of the online clients",
	"POST /panel/api/inbounds/lastOnline":                     "When each client was last online",
	"POST /panel/api/inbounds/updateClientTraffic/:email":     "Set the traffic counters of a client",
	"POST /panel/api/inbounds/:id/delClientByEmail/:email":    "Delete a client by email",
	"GET /panel/api/inbounds/subLinks/:subId":                 "Share links of a subscription ID",
	"GET /panel/api/inbounds/links/:email":                    "Share links of a client by email",
	"GET /panel/api/inbounds/shareLinks":                      "Share links as the panel shows them",
	"POST /panel/api/inbounds/happLink":                       "Encrypted Happ link",
	"GET /panel/api/inbounds/compatibility/:email":            "Preview subscription format omissions for an owned client and optional profile",
	"GET /panel/api/inbounds/externalLinks/:email":            "Client links with cached subscription status, check time (ms) and usable link count",
	"POST /panel/api/inbounds/externalLinks/:email":           "Replace the external links of a client",
	"POST /panel/api/inbounds/addExternalLink":                "Add one external link to several clients",
	"GET /panel/api/inbounds/devices/:email":                  "Device limit and devices of a client",
	"POST /panel/api/inbounds/devices/:email":                 "Set the device limit of a client",
	"POST /panel/api/inbounds/manageDevice/:email":            "Block, unblock, remove or clear devices",
	"GET /panel/api/inbounds/clientHistory/:email":            "Recorded usage periods and changes of a client",
	"POST /panel/api/inbounds/clientHistoryEnable":            "Turn client history recording on or off",
	"POST /panel/api/inbounds/:id/bulkClients":                "Enable, disable, delete or set the flow of several clients",
	"POST /panel/api/inbounds/:id/importClients":              "Import an exported client list",

	"GET /panel/api/server/overview":                 "Dashboard totals, health and alerts",
	"GET /panel/api/server/navigation":               "Searchable panel navigation records",
	"GET /panel/api/server/status":                   "CPU, memory, traffic and Xray state",
	"GET /panel/api/server/cpuHistory/:bucket":       "CPU history; bucket is 2, 30, 60, 120, 180, 300, 720, 1440, 2880 or 10080 seconds",
	"GET /panel/api/server/history/:bucket":          "History of one series, ?metric=; same buckets as cpuHistory",
	"GET /panel/api/server/historyMetrics":           "Series with history and the observatory's outbounds",
	"GET /panel/api/server/xrayBuild":                "Selected Xray server build and optional Hysteria 2 build availability (admin/full)",
	"POST /panel/api/server/xrayBuild/:build":        "Select quota or restore official Xray. Requires admin session and confirmed=true. Restarts a running Xray.",
	"GET /panel/api/server/getXrayVersion":           "Available Xray versions",
	"GET /panel/api/server/getConfigJson":            "The running Xray configuration",
	"GET /panel/api/server/getDb":                    "Download the database",
	"GET /panel/api/server/getNewUUID":               "A new UUID",
	"GET /panel/api/server/getNewX25519Cert":         "A new X25519 key pair",
	"GET /panel/api/server/getNewmldsa65":            "A new ML-DSA-65 key",
	"GET /panel/api/server/getNewmlkem768":           "A new ML-KEM-768 key",
	"GET /panel/api/server/getNewVlessEnc":           "New VLESS encryption strings",
	"POST /panel/api/server/stopXrayService":         "Stop Xray",
	"POST /panel/api/server/restartXrayService":      "Restart Xray",
	"POST /panel/api/server/installXray/:version":    "Install an Xray version",
	"POST /panel/api/server/updateGeofile":           "Update all geo files",
	"POST /panel/api/server/updateGeofile/:fileName": "Update one geo file",
	"POST /panel/api/server/logs/:count":             "Panel log",
	"POST /panel/api/server/xraylogs/:count":         "Xray access log",
	"POST /panel/api/server/importDB":                "Restore the database from a file",
	"POST /panel/api/server/getNewEchCert":           "A new ECH key pair",
	"POST /panel/api/server/certHash":                "SHA-256 pin of an inbound certificate (certFile or cert)",
	"POST /panel/api/server/scanReality":             "Probe sites as REALITY targets (targets)",

	"GET /panel/api/custom-geo/list":          "Custom geo sources",
	"GET /panel/api/custom-geo/aliases":       "Names to use for custom geo files in rules",
	"POST /panel/api/custom-geo/add":          "Add a custom geo source",
	"POST /panel/api/custom-geo/update/:id":   "Change a custom geo source",
	"POST /panel/api/custom-geo/delete/:id":   "Delete a custom geo source",
	"POST /panel/api/custom-geo/download/:id": "Download one custom geo file",
	"POST /panel/api/custom-geo/update-all":   "Download all custom geo files",
	"GET /panel/api/backuptotgbot":            "Send a backup to the Telegram admins",
}

type apiDocRoute struct {
	Method      string `json:"method"`
	Path        string `json:"path"`
	Description string `json:"description"`
}

// apiDocRoutes lists the documented routes among those the server has.
func apiDocRoutes(routes gin.RoutesInfo, basePath string) []apiDocRoute {
	var list []apiDocRoute
	for _, route := range routes {
		path := "/" + strings.TrimPrefix(route.Path, basePath)
		if description, ok := apiDocs[route.Method+" "+path]; ok {
			list = append(list, apiDocRoute{route.Method, basePath + path[1:], description})
		}
	}
	slices.SortFunc(list, func(a, b apiDocRoute) int {
		return strings.Compare(a.Path+" "+a.Method, b.Path+" "+b.Method)
	})
	return list
}
