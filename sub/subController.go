package sub

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/ratelimit"
	webpkg "github.com/mhsanaei/3x-ui/v2/web"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
	"github.com/mhsanaei/3x-ui/v2/web/locale"
	"github.com/mhsanaei/3x-ui/v2/web/middleware"
	"github.com/mhsanaei/3x-ui/v2/web/service"

	"github.com/gin-gonic/gin"
)

// SUBController handles HTTP requests for subscription links and JSON configurations.
type SUBController struct {
	options SubOptions
	doh     *privateDNS

	subTitle         string
	subSupportUrl    string
	subProfileUrl    string
	subAnnounce      string
	subEnableRouting bool
	subRoutingRules  string
	remoteRouting    *remoteRouting // set when subRoutingRules is a URL
	subPath          string
	subJsonPath      string
	subClashPath     string
	jsonEnabled      bool
	clashEnabled     bool
	subEncrypt       bool
	updateInterval   string

	subService      *SubService
	subJsonService  *SubJsonService
	subClashService *SubClashService
}

// SubOptions are the opt-in subscription features; the zero value changes nothing.
type SubOptions struct {
	HideSettings bool // ask Happ to hide the server settings
	// with no profile URL set, send none instead of this subscription's address
	HideProfileUrl bool
	InfoNode       bool   // usage and expiry as a separate display-only config
	IncyRouting    string // incy:// line added to Incy's links
	IncyHeaders    string // "Name: value" lines sent to Incy
	PageStyle      string
	ThemeDir       string // folder of the admin's own info page template
	ThemeFuncs     template.FuncMap
	ClashRules     string // custom rules or YAML merged into Clash profiles
	JsonFinalMask  string // finalmask JSON added to every JSON proxy
	SIP022         bool
	JsonProfiles   string
	JsonDns        string             // Xray dns object replacing the JSON default
	JsonLocalOnly  bool               // the JSON profile's local proxy listens on the device only
	JsonBalancer   string             // {"strategy","remarks","weights"}: an extra load balancing profile
	HappHeaders    string             // "Name: value" lines sent to Happ
	RateLimit      *ratelimit.Limiter // per address; nil is off
	// panel time zone; when set, a day-1 midnight expiry is reported one second early
	MonthEndZone    *time.Location
	RemarkTemplate  string // names links instead of the remark model
	Zone            *time.Location
	ClashLegacyPath string // extra route for Clash apps that predate Mihomo
	// apps whose User-Agent matches get that format on the plain sub URL; nil is off
	ClashUserAgent *regexp.Regexp
	JsonUserAgent  *regexp.Regexp
}

// NewSUBController creates a new subscription controller with the given configuration.
func NewSUBController(
	g *gin.RouterGroup,
	subPath string,
	jsonPath string,
	clashPath string,
	jsonEnabled bool,
	clashEnabled bool,
	encrypt bool,
	showInfo bool,
	rModel string,
	update string,
	jsonFragment string,
	jsonNoise string,
	jsonMux string,
	jsonRules string,
	subTitle string,
	subSupportUrl string,
	subProfileUrl string,
	subAnnounce string,
	subEnableRouting bool,
	subRoutingRules string,
	options SubOptions,
) *SUBController {
	sub := NewSubService(showInfo, rModel)
	sub.sip022 = options.SIP022
	sub.infoNode = options.InfoNode
	sub.remarkTemplate, sub.zone = options.RemarkTemplate, options.Zone
	a := &SUBController{
		options:          options,
		subTitle:         subTitle,
		subSupportUrl:    subSupportUrl,
		subProfileUrl:    subProfileUrl,
		subAnnounce:      subAnnounce,
		subEnableRouting: subEnableRouting,
		subRoutingRules:  subRoutingRules,
		subPath:          subPath,
		subJsonPath:      jsonPath,
		subClashPath:     clashPath,
		jsonEnabled:      jsonEnabled,
		clashEnabled:     clashEnabled,
		subEncrypt:       encrypt,
		updateInterval:   update,

		subService:      sub,
		subJsonService:  NewSubJsonService(jsonFragment, jsonNoise, jsonMux, jsonRules, sub),
		subClashService: NewSubClashService(sub),
	}
	a.subClashService.rules = options.ClashRules
	a.subJsonService.setOptions(options)
	if source, ok := remoteRoutingURL(subRoutingRules); ok {
		a.remoteRouting = newRemoteRouting(source)
		if subEnableRouting {
			a.remoteRouting.get() // have the rules ready for the first client
		}
	}
	a.initDNS(g)
	a.initRouter(g)
	return a
}

// initRouter registers HTTP routes for subscription links and JSON endpoints
// on the provided router group.
func (a *SUBController) initRouter(g *gin.RouterGroup) {
	// a cached subscription hides quota, expiry and config changes from the client app
	g = g.Group("", func(c *gin.Context) {
		middleware.LimitSkipped(c, a.options.RateLimit != nil)
		// before any database read, so guessing subscription ids costs little
		if !c.GetBool(middleware.UnlimitedKey) && !a.options.RateLimit.Allow(c.GetString(middleware.ClientIPKey)) {
			c.Header("Retry-After", "60")
			c.AbortWithStatus(http.StatusTooManyRequests)
			return
		}
		c.Header("Cache-Control", "no-store")
		c.Next()
		a.noteFetch(c)
	})
	gLink := g.Group(a.subPath)
	gLink.GET("account/usage", func(c *gin.Context) {
		c.Header("Cache-Control", "private, no-store")
		token, ok := strings.CutPrefix(c.GetHeader("Authorization"), "Bearer ")
		if !ok {
			c.Status(401)
			return
		}
		usage, e := service.SubscriberAccount(token)
		if e != nil {
			c.Status(401)
			return
		}
		c.JSON(200, usage)
	})
	gLink.GET(":subid", a.subs)
	gLink.HEAD(":subid", a.subs) // some apps probe the link first
	if a.jsonEnabled {
		gJson := g.Group(a.subJsonPath)
		gJson.GET(":subid", a.subJsons)
		gJson.HEAD(":subid", a.subJsons) // some apps probe the link first
	}
	if a.clashEnabled {
		gClash := g.Group(a.subClashPath)
		gClash.GET(":subid", a.subClashs)
		gClash.HEAD(":subid", a.subClashs) // some apps probe the link first
		a.initLegacyClashRoute(g)
	}
}

// fetchNotes lets tests wait for the last-fetch writes before they swap the database.
var fetchNotes sync.WaitGroup

// noteFetch records that a client app got a subscription; the info page and its data do not count.
func (a *SUBController) noteFetch(c *gin.Context) {
	subId := c.Param("subid")
	if subId == "" || c.Request.Method != http.MethodGet || c.Writer.Status() != http.StatusOK ||
		strings.HasPrefix(c.Writer.Header().Get("Content-Type"), "text/html") || strings.EqualFold(c.Query("format"), "info") {
		return
	}
	fetchNotes.Go(func() { // never holds up the answer
		if err := (&service.InboundService{}).RecordSubFetch(subId, time.Now()); err != nil {
			logger.Warning("sub: last fetch time not saved:", err)
		}
	})
}

// initLegacyClashRoute adds the old-format Clash route, if one is set. A path that
// overlaps another one would make the router panic, so it is skipped instead.
func (a *SUBController) initLegacyClashRoute(g *gin.RouterGroup) {
	path := a.options.ClashLegacyPath
	if path == "" {
		return
	}
	jsonPath := ""
	if a.jsonEnabled {
		jsonPath = a.subJsonPath
	}
	if !strings.HasPrefix(path, "/") || !strings.HasSuffix(path, "/") || strings.ContainsAny(path, ":*") ||
		entity.PathsOverlap(path, "/assets/", a.subPath, jsonPath, a.subClashPath) {
		logger.Warning("sub: legacy Clash path is invalid or overlaps another path, not served:", path)
		return
	}
	gLegacy := g.Group(path)
	gLegacy.GET(":subid", a.subClashLegacy)
	gLegacy.HEAD(":subid", a.subClashLegacy)
}

// servePage renders the info page for a browser (Accept: text/html) or on ?html=1
// and ?view=html, and reports whether it answered. Client apps get the raw body.
func (a *SUBController) servePage(c *gin.Context) bool {
	// ?view=raw is how a browser downloads the body itself
	if strings.EqualFold(c.Query("view"), "raw") {
		return false
	}
	accept := c.GetHeader("Accept")
	if !strings.Contains(strings.ToLower(accept), "text/html") && c.Query("html") != "1" && !strings.EqualFold(c.Query("view"), "html") {
		return false
	}
	if data, ok := a.pageData(c, writeInvalidLink); ok {
		a.writePage(c, data)
	}
	return true
}

// writeInvalidLink tells a person at a browser what the plain "Error!" cannot.
func writeInvalidLink(c *gin.Context) {
	text := "pages.index.subLinkInvalid"
	if v, ok := c.Get("I18n"); ok {
		text = v.(func(locale.I18nType, string, ...string) string)(locale.Web, text)
	}
	c.Data(400, "text/html; charset=utf-8", []byte(`<!DOCTYPE html>
<html lang="`+c.GetString("pageLocale")+`">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex,nofollow">
<title>400</title>
<style>:root { color-scheme:light dark; } body { max-width:32em; margin:20vh auto; padding:0 24px; font:18px/1.7 system-ui,sans-serif; text-align:center; }</style>
</head>
<body><p dir="auto">`+template.HTMLEscapeString(text)+`</p></body>
</html>
`))
}

func writeError(c *gin.Context) {
	c.String(400, "Error!")
}

// writePage renders the admin's template if there is a working one, else the built-in page.
func (a *SUBController) writePage(c *gin.Context, data gin.H) {
	if a.options.ThemeDir != "" {
		data["links"] = data["result"] // the name upstream templates use
		funcs := a.options.ThemeFuncs
		if funcs == nil {
			funcs = locale.ThemeFuncs(c)
		}
		page, err := renderTheme(a.options.ThemeDir, funcs, data)
		if err == nil {
			c.Data(200, "text/html; charset=utf-8", page)
			return
		}
		logger.Warning("sub: custom page template failed, using the built-in page:", err)
	}
	locale.HTML(c, "subpage.html", data)
}

// serveInfo answers ?format=info with what the info page shows, without the links.
func (a *SUBController) serveInfo(c *gin.Context) bool {
	if !strings.EqualFold(c.Query("format"), "info") {
		return false
	}
	if data, ok := a.pageData(c, writeError); ok {
		for _, key := range []string{"result", "title", "cur_ver", "asset_ver", "host", "base_path"} {
			delete(data, key)
		}
		c.JSON(200, data)
	}
	return true
}

// pageData builds what the info page shows. It answers the request itself and
// reports false when there is no such subscription, which notFound answers.
func (a *SUBController) pageData(c *gin.Context, notFound gin.HandlerFunc) (gin.H, bool) {
	subId := c.Param("subid")
	scheme, host, hostWithPort, hostHeader := a.subService.ResolveRequest(c)
	subs, lastOnline, traffic, err := a.subService.GetSubs(subId, host)
	if err != nil || len(subs) == 0 {
		notFound(c)
		return nil, false
	}
	// Build page data in service
	subURL, subJsonURL, subClashURL := a.subService.BuildURLs(scheme, hostWithPort, a.subPath, a.subJsonPath, a.subClashPath, subId)
	if !a.jsonEnabled {
		subJsonURL = ""
	}
	if !a.clashEnabled {
		subClashURL = ""
	}
	// a browser is not one of the registered devices, so it gets no configs
	if restricted, err := (&service.ClientExtrasService{}).DevicesRestricted(subId); err != nil {
		c.String(500, "Error!")
		return nil, false
	} else if restricted {
		subs = nil
	}
	// Get base_path from context (set by middleware)
	basePath, exists := c.Get("base_path")
	if !exists {
		basePath = "/"
	}
	// Add subId to base_path for asset URLs
	basePathStr := basePath.(string)
	if basePathStr == "/" {
		basePathStr = "/" + subId + "/"
	} else {
		// Remove trailing slash if exists, add subId, then add trailing slash
		basePathStr = strings.TrimRight(basePathStr, "/") + "/" + subId + "/"
	}
	var names, dohNames []string
	if len(subs) > 0 && len(a.subJsonService.profiles) > 0 {
		ins, _ := a.subService.exportInbounds(subId, nil)
		for _, p := range a.subJsonService.profiles {
			for _, in := range ins {
				if p.matches(in.Remark) {
					names = append(names, p.Name)
					if p.PrivateDoH {
						dohNames = append(dohNames, p.Name)
					}
					break
				}
			}
		}
	}
	profileNames, _ := json.Marshal(names)
	dnsNames, _ := json.Marshal(dohNames)
	page := a.subService.BuildPageData(subId, hostHeader, traffic, lastOnline, subs, subURL, subJsonURL, subClashURL, basePathStr)
	return gin.H{
		"title":          "subscription.title",
		"cur_ver":        "", // the page is public; admin templates may still name the key
		"asset_ver":      webpkg.AssetVersion(),
		"host":           page.Host,
		"base_path":      page.BasePath,
		"sId":            page.SId,
		"enabled":        page.Enabled,
		"download":       page.Download,
		"upload":         page.Upload,
		"total":          page.Total,
		"used":           page.Used,
		"remained":       page.Remained,
		"expire":         page.Expire,
		"lastOnline":     page.LastOnline,
		"datepicker":     page.Datepicker,
		"downloadByte":   page.DownloadByte,
		"uploadByte":     page.UploadByte,
		"totalByte":      page.TotalByte,
		"exportProfiles": string(profileNames),
		"dohProfiles":    string(dnsNames),
		"trustProfiles":  a.trustProfiles(subId, subs),
		"subUrl":         page.SubUrl,
		"subJsonUrl":     page.SubJsonUrl,
		"subClashUrl":    page.SubClashUrl,
		"announce":       a.subAnnounce,
		"pageStyle":      a.options.PageStyle,
		"pageBrand":      a.subTitle,
		"isOnline":       a.subService.isOnline(subId),
		"result":         page.Result,
	}, true
}

// subs handles HTTP requests for subscription links, returning either HTML page or base64-encoded subscription data.
func (a *SUBController) subs(c *gin.Context) {
	if format, ok := c.GetQuery("export"); ok {
		a.export(c, format)
		return
	}
	if id := c.Query("trust"); id != "" {
		if !a.admitDevice(c, deviceLinks) {
			return
		}
		a.trustDownload(c, id)
		return
	}
	if a.serveInfo(c) || a.servePage(c) || !a.admitDevice(c, deviceLinks) || a.serveByUserAgent(c) {
		return
	}
	subId := c.Param("subid")
	scheme, host, hostWithPort, _ := a.subService.ResolveRequest(c)
	requestSub := *a.subService
	requestSub.sip022 = a.options.SIP022 && !strings.Contains(strings.ToLower(c.GetHeader("User-Agent")), "shadowrocket")
	subs, _, traffic, err := requestSub.GetSubs(subId, host)
	if err != nil || len(subs) == 0 {
		c.String(400, "Error!")
	} else {
		result := ""
		if remark := a.subService.infoRemark(subId); remark != "" {
			result = infoLink(remark) + "\n"
		}
		for _, sub := range subs {
			result += sub + "\n"
		}

		// Add headers
		header := fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", traffic.Up, traffic.Down, traffic.Total, traffic.ExpiryTime/1000)
		profileUrl := a.profileURL(c, scheme, hostWithPort)
		a.ApplyCommonHeaders(c, header, a.updateInterval, a.subTitle, a.subSupportUrl, profileUrl, a.subAnnounce, a.subEnableRouting, a.subRoutingRules)

		// Incy takes its routing profile from the body, and would rank a Routing header above it
		if a.options.IncyRouting != "" && incyAgent.MatchString(c.GetHeader("User-Agent")) {
			result += a.options.IncyRouting + "\n"
			c.Writer.Header().Del("Routing")
			c.Writer.Header().Del("Routing-Enable")
		}

		if a.subEncrypt {
			c.String(200, base64.StdEncoding.EncodeToString([]byte(result)))
		} else {
			c.String(200, result)
		}
	}
}

// subJsons handles HTTP requests for JSON subscription configurations.
func (a *SUBController) subJsons(c *gin.Context) {
	if a.servePage(c) || !a.admitDevice(c, deviceJSON) {
		return
	}
	if !a.tryJson(c) {
		c.String(400, "Error!")
	}
}

// tryJson writes the JSON subscription and reports false, writing nothing, if there is none.
func (a *SUBController) tryJson(c *gin.Context) bool {
	subId := c.Param("subid")
	scheme, host, hostWithPort, _ := a.subService.ResolveRequest(c)
	jsonSub, header, err := a.subJsonService.GetJson(subId, host)
	if err != nil || len(jsonSub) == 0 {
		return false
	}
	profileUrl := a.profileURL(c, scheme, hostWithPort)
	a.ApplyCommonHeaders(c, header, a.updateInterval, a.subTitle, a.subSupportUrl, profileUrl, a.subAnnounce, a.subEnableRouting, a.subRoutingRules)

	c.String(200, jsonSub)
	return true
}

func (a *SUBController) subClashs(c *gin.Context) {
	a.serveClash(c, a.subClashService.GetClash)
}

func (a *SUBController) subClashLegacy(c *gin.Context) {
	a.serveClash(c, a.subClashService.GetClashLegacy)
}

type clashBuilder func(subId, host string) (string, string, error)

func (a *SUBController) serveClash(c *gin.Context, build clashBuilder) {
	if a.servePage(c) || !a.admitDevice(c, deviceClash) {
		return
	}
	if err := a.tryClash(c, build); errors.Is(err, errNoLegacyClashProxies) {
		c.String(422, err.Error())
	} else if err != nil {
		c.String(400, "Error!")
	}
}

var errNoSubscription = errors.New("no subscription")

// tryClash writes the Clash profile; on error it writes nothing.
func (a *SUBController) tryClash(c *gin.Context, build clashBuilder) error {
	subId := c.Param("subid")
	scheme, host, hostWithPort, _ := a.subService.ResolveRequest(c)
	clashSub, header, err := build(subId, host)
	if err == nil && len(clashSub) == 0 {
		err = errNoSubscription
	}
	if err != nil {
		return err
	}
	profileUrl := a.profileURL(c, scheme, hostWithPort)
	a.ApplyCommonHeaders(c, header, a.updateInterval, a.subTitle, a.subSupportUrl, profileUrl, a.subAnnounce, a.subEnableRouting, a.subRoutingRules)
	c.Header("Content-Disposition", "inline; filename=clash.yaml")
	c.Data(200, "application/yaml; charset=utf-8", []byte(clashSub))
	return nil
}

// serveByUserAgent answers the plain sub URL with the format the admin mapped to
// this app. It reports false to leave the usual links answer in place.
func (a *SUBController) serveByUserAgent(c *gin.Context) bool {
	clash := a.clashEnabled && a.options.ClashUserAgent != nil
	json := a.jsonEnabled && a.options.JsonUserAgent != nil
	if !clash && !json {
		return false
	}
	c.Header("Vary", "User-Agent")
	userAgent := c.GetHeader("User-Agent")
	if clash && a.options.ClashUserAgent.MatchString(userAgent) && a.tryClash(c, a.subClashService.GetClash) == nil {
		return true
	}
	return json && a.options.JsonUserAgent.MatchString(userAgent) && a.tryJson(c)
}

// monthEndExpiry reports an expiry at 00:00 on the 1st as the last second of the month
// before, so apps show that date. The real cutoff does not move (upstream c90996ed).
func monthEndExpiry(header string, zone *time.Location) string {
	head, value, found := strings.Cut(header, "expire=")
	expire, err := strconv.ParseInt(value, 10, 64)
	if zone == nil || !found || err != nil || expire <= 0 {
		return header
	}
	at := time.Unix(expire, 0).In(zone)
	// the month check keeps a midnight repeated by a clock change on its own day
	if at.Day() != 1 || at.Hour() != 0 || at.Minute() != 0 || at.Second() != 0 || at.Add(-time.Second).Month() == at.Month() {
		return header
	}
	return head + "expire=" + strconv.FormatInt(expire-1, 10)
}

// profileURL is the web page a client app is told about: the configured one, else
// this subscription's own address unless the admin turned that off.
func (a *SUBController) profileURL(c *gin.Context, scheme, hostWithPort string) string {
	if a.subProfileUrl != "" || a.options.HideProfileUrl {
		return a.subProfileUrl
	}
	return fmt.Sprintf("%s://%s%s", scheme, hostWithPort, c.Request.RequestURI)
}

// ApplyCommonHeaders sets common HTTP headers for subscription responses including user info, update interval, and profile title.
func (a *SUBController) ApplyCommonHeaders(
	c *gin.Context,
	header,
	updateInterval,
	profileTitle string,
	profileSupportUrl string,
	profileUrl string,
	profileAnnounce string,
	profileEnableRouting bool,
	profileRoutingRules string,
) {
	c.Writer.Header().Set("Subscription-Userinfo", monthEndExpiry(header, a.options.MonthEndZone))
	c.Writer.Header().Set("Profile-Update-Interval", updateInterval)

	//Basics
	profileTitle = a.subService.expandTitle(profileTitle, c.Param("subid"))
	if profileTitle != "" {
		c.Writer.Header().Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte(profileTitle)))
	}
	if profileSupportUrl != "" {
		c.Writer.Header().Set("Support-Url", profileSupportUrl)
	}
	if profileUrl != "" {
		c.Writer.Header().Set("Profile-Web-Page-Url", profileUrl)
	}
	if profileAnnounce != "" {
		c.Writer.Header().Set("Announce", "base64:"+base64.StdEncoding.EncodeToString([]byte(profileAnnounce)))
	}

	//Advanced (Happ)
	if a.options.HideSettings {
		c.Writer.Header().Set("Hide-Settings", "1")
	}
	if incyAgent.MatchString(c.GetHeader("User-Agent")) {
		setIncyHeaders(c.Writer.Header(), a.options.IncyHeaders)
	}
	if happAgent.MatchString(c.GetHeader("User-Agent")) {
		setAppHeaders(c.Writer.Header(), happHeaderNames, a.options.HappHeaders, false)
	}
	// the URL itself is never sent: it is replaced even while routing is off
	if a.remoteRouting != nil {
		profileRoutingRules = ""
		if profileEnableRouting {
			profileRoutingRules = a.remoteRouting.get()
		}
	}
	c.Writer.Header().Set("Routing-Enable", strconv.FormatBool(profileEnableRouting))
	if profileRoutingRules != "" {
		c.Writer.Header().Set("Routing", profileRoutingRules)
	}
}
