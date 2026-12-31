package service

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/util/random"
	"github.com/mhsanaei/3x-ui/v2/util/reflect_util"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"gorm.io/gorm"
)

//go:embed config.json
var xrayTemplateConfig string

var defaultValueMap = map[string]string{
	"xrayTemplateConfig":          xrayTemplateConfig,
	"webListen":                   "",
	"ipLimitAllowlist":            "",
	"webDomain":                   "",
	"webPort":                     "2053",
	"webCertFile":                 "",
	"webKeyFile":                  "",
	"secret":                      random.Seq(32),
	"webBasePath":                 cmp.Or(os.Getenv("XUI_INIT_WEB_BASE_PATH"), "/"), // until one is saved
	"sessionMaxAge":               "360",
	"pageSize":                    "25",
	"expireDiff":                  "0",
	"trafficDiff":                 "0",
	"remarkModel":                 "-ieo",
	"timeLocation":                "Local",
	"tgBotEnable":                 "false",
	"tgBotToken":                  "",
	"tgBotProxy":                  "",
	"tgBotAPIServer":              "",
	"tgBotChatId":                 "",
	"tgRunTime":                   "@daily",
	"tgBotBackup":                 "false",
	"tgBotLoginNotify":            "true",
	"tgCpu":                       "80",
	"tgMemory":                    "0",
	"smtpHost":                    "",
	"smtpPort":                    "587",
	"smtpUsername":                "",
	"smtpPassword":                "",
	"smtpFrom":                    "",
	"smtpTo":                      "",
	"smtpEncryption":              "starttls",
	"smtpEvents":                  "",
	"webhookUrl":                  "",
	"webhookEvents":               "",
	"discordBotToken":             "",
	"discordChannelId":            "",
	"discordEvents":               "",
	"trafficAlertMB":              "0",
	"trafficAlertMinutes":         "60",
	"outboundDownThreshold":       "0",
	"tgBotInvite":                 "false",
	"panelOutbound":               "",
	"tgLang":                      "en-US",
	"trustedProxies":              "",
	"loginMaxFailures":            "0",
	"webHstsDays":                 "0",
	"webMaxConnsPerIP":            "0",
	"subRateLimit":                "0",
	"webStrictOrigin":             "false",
	"tgBotRestrictUnknown":        "false",
	"subJsonLocalOnly":            "false",
	"mcpEnabled":                  "false",
	"webSecurityHeaders":          "false",
	"apiToken":                    "",
	"apiTokens":                   "",
	"twoFactorEnable":             "false",
	"twoFactorToken":              "",
	"subEnable":                   "true",
	"subJsonEnable":               "false",
	"subTitle":                    "",
	"subSupportUrl":               "",
	"subProfileUrl":               "",
	"subAnnounce":                 "",
	"subEnableRouting":            "true",
	"subRoutingRules":             "",
	"subIncyEnableRouting":        "false",
	"subIncyRoutingRules":         "",
	"subIncyHeaders":              "",
	"subPageStyle":                "",
	"subThemeDir":                 "",
	"subListen":                   "",
	"subPort":                     "2096",
	"subPath":                     "/sub/",
	"subDomain":                   "",
	"subCertFile":                 "",
	"subKeyFile":                  "",
	"subUpdates":                  "12",
	"subEncrypt":                  "true",
	"subShowInfo":                 "true",
	"subInfoNode":                 "false",
	"subExpireInclusive":          "false",
	"subRemarkTemplate":           "",
	"subHappHeaders":              "",
	"happLinkEnable":              "false",
	"subHideSettings":             "false",
	"subHideProfileUrl":           "false",
	"subURI":                      "",
	"subJsonPath":                 "/json/",
	"subJsonURI":                  "",
	"subClashEnable":              "true",
	"subClashPath":                "/clash/",
	"subClashURI":                 "",
	"subClashLegacyPath":          "",
	"subClashUserAgentRegex":      "",
	"subJsonUserAgentRegex":       "",
	"subJsonFragment":             "",
	"subJsonNoises":               "",
	"subJsonMux":                  "",
	"subJsonRules":                "",
	"subJsonBalancer":             "",
	"subSIP022":                   "false",
	"subJsonProfiles":             "",
	"subJsonDns":                  "",
	"subJsonFinalMask":            "",
	"subClashRules":               "",
	"datepicker":                  "gregorian",
	"warp":                        "",
	"warpRotateDays":              "0",
	"warpRotatedAt":               "0",
	"warpScanDevice":              "",
	"exitTestDailyMB":             "500",
	"exitTestUsed":                "",
	"exitDirectHint":              "true",
	"nord":                        "",
	"externalTrafficInformEnable": "false",
	"externalTrafficInformURI":    "",
	"externalTrafficInformEvery":  "0",
	"restartXrayOnClientDisable":  "true",
	"periodicResetKeepUsage":      "false",
	"publicIpRefreshMinutes":      "5",
	"publicIpv6Disabled":          "false",
	"publicIpv4Override":          "",
	"publicIpv6Override":          "",
	"subExcludeInbounds":          "",
	"subTrackLastFetch":           "false",
	"xrayOutboundTestUrl":         "https://www.google.com/generate_204",

	// LDAP defaults
	"ldapEnable":            "false",
	"ldapHost":              "",
	"ldapPort":              "389",
	"ldapUseTLS":            "false",
	"ldapInsecureTLS":       "false",
	"ldapBindDN":            "",
	"ldapPassword":          "",
	"ldapBaseDN":            "",
	"ldapUserFilter":        "(objectClass=person)",
	"ldapUserAttr":          "mail",
	"ldapVlessField":        "vless_enabled",
	"ldapSyncCron":          "@every 1m",
	"ldapFlagField":         "",
	"ldapTruthyValues":      "true,1,yes,on",
	"ldapInvertFlag":        "false",
	"ldapInboundTags":       "",
	"ldapAutoCreate":        "false",
	"ldapAutoDelete":        "false",
	"ldapDefaultTotalGB":    "0",
	"ldapDefaultExpiryDays": "0",
	"ldapDefaultLimitIP":    "0",
}

// SettingService provides business logic for application settings management.
// It handles configuration storage, retrieval, and validation for all system settings.
type SettingService struct{}

func (s *SettingService) GetDefaultJSONConfig() (any, error) {
	var jsonData any
	err := json.Unmarshal([]byte(xrayTemplateConfig), &jsonData)
	if err != nil {
		return nil, err
	}
	return jsonData, nil
}

func (s *SettingService) GetAllSetting() (*entity.AllSetting, error) {
	db := database.GetDB()
	settings := make([]*model.Setting, 0)
	err := db.Model(model.Setting{}).Not("key = ?", "xrayTemplateConfig").Find(&settings).Error
	if err != nil {
		return nil, err
	}
	allSetting := &entity.AllSetting{}
	t := reflect.TypeFor[entity.AllSetting]()
	v := reflect.ValueOf(allSetting).Elem()
	fields := reflect_util.GetFields(t)

	setSetting := func(key, value string) (err error) {
		defer func() {
			panicErr := recover()
			if panicErr != nil {
				err = errors.New(fmt.Sprint(panicErr))
			}
		}()

		var found bool
		var field reflect.StructField
		for _, f := range fields {
			if f.Tag.Get("json") == key {
				field = f
				found = true
				break
			}
		}

		if !found {
			// Some settings are automatically generated, no need to return to the front end to modify the user
			return nil
		}

		fieldV := v.FieldByName(field.Name)
		switch t := fieldV.Interface().(type) {
		case int:
			n, err := strconv.ParseInt(orDefault(key, value), 10, 64)
			if err != nil {
				return err
			}
			fieldV.SetInt(n)
		case string:
			fieldV.SetString(value)
		case bool:
			fieldV.SetBool(orDefault(key, value) == "true")
		default:
			return common.NewErrorf("unknown field %v type %v", key, t)
		}
		return
	}

	keyMap := map[string]bool{}
	for _, setting := range settings {
		err := setSetting(setting.Key, setting.Value)
		if err != nil {
			return nil, err
		}
		keyMap[setting.Key] = true
	}

	for key, value := range defaultValueMap {
		if keyMap[key] {
			continue
		}
		err := setSetting(key, value)
		if err != nil {
			return nil, err
		}
	}

	return allSetting, nil
}

func (s *SettingService) ResetSettings() error {
	db := database.GetDB()
	err := db.Where("1 = 1").Delete(model.Setting{}).Error
	if err != nil {
		return err
	}
	return db.Model(model.User{}).
		Where("1 = 1").Error
}

func (s *SettingService) getSetting(key string) (*model.Setting, error) {
	db := database.GetDB()
	setting := &model.Setting{}
	err := db.Model(model.Setting{}).Where("key = ?", key).First(setting).Error
	if err != nil {
		return nil, err
	}
	return setting, nil
}

func (s *SettingService) saveSetting(key string, value string) error {
	setting, err := s.getSetting(key)
	db := database.GetDB()
	if database.IsNotFound(err) {
		return db.Create(&model.Setting{
			Key:   key,
			Value: value,
		}).Error
	} else if err != nil {
		return err
	}
	setting.Key = key
	setting.Value = value
	return db.Save(setting).Error
}

// orDefault replaces a stored empty value of a number or switch, which cannot be parsed.
func orDefault(key, stored string) string {
	if stored == "" {
		return defaultValueMap[key]
	}
	return stored
}

func (s *SettingService) getString(key string) (string, error) {
	setting, err := s.getSetting(key)
	if database.IsNotFound(err) {
		value, ok := defaultValueMap[key]
		if !ok {
			return "", common.NewErrorf("key <%v> not in defaultValueMap", key)
		}
		return value, nil
	} else if err != nil {
		return "", err
	}
	return setting.Value, nil
}

func (s *SettingService) setString(key string, value string) error {
	return s.saveSetting(key, value)
}

func (s *SettingService) getBool(key string) (bool, error) {
	str, err := s.getString(key)
	if err != nil {
		return false, err
	}
	return strconv.ParseBool(orDefault(key, str))
}

func (s *SettingService) setBool(key string, value bool) error {
	return s.setString(key, strconv.FormatBool(value))
}

func (s *SettingService) getInt(key string) (int, error) {
	str, err := s.getString(key)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(orDefault(key, str))
}

func (s *SettingService) setInt(key string, value int) error {
	return s.setString(key, strconv.Itoa(value))
}

// privateDialRule is the part of config.json only new installs start with.
const privateDialRule = `,
        "firewall": [
          {
            "action": "block",
            "ip": [
              "geoip:private"
            ]
          }
        ]`

// GetXrayConfigTemplate returns the stored template, or the built-in one this install began with.
func (s *SettingService) GetXrayConfigTemplate() (string, error) {
	if _, err := s.getSetting("xrayTemplateConfig"); database.IsNotFound(err) && !database.BlocksPrivateDial() {
		return strings.Replace(xrayTemplateConfig, privateDialRule, "", 1), nil
	}
	return s.getString("xrayTemplateConfig")
}

// GetExitTestDailyMB is how much speed tests of exits may download in a day.
func (s *SettingService) GetExitTestDailyMB() (int, error) {
	return s.getInt("exitTestDailyMB")
}

func (s *SettingService) SetExitTestDailyMB(mb int) error {
	if mb < 0 || mb > 1<<20 {
		return common.NewError("daily test traffic out of range:", mb)
	}
	return s.setInt("exitTestDailyMB", mb)
}

// GetExitDirectHint tells whether the panel may still point out that traffic leaves with the
// server's own address.
func (s *SettingService) GetExitDirectHint() (bool, error) { return s.getBool("exitDirectHint") }

func (s *SettingService) HideExitDirectHint() error { return s.setBool("exitDirectHint", false) }

func (s *SettingService) GetXrayOutboundTestUrl() (string, error) {
	return s.getString("xrayOutboundTestUrl")
}

func (s *SettingService) SetXrayOutboundTestUrl(url string) error {
	return s.setString("xrayOutboundTestUrl", url)
}

func (s *SettingService) GetListen() (string, error) {
	return s.getString("webListen")
}

func (s *SettingService) SetListen(ip string) error {
	return s.setString("webListen", ip)
}

func (s *SettingService) GetWebDomain() (string, error) {
	return s.getString("webDomain")
}

func (s *SettingService) GetTgBotToken() (string, error) {
	return s.getString("tgBotToken")
}

func (s *SettingService) SetTgBotToken(token string) error {
	return s.setString("tgBotToken", token)
}

func (s *SettingService) GetTgBotProxy() (string, error) {
	return s.getString("tgBotProxy")
}

func (s *SettingService) SetTgBotProxy(token string) error {
	return s.setString("tgBotProxy", token)
}

func (s *SettingService) GetTgBotAPIServer() (string, error) {
	return s.getString("tgBotAPIServer")
}

func (s *SettingService) SetTgBotAPIServer(token string) error {
	return s.setString("tgBotAPIServer", token)
}

func (s *SettingService) GetTgBotChatId() (string, error) {
	return s.getString("tgBotChatId")
}

func (s *SettingService) SetTgBotChatId(chatIds string) error {
	return s.setString("tgBotChatId", chatIds)
}

func (s *SettingService) GetTgbotEnabled() (bool, error) {
	return s.getBool("tgBotEnable")
}

func (s *SettingService) SetTgbotEnabled(value bool) error {
	return s.setBool("tgBotEnable", value)
}

func (s *SettingService) GetTgbotRuntime() (string, error) {
	return s.getString("tgRunTime")
}

func (s *SettingService) SetTgbotRuntime(time string) error {
	return s.setString("tgRunTime", time)
}

func (s *SettingService) GetTgBotBackup() (bool, error) {
	return s.getBool("tgBotBackup")
}

func (s *SettingService) GetTgBotLoginNotify() (bool, error) {
	return s.getBool("tgBotLoginNotify")
}

func (s *SettingService) GetTgCpu() (int, error) {
	return s.getInt("tgCpu")
}

func (s *SettingService) GetTgMemory() (int, error) {
	return s.getInt("tgMemory")
}

func (s *SettingService) GetTgLang() (string, error) {
	return s.getString("tgLang")
}

// GetTrustedProxies is the list of reverse proxies whose forwarded headers are believed.
func (s *SettingService) GetTrustedProxies() (string, error) {
	return s.getString("trustedProxies")
}

// GetLoginMaxFailures is failed logins of one address and username allowed per 15 minutes, 0 is off.
func (s *SettingService) GetLoginMaxFailures() (int, error) {
	return s.getInt("loginMaxFailures")
}

// GetWebHstsDays is how long browsers are told to use only HTTPS for the panel, 0 is off.
func (s *SettingService) GetWebHstsDays() (int, error) {
	return s.getInt("webHstsDays")
}

// GetWebMaxConnsPerIP is open panel connections allowed per address, 0 is off.
func (s *SettingService) GetWebMaxConnsPerIP() (int, error) {
	return s.getInt("webMaxConnsPerIP")
}

// GetSubRateLimit is subscription requests of one address allowed per minute, 0 is off.
func (s *SettingService) GetSubRateLimit() (int, error) {
	return s.getInt("subRateLimit")
}

// GetWebStrictOrigin is require the live connection to come from the same scheme, host and port.
func (s *SettingService) GetWebStrictOrigin() (bool, error) {
	return s.getBool("webStrictOrigin")
}

func (s *SettingService) GetMCPEnabled() (bool, error) { return s.getBool("mcpEnabled") }

// GetWebSecurityHeaders is send the browser security headers and refuse writes another site sends.
func (s *SettingService) GetWebSecurityHeaders() (bool, error) {
	return s.getBool("webSecurityHeaders")
}

// GetSubJsonLocalOnly is open the JSON subscription's local proxy on the device only.
func (s *SettingService) GetSubJsonLocalOnly() (bool, error) {
	return s.getBool("subJsonLocalOnly")
}

// GetTgBotRestrictUnknown is limit unknown Telegram accounts and ignore non-admins in groups.
func (s *SettingService) GetTgBotRestrictUnknown() (bool, error) {
	return s.getBool("tgBotRestrictUnknown")
}

func (s *SettingService) GetTwoFactorEnable() (bool, error) {
	return s.getBool("twoFactorEnable")
}

func (s *SettingService) SetTwoFactorEnable(value bool) error {
	return s.setBool("twoFactorEnable", value)
}

func (s *SettingService) GetTwoFactorToken() (string, error) {
	return s.getString("twoFactorToken")
}

func (s *SettingService) SetTwoFactorToken(value string) error {
	return s.setString("twoFactorToken", value)
}

func (s *SettingService) GetPort() (int, error) {
	return s.getInt("webPort")
}

func (s *SettingService) SetPort(port int) error {
	return s.setInt("webPort", port)
}

func (s *SettingService) SetCertFile(webCertFile string) error {
	return s.setString("webCertFile", webCertFile)
}

func (s *SettingService) GetCertFile() (string, error) {
	return s.getString("webCertFile")
}

func (s *SettingService) SetKeyFile(webKeyFile string) error {
	return s.setString("webKeyFile", webKeyFile)
}

func (s *SettingService) GetKeyFile() (string, error) {
	return s.getString("webKeyFile")
}

func (s *SettingService) GetExpireDiff() (int, error) {
	return s.getInt("expireDiff")
}

func (s *SettingService) GetTrafficDiff() (int, error) {
	return s.getInt("trafficDiff")
}

func (s *SettingService) GetSessionMaxAge() (int, error) {
	return s.getInt("sessionMaxAge")
}

func (s *SettingService) GetRemarkModel() (string, error) {
	return s.getString("remarkModel")
}

func (s *SettingService) GetSecret() ([]byte, error) {
	return sessionSecret(false)
}

// RotateSecret replaces the key that signs session cookies, which signs everyone out
// once the panel restarts.
func (s *SettingService) RotateSecret() error {
	_, err := sessionSecret(true)
	return err
}

func (s *SettingService) SetBasePath(basePath string) error {
	if !strings.HasPrefix(basePath, "/") {
		basePath = "/" + basePath
	}
	if !strings.HasSuffix(basePath, "/") {
		basePath += "/"
	}
	return s.setString("webBasePath", basePath)
}

func (s *SettingService) GetBasePath() (string, error) {
	basePath, err := s.getString("webBasePath")
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(basePath, "/") {
		basePath = "/" + basePath
	}
	if !strings.HasSuffix(basePath, "/") {
		basePath += "/"
	}
	return basePath, nil
}

func (s *SettingService) GetTimeLocation() (*time.Location, error) {
	l, err := s.getString("timeLocation")
	if err != nil {
		return nil, err
	}
	location, err := time.LoadLocation(l)
	if err != nil {
		defaultLocation := defaultValueMap["timeLocation"]
		logger.Errorf("location <%v> not exist, using default location: %v", l, defaultLocation)
		location, err = time.LoadLocation(defaultLocation)
		if err != nil {
			logger.Errorf("failed to load default location, using UTC: %v", err)
			return time.UTC, nil
		}
		return location, nil
	}
	return location, nil
}

func (s *SettingService) GetSubEnable() (bool, error) {
	return s.getBool("subEnable")
}

func (s *SettingService) GetSubJsonEnable() (bool, error) {
	return s.getBool("subJsonEnable")
}

func (s *SettingService) GetSubTitle() (string, error) {
	return s.getString("subTitle")
}

func (s *SettingService) GetSubSupportUrl() (string, error) {
	return s.getString("subSupportUrl")
}

func (s *SettingService) GetSubProfileUrl() (string, error) {
	return s.getString("subProfileUrl")
}

func (s *SettingService) GetSubAnnounce() (string, error) {
	return s.getString("subAnnounce")
}

func (s *SettingService) GetSubEnableRouting() (bool, error) {
	return s.getBool("subEnableRouting")
}

func (s *SettingService) GetSubRoutingRules() (string, error) {
	return s.getString("subRoutingRules")
}

func (s *SettingService) GetSubListen() (string, error) {
	return s.getString("subListen")
}

func (s *SettingService) GetSubPort() (int, error) {
	return s.getInt("subPort")
}

// RandomizeSubPaths replaces the guessable default paths of a new install.
func (s *SettingService) RandomizeSubPaths() error {
	for _, key := range []string{"subPath", "subJsonPath", "subClashPath"} {
		if err := s.setString(key, "/"+random.Seq(18)+"/"); err != nil {
			return err
		}
	}
	return nil
}

func (s *SettingService) GetSubPath() (string, error) {
	return s.getString("subPath")
}

func (s *SettingService) GetSubJsonPath() (string, error) {
	return s.getString("subJsonPath")
}

func (s *SettingService) GetSubDomain() (string, error) {
	return s.getString("subDomain")
}

func (s *SettingService) SetSubCertFile(subCertFile string) error {
	return s.setString("subCertFile", subCertFile)
}

func (s *SettingService) GetSubCertFile() (string, error) {
	return s.getString("subCertFile")
}

func (s *SettingService) SetSubKeyFile(subKeyFile string) error {
	return s.setString("subKeyFile", subKeyFile)
}

func (s *SettingService) GetSubKeyFile() (string, error) {
	return s.getString("subKeyFile")
}

func (s *SettingService) GetSubUpdates() (string, error) {
	return s.getString("subUpdates")
}

func (s *SettingService) GetSubEncrypt() (bool, error) {
	return s.getBool("subEncrypt")
}

func (s *SettingService) GetIpLimitAllowlist() (string, error) {
	return s.getString("ipLimitAllowlist")
}

func (s *SettingService) GetSubHideProfileUrl() (bool, error) {
	return s.getBool("subHideProfileUrl")
}

func (s *SettingService) GetSubHideSettings() (bool, error) {
	return s.getBool("subHideSettings")
}

func (s *SettingService) GetSubShowInfo() (bool, error) {
	return s.getBool("subShowInfo")
}

func (s *SettingService) GetPageSize() (int, error) {
	return s.getInt("pageSize")
}

func (s *SettingService) GetSubURI() (string, error) {
	return s.getString("subURI")
}

func (s *SettingService) GetSubJsonURI() (string, error) {
	return s.getString("subJsonURI")
}

func (s *SettingService) GetSubClashEnable() (bool, error) {
	return s.getBool("subClashEnable")
}

func (s *SettingService) GetSubClashPath() (string, error) {
	return s.getString("subClashPath")
}

func (s *SettingService) GetSubClashLegacyPath() (string, error) {
	return s.getString("subClashLegacyPath")
}

func (s *SettingService) GetSubClashUserAgentRegex() (string, error) {
	return s.getString("subClashUserAgentRegex")
}

func (s *SettingService) GetSubJsonUserAgentRegex() (string, error) {
	return s.getString("subJsonUserAgentRegex")
}

func (s *SettingService) GetSubInfoNode() (bool, error) {
	return s.getBool("subInfoNode")
}

func (s *SettingService) GetSubIncyEnableRouting() (bool, error) {
	return s.getBool("subIncyEnableRouting")
}

func (s *SettingService) GetSubIncyRoutingRules() (string, error) {
	return s.getString("subIncyRoutingRules")
}

func (s *SettingService) GetSubIncyHeaders() (string, error) {
	return s.getString("subIncyHeaders")
}

func (s *SettingService) GetSubPageStyle() (string, error) { return s.getString("subPageStyle") }

func (s *SettingService) GetSubThemeDir() (string, error) {
	return s.getString("subThemeDir")
}

func (s *SettingService) GetSubClashURI() (string, error) {
	return s.getString("subClashURI")
}

func (s *SettingService) GetSubJsonFragment() (string, error) {
	return s.getString("subJsonFragment")
}

func (s *SettingService) GetSubJsonNoises() (string, error) {
	return s.getString("subJsonNoises")
}

func (s *SettingService) GetSubJsonMux() (string, error) {
	return s.getString("subJsonMux")
}

func (s *SettingService) GetSubJsonRules() (string, error) {
	return s.getString("subJsonRules")
}

func (s *SettingService) GetSubClashRules() (string, error) {
	return s.getString("subClashRules")
}

func (s *SettingService) GetSubJsonFinalMask() (string, error) {
	return s.getString("subJsonFinalMask")
}

func (s *SettingService) GetSubSIP022() (bool, error) { return s.getBool("subSIP022") }

func (s *SettingService) GetSubJsonProfiles() (string, error) { return s.getString("subJsonProfiles") }

func (s *SettingService) GetSubJsonDns() (string, error) {
	return s.getString("subJsonDns")
}

func (s *SettingService) GetSubJsonBalancer() (string, error) {
	return s.getString("subJsonBalancer")
}

func (s *SettingService) GetDatepicker() (string, error) {
	return s.getString("datepicker")
}

func (s *SettingService) GetWarp() (string, error) {
	return s.getString("warp")
}

func (s *SettingService) SetWarp(data string) error {
	return s.setString("warp", data)
}

func (s *SettingService) GetNord() (string, error) {
	return s.getString("nord")
}

func (s *SettingService) SetNord(data string) error {
	return s.setString("nord", data)
}

func (s *SettingService) GetExternalTrafficInformEnable() (bool, error) {
	return s.getBool("externalTrafficInformEnable")
}

func (s *SettingService) SetExternalTrafficInformEnable(value bool) error {
	return s.setBool("externalTrafficInformEnable", value)
}

func (s *SettingService) GetExternalTrafficInformURI() (string, error) {
	return s.getString("externalTrafficInformURI")
}

func (s *SettingService) SetExternalTrafficInformURI(InformURI string) error {
	return s.setString("externalTrafficInformURI", InformURI)
}

// GetPeriodicResetKeepUsage reports whether scheduled inbound resets keep client usage.
func (s *SettingService) GetPeriodicResetKeepUsage() (bool, error) {
	return s.getBool("periodicResetKeepUsage")
}

// GetExternalTrafficInformEvery is the least number of seconds between traffic reports.
func (s *SettingService) GetExternalTrafficInformEvery() (int, error) {
	return s.getInt("externalTrafficInformEvery")
}

func (s *SettingService) GetSubTrackLastFetch() (bool, error) {
	return s.getBool("subTrackLastFetch")
}

// GetSubExcludeInbounds lists the inbound IDs left out of subscriptions.
func (s *SettingService) GetSubExcludeInbounds() (string, error) {
	return s.getString("subExcludeInbounds")
}

func (s *SettingService) GetRestartXrayOnClientDisable() (bool, error) {
	return s.getBool("restartXrayOnClientDisable")
}

func (s *SettingService) SetRestartXrayOnClientDisable(value bool) error {
	return s.setBool("restartXrayOnClientDisable", value)
}

// GetIpLimitEnable needs a source of client addresses: the access log, or the core's
// online statistics when switched on in the Xray settings.
func (s *SettingService) GetIpLimitEnable() (bool, error) {
	if template, err := s.GetXrayConfigTemplate(); err == nil {
		config := &xray.Config{}
		if json.Unmarshal([]byte(template), config) == nil && tracksOnlineIPs(config.Policy) {
			return true, nil
		}
	}
	return s.GetAccessLogEnable()
}

// GetAccessLogEnable says whether there is an access log for the log viewer to read.
func (s *SettingService) GetAccessLogEnable() (bool, error) {
	accessLogPath, err := xray.GetAccessLogPath()
	if err != nil {
		return false, err
	}
	return (accessLogPath != "none" && accessLogPath != ""), nil
}

// GetLdapEnable returns whether LDAP is enabled.
func (s *SettingService) GetLdapEnable() (bool, error) {
	return s.getBool("ldapEnable")
}

func (s *SettingService) GetLdapHost() (string, error) {
	return s.getString("ldapHost")
}

func (s *SettingService) GetLdapPort() (int, error) {
	return s.getInt("ldapPort")
}

func (s *SettingService) GetLdapUseTLS() (bool, error) {
	return s.getBool("ldapUseTLS")
}

func (s *SettingService) GetLdapInsecureTLS() (bool, error) {
	return s.getBool("ldapInsecureTLS")
}

func (s *SettingService) GetLdapBindDN() (string, error) {
	return s.getString("ldapBindDN")
}

func (s *SettingService) GetLdapPassword() (string, error) {
	return s.getString("ldapPassword")
}

func (s *SettingService) GetLdapBaseDN() (string, error) {
	return s.getString("ldapBaseDN")
}

func (s *SettingService) GetLdapUserFilter() (string, error) {
	return s.getString("ldapUserFilter")
}

func (s *SettingService) GetLdapUserAttr() (string, error) {
	return s.getString("ldapUserAttr")
}

func (s *SettingService) GetLdapVlessField() (string, error) {
	return s.getString("ldapVlessField")
}

func (s *SettingService) GetLdapSyncCron() (string, error) {
	return s.getString("ldapSyncCron")
}

func (s *SettingService) GetLdapFlagField() (string, error) {
	return s.getString("ldapFlagField")
}

func (s *SettingService) GetLdapTruthyValues() (string, error) {
	return s.getString("ldapTruthyValues")
}

func (s *SettingService) GetLdapInvertFlag() (bool, error) {
	return s.getBool("ldapInvertFlag")
}

func (s *SettingService) GetLdapInboundTags() (string, error) {
	return s.getString("ldapInboundTags")
}

func (s *SettingService) GetLdapAutoCreate() (bool, error) {
	return s.getBool("ldapAutoCreate")
}

func (s *SettingService) GetLdapAutoDelete() (bool, error) {
	return s.getBool("ldapAutoDelete")
}

func (s *SettingService) GetLdapDefaultTotalGB() (int, error) {
	return s.getInt("ldapDefaultTotalGB")
}

func (s *SettingService) GetLdapDefaultExpiryDays() (int, error) {
	return s.getInt("ldapDefaultExpiryDays")
}

func (s *SettingService) GetLdapDefaultLimitIP() (int, error) {
	return s.getInt("ldapDefaultLimitIP")
}

func (s *SettingService) UpdateAllSetting(allSetting *entity.AllSetting) error {
	if err := s.checkSharedCertificates(allSetting); err != nil {
		return err
	}
	if err := allSetting.CheckValid(); err != nil {
		return err
	}

	v := reflect.ValueOf(allSetting).Elem()
	t := reflect.TypeFor[entity.AllSetting]()
	fields := reflect_util.GetFields(t)

	// one transaction, so a save is all or nothing and costs one fsync instead of one per field
	// The rows are read first: a transaction that reads and then writes gets "database is
	// locked" at once when another writer is busy, instead of waiting for it.
	var rows []*model.Setting
	if err := database.GetDB().Order("id").Find(&rows).Error; err != nil {
		return err
	}
	return database.GetDB().Transaction(func(tx *gorm.DB) error {
		byKey := make(map[string]*model.Setting, len(rows))
		for _, row := range rows {
			if byKey[row.Key] == nil { // the lowest id, as getSetting reads it
				byKey[row.Key] = row
			}
		}
		for _, field := range fields {
			key := field.Tag.Get("json")
			value := fmt.Sprint(v.FieldByName(field.Name).Interface())
			row := byKey[key]
			if row == nil {
				row = &model.Setting{Key: key}
			} else if row.Value == value {
				continue
			}
			row.Value = value
			if err := tx.Save(row).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *SettingService) GetDefaultXrayConfig() (any, error) {
	var jsonData any
	err := json.Unmarshal([]byte(xrayTemplateConfig), &jsonData)
	if err != nil {
		return nil, err
	}
	return jsonData, nil
}

func extractHostname(host string) string {
	h, _, err := net.SplitHostPort(host)
	// Err is not nil means host does not contain port
	if err != nil {
		h = host
	}

	ip := net.ParseIP(h)
	// If it's not an IP, return as is
	if ip == nil {
		return h
	}

	// If it's an IPv4, return as is
	if ip.To4() != nil {
		return h
	}

	// IPv6 needs bracketing
	return "[" + h + "]"
}

func (s *SettingService) GetDefaultSettings(host string) (any, error) {
	type settingFunc func() (any, error)
	settings := map[string]settingFunc{
		"expireDiff":      func() (any, error) { return s.GetExpireDiff() },
		"trafficDiff":     func() (any, error) { return s.GetTrafficDiff() },
		"pageSize":        func() (any, error) { return s.GetPageSize() },
		"defaultCert":     func() (any, error) { return s.GetCertFile() },
		"defaultKey":      func() (any, error) { return s.GetKeyFile() },
		"tgBotEnable":     func() (any, error) { return s.GetTgbotEnabled() },
		"subEnable":       func() (any, error) { return s.GetSubEnable() },
		"subJsonEnable":   func() (any, error) { return s.GetSubJsonEnable() },
		"subClashEnable":  func() (any, error) { return s.GetSubClashEnable() },
		"subTitle":        func() (any, error) { return s.GetSubTitle() },
		"subURI":          func() (any, error) { return s.GetSubURI() },
		"happLinkEnable":  func() (any, error) { return s.GetHappLinkEnable() },
		"subJsonURI":      func() (any, error) { return s.GetSubJsonURI() },
		"subClashURI":     func() (any, error) { return s.GetSubClashURI() },
		"remarkModel":     func() (any, error) { return s.GetRemarkModel() },
		"datepicker":      func() (any, error) { return s.GetDatepicker() },
		"ipLimitEnable":   func() (any, error) { return s.GetIpLimitEnable() },
		"accessLogEnable": func() (any, error) { return s.GetAccessLogEnable() },
	}

	result := make(map[string]any)

	for key, fn := range settings {
		value, err := fn()
		if err != nil {
			return "", err
		}
		result[key] = value
	}

	subEnable := result["subEnable"].(bool)
	subJsonEnable := false
	if v, ok := result["subJsonEnable"]; ok {
		if b, ok2 := v.(bool); ok2 {
			subJsonEnable = b
		}
	}
	subClashEnable := false
	if v, ok := result["subClashEnable"]; ok {
		if b, ok2 := v.(bool); ok2 {
			subClashEnable = b
		}
	}
	if (subEnable && result["subURI"].(string) == "") || (subJsonEnable && result["subJsonURI"].(string) == "") || (subClashEnable && result["subClashURI"].(string) == "") {
		subURI := ""
		subTitle, _ := s.GetSubTitle()
		subPort, _ := s.GetSubPort()
		subPath, _ := s.GetSubPath()
		subJsonPath, _ := s.GetSubJsonPath()
		subClashPath, _ := s.GetSubClashPath()
		subDomain, _ := s.GetSubDomain()
		subKeyFile, _ := s.GetSubKeyFile()
		subCertFile, _ := s.GetSubCertFile()
		subTLS := false
		if subKeyFile != "" && subCertFile != "" {
			subTLS = true
		}
		if subDomain == "" {
			subDomain = extractHostname(host)
		}
		if subTLS {
			subURI = "https://"
		} else {
			subURI = "http://"
		}
		if (subPort == 443 && subTLS) || (subPort == 80 && !subTLS) {
			subURI += subDomain
		} else {
			subURI += fmt.Sprintf("%s:%d", subDomain, subPort)
		}
		if subEnable && result["subURI"].(string) == "" {
			result["subURI"] = subURI + subPath
		}
		if result["subTitle"].(string) == "" {
			result["subTitle"] = subTitle
		}
		if subJsonEnable && result["subJsonURI"].(string) == "" {
			result["subJsonURI"] = subURI + subJsonPath
		}
		if subClashEnable && result["subClashURI"].(string) == "" {
			result["subClashURI"] = subURI + subClashPath
		}
	}

	return result, nil
}

func (s *SettingService) GetSubExpireInclusive() (bool, error) {
	return s.getBool("subExpireInclusive")
}

func (s *SettingService) GetSubRemarkTemplate() (string, error) {
	return s.getString("subRemarkTemplate")
}

func (s *SettingService) GetSubHappHeaders() (string, error) {
	return s.getString("subHappHeaders")
}

func (s *SettingService) GetHappLinkEnable() (bool, error) {
	return s.getBool("happLinkEnable")
}
