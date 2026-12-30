// Package locale provides internationalization (i18n) support for the 3x-ui web panel,
// including translation loading, localization, and middleware for web and bot interfaces.
package locale

import (
	"embed"
	"html/template"
	"io/fs"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/mhsanaei/3x-ui/v2/logger"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/render"
	"github.com/nicksnyder/go-i18n/v2/i18n"
	"github.com/pelletier/go-toml/v2"
	"golang.org/x/text/language"
)

var (
	webBundle    atomic.Pointer[i18n.Bundle]
	botLocalizer atomic.Pointer[i18n.Localizer]
)

// I18nType represents the type of interface for internationalization.
type I18nType string

const (
	Bot I18nType = "bot" // Bot interface type
	Web I18nType = "web" // Web interface type
)

// SettingService interface defines methods for accessing locale settings.
type SettingService interface {
	GetTgLang() (string, error)
}

// InitLocalizer initializes the internationalization system with embedded translation files.
func InitLocalizer(i18nFS embed.FS, settingService SettingService) error {
	// set default bundle to English
	i18nBundle := i18n.NewBundle(language.MustParse("en-US"))
	i18nBundle.RegisterUnmarshalFunc("toml", toml.Unmarshal)

	// parse files
	if err := parseTranslationFiles(i18nFS, i18nBundle); err != nil {
		return err
	}

	// setup bot locale
	botLang, err := settingService.GetTgLang()
	if err != nil {
		return err
	}

	webBundle.Store(i18nBundle)
	botLocalizer.Store(i18n.NewLocalizer(i18nBundle, botLang))
	return nil
}

// createTemplateData creates a template data map from parameters with optional separator.
func createTemplateData(params []string, separator ...string) map[string]any {
	var sep string = "=="
	if len(separator) > 0 {
		sep = separator[0]
	}

	templateData := make(map[string]any)
	for _, param := range params {
		parts := strings.SplitN(param, sep, 2)
		templateData[parts[0]] = parts[1]
	}

	return templateData
}

// I18n retrieves a localized message for the given key and type.
// It supports both bot and web contexts, with optional template parameters.
// Returns the localized message or an empty string if localization fails.
func I18n(i18nType I18nType, key string, params ...string) string {
	var localizer *i18n.Localizer

	switch i18nType {
	case "bot":
		localizer = botLocalizer.Load()
	case "web":
		if b := webBundle.Load(); b != nil {
			localizer = i18n.NewLocalizer(b, "en-US")
		}
	default:
		logger.Errorf("Invalid type for I18n: %s", i18nType)
		return ""
	}

	return translate(localizer, key, params...)
}

func translate(localizer *i18n.Localizer, key string, params ...string) string {
	templateData := createTemplateData(params)

	if localizer == nil {
		// Fallback to key if localizer not ready; prevents nil panic on pages like sub
		return key
	}

	msg, err := localizer.Localize(&i18n.LocalizeConfig{
		MessageID:    key,
		TemplateData: templateData,
	})
	if err != nil {
		logger.Errorf("Failed to localize message: %v", err)
		return ""
	}

	return msg
}

// Each supported language gets its own immutable template functions. Never
// cache by a raw language header, which can have unbounded distinct values.
func LocalizerMiddleware(engine *gin.Engine) gin.HandlerFunc {
	bundle := webBundle.Load()
	if bundle == nil {
		bundle = i18n.NewBundle(language.MustParse("en-US"))
		bundle.RegisterUnmarshalFunc("toml", toml.Unmarshal)
		if err := loadTranslationsFromDisk(bundle); err != nil {
			logger.Warning("i18n lazy load failed:", err)
		}
	}
	tags := bundle.LanguageTags()
	matcher := language.NewMatcher(tags)
	localizers := make([]*i18n.Localizer, len(tags))
	var views []func() render.HTMLRender
	for i, tag := range tags {
		l := i18n.NewLocalizer(bundle, tag.String())
		localizers[i] = l
		views = append(views, sync.OnceValue(func() render.HTMLRender {
			funcs := template.FuncMap{"i18n": webFunc(l)}
			switch r := engine.HTMLRender.(type) {
			case render.HTMLProduction:
				r.Template = template.Must(r.Template.Clone()).Funcs(funcs)
				return r
			case render.HTMLDebug:
				r.FuncMap = funcs
				return r
			default:
				return r
			}
		}))
	}
	return func(c *gin.Context) {
		lang, err := c.Cookie("lang")
		if err != nil {
			lang = c.GetHeader("Accept-Language")
		}
		_, idx := language.MatchStrings(matcher, lang)
		l := localizers[idx]
		c.Set("pageLocale", tags[idx].String())
		c.Set("localizer", l)
		c.Set("I18n", func(_ I18nType, key string, params ...string) string { return translate(l, key, params...) })
		c.Set("localizedView", views[idx])
		c.Next()
	}
}

func webFunc(l *i18n.Localizer) func(string, ...string) string {
	return func(key string, params ...string) string { return translate(l, key, params...) }
}

func ThemeFuncs(c *gin.Context) template.FuncMap {
	if v, ok := c.Get("localizer"); ok {
		return template.FuncMap{"i18n": webFunc(v.(*i18n.Localizer))}
	}
	return nil
}

func HTML(c *gin.Context, name string, data gin.H) {
	if view, ok := c.Get("localizedView"); ok {
		data["pageLocale"] = c.GetString("pageLocale")
		c.Render(200, view.(func() render.HTMLRender)().Instance(name, data))
		return
	}
	c.HTML(200, name, data)
}

// loadTranslationsFromDisk attempts to load translation files from "web/translation" using the local filesystem.
func loadTranslationsFromDisk(bundle *i18n.Bundle) error {
	root := os.DirFS("web")
	return fs.WalkDir(root, "translation", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, err := fs.ReadFile(root, path)
		if err != nil {
			return err
		}
		_, err = bundle.ParseMessageFileBytes(data, path)
		return err
	})
}

// parseTranslationFiles parses embedded translation files and adds them to the i18n bundle.
func parseTranslationFiles(i18nFS embed.FS, i18nBundle *i18n.Bundle) error {
	err := fs.WalkDir(i18nFS, "translation",
		func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}

			if d.IsDir() {
				return nil
			}

			data, err := i18nFS.ReadFile(path)
			if err != nil {
				return err
			}

			_, err = i18nBundle.ParseMessageFileBytes(data, path)
			return err
		})
	if err != nil {
		return err
	}

	return nil
}
