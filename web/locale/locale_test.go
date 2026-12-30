package locale

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/nicksnyder/go-i18n/v2/i18n"
	"github.com/pelletier/go-toml/v2"
	"golang.org/x/text/language"
)

// a bad or duplicate key stops the whole panel at start-up
func TestTranslationFilesParse(t *testing.T) {
	files, _ := filepath.Glob("../translation/*.toml")
	if len(files) == 0 {
		t.Fatal("no translation files")
	}
	bundle := i18n.NewBundle(language.MustParse("en-US"))
	bundle.RegisterUnmarshalFunc("toml", toml.Unmarshal)
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		// Valid TOML can still contain keys reserved by go-i18n.
		if _, err := bundle.ParseMessageFileBytes(data, file); err != nil {
			t.Errorf("%s: %v", file, err)
		}
	}
}

func TestConcurrentPageLanguages(t *testing.T) {
	b := i18n.NewBundle(language.MustParse("en-US"))
	for code, value := range map[string]string{"en-US": "English", "fa-IR": "فارسی", "es-ES": "Español"} {
		b.MustAddMessages(language.MustParse(code), &i18n.Message{ID: "title", Other: value})
	}
	prev := webBundle.Swap(b)
	defer webBundle.Store(prev)
	engine := gin.New()
	engine.SetHTMLTemplate(template.Must(template.New("page").Funcs(template.FuncMap{"i18n": func(string) string { return "wrong" }}).Parse(`{{i18n "title"}} {{.other}} {{.theme}}`)))
	engine.Use(LocalizerMiddleware(engine))
	engine.GET("/", func(c *gin.Context) {
		f := c.MustGet("I18n").(func(I18nType, string, ...string) string)
		theme := ThemeFuncs(c)["i18n"].(func(string, ...string) string)
		HTML(c, "page", gin.H{"other": f(Web, "title"), "theme": theme("title")})
	})
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		for lang, want := range map[string]string{"": "English", "fa-IR": "فارسی", "es-ES": "Español"} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				req := httptest.NewRequest("GET", "/", nil)
				req.Header.Set("Accept-Language", "en-US")
				if lang != "" {
					req.AddCookie(&http.Cookie{Name: "lang", Value: lang})
				}
				w := httptest.NewRecorder()
				engine.ServeHTTP(w, req)
				if w.Code != 200 || w.Body.String() != want+" "+want+" "+want {
					t.Errorf("lang %s: %d %q", lang, w.Code, w.Body.String())
				}
			}()
		}
	}
	wg.Wait()
}
