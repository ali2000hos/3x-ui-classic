package web

import (
	"io/fs"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

// A translation file that does not parse stops the panel from starting.
func TestTranslationsParse(t *testing.T) {
	files, err := fs.Glob(i18nFS, "translation/*.toml")
	if err != nil || len(files) == 0 {
		t.Fatal("no translation files", err)
	}
	for _, f := range files {
		data, err := i18nFS.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := toml.Unmarshal(data, &map[string]any{}); err != nil {
			t.Error(f, err)
		}
	}
}
