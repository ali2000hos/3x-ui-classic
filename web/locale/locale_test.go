package locale

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

// a bad or duplicate key stops the whole panel at start-up
func TestTranslationFilesParse(t *testing.T) {
	files, _ := filepath.Glob("../translation/*.toml")
	if len(files) == 0 {
		t.Fatal("no translation files")
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var messages map[string]any
		if err := toml.Unmarshal(data, &messages); err != nil {
			t.Errorf("%s: %v", file, err)
		}
	}
}
