package web

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEmbeddedPanelFont(t *testing.T) {
	const name = "Vazirmatn-UI-NL-Regular.woff2"
	handler := http.FileServer(http.FS(&wrapAssetsFS{FS: assetsFS}))
	for header, status := range map[string]int{"": 200, "bytes=0-3": 206} {
		req := httptest.NewRequest("GET", "/"+name, nil)
		if header != "" {
			req.Header.Set("Range", header)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != status || w.Header().Get("Content-Type") != "font/woff2" || w.Body.Len() < 4 || w.Body.String()[:4] != "wOF2" || header != "" && w.Body.Len() != 4 {
			t.Fatalf("range %s: %d %v size %d", header, w.Code, w.Header(), w.Body.Len())
		}
	}
}
