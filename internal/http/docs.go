package handler

import (
	"net/http"
	"os"
	"path/filepath"
	"runtime"
)

// docsHandler serves the Swagger UI HTML page.
func docsHandler() http.Handler {
	html := `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <meta name="description" content="Glow Auth API"/>
  <title>Glow Auth API — Swagger UI</title>
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css"/>
</head>
<body>
<div id="swagger-ui"></div>
<script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js" crossorigin></script>
<script>
  window.onload = () => {
    SwaggerUIBundle({
      url: "/openapi.yaml",
      dom_id: '#swagger-ui',
      presets: [SwaggerUIBundle.presets.apis, SwaggerUIBundle.SwaggerUIStandalonePreset],
      layout: "BaseLayout",
    });
  };
</script>
</body>
</html>`

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(html))
	})
}

// openapiHandler serves the OpenAPI YAML spec from the api/ directory.
func openapiHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Resolve api/openapi.yaml relative to the project root.
		_, filename, _, _ := runtime.Caller(0)
		// internal/http/docs.go → ../../api/openapi.yaml
		specPath := filepath.Join(filepath.Dir(filename), "..", "..", "api", "openapi.yaml")

		data, err := os.ReadFile(specPath)
		if err != nil {
			http.Error(w, "openapi spec not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(data)
	}
}
