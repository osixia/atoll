package hostsettings

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/osixia/atoll/ui/internal/settings"
)

func TestProbePortal(t *testing.T) {
	for _, c := range []struct {
		name    string
		handler http.HandlerFunc
		portal  bool
	}{
		{"expected answer", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("Osixia Atoll OK\n")) }, false},
		{"redirection to the sign-in page", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://172.16.50.254:8002/index.php?zone=lan", http.StatusFound)
		}, true},
		{"page replaced", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>Connexion</html>")) }, true},
	} {
		server := httptest.NewServer(c.handler)
		if got := probePortal(settings.PortalCheck{URL: server.URL, Answer: "Osixia Atoll OK"}); got != c.portal {
			t.Errorf("%s: probePortal = %t, want %t", c.name, got, c.portal)
		}
		server.Close()
	}
}
