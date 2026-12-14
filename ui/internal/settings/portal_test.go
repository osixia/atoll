package settings

import "testing"

func TestPortalCheckValidate(t *testing.T) {
	for _, c := range []struct {
		check PortalCheck
		ok    bool
	}{
		{PortalCheck{URL: "http://portal.example.org/test", Answer: "ok"}, true},
		// Without an address, nothing is detected: nothing to check.
		{PortalCheck{}, true},
		// A portal cannot intercept HTTPS without failing the certificate.
		{PortalCheck{URL: "https://portal.example.org/test", Answer: "ok"}, false},
		{PortalCheck{URL: "http:///test", Answer: "ok"}, false},
		{PortalCheck{URL: "http://portal.example.org/test", Answer: " "}, false},
	} {
		if err := c.check.Validate(); (err == nil) != c.ok {
			t.Errorf("Validate(%+v) = %v, want ok %t", c.check, err, c.ok)
		}
	}
}
