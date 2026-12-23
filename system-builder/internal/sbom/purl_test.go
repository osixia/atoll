package sbom

import (
	"encoding/json"
	"testing"
)

func TestLibraryPURL(t *testing.T) {
	for _, tc := range []struct{ pkg, group, name, version, want string }{
		{"", "go", "example.org/Lib/Mod", "v1.0+incompatible", "pkg:golang/example.org/lib/mod@v1.0%2Bincompatible"},
		{"", "go", "stdlib", "go1.26", "pkg:golang/golang.org/stdlib@go1.26"},
		{"", "npm", "@example/Lib", "1.2+test", "pkg:npm/%40example/Lib@1.2%2Btest"},
		{"", "npm", "example", "1", "pkg:npm/example@1"},
		{"osixia-atoll-vm-net", "vm", "osixia-atoll", "1+dev", "pkg:generic/osixia/osixia-atoll@1%2Bdev"},
		{"osixia-atoll-vm-net", "vm", "libstdc++6:amd64", "1:2+1", "pkg:deb/debian/libstdc%2B%2B6@1:2%2B1?arch=amd64&distro=forky"},
		{"osixia-atoll-vm-portal", "vm", "example:all", "1", "pkg:deb/debian/example@1?arch=all&distro=trixie"},
	} {
		c, err := Library(tc.pkg, tc.group, tc.name, tc.version)
		if err != nil || c.PURL != tc.want {
			t.Errorf("%s: got %q, %v, want %q", tc.name, c.PURL, err, tc.want)
		}
	}
	if _, err := Library("osixia-atoll-vm-net", "vm", "libexample", "1"); err == nil {
		t.Fatal("VM package without architecture accepted")
	}
}

func TestSystemPURL(t *testing.T) {
	tree := t.TempDir()
	listing := atollLine + "installed\tostree\t1\tamd64\tostree\t1\n"
	for _, name := range []string{"libostree-1-1", "ostree-boot"} {
		listing += "installed\t" + name + "\t1+osixia1\tamd64\tostree\t1+osixia1\n"
	}
	data, err := System(tree, "1", listing, true)
	if err != nil {
		t.Fatal(err)
	}
	var b Document
	if err := json.Unmarshal(data, &b); err != nil {
		t.Fatal(err)
	}
	for _, c := range b.Components {
		vendor, v := "osixia", "1%2Bosixia1"
		switch c.Name {
		case "ostree":
			vendor, v = "debian", "1"
		case "osixia-atoll-ui":
			v = "1.2"
		}
		if c.PURL != "pkg:deb/"+vendor+"/"+c.Name+"@"+v+"?arch=amd64&distro=forky" {
			t.Error(c.PURL)
		}
	}
	inv := New("application", "osixia-atoll-ui", "1.2")
	inv.Components = []Component{{Type: "library", Group: "npm", Name: "example", Version: "1", PURL: "pkg:npm/example@2"}}
	data, err = inv.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	writeInventory(t, tree, "osixia-atoll-ui", data)
	if _, err := System(tree, "1", atollLine, false); err == nil {
		t.Fatal("wrong PURL accepted")
	}
}
