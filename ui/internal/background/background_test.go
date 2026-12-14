package background

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func picture(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.RGBA{uint8(x), uint8(y), 200, 255})
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// A PNG of the key becomes a JPEG of this computer, smaller when it is
// larger than the largest screens, in its proportions.
func TestPrepare(t *testing.T) {
	for _, c := range []struct{ w, h, wantW, wantH int }{{640, 480, 640, 480}, {4800, 1200, 3840, 960}} {
		out, err := Prepare(picture(t, c.w, c.h))
		if err != nil {
			t.Fatal(err)
		}
		config, format, err := image.DecodeConfig(bytes.NewReader(out))
		if err != nil || format != "jpeg" || config.Width != c.wantW || config.Height != c.wantH {
			t.Fatalf("%dx%d: %s %dx%d, %v", c.w, c.h, format, config.Width, config.Height, err)
		}
		if _, err := jpeg.Decode(bytes.NewReader(out)); err != nil {
			t.Fatal(err)
		}
	}
}

// What is not a PNG or JPEG, or announces a huge picture, is refused before
// it is decoded.
func TestPrepareRefuses(t *testing.T) {
	if _, err := Prepare([]byte("<svg xmlns=\"http://www.w3.org/2000/svg\"/>")); err == nil {
		t.Fatal("an SVG accepted")
	}
	// A valid PNG header announcing 60000 by 60000 pixels, with no pixel.
	var b bytes.Buffer
	b.WriteString("\x89PNG\r\n\x1a\n")
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:], 60000)
	binary.BigEndian.PutUint32(ihdr[4:], 60000)
	ihdr[8], ihdr[9] = 8, 2
	chunk := append([]byte("IHDR"), ihdr...)
	_ = binary.Write(&b, binary.BigEndian, uint32(13))
	b.Write(chunk)
	_ = binary.Write(&b, binary.BigEndian, crc32.ChecksumIEEE(chunk))
	if _, err := Prepare(b.Bytes()); err == nil || !strings.Contains(err.Error(), "bounds") {
		t.Fatalf("a huge picture: %v", err)
	}
	if _, err := Prepare(make([]byte, MaxFile+1)); err == nil {
		t.Fatal("a file too large accepted")
	}
}

// The pages get the picture at URL only.
func TestHandler(t *testing.T) {
	path := filepath.Join(t.TempDir(), "background.jpg")
	if err := Save(path, []byte("jpeg")); err != nil {
		t.Fatal(err)
	}
	h := Handler(func() string { return path }, nil)
	for url, want := range map[string]int{URL: http.StatusOK, URL + "?v=3": http.StatusOK, "/osixia-atoll/../preferences.json": http.StatusNotFound, "/other": http.StatusNotFound} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, url, nil))
		if w.Code != want {
			t.Errorf("%s: %d", url, w.Code)
		}
	}
	if err := Save(path, nil); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, URL, nil))
	if w.Code != http.StatusNotFound {
		t.Fatal("removed, still served")
	}
}
