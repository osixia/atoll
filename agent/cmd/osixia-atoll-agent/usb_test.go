package main

import (
	"bytes"
	"image"
	"image/png"
	"testing"
)

func pngOf(w, h int) []byte {
	var b bytes.Buffer
	_ = png.Encode(&b, image.NewGray(image.Rect(0, 0, w, h)))
	return b.Bytes()
}

func TestImageKind(t *testing.T) {
	for _, c := range []struct {
		name string
		data []byte
		want string
	}{
		{"a PNG", pngOf(64, 32), "image/png"},
		{"an SVG", []byte(`<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><rect width="1" height="1"/></svg>`), "image/svg+xml"},
		{"a PNG too large", pngOf(5000, 1), ""},
		{"an XML that is no SVG", []byte(`<html><body/></html>`), ""},
		{"an SVG cut short", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><rect>`), ""},
		{"a text named logo.png", []byte("PrivateKey = x"), ""},
		{"binary", []byte{0xff, 0xd8, 0xff, 0xe0}, ""},
	} {
		got, err := imageKind(c.data)
		if got != c.want || (c.want == "") != (err != nil) {
			t.Errorf("%s: got %q, %v", c.name, got, err)
		}
	}
}
