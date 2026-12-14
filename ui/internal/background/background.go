// Package background is the picture the person may put behind the waves of
// the interface: the pages, the veils, and the background of the screens
// without islet, never the bars. It comes from a key, outside: it is
// decoded here by the decoders of Go, within bounds, and drawn again as a
// JPEG of this computer, so that WebKit never reads what
// the key gave.
package background

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"net/http"
	"os"
	"path/filepath"
	"sync"

	"github.com/osixia/atoll/ui/internal/personal"
)

const (
	// MaxFile bounds the file read from the key, as osixia-atoll-agent lists it
	// (MaxWallpaper).
	MaxFile = 16 << 20
	// maxSide and maxMemory bound the picture before it is decoded: a small
	// file may announce a huge one. A photo of 50 megapixels fits.
	maxSide   = 12000
	maxMemory = 256 << 20
	// width and height bound the picture drawn again, the size of the
	// largest screens.
	width  = 3840
	height = 2160
	// URL is where the pages ask the picture (Handler).
	URL = "/osixia-atoll/background.jpg"
)

// DefaultPath is where the picture of the person is kept, beside their
// preferences, in their space (ARCHITECTURE.md 2.1).
func DefaultPath() string { return filepath.Join(personal.Space(), "background.jpg") }

// Prepare decodes data, a PNG or JPEG of the key, and draws it again as a
// JPEG of at most width by height, in the proportions of the picture.
func Prepare(data []byte) ([]byte, error) {
	if len(data) > MaxFile {
		return nil, errors.New("picture too large")
	}
	config, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || format != "png" && format != "jpeg" {
		return nil, fmt.Errorf("not a PNG or JPEG picture: %v", err)
	}
	if config.Width < 1 || config.Height < 1 || config.Width > maxSide || config.Height > maxSide || config.Width*config.Height*pixelBytes(config.ColorModel) > maxMemory {
		return nil, errors.New("picture size out of bounds")
	}
	var picture image.Image
	if format == "png" {
		picture, err = png.Decode(bytes.NewReader(data))
	} else {
		picture, err = jpeg.Decode(bytes.NewReader(data))
	}
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := jpeg.Encode(&out, shrink(picture), &jpeg.Options{Quality: 85}); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// pixelBytes is the memory a decoded pixel of model takes: 16 bits a
// channel take twice as much as 8, a JPEG in YCbCr less.
func pixelBytes(model color.Model) int {
	switch model {
	case color.RGBA64Model, color.NRGBA64Model:
		return 8
	case color.Gray16Model, color.GrayModel, color.YCbCrModel:
		return 2
	}
	return 4
}

// shrink draws picture again within width by height, each pixel the average
// of those it covers; a smaller picture keeps its size.
func shrink(picture image.Image) image.Image {
	b := picture.Bounds()
	scale := max(float64(b.Dx())/width, float64(b.Dy())/height, 1)
	w, h := max(int(float64(b.Dx())/scale), 1), max(int(float64(b.Dy())/scale), 1)
	out := image.NewRGBA(image.Rect(0, 0, w, h))
	at := pixels(picture)
	for y := range h {
		y0, y1 := b.Min.Y+y*b.Dy()/h, b.Min.Y+(y+1)*b.Dy()/h
		for x := range w {
			x0, x1 := b.Min.X+x*b.Dx()/w, b.Min.X+(x+1)*b.Dx()/w
			var r, g, bl, n uint64
			for sy := y0; sy < max(y1, y0+1); sy++ {
				for sx := x0; sx < max(x1, x0+1); sx++ {
					cr, cg, cb := at(sx, sy)
					r, g, bl, n = r+uint64(cr), g+uint64(cg), bl+uint64(cb), n+1
				}
			}
			out.SetRGBA(x, y, color.RGBA{uint8(r / n), uint8(g / n), uint8(bl / n), 0xff})
		}
	}
	return out
}

// pixels reads the colour of a pixel of picture, 8 bits a channel: directly
// in the pictures the decoders give, a JPEG or a PNG in colours, without a
// colour of the interface for each, which a photo of millions of pixels
// would make slow.
func pixels(picture image.Image) func(x, y int) (r, g, b uint8) {
	switch p := picture.(type) {
	case *image.YCbCr:
		return func(x, y int) (uint8, uint8, uint8) {
			c := p.COffset(x, y)
			return color.YCbCrToRGB(p.Y[p.YOffset(x, y)], p.Cb[c], p.Cr[c])
		}
	case *image.RGBA:
		return func(x, y int) (uint8, uint8, uint8) {
			i := p.PixOffset(x, y)
			return p.Pix[i], p.Pix[i+1], p.Pix[i+2]
		}
	case *image.NRGBA:
		return func(x, y int) (uint8, uint8, uint8) {
			i := p.PixOffset(x, y)
			a := uint16(p.Pix[i+3])
			return uint8(uint16(p.Pix[i]) * a / 255), uint8(uint16(p.Pix[i+1]) * a / 255), uint8(uint16(p.Pix[i+2]) * a / 255)
		}
	}
	return func(x, y int) (uint8, uint8, uint8) {
		r, g, b, _ := picture.At(x, y).RGBA()
		return uint8(r >> 8), uint8(g >> 8), uint8(b >> 8)
	}
}

// Save keeps picture at path, readable by the account only, in place of the
// former one at once; empty, it removes it.
func Save(path string, picture []byte) error {
	if len(picture) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".background-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(picture)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Handler serves the picture at the path file gives on URL to the pages of
// this process, and passes the other requests to next.
func Handler(file func() string, next http.Handler) http.Handler {
	return HandlerAt(URL, file, next)
}

// OrganizationURL serves the picture of the organisation itself, whatever
// the person shows, for the page of the administration.
const OrganizationURL = "/osixia-atoll/organization-background.jpg"

// served is the last picture served at a url, from path, kept in memory for
// while the space of the person is set aside (Served).
type served struct {
	path string
	data []byte
}

var memo sync.Map

// Served tells whether the picture at path is kept in memory for url: the
// space set aside, only it is served there.
func Served(url, path string) bool {
	m, ok := memo.Load(url)
	return ok && m.(served).path == path
}

// HandlerAt serves the picture file gives at url, as Handler; while the
// space of the person is set aside, the one last served from the same
// file, without reading the space, or none.
func HandlerAt(url string, file func() string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != url {
			if next != nil {
				next.ServeHTTP(w, r)
			} else {
				http.NotFound(w, r)
			}
			return
		}
		path := file()
		if path == "" {
			http.NotFound(w, r)
			return
		}
		var data []byte
		leave, err := personal.Use()
		if err != nil {
			m, ok := memo.Load(url)
			if !ok || m.(served).path != path {
				http.NotFound(w, r)
				return
			}
			data = m.(served).data
		} else {
			data, err = os.ReadFile(path)
			leave()
			if err != nil {
				memo.Delete(url)
				http.NotFound(w, r)
				return
			}
			memo.Store(url, served{path: path, data: data})
		}
		w.Header().Set("Content-Type", "image/jpeg")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(data)
	})
}
