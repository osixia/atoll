package main

import (
	"fmt"
	"image/png"
	"io"
	"log"
	"os"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: pixels capture.png")
	}
	f, e := os.Open(os.Args[1])
	if e != nil {
		log.Fatal(e)
	}
	defer f.Close()
	const limit = 16 << 20
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > limit {
		log.Fatal("invalid capture file")
	}
	cfg, e := png.DecodeConfig(io.LimitReader(f, limit))
	if e != nil || cfg.Width != 1920 || cfg.Height != 1080 {
		log.Fatal("expected 1920x1080 PNG")
	}
	if _, e = f.Seek(0, 0); e != nil {
		log.Fatal(e)
	}
	p, e := png.Decode(io.LimitReader(f, limit))
	if e != nil {
		log.Fatal(e)
	}
	var hit [8]int
	for y := 0; y < 1045; y++ {
		for x := 0; x < 1857; x++ {
			r, g, b, _ := p.At(x, y).RGBA()
			j := 1044 - y
			for i := range hit {
				if byte(r) == byte(x+i*25) && byte(g) == byte(j+i*17) && byte(b) == byte(x+j+i*31) {
					hit[i]++
				}
			}
		}
	}
	fmt.Println("matches", hit, "out of", 1857*1045)
	for _, n := range hit {
		if n == 1857*1045 {
			return
		}
	}
	os.Exit(1)
}
