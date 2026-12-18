//go:build ignore

// crop-deksy extracts Deksy mascot crops from the approved identity board.
// Usage: go run ./scripts/crop-deksy.go
package main

import (
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"log"
	"os"
)

type sub interface {
	SubImage(r image.Rectangle) image.Image
}

func main() {
	f, err := os.Open("branding/identity-board.png")
	if err != nil {
		log.Fatal(err)
	}
	img, err := png.Decode(f)
	f.Close()
	if err != nil {
		log.Fatal(err)
	}
	// Each crop is box-downscaled by an integer factor to about twice its display size.
	crops := map[string]struct {
		r      image.Rectangle
		factor int
	}{
		"web/static/assets/brand/deksy-avatar.png": {image.Rect(744, 1134, 842, 1232), 1},
		"web/static/assets/brand/deksy.png":        {image.Rect(572, 66, 1104, 566), 2},
		"web/static/assets/brand/deksy-runner.png": {image.Rect(36, 1320, 162, 1384), 1},
	}
	// Mask the wordmark edge that sits beside Deksy on the board with brand ink.
	rgba := image.NewRGBA(img.Bounds())
	draw.Draw(rgba, rgba.Bounds(), img, image.Point{}, draw.Src)
	ink := image.NewUniform(color.RGBA{0x10, 0x18, 0x20, 0xff})
	draw.Draw(rgba, image.Rect(572, 318, 624, 566), ink, image.Point{}, draw.Src)
	draw.Draw(rgba, image.Rect(572, 296, 592, 318), ink, image.Point{}, draw.Src)
	img = rgba
	for path, c := range crops {
		out, err := os.Create(path)
		if err != nil {
			log.Fatal(err)
		}
		enc := png.Encoder{CompressionLevel: png.BestCompression}
		if err := enc.Encode(out, shrink(img.(sub).SubImage(c.r), c.factor)); err != nil {
			log.Fatal(err)
		}
		out.Close()
		log.Printf("%s %v /%d", path, c.r, c.factor)
	}
}

// shrink averages each factor×factor block into one pixel.
func shrink(src image.Image, factor int) image.Image {
	if factor <= 1 {
		return src
	}
	b := src.Bounds()
	dst := image.NewRGBA(image.Rect(0, 0, b.Dx()/factor, b.Dy()/factor))
	for y := 0; y < dst.Bounds().Dy(); y++ {
		for x := 0; x < dst.Bounds().Dx(); x++ {
			var r, g, bl, a, n uint32
			for dy := 0; dy < factor; dy++ {
				for dx := 0; dx < factor; dx++ {
					pr, pg, pb, pa := src.At(b.Min.X+x*factor+dx, b.Min.Y+y*factor+dy).RGBA()
					r, g, bl, a, n = r+pr, g+pg, bl+pb, a+pa, n+1
				}
			}
			dst.Set(x, y, color.RGBA64{uint16(r / n), uint16(g / n), uint16(bl / n), uint16(a / n)})
		}
	}
	return dst
}
