package trayui

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"math"
)

// TrayIconPNG generates a crisp 32x32 (Retina 16x16pt) PNG icon for the menu bar or system tray.
// When template is true (macOS), it renders a monochrome black icon with smooth alpha edges
// so AppKit automatically tints it for light and dark menu bars.
// When template is false (Windows/Linux), it renders a high-contrast colored badge legible on any taskbar.
func TrayIconPNG(template bool, active bool) []byte {
	const size = 32
	img := image.NewNRGBA(image.Rect(0, 0, size, size))

	for y := 0; y < size; y++ {
		fy := float64(y) + 0.5
		for x := 0; x < size; x++ {
			fx := float64(x) + 0.5
			if template {
				a := sampleTemplateTrayAlpha(fx, fy, active)
				if a > 0 {
					img.SetNRGBA(x, y, color.NRGBA{R: 0, G: 0, B: 0, A: uint8(math.Round(a * 255))})
				}
			} else {
				img.SetNRGBA(x, y, sampleColorTrayPixel(fx, fy, active))
			}
		}
	}

	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

func sampleTemplateTrayAlpha(fx, fy float64, active bool) float64 {
	// Outer rounded terminal frame
	dOuter := sdfRoundRect(fx, fy, 16, 16, 12.5, 11.5, 4.5)
	frameRing := 1 - smoothStep(0.0, 1.1, math.Abs(dOuter)-0.95)

	// Prompt chevron '>'
	dChev := math.Min(
		sdfSegment(fx, fy, 9.0, 11.5, 14.5, 16.0),
		sdfSegment(fx, fy, 14.5, 16.0, 9.0, 20.5),
	) - 1.25
	chev := 1 - smoothStep(-0.5, 0.55, dChev)

	// Multiplex indicator on right: filled dot when active, subtle underscore when idle
	var rightGlyph float64
	if active {
		dDot := math.Hypot(fx-21.0, fy-16.0) - 3.1
		rightGlyph = 1 - smoothStep(-0.5, 0.55, dDot)
	} else {
		dBar := sdfSegment(fx, fy, 17.5, 20.2, 22.8, 20.2) - 1.15
		rightGlyph = 1 - smoothStep(-0.5, 0.55, dBar)
	}

	return clampUnit(math.Max(frameRing, math.Max(chev, rightGlyph)))
}

func sampleColorTrayPixel(fx, fy float64, active bool) color.NRGBA {
	dBox := sdfRoundRect(fx, fy, 16, 16, 13.5, 13.5, 6.0)
	boxA := 1 - smoothStep(-0.55, 0.55, dBox)
	if boxA <= 0 {
		return color.NRGBA{}
	}

	// Dark slate base (#142038 -> #1E293B)
	t := clampUnit((fy - 2.5) / 27.0)
	r := 20 + 10*t
	g := 32 + 12*t
	b := 56 + 10*t

	// Subtle sky-blue rim
	rim := 1 - smoothStep(0.0, 1.3, math.Abs(dBox+0.7))
	r = lerpF(r, 56, 0.45*rim)
	g = lerpF(g, 189, 0.45*rim)
	b = lerpF(b, 248, 0.45*rim)

	// Crisp white chevron '>'
	dChev := math.Min(
		sdfSegment(fx, fy, 8.8, 10.8, 14.8, 16.0),
		sdfSegment(fx, fy, 14.8, 16.0, 8.8, 21.2),
	) - 1.45
	chev := 1 - smoothStep(-0.5, 0.55, dChev)
	r = lerpF(r, 248, chev)
	g = lerpF(g, 250, chev)
	b = lerpF(b, 252, chev)

	// Status indicator dot: emerald when active, sky-blue underscore when idle
	if active {
		dDot := math.Hypot(fx-21.5, fy-16.0) - 3.6
		dot := 1 - smoothStep(-0.5, 0.55, dDot)
		r = lerpF(r, 16, dot)
		g = lerpF(g, 185, dot)
		b = lerpF(b, 129, dot)

		dCore := math.Hypot(fx-21.5, fy-16.0) - 1.35
		core := 1 - smoothStep(-0.5, 0.55, dCore)
		r = lerpF(r, 248, core)
		g = lerpF(g, 250, core)
		b = lerpF(b, 252, core)
	} else {
		dBar := sdfSegment(fx, fy, 17.5, 20.8, 23.2, 20.8) - 1.35
		bar := 1 - smoothStep(-0.5, 0.55, dBar)
		r = lerpF(r, 56, bar)
		g = lerpF(g, 189, bar)
		b = lerpF(b, 248, bar)
	}

	return color.NRGBA{
		R: uint8(math.Round(clampUnit(r/255.0) * 255)),
		G: uint8(math.Round(clampUnit(g/255.0) * 255)),
		B: uint8(math.Round(clampUnit(b/255.0) * 255)),
		A: uint8(math.Round(clampUnit(boxA) * 255)),
	}
}

func clampUnit(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func smoothStep(e0, e1, x float64) float64 {
	t := clampUnit((x - e0) / (e1 - e0))
	return t * t * (3 - 2*t)
}

func lerpF(a, b, t float64) float64 {
	return a + (b-a)*clampUnit(t)
}

func sdfRoundRect(px, py, cx, cy, hw, hh, r float64) float64 {
	qx := math.Abs(px-cx) - (hw - r)
	qy := math.Abs(py-cy) - (hh - r)
	outside := math.Hypot(math.Max(qx, 0), math.Max(qy, 0))
	inside := math.Min(math.Max(qx, qy), 0)
	return outside + inside - r
}

func sdfSegment(px, py, ax, ay, bx, by float64) float64 {
	pax, pay := px-ax, py-ay
	bax, bay := bx-ax, by-ay
	denom := bax*bax + bay*bay
	h := 0.0
	if denom > 0 {
		h = clampUnit((pax*bax + pay*bay) / denom)
	}
	return math.Hypot(pax-bax*h, pay-bay*h)
}
