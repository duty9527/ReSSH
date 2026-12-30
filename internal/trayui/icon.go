package trayui

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"math"
)

// TrayIconPNG generates a crisp 32x32 (Retina 16x16pt) PNG icon for the menu bar or system tray
// matching the app's dual-line merge silhouette.
// When template is true (macOS), it renders a monochrome black icon with smooth alpha edges
// so AppKit automatically tints it for light and dark menu bars.
// When template is false (Windows/Linux), it renders the pearl-white squircle badge with the
// emerald dual-line merge glyph, legible on both dark and light taskbars.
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
	// Crisp bold dual-line merge silhouette filling the 32x32 Retina menu bar canvas.
	dMerge := sdfMergeGlyph(fx, fy, 4.2, 11.4, 19.6, 27.8, 9.6, 22.4, 16.0) - 2.35
	alpha := 1 - smoothStep(-0.55, 0.55, dMerge)

	if active {
		// Clean status dot in upper-right open space above the merged stem.
		dDot := math.Hypot(fx-25.2, fy-7.4) - 2.6
		dot := 1 - smoothStep(-0.55, 0.55, dDot)
		alpha = math.Max(alpha, dot)
	}
	return clampUnit(alpha)
}

func sampleColorTrayPixel(fx, fy float64, active bool) color.NRGBA {
	// Pearl-white rounded squircle base matching the macOS/Windows app icon.
	dBox := sdfRoundRect(fx, fy, 16, 16, 13.8, 13.8, 6.8)
	boxA := 1 - smoothStep(-0.6, 0.6, dBox)
	if boxA <= 0 {
		return color.NRGBA{}
	}

	// Pearl-white vertical gradient (#FAFCFF -> #E2E9F2)
	t := clampUnit((fy - 2.2) / 27.6)
	r := lerpF(250, 224, t)
	g := lerpF(252, 232, t)
	b := lerpF(255, 241, t)

	// Delicate slate border so the pearl base remains crisp on light taskbars too.
	rim := 1 - smoothStep(0.0, 1.25, math.Abs(dBox+0.65))
	r = lerpF(r, 152, 0.55*rim)
	g = lerpF(g, 166, 0.55*rim)
	b = lerpF(b, 184, 0.55*rim)

	// Subtle drop shadow directly below the embossed emerald merge glyph.
	dShadow := sdfMergeGlyph(fx, fy-0.75, 6.4, 12.2, 18.8, 25.6, 11.0, 21.0, 16.0) - 1.95
	shadow := (1 - smoothStep(-0.6, 1.3, dShadow)) * 0.22
	r = lerpF(r, 15, shadow)
	g = lerpF(g, 38, shadow)
	b = lerpF(b, 32, shadow)

	// Rich emerald dual-line merge glyph (#087958 -> #034A36 vertical emboss).
	dMerge := sdfMergeGlyph(fx, fy, 6.4, 12.2, 18.8, 25.6, 11.0, 21.0, 16.0) - 1.95
	glyph := 1 - smoothStep(-0.5, 0.5, dMerge)
	if glyph > 0 {
		gt := clampUnit((fy - 9.0) / 14.0)
		gr := lerpF(10, 3, gt)
		gg := lerpF(126, 72, gt)
		gb := lerpF(92, 54, gt)
		// Subtle specular sheen along upper edge of strokes.
		dSpec := sdfMergeGlyph(fx, fy+0.55, 6.4, 12.2, 18.8, 25.6, 11.0, 21.0, 16.0) - 1.15
		spec := (1 - smoothStep(-0.5, 0.7, dSpec)) * 0.25
		gr = lerpF(gr, 52, spec)
		gg = lerpF(gg, 211, spec)
		gb = lerpF(gb, 153, spec)

		r = lerpF(r, gr, glyph)
		g = lerpF(g, gg, glyph)
		b = lerpF(b, gb, glyph)
	}

	// Active connection indicator: bright emerald dot with clean pearl halo in lower-right space.
	if active {
		dx, dy := fx-24.2, fy-24.2
		dist := math.Hypot(dx, dy)
		halo := 1 - smoothStep(-0.5, 0.5, dist-4.2)
		r = lerpF(r, 248, halo)
		g = lerpF(g, 251, halo)
		b = lerpF(b, 255, halo)

		dot := 1 - smoothStep(-0.5, 0.5, dist-3.0)
		r = lerpF(r, 16, dot)
		g = lerpF(g, 196, dot)
		b = lerpF(b, 132, dot)
	}

	return color.NRGBA{
		R: uint8(math.Round(clampUnit(r/255.0) * 255)),
		G: uint8(math.Round(clampUnit(g/255.0) * 255)),
		B: uint8(math.Round(clampUnit(b/255.0) * 255)),
		A: uint8(math.Round(clampUnit(boxA) * 255)),
	}
}

// sdfMergeGlyph computes the unsigned distance to the dual-line merge centerline:
// two parallel horizontal branches on the left (yTop, yBot) from xLeft..xBend0,
// smoothly S-curving over xBend0..xBend1 into a single horizontal stem at yMid from xBend1..xRight.
func sdfMergeGlyph(px, py, xLeft, xBend0, xBend1, xRight, yTop, yBot, yMid float64) float64 {
	// Horizontal branches on left + single stem on right.
	d := sdfSegment(px, py, xLeft, yTop, xBend0, yTop)
	d = math.Min(d, sdfSegment(px, py, xLeft, yBot, xBend0, yBot))
	d = math.Min(d, sdfSegment(px, py, xBend1, yMid, xRight, yMid))

	// Smooth C1 cosine-eased S-curves joining both branches into the center stem.
	const steps = 14
	prevX := xBend0
	prevYT := yTop
	prevYB := yBot
	for i := 1; i <= steps; i++ {
		t := float64(i) / float64(steps)
		ease := 0.5 * (1 - math.Cos(math.Pi*t))
		nx := xBend0 + (xBend1-xBend0)*t
		nyT := yTop + (yMid-yTop)*ease
		nyB := yBot + (yMid-yBot)*ease
		d = math.Min(d, sdfSegment(px, py, prevX, prevYT, nx, nyT))
		d = math.Min(d, sdfSegment(px, py, prevX, prevYB, nx, nyB))
		prevX, prevYT, prevYB = nx, nyT, nyB
	}
	return d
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
