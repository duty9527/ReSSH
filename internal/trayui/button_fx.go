package trayui

import (
	"math"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

type buttonFXTone uint8

const (
	fxToneNeutral buttonFXTone = iota
	fxTonePrimary
	fxToneDanger
	fxToneAmber
)

const clickFXDuration = 320 * time.Millisecond

var (
	btnHoverTransition = ui.Animate(&ui.Transition{
		Animation: ui.Animation{Duration: 120 * time.Millisecond},
	})

	btnPrimaryHoverGlow = s.LightDark(s.RGBA(16, 185, 129, 0.34), s.RGBA(52, 211, 153, 0.36))
	btnPrimaryPressGlow = s.LightDark(s.RGBA(5, 150, 105, 0.24), s.RGBA(16, 185, 129, 0.26))
	btnNeutralHoverGlow = s.LightDark(s.RGBA(15, 23, 42, 0.10), s.RGBA(110, 231, 183, 0.14))
	btnDangerHoverGlow  = s.LightDark(s.RGBA(244, 63, 94, 0.22), s.RGBA(251, 113, 133, 0.26))
	btnAmberHoverGlow   = s.LightDark(s.RGBA(245, 158, 11, 0.24), s.RGBA(251, 191, 36, 0.26))

	buttonDisabledStyle = s.Disabled(
		s.Cursor(s.CursorDefault),
		s.Opacity(0.50),
	)
)

type buttonFXOptions struct {
	tone         buttonFXTone
	radius       float32
	disabled     bool
	disabledFn   func() bool
	peekDisabled func() bool
}

type buttonFXState struct {
	active  bool
	start   time.Time
	originX float32
	originY float32
	hasPos  bool
	radius  float32
	tone    buttonFXTone
}

func hoverPressedFXStyle(tone buttonFXTone) s.Attr {
	switch tone {
	case fxTonePrimary:
		return s.Of(
			btnHoverTransition,
			s.Hover(s.Shadow(s.BoxShadow{Y: 2, Blur: 10, Color: btnPrimaryHoverGlow})),
			s.Pressed(s.Scale(0.95), s.Shadow(s.BoxShadow{Y: 1, Blur: 4, Color: btnPrimaryPressGlow})),
		)
	case fxToneDanger:
		return s.Of(
			btnHoverTransition,
			s.Hover(s.Shadow(s.BoxShadow{Y: 1, Blur: 8, Color: btnDangerHoverGlow})),
			s.Pressed(s.Scale(0.95)),
		)
	case fxToneAmber:
		return s.Of(
			btnHoverTransition,
			s.Hover(s.Shadow(s.BoxShadow{Y: 1, Blur: 8, Color: btnAmberHoverGlow})),
			s.Pressed(s.Scale(0.95)),
		)
	default:
		return s.Of(
			btnHoverTransition,
			s.Hover(s.Shadow(s.BoxShadow{Y: 1, Blur: 8, Color: btnNeutralHoverGlow})),
			s.Pressed(s.Scale(0.95)),
		)
	}
}

func withButtonFX(el ui.Element, opts buttonFXOptions, onClick func()) ui.Element {
	if opts.disabled {
		return el.
			Disabled(true).
			Style(
				s.Cursor(s.CursorDefault),
				s.Opacity(0.50),
			)
	}

	ctx := ui.Current()
	scaleAnim := ui.NewAnimated(1.0, ui.Snappy)
	fx := &buttonFXState{
		originX: 0.5,
		originY: 0.5,
		radius:  opts.radius,
		tone:    opts.tone,
	}

	isDisabledNow := func() bool {
		if opts.peekDisabled != nil {
			return opts.peekDisabled()
		}
		if opts.disabledFn != nil {
			return opts.disabledFn()
		}
		return false
	}

	if opts.disabledFn != nil {
		el.Disabled(opts.disabledFn)
	}

	el.Style(
		hoverPressedFXStyle(opts.tone),
		buttonDisabledStyle,
		ui.LivePose(ui.AnimatedPose{Scale: scaleAnim}),
	)

	el.OnPointer(func(ev ui.PointerEvent) {
		if ev.Kind != ui.PointerPress || isDisabledNow() {
			return
		}
		b := el.Bounds()
		if b.W > 0 && b.H > 0 {
			fx.originX = clampFXOrigin(ev.X / b.W)
			fx.originY = clampFXOrigin(ev.Y / b.H)
			fx.hasPos = true
		} else {
			fx.originX = 0.5
			fx.originY = 0.5
			fx.hasPos = false
		}
	})

	el.OnClick(func() {
		if isDisabledNow() {
			return
		}
		triggerButtonFX(ctx, el, fx, scaleAnim)
		if onClick != nil {
			onClick()
		}
	})

	el.DrawOver(func(p *ui.Painter, r ui.Rect) {
		drawButtonClickGlow(p, r, fx)
	})

	return el
}

// withDisclosureFX attaches smooth hover/press transitions, spring click rebound,
// and luminous click glow without overwriting an element's existing OnClick handler
// (e.g. ui.CollapsibleBase triggers).
func withDisclosureFX(el ui.Element, tone buttonFXTone, radius float32) ui.Element {
	ctx := ui.Current()
	scaleAnim := ui.NewAnimated(1.0, ui.Snappy)
	fx := &buttonFXState{
		originX: 0.5,
		originY: 0.5,
		radius:  radius,
		tone:    tone,
	}

	el.Style(
		hoverPressedFXStyle(tone),
		ui.LivePose(ui.AnimatedPose{Scale: scaleAnim}),
	)

	el.OnPointer(func(ev ui.PointerEvent) {
		switch ev.Kind {
		case ui.PointerPress:
			b := el.Bounds()
			if b.W > 0 && b.H > 0 {
				fx.originX = clampFXOrigin(ev.X / b.W)
				fx.originY = clampFXOrigin(ev.Y / b.H)
				fx.hasPos = true
			}
		case ui.PointerRelease:
			b := el.Bounds()
			if b.W > 0 && b.H > 0 && ev.X >= 0 && ev.X <= b.W && ev.Y >= 0 && ev.Y <= b.H {
				triggerButtonFX(ctx, el, fx, scaleAnim)
			}
		}
	})

	el.DrawOver(func(p *ui.Painter, r ui.Rect) {
		drawButtonClickGlow(p, r, fx)
	})

	return el
}

func triggerButtonFX(ctx *ui.Context, el ui.Element, fx *buttonFXState, scaleAnim *ui.Animated) {
	if !fx.hasPos {
		fx.originX = 0.5
		fx.originY = 0.5
	}
	fx.hasPos = false
	fx.active = true
	if ctx != nil {
		fx.start = ctx.Now()
	} else {
		fx.start = time.Now()
	}
	if scaleAnim != nil {
		scaleAnim.Play([]ui.Keyframe{
			{At: 0, Value: 0.94},
			{At: 105 * time.Millisecond, Value: 1.025, Ease: ui.EaseOut},
			{At: 220 * time.Millisecond, Value: 1.0, Ease: ui.EaseOut},
		})
	}
	el.Repaint()
}

func clampFXOrigin(v float32) float32 {
	if v < 0.08 {
		return 0.08
	}
	if v > 0.92 {
		return 0.92
	}
	return v
}

func drawButtonClickGlow(p *ui.Painter, r ui.Rect, fx *buttonFXState) {
	if !fx.active || r.W <= 0 || r.H <= 0 {
		return
	}
	elapsed := p.Now().Sub(fx.start)
	if elapsed < 0 {
		elapsed = 0
	}
	if elapsed >= clickFXDuration {
		fx.active = false
		return
	}

	t := float32(elapsed) / float32(clickFXDuration)
	ease := 1 - (1-t)*(1-t)*(1-t)
	fade := (1 - t) * (1 - t)
	dark := p.Theme().Dark

	maxCorner := min(r.W, r.H) / 2
	rad := fx.radius
	if rad <= 0 {
		rad = 6
	}
	if rad > maxCorner {
		rad = maxCorner
	}

	coreColor, midColor, crestColor, sheenColor, borderColor, haloColor := clickFXPalette(fx.tone, dark, fade)

	// Soft luminous outer aura around the button edge.
	p.Shadow(r, rad, 0, 0, 10*fade+4, 1.8*fade, haloColor)

	p.Clip(r, rad, func() {
		if p.ReduceMotion() {
			p.Fill(r, midColor, rad)
			p.Border(r, borderColor, 1.5, rad)
			return
		}

		// 1. Expanding radial light ripple from click origin.
		maxR := float32(math.Hypot(float64(r.W), float64(r.H))) * 0.88
		curR := max(float32(6), maxR*(0.24+0.92*ease))
		p.FillRadialGradient(r, ui.RadialGradient{
			Center: ui.Point{X: fx.originX, Y: fx.originY},
			Radius: curR,
			Stops: []ui.GradientStop{
				{Color: coreColor, At: 0},
				{Color: midColor, At: 0.55},
				{Color: crestColor, At: 0.82},
				{Color: s.Transparent, At: 1},
			},
		}, rad)

		// 2. Crisp diagonal light sheen sweep across the surface.
		sweepX := r.X - r.W*0.35 + r.W*1.7*ease
		sweepW := max(float32(20), r.W*0.42)
		sweepRect := ui.Rect{X: sweepX - sweepW/2, Y: r.Y, W: sweepW, H: r.H}
		p.FillGradient(sweepRect, ui.LinearGradient{
			Angle: 108,
			Stops: []ui.GradientStop{
				{Color: s.Transparent, At: 0},
				{Color: sheenColor, At: 0.5},
				{Color: s.Transparent, At: 1},
			},
		}, 0)

		// 3. Momentary luminous border highlight.
		p.Border(r, borderColor, 1.5, rad)
	})

	p.AnimationFrame()
}

func clickFXPalette(tone buttonFXTone, dark bool, fade float32) (core, mid, crest, sheen, border, halo s.Color) {
	switch tone {
	case fxTonePrimary:
		return s.RGBA(255, 255, 255, 0.58*fade),
			s.RGBA(167, 243, 208, 0.42*fade),
			s.RGBA(255, 255, 255, 0.48*fade),
			s.RGBA(255, 255, 255, 0.40*fade),
			s.RGBA(167, 243, 208, 0.90*fade),
			s.RGBA(16, 185, 129, 0.48*fade)
	case fxToneDanger:
		if dark {
			return s.RGBA(255, 228, 230, 0.40*fade),
				s.RGBA(251, 113, 133, 0.30*fade),
				s.RGBA(251, 113, 133, 0.42*fade),
				s.RGBA(255, 228, 230, 0.28*fade),
				s.RGBA(251, 113, 133, 0.78*fade),
				s.RGBA(244, 63, 94, 0.36*fade)
		}
		return s.RGBA(244, 63, 94, 0.26*fade),
			s.RGBA(244, 63, 94, 0.16*fade),
			s.RGBA(244, 63, 94, 0.32*fade),
			s.RGBA(255, 255, 255, 0.42*fade),
			s.RGBA(244, 63, 94, 0.68*fade),
			s.RGBA(244, 63, 94, 0.30*fade)
	case fxToneAmber:
		if dark {
			return s.RGBA(254, 243, 199, 0.42*fade),
				s.RGBA(251, 191, 36, 0.28*fade),
				s.RGBA(251, 191, 36, 0.42*fade),
				s.RGBA(254, 243, 199, 0.28*fade),
				s.RGBA(251, 191, 36, 0.78*fade),
				s.RGBA(245, 158, 11, 0.34*fade)
		}
		return s.RGBA(245, 158, 11, 0.26*fade),
			s.RGBA(245, 158, 11, 0.16*fade),
			s.RGBA(245, 158, 11, 0.32*fade),
			s.RGBA(255, 255, 255, 0.42*fade),
			s.RGBA(245, 158, 11, 0.68*fade),
			s.RGBA(245, 158, 11, 0.28*fade)
	default:
		if dark {
			return s.RGBA(255, 255, 255, 0.34*fade),
				s.RGBA(110, 231, 183, 0.22*fade),
				s.RGBA(167, 243, 208, 0.34*fade),
				s.RGBA(255, 255, 255, 0.26*fade),
				s.RGBA(110, 231, 183, 0.68*fade),
				s.RGBA(52, 211, 153, 0.28*fade)
		}
		return s.RGBA(16, 185, 129, 0.28*fade),
			s.RGBA(52, 211, 153, 0.16*fade),
			s.RGBA(16, 185, 129, 0.32*fade),
			s.RGBA(255, 255, 255, 0.56*fade),
			s.RGBA(16, 185, 129, 0.66*fade),
			s.RGBA(16, 185, 129, 0.28*fade)
	}
}
