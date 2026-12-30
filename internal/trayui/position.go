package trayui

import "github.com/egoist/mygo"

const (
	popoverGap       = 6
	minPopoverHeight = 256
	maxPopoverHeight = 560
)

// computePopoverHeight estimates the ideal popover window height for the current
// page and visible host counts, clamped to [minPopoverHeight, maxPopoverHeight]
// so short lists stay compact while long lists scroll inside the ScrollView.
func computePopoverHeight(mode pageMode, activeCount, idleCount int, hasPrompt bool, isWin bool, customTerminal bool, muxMissing bool, advancedOpen ...bool) int {
	adv := len(advancedOpen) > 0 && advancedOpen[0]
	var h int
	switch mode {
	case pageGuide:
		if isWin {
			h = maxPopoverHeight
		} else if adv {
			h = 540
		} else {
			h = 468
		}
	case pageHostForm:
		if adv {
			h = 472
		} else {
			h = 352
		}
	case pageImport:
		h = maxPopoverHeight
	case pageSettings:
		if isWin {
			if adv {
				h = maxPopoverHeight
			} else {
				h = 532
			}
		} else {
			h = 476
		}
		if customTerminal {
			h += 44
		}
	default:
		// Vertical padding (30) + header (28) + gap (12) + search (36) + gap (12) + footer (36)
		const baseChrome = 154
		extra := 0
		if !isWin && muxMissing {
			extra = 48
		}
		if activeCount == 0 && idleCount == 0 {
			h = baseChrome + extra + 92
		} else {
			body := 0
			if activeCount > 0 {
				// Section header (20) + gap (8) + active cards (58 each + 8 gap between cards)
				body += 28 + activeCount*58 + max(0, activeCount-1)*8
			}
			if activeCount > 0 && idleCount > 0 {
				body += 14
			}
			if idleCount > 0 {
				// Section header (20) + gap (4) + flat hairline rows (54 each)
				body += 24 + idleCount*54
			}
			h = baseChrome + extra + body + 6
		}
	}

	if hasPrompt && h < 360 {
		h = 360
	}
	if h < minPopoverHeight {
		h = minPopoverHeight
	}
	if h > maxPopoverHeight {
		h = maxPopoverHeight
	}
	return h
}

// computePopoverPosition calculates the screen position for the frameless popover
// relative to the tray icon's bounds and its display's work area.
// It handles top macOS menu bars, bottom Windows taskbars, left/right vertical taskbars,
// and returns centered=true when bounds are empty (Linux panels or Windows overflow tray).
func computePopoverPosition(anchor, winBounds, workArea mygo.Rectangle) (x, y int, centered bool) {
	if anchor.Width <= 0 || anchor.Height <= 0 {
		return 0, 0, true
	}
	w := winBounds.Width
	h := winBounds.Height
	if w <= 0 {
		w = defaultPopoverWidth
	}
	if h <= 0 {
		h = defaultPopoverHeight
	}

	if workArea.Width <= 0 || workArea.Height <= 0 {
		x = anchor.X + (anchor.Width-w)/2
		y = anchor.Y + anchor.Height + popoverGap
		return x, y, false
	}

	// Detect left or right vertical taskbar when the tray icon sits outside the horizontal work area.
	if anchor.X+anchor.Width <= workArea.X+2 {
		// Left vertical taskbar
		x = anchor.X + anchor.Width + popoverGap
		y = anchor.Y + (anchor.Height-h)/2
	} else if anchor.X >= workArea.X+workArea.Width-2 {
		// Right vertical taskbar
		x = anchor.X - w - popoverGap
		y = anchor.Y + (anchor.Height-h)/2
	} else {
		// Top menu bar or bottom taskbar
		x = anchor.X + (anchor.Width-w)/2
		y = anchor.Y + anchor.Height + popoverGap
		if y+h > workArea.Y+workArea.Height {
			y = anchor.Y - h - popoverGap
		}
	}

	maxX := workArea.X + max(0, workArea.Width-w)
	maxY := workArea.Y + max(0, workArea.Height-h)
	x = max(workArea.X, min(x, maxX))
	y = max(workArea.Y, min(y, maxY))
	return x, y, false
}

// clampWindowPosition clamps a user-positioned window's top-left (x, y) so it
// stays within workArea when workArea has positive dimensions.
func clampWindowPosition(x, y, width, height int, workArea mygo.Rectangle) (int, int) {
	if workArea.Width <= 0 || workArea.Height <= 0 {
		return x, y
	}
	if width <= 0 {
		width = defaultPopoverWidth
	}
	if height <= 0 {
		height = defaultPopoverHeight
	}
	maxX := workArea.X + max(0, workArea.Width-width)
	maxY := workArea.Y + max(0, workArea.Height-height)
	return max(workArea.X, min(x, maxX)), max(workArea.Y, min(y, maxY))
}
