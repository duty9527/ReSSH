package trayui

import "github.com/egoist/mygo"

const popoverGap = 6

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
