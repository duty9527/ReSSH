package trayui

import "github.com/egoist/mygo/ui"

// Crisp 16x16 vector icons parsed once at package init.
// ui.Icon tints them automatically with the inherited TextColor.
var (
	svgBrandMerge = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M2.2 4.8H5.4C7.2 4.8 7.8 8 9.8 8H13.8"/><path d="M2.2 11.2H5.4C7.2 11.2 7.8 8 9.8 8"/></svg>`))
	svgPlus = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round"><line x1="8" y1="2.8" x2="8" y2="13.2"/><line x1="2.8" y1="8" x2="13.2" y2="8"/></svg>`))

	svgMinus = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><line x1="3.4" y1="8" x2="12.6" y2="8"/></svg>`))

	svgSettings = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="8" r="2.2"/><path d="M13.2 9.6a1.1 1.1 0 0 0 .22 1.2l.04.04a1.3 1.3 0 1 1-1.84 1.84l-.04-.04a1.1 1.1 0 0 0-1.2-.22 1.1 1.1 0 0 0-.66 1v.11a1.3 1.3 0 1 1-2.6 0v-.06a1.1 1.1 0 0 0-.72-1 1.1 1.1 0 0 0-1.2.22l-.04.04a1.3 1.3 0 1 1-1.84-1.84l.04-.04a1.1 1.1 0 0 0 .22-1.2 1.1 1.1 0 0 0-1-.66H2.5a1.3 1.3 0 1 1 0-2.6h.06a1.1 1.1 0 0 0 1-.72 1.1 1.1 0 0 0-.22-1.2l-.04-.04a1.3 1.3 0 1 1 1.84-1.84l.04.04a1.1 1.1 0 0 0 1.2.22h.05a1.1 1.1 0 0 0 .66-1V2.5a1.3 1.3 0 1 1 2.6 0v.06a1.1 1.1 0 0 0 .66 1 1.1 1.1 0 0 0 1.2-.22l.04-.04a1.3 1.3 0 1 1 1.84 1.84l-.04.04a1.1 1.1 0 0 0-.22 1.2v.05a1.1 1.1 0 0 0 1 .66h.11a1.3 1.3 0 1 1 0 2.6h-.06a1.1 1.1 0 0 0-1 .66Z"/></svg>`))

	svgSearch = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.55" stroke-linecap="round"><circle cx="7" cy="7" r="4.4"/><line x1="10.4" y1="10.4" x2="13.7" y2="13.7"/></svg>`))

	svgServer = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2.6" width="12" height="4.4" rx="1.3"/><rect x="2" y="9" width="12" height="4.4" rx="1.3"/><circle cx="4.6" cy="4.8" r="0.75" fill="currentColor" stroke="none"/><circle cx="4.6" cy="11.2" r="0.75" fill="currentColor" stroke="none"/></svg>`))

	svgGitHub = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="currentColor"><path fill-rule="evenodd" d="M8 1C4.13 1 1 4.13 1 8c0 3.1 2.01 5.72 4.79 6.65.35.06.48-.15.48-.34 0-.17-.01-.72-.01-1.31-1.95.42-2.36-.83-2.36-.83-.32-.81-.78-1.02-.78-1.02-.64-.44.05-.43.05-.43.7.05 1.07.72 1.07.72.63 1.07 1.64.76 2.04.58.06-.45.24-.76.44-.94-1.56-.18-3.19-.78-3.19-3.47 0-.77.27-1.39.72-1.88-.07-.18-.31-.89.07-1.86 0 0 .59-.19 1.93.72a6.7 6.7 0 0 1 3.5 0c1.34-.91 1.93-.72 1.93-.72.38.97.14 1.68.07 1.86.45.49.72 1.11.72 1.88 0 2.7-1.64 3.29-3.2 3.46.25.22.48.64.48 1.3 0 .94-.01 1.7-.01 1.93 0 .19.13.41.48.34A7.01 7.01 0 0 0 15 8c0-3.87-3.13-7-7-7Z"/></svg>`))

	svgTerminal = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><polyline points="3.2 4.8 6.8 8 3.2 11.2"/><line x1="8.2" y1="11.2" x2="12.8" y2="11.2"/></svg>`))

	svgKey = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="5.4" cy="8" r="2.7"/><path d="M8.1 8H14"/><path d="M11.8 8v2.2"/><path d="M9.8 8v1.6"/></svg>`))

	svgLink = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M9.5 3h3.5v3.5"/><path d="M13 3L7.5 8.5"/><path d="M11.5 9.2V12a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V5.5a1 1 0 0 1 1-1h2.8"/></svg>`))

	svgClose = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round"><line x1="4.2" y1="4.2" x2="11.8" y2="11.8"/><line x1="11.8" y1="4.2" x2="4.2" y2="11.8"/></svg>`))

	svgBack = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><polyline points="9.8 3.5 5.2 8 9.8 12.5"/></svg>`))

	svgChevronRight = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><polyline points="6.2 3.8 10.4 8 6.2 12.2"/></svg>`))

	svgChevronDown = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><polyline points="3.8 6.2 8 10.4 12.2 6.2"/></svg>`))

	svgLock = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="7" width="10" height="7" rx="1.8"/><path d="M5.2 7V5.2a2.8 2.8 0 0 1 5.6 0V7"/></svg>`))

	svgShield = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M8 2.2 13 4.2v3.7c0 3.1-2.1 5.3-5 6.1-2.9-.8-5-3-5-6.1V4.2L8 2.2Z"/></svg>`))

	svgAlert = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="8" r="5.8"/><line x1="8" y1="5" x2="8" y2="8.4"/><circle cx="8" cy="11" r="0.7" fill="currentColor" stroke="none"/></svg>`))

	svgPlug = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round"><path d="M10.8 2.6 8.6 4.8"/><path d="M13.4 5.2 11.2 7.4"/><path d="M7.6 3.8 12.2 8.4l-1.9 1.9a3.25 3.25 0 0 1-4.6 0 3.25 3.25 0 0 1 0-4.6l1.9-1.9Z"/><path d="M5.7 10.3 2.8 13.2"/></svg>`))

	svgPower = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><line x1="8" y1="2.3" x2="8" y2="7.4"/><path d="M4.6 4.4a5 5 0 1 0 6.8 0"/></svg>`))

	svgEdit = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round"><path d="M11.4 2.6a1.45 1.45 0 0 1 2.05 2.05L6.2 11.9l-2.9.8.8-2.9 7.3-7.2Z"/></svg>`))

	svgPin = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round"><path d="M5.2 2.4h5.6l-.65 3.1 2.05 1.75v1.05H3.8V7.25L5.85 5.5 5.2 2.4Z"/><line x1="8" y1="8.3" x2="8" y2="13.7"/></svg>`))

	svgFolder = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round"><path d="M2.1 4.4c0-.77.63-1.4 1.4-1.4h2.7l1.4 1.6h4.9c.77 0 1.4.63 1.4 1.4v5.5c0 .77-.63 1.4-1.4 1.4h-9c-.77 0-1.4-.63-1.4-1.4V4.4Z"/></svg>`))

	svgTriangleRight = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 12" fill="currentColor"><path d="M3.5 2.2 9.2 6 3.5 9.8Z"/></svg>`))

	svgTriangleDown = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 12" fill="currentColor"><path d="M2.2 3.5 9.8 3.5 6 9.2Z"/></svg>`))

	svgCheck = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><polyline points="3.2 8.4 6.5 11.7 12.8 4.8"/></svg>`))

	svgArrowUp = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><line x1="8" y1="12.5" x2="8" y2="3.5"/><polyline points="4.3 7.2 8 3.5 11.7 7.2"/></svg>`))
)
