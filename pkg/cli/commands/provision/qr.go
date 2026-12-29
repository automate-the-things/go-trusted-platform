// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package provision

import (
	"image/color"
	"os"
	"strings"

	"github.com/boombuler/barcode/qr"
	"golang.org/x/term"
)

// qrQuietZone is the light margin a scanner needs around the code, in modules.
const qrQuietZone = 4

// generateQRText returns the console text that shows a session's URL: the URL
// as a QR code of block characters and, below it, as text. The code holds the
// URL and nothing else. A terminal of fewer than the needed columns gets the
// URL alone, because a wrapped or cut code cannot be scanned; so does a URL
// too long for a code. A width of 0 is unknown and gets the code.
func generateQRText(provisionURL string, width int) string {
	const rule = "========================================\n"

	var b strings.Builder
	b.WriteString(rule)
	b.WriteString("  DEVICE PROVISIONING\n")
	b.WriteString(rule)
	b.WriteString("\n")
	if code := drawQR(provisionURL, width); code != "" {
		b.WriteString("Scan this code to provision the device:\n\n")
		b.WriteString(code)
		b.WriteString("\n")
	}
	b.WriteString("Open this URL to provision the device:\n\n")
	b.WriteString("  ")
	b.WriteString(provisionURL)
	b.WriteString("\n\n")
	b.WriteString(rule)
	return b.String()
}

// drawQR draws content as a QR code, two modules to a character, or returns ""
// when there is nothing to draw, it does not fit a code or the code does not
// fit width. Light modules are the drawn ones, so the code has its right
// colours on the dark background of a console. Level L keeps it small enough
// for one: nothing damages a code on a screen.
func drawQR(content string, width int) string {
	if content == "" {
		return ""
	}
	code, err := qr.Encode(content, qr.L, qr.Auto)
	if err != nil {
		return ""
	}
	size := code.Bounds().Dx()
	if width > 0 && width < size+2*qrQuietZone {
		return ""
	}

	light := func(x, y int) bool {
		if x < 0 || y < 0 || x >= size || y >= size {
			return true
		}
		return code.At(x, y) != color.Black
	}
	var b strings.Builder
	for y := -qrQuietZone; y < size+qrQuietZone; y += 2 {
		for x := -qrQuietZone; x < size+qrQuietZone; x++ {
			switch upper, lower := light(x, y), light(x, y+1); {
			case upper && lower:
				b.WriteRune('█')
			case upper:
				b.WriteRune('▀')
			case lower:
				b.WriteRune('▄')
			default:
				b.WriteRune(' ')
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

// terminalWidth returns the columns of the terminal f is, or 0 when f is no
// terminal or, like a serial console, does not know its size.
func terminalWidth(f *os.File) int {
	width, _, err := term.GetSize(int(f.Fd()))
	if err != nil {
		return 0
	}
	return width
}
