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
	"strings"
	"testing"

	"github.com/boombuler/barcode/qr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// qrTestURL is a session URL as the server builds it. It fits a version 5
// symbol at level L, the largest with one data block, which readQR relies on.
const qrTestURL = "https://platform.example.com:8443/api/v1/provisioning/sessions/3f0c5e0a-6a52-4b0e-9d5c-2f6f0a1b7c11"

// drawnModules reads the code out of printed text: true is a dark module. The
// quiet zone is checked to be light and is cut off.
func drawnModules(t *testing.T, text string) [][]bool {
	t.Helper()
	var rows [][]bool
	for _, line := range strings.Split(text, "\n") {
		if !strings.ContainsAny(line, "█▀▄") {
			continue
		}
		var upper, lower []bool
		for _, r := range line {
			switch r {
			case '█':
				upper, lower = append(upper, false), append(lower, false)
			case '▀':
				upper, lower = append(upper, false), append(lower, true)
			case '▄':
				upper, lower = append(upper, true), append(lower, false)
			case ' ':
				upper, lower = append(upper, true), append(lower, true)
			default:
				t.Fatalf("unexpected character %q in the code", r)
			}
		}
		rows = append(rows, upper, lower)
	}
	require.NotEmpty(t, rows, "no code was drawn")

	size := len(rows[0]) - 2*qrQuietZone
	require.Positive(t, size)
	require.GreaterOrEqual(t, len(rows), size+2*qrQuietZone)

	modules := make([][]bool, size)
	for y := 0; y < size+2*qrQuietZone; y++ {
		require.Len(t, rows[y], size+2*qrQuietZone)
		for x, dark := range rows[y] {
			inside := x >= qrQuietZone && x < qrQuietZone+size && y >= qrQuietZone && y < qrQuietZone+size
			if inside {
				modules[y-qrQuietZone] = append(modules[y-qrQuietZone], dark)
				continue
			}
			require.False(t, dark, "quiet zone is dark at %d,%d", x, y)
		}
	}
	return modules
}

// isFunctionModule reports whether a module of a version 2 to 6 symbol carries
// no data: finders, separators, format information, timing, alignment.
func isFunctionModule(row, col, size int) bool {
	switch {
	case row < 9 && (col < 9 || col >= size-8), row >= size-8 && col < 9:
		return true
	case row == 6 || col == 6:
		return true
	}
	center := size - 7
	return row >= center-2 && row <= center+2 && col >= center-2 && col <= center+2
}

// isMasked reports whether the numbered data mask inverts a module.
func isMasked(mask, i, j int) bool {
	switch mask {
	case 0:
		return (i+j)%2 == 0
	case 1:
		return i%2 == 0
	case 2:
		return j%3 == 0
	case 3:
		return (i+j)%3 == 0
	case 4:
		return (i/2+j/3)%2 == 0
	case 5:
		return i*j%2+i*j%3 == 0
	case 6:
		return (i*j%2+i*j%3)%2 == 0
	default:
		return ((i+j)%2+i*j%3)%2 == 0
	}
}

// readQR decodes a byte-mode symbol of versions 2 to 5 at level L, which has
// one block, so the data codewords come first and in order. It corrects no
// errors: a wrongly drawn module changes the text it returns.
func readQR(t *testing.T, modules [][]bool) string {
	t.Helper()
	size := len(modules)
	version := (size - 17) / 4
	require.Equal(t, 17+4*version, size, "not the size of a symbol")
	require.True(t, version >= 2 && version <= 5, "version %d is not one this reader knows", version)

	format := 0
	for _, col := range []int{0, 1, 2, 3, 4, 5, 7, 8} {
		format = format<<1 | bit(modules[8][col])
	}
	for _, row := range []int{7, 5, 4, 3, 2, 1, 0} {
		format = format<<1 | bit(modules[row][8])
	}
	format ^= 0x5412
	require.Equal(t, 1, format>>13, "error correction level is not L")
	mask := format >> 10 & 7

	var bits []int
	up := true
	for right := size - 1; right > 0; right -= 2 {
		if right == 6 {
			right--
		}
		for step := 0; step < size; step++ {
			row := step
			if up {
				row = size - 1 - step
			}
			for _, col := range []int{right, right - 1} {
				if !isFunctionModule(row, col, size) {
					bits = append(bits, bit(modules[row][col] != isMasked(mask, row, col)))
				}
			}
		}
		up = !up
	}

	take := func(n int) int {
		require.GreaterOrEqual(t, len(bits), n, "symbol ends early")
		v := 0
		for _, b := range bits[:n] {
			v = v<<1 | b
		}
		bits = bits[n:]
		return v
	}
	require.Equal(t, 4, take(4), "not byte mode")
	content := make([]byte, take(8))
	for i := range content {
		content[i] = byte(take(8))
	}
	require.Zero(t, take(4), "the code holds more than one segment")
	return string(content)
}

func bit(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestQRText_DecodesToTheSessionURL(t *testing.T) {
	text := generateQRText(qrTestURL, 0)
	modules := drawnModules(t, text)

	assert.Equal(t, qrTestURL, readQR(t, modules))

	code, err := qr.Encode(qrTestURL, qr.L, qr.Auto)
	require.NoError(t, err)
	require.Equal(t, code.Bounds().Dx(), len(modules))
	for y, row := range modules {
		for x, dark := range row {
			require.Equal(t, code.At(x, y) == color.Black, dark, "module %d,%d", x, y)
		}
	}

	lastBlock := strings.LastIndexAny(text, "█▀▄")
	assert.Greater(t, strings.Index(text, qrTestURL), lastBlock, "the URL is printed below the code")
}

func TestQRText_NarrowTerminalGetsTheURL(t *testing.T) {
	needed := len(drawnModules(t, generateQRText(qrTestURL, 0))) + 2*qrQuietZone

	assert.Equal(t, qrTestURL, readQR(t, drawnModules(t, generateQRText(qrTestURL, needed))),
		"a terminal exactly as wide as the code gets it")

	narrow := generateQRText(qrTestURL, needed-1)
	assert.False(t, strings.ContainsAny(narrow, "█▀▄"), "a cut code cannot be scanned:\n%s", narrow)
	assert.Contains(t, narrow, qrTestURL)
	assert.NotContains(t, narrow, "Scan")
}

func TestQRText_TooLongForACodeGetsTheURL(t *testing.T) {
	long := "https://platform.example.com/" + strings.Repeat("a", 3000)
	text := generateQRText(long, 0)

	assert.False(t, strings.ContainsAny(text, "█▀▄"))
	assert.Contains(t, text, long)
}
