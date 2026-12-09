package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"math"
	"runtime"

	"fyne.io/systray"
)

type iconState int

const (
	stateOn  iconState = iota // tunnel carries the system: filled arch
	stateOff                  // only configured apps: outline arch
	stateBad                  // no working path: red arch
)

// arch draws a tunnel portal: outer arch minus inner arch, on a size x size canvas.
func arch(size int, c color.Color, filled bool) []byte {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	s := float64(size)
	cx, base := s/2, s*0.9
	outerR := s * 0.42
	innerR := outerR * 0.55
	if !filled {
		innerR = outerR - s*0.12
	}
	cy := base - s*0.42 // centre of the round top; both arches share it and the baseline
	in := func(x, y, r float64) bool {
		if y > base {
			return false
		}
		if y >= cy {
			return math.Abs(x-cx) <= r
		}
		dx, dy := x-cx, y-cy
		return dx*dx+dy*dy <= r*r
	}
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			// 4x supersampling for smooth edges
			cov := 0
			for sy := 0; sy < 4; sy++ {
				for sx := 0; sx < 4; sx++ {
					x, y := float64(px)+(float64(sx)+0.5)/4, float64(py)+(float64(sy)+0.5)/4
					if in(x, y, outerR) && !in(x, y, innerR) {
						cov++
					}
				}
			}
			if cov > 0 {
				r, g, b, _ := c.RGBA()
				img.SetNRGBA(px, py, color.NRGBA{uint8(r >> 8), uint8(g >> 8), uint8(b >> 8), uint8(cov * 255 / 16)})
			}
		}
	}
	var buf bytes.Buffer
	png.Encode(&buf, img)
	return buf.Bytes()
}

// ico wraps a PNG in an ICO container (Windows Vista+ reads PNG-compressed entries).
func ico(pngData []byte, size int) []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, []uint16{0, 1, 1})
	sz := byte(size)
	if size >= 256 {
		sz = 0
	}
	b.Write([]byte{sz, sz, 0, 0})
	binary.Write(&b, binary.LittleEndian, []uint16{1, 32})
	binary.Write(&b, binary.LittleEndian, []uint32{uint32(len(pngData)), 22})
	b.Write(pngData)
	return b.Bytes()
}

var iconCache = map[iconState][]byte{}

func setIcon(st iconState) {
	if runtime.GOOS == "darwin" {
		// menu bar: template icons follow light/dark mode; the alarm state is red on purpose
		const sz = 44 // 22 pt @2x
		switch st {
		case stateBad:
			if iconCache[st] == nil {
				iconCache[st] = arch(sz, color.NRGBA{0xd0, 0x2a, 0x2a, 0xff}, true)
			}
			systray.SetIcon(iconCache[st])
		default:
			if iconCache[st] == nil {
				iconCache[st] = arch(sz, color.Black, st == stateOn)
			}
			systray.SetTemplateIcon(iconCache[st], iconCache[st])
		}
		return
	}
	if iconCache[st] == nil {
		const sz = 32
		c := map[iconState]color.Color{
			stateOn:  color.NRGBA{0x1a, 0x7f, 0x37, 0xff},
			stateOff: color.NRGBA{0x60, 0x60, 0x60, 0xff},
			stateBad: color.NRGBA{0xd0, 0x2a, 0x2a, 0xff},
		}[st]
		p := arch(sz, c, st != stateOff)
		if runtime.GOOS == "windows" {
			p = ico(p, sz)
		}
		iconCache[st] = p
	}
	systray.SetIcon(iconCache[st])
}
