package winworker

// BGRAToNV12 converts a top-down BGRA8 image into studio-range BT.601 NV12
// (Y plane followed by interleaved U,V plane), clamping dimensions to even values.
// Reuses dst when large enough and returns the populated slice.
func BGRAToNV12(bgra []byte, stride, width, height int, dst []byte) []byte {
	ew := width &^ 1
	eh := height &^ 1
	if ew <= 0 || eh <= 0 {
		return dst[:0]
	}
	need := ew * eh * 3 / 2
	if cap(dst) < need {
		dst = make([]byte, need)
	} else {
		dst = dst[:need]
	}
	yPlane := dst[:ew*eh]
	uvPlane := dst[ew*eh:]

	for y := range eh {
		rowStart := y * stride
		yRow := y * ew
		evenY := (y & 1) == 0
		for x := range ew {
			p := rowStart + x*4
			if p+3 > len(bgra) {
				break
			}
			b := int(bgra[p+0])
			g := int(bgra[p+1])
			r := int(bgra[p+2])
			yv := ((66*r + 129*g + 25*b + 128) >> 8) + 16
			if yv < 0 {
				yv = 0
			} else if yv > 255 {
				yv = 255
			}
			yPlane[yRow+x] = byte(yv)

			if evenY && (x&1) == 0 {
				u := ((-38*r - 74*g + 112*b + 128) >> 8) + 128
				v := ((112*r - 94*g - 18*b + 128) >> 8) + 128
				if u < 0 {
					u = 0
				} else if u > 255 {
					u = 255
				}
				if v < 0 {
					v = 0
				} else if v > 255 {
					v = 255
				}
				uvIdx := (y/2)*ew + x
				uvPlane[uvIdx] = byte(u)
				uvPlane[uvIdx+1] = byte(v)
			}
		}
	}
	return dst
}
