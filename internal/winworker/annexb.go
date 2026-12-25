package winworker

import "fmt"

// NALUnit describes one Annex-B Network Abstraction Layer unit.
type NALUnit struct {
	Data         []byte // Points to first byte after start code.
	StartCodePos int
	StartCodeLen int
}

func findStartCode(data []byte, from int) (pos, scLen int, ok bool) {
	n := len(data)
	for i := from; i+3 <= n; i++ {
		if data[i] == 0 && data[i+1] == 0 {
			if data[i+2] == 1 {
				return i, 3, true
			}
			if i+4 <= n && data[i+2] == 0 && data[i+3] == 1 {
				return i, 4, true
			}
		}
	}
	return 0, 0, false
}

// ScanAnnexBNALs scans an Annex-B bitstream for 3-byte (00 00 01) and 4-byte (00 00 00 01) start codes.
func ScanAnnexBNALs(data []byte) []NALUnit {
	if len(data) < 4 {
		return nil
	}
	pos, scLen, ok := findStartCode(data, 0)
	if !ok {
		return nil
	}
	var nals []NALUnit
	for {
		nalStart := pos + scLen
		nextPos, nextSC, hasNext := findStartCode(data, nalStart)
		if !hasNext {
			if nalStart < len(data) {
				nals = append(nals, NALUnit{Data: data[nalStart:], StartCodePos: pos, StartCodeLen: scLen})
			}
			break
		}
		if nextPos > nalStart {
			nals = append(nals, NALUnit{Data: data[nalStart:nextPos], StartCodePos: pos, StartCodeLen: scLen})
		}
		pos, scLen = nextPos, nextSC
	}
	return nals
}

// IsAnnexBKeyframe reports whether data contains an H.264 IDR slice (NAL type 5)
// or an HEVC IRAP slice (NAL types 16..21).
func IsAnnexBKeyframe(data []byte, isHEVC bool) bool {
	for _, n := range ScanAnnexBNALs(data) {
		if len(n.Data) == 0 {
			continue
		}
		if isHEVC {
			t := (n.Data[0] >> 1) & 0x3F
			if t >= 16 && t <= 21 {
				return true
			}
		} else {
			if (n.Data[0] & 0x1F) == 5 {
				return true
			}
		}
	}
	return false
}

func appendWithSC4(out, nal []byte) []byte {
	if len(nal) == 0 {
		return out
	}
	out = append(out, 0, 0, 0, 1)
	return append(out, nal...)
}

func removeEPB(data []byte) []byte {
	rbsp := make([]byte, 0, len(data))
	for i := 0; i < len(data); i++ {
		if i+2 < len(data) && data[i] == 0 && data[i+1] == 0 && data[i+2] == 3 {
			rbsp = append(rbsp, 0, 0)
			i += 2
			continue
		}
		rbsp = append(rbsp, data[i])
	}
	return rbsp
}

func reverseBitsU32(v uint32) uint32 {
	var r uint32
	for range 32 {
		r = (r << 1) | (v & 1)
		v >>= 1
	}
	return r
}

// ParameterSetCache tracks VPS/SPS/PPS from Annex-B streams, prepends cached sets to keyframes
// that omit them, and formats WebCodecs codec strings (avc1.PPCCLL / hvc1.P.C.Lll.B0).
type ParameterSetCache struct {
	isHEVC bool
	vps    []byte
	sps    []byte
	pps    []byte
}

func NewParameterSetCache(isHEVC bool) *ParameterSetCache {
	return &ParameterSetCache{isHEVC: isHEVC}
}

func (c *ParameterSetCache) Reset() {
	c.vps = nil
	c.sps = nil
	c.pps = nil
}

func (c *ParameterSetCache) UpdateFromAnnexB(data []byte) {
	for _, n := range ScanAnnexBNALs(data) {
		if len(n.Data) == 0 {
			continue
		}
		if c.isHEVC {
			switch (n.Data[0] >> 1) & 0x3F {
			case 32:
				c.vps = append(c.vps[:0], n.Data...)
			case 33:
				c.sps = append(c.sps[:0], n.Data...)
			case 34:
				c.pps = append(c.pps[:0], n.Data...)
			}
		} else {
			switch n.Data[0] & 0x1F {
			case 7:
				c.sps = append(c.sps[:0], n.Data...)
			case 8:
				c.pps = append(c.pps[:0], n.Data...)
			}
		}
	}
}

func (c *ParameterSetCache) EnsureKeyframeHeaders(data []byte, isKeyframe bool) []byte {
	if !isKeyframe {
		out := make([]byte, len(data))
		copy(out, data)
		return out
	}
	hasVPS := !c.isHEVC
	hasSPS := false
	hasPPS := false
	for _, n := range ScanAnnexBNALs(data) {
		if len(n.Data) == 0 {
			continue
		}
		if c.isHEVC {
			switch (n.Data[0] >> 1) & 0x3F {
			case 32:
				hasVPS = true
			case 33:
				hasSPS = true
			case 34:
				hasPPS = true
			}
		} else {
			switch n.Data[0] & 0x1F {
			case 7:
				hasSPS = true
			case 8:
				hasPPS = true
			}
		}
	}
	out := make([]byte, 0, len(data)+len(c.vps)+len(c.sps)+len(c.pps)+16)
	if c.isHEVC && !hasVPS {
		out = appendWithSC4(out, c.vps)
	}
	if !hasSPS {
		out = appendWithSC4(out, c.sps)
	}
	if !hasPPS {
		out = appendWithSC4(out, c.pps)
	}
	return append(out, data...)
}

func (c *ParameterSetCache) ExtraData() []byte {
	var out []byte
	if c.isHEVC {
		out = appendWithSC4(out, c.vps)
	}
	out = appendWithSC4(out, c.sps)
	return appendWithSC4(out, c.pps)
}

func (c *ParameterSetCache) WebCodecsString() string {
	if c.isHEVC {
		if len(c.sps) > 0 {
			return BuildHEVCCodecString(c.sps)
		}
		return "hvc1.1.6.L120.B0"
	}
	if len(c.sps) > 0 {
		return BuildAVCCodecString(c.sps)
	}
	return "avc1.42E01F"
}

func (c *ParameterSetCache) HasRequiredSets() bool {
	if c.isHEVC {
		return len(c.vps) > 0 && len(c.sps) > 0 && len(c.pps) > 0
	}
	return len(c.sps) > 0 && len(c.pps) > 0
}

// BuildAVCCodecString formats an H.264 WebCodecs string from a raw SPS NAL payload.
func BuildAVCCodecString(sps []byte) string {
	if len(sps) < 4 {
		return "avc1.42E01F"
	}
	return fmt.Sprintf("avc1.%02X%02X%02X", sps[1], sps[2], sps[3])
}

// BuildHEVCCodecString formats an HEVC WebCodecs string from a raw SPS NAL payload.
func BuildHEVCCodecString(sps []byte) string {
	if len(sps) < 15 {
		return "hvc1.1.6.L120.B0"
	}
	rbsp := removeEPB(sps[2:])
	if len(rbsp) < 13 {
		return "hvc1.1.6.L120.B0"
	}
	ptl0 := rbsp[1]
	profileSpace := (ptl0 >> 6) & 0x03
	tierFlag := (ptl0 >> 5) & 0x01
	profileIDC := ptl0 & 0x1F
	compat := uint32(rbsp[2])<<24 | uint32(rbsp[3])<<16 | uint32(rbsp[4])<<8 | uint32(rbsp[5])
	compatRev := reverseBitsU32(compat)
	levelIDC := rbsp[12]

	spacePrefix := ""
	switch profileSpace {
	case 1:
		spacePrefix = "A"
	case 2:
		spacePrefix = "B"
	case 3:
		spacePrefix = "C"
	}
	tier := byte('L')
	if tierFlag != 0 {
		tier = 'H'
	}
	return fmt.Sprintf("hvc1.%s%d.%X.%c%d.B0", spacePrefix, profileIDC, compatRev, tier, levelIDC)
}
