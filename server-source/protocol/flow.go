package protocol

import "encoding/binary"

// FlowSlot mirrors the Android client hash. Fragmented IPv4 datagrams omit
// transport ports from the hash so every fragment stays on the same UDP flow.
func FlowSlot(p []byte, slots int) int {
	if slots <= 1 || !ValidIPv4(p) {
		return 0
	}
	ihl := int(p[0]&0x0f) * 4
	a := binary.BigEndian.Uint32(p[12:16])
	b := binary.BigEndian.Uint32(p[16:20])
	x := a ^ b ^ uint32(p[9])

	fragmentField := binary.BigEndian.Uint16(p[6:8])
	fragmented := fragmentField&0x3fff != 0 // MF or non-zero fragment offset
	if !fragmented {
		if (p[9] == 6 || p[9] == 17) && len(p) >= ihl+4 {
			x ^= uint32(binary.BigEndian.Uint16(p[ihl:ihl+2])) ^ uint32(binary.BigEndian.Uint16(p[ihl+2:ihl+4]))
		} else if p[9] == 1 && len(p) > ihl {
			x ^= uint32(p[ihl])
		}
	}
	x ^= x >> 16
	x *= 0x7feb352d
	x ^= x >> 15
	x *= 0x846ca68b
	x ^= x >> 16
	return int(x % uint32(slots))
}
