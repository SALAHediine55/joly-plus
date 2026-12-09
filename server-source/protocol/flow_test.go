package protocol

import (
	"encoding/binary"
	"testing"
)

func ipv4(src, dst uint32, sp, dp uint16) []byte {
	p := make([]byte, 40)
	p[0] = 0x45
	p[9] = 6
	binary.BigEndian.PutUint16(p[2:4], 40)
	binary.BigEndian.PutUint32(p[12:16], src)
	binary.BigEndian.PutUint32(p[16:20], dst)
	binary.BigEndian.PutUint16(p[20:22], sp)
	binary.BigEndian.PutUint16(p[22:24], dp)
	return p
}

func TestFlowSymmetry(t *testing.T) {
	for i := 0; i < 2000; i++ {
		a := ipv4(uint32(i+1), 0xaabbccdd, uint16(1000+i), 443)
		b := ipv4(0xaabbccdd, uint32(i+1), 443, uint16(1000+i))
		if FlowSlot(a, 6) != FlowSlot(b, 6) {
			t.Fatalf("flow mismatch %d", i)
		}
	}
}

func TestFlowFragmentAffinityAndSymmetry(t *testing.T) {
	const src, dst = uint32(0x0a000002), uint32(0x08080808)
	first := ipv4(src, dst, 49152, 443)
	binary.BigEndian.PutUint16(first[6:8], 0x2000) // first fragment, MF set

	later := make([]byte, 28)
	later[0] = 0x45
	later[9] = 6
	binary.BigEndian.PutUint16(later[2:4], uint16(len(later)))
	binary.BigEndian.PutUint16(later[6:8], 1) // non-initial fragment, offset=1
	binary.BigEndian.PutUint32(later[12:16], src)
	binary.BigEndian.PutUint32(later[16:20], dst)

	reverse := make([]byte, len(later))
	copy(reverse, later)
	binary.BigEndian.PutUint32(reverse[12:16], dst)
	binary.BigEndian.PutUint32(reverse[16:20], src)

	want := FlowSlot(first, 6)
	if got := FlowSlot(later, 6); got != want {
		t.Fatalf("later fragment flow=%d, first fragment flow=%d", got, want)
	}
	if got := FlowSlot(reverse, 6); got != want {
		t.Fatalf("reverse fragment flow=%d, first fragment flow=%d", got, want)
	}
}

func TestFlowInvalid(t *testing.T) {
	if FlowSlot(nil, 6) != 0 {
		t.Fatal("invalid")
	}
}
