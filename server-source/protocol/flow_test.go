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
func TestFlowInvalid(t *testing.T) {
	if FlowSlot(nil, 6) != 0 {
		t.Fatal("invalid")
	}
}
