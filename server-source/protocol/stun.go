package protocol

import (
	"crypto/rand"
	"encoding/binary"
	"net"
)

const stunCookie uint32 = 0x2112a442

func BindingRequest() []byte {
	p := make([]byte, 20)
	binary.BigEndian.PutUint16(p[0:2], 0x0001)
	binary.BigEndian.PutUint32(p[4:8], stunCookie)
	if _, err := rand.Read(p[8:20]); err != nil {
		return nil
	}
	return p
}

func IsBindingRequest(p []byte) bool {
	if len(p) < 20 {
		return false
	}
	if binary.BigEndian.Uint16(p[0:2]) != 0x0001 {
		return false
	}
	if binary.BigEndian.Uint32(p[4:8]) != stunCookie {
		return false
	}

	msgLen := int(binary.BigEndian.Uint16(p[2:4]))
	return msgLen%4 == 0 && len(p) == 20+msgLen
}

func BindingResponse(request []byte, remote *net.UDPAddr) []byte {
	if !IsBindingRequest(request) || remote == nil || remote.IP.To4() == nil {
		return nil
	}

	p := make([]byte, 32)
	binary.BigEndian.PutUint16(p[0:2], 0x0101)
	binary.BigEndian.PutUint16(p[2:4], 12)
	binary.BigEndian.PutUint32(p[4:8], stunCookie)
	copy(p[8:20], request[8:20])

	binary.BigEndian.PutUint16(p[20:22], 0x0020)
	binary.BigEndian.PutUint16(p[22:24], 8)
	p[25] = 1

	binary.BigEndian.PutUint16(
		p[26:28],
		uint16(remote.Port)^uint16(stunCookie>>16),
	)

	ip := remote.IP.To4()
	for i := 0; i < 4; i++ {
		p[28+i] = ip[i] ^ byte(stunCookie>>uint(24-8*i))
	}

	return p
}
