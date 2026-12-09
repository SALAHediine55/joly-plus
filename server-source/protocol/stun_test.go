package protocol

import (
	"net"
	"testing"
)

func TestStun(t *testing.T) {
	req := BindingRequest()
	if !IsBindingRequest(req) {
		t.Fatal("not binding request")
	}
	rep := BindingResponse(req, &net.UDPAddr{IP: net.ParseIP("203.0.113.5"), Port: 19302})
	if len(rep) != 32 || rep[1] != 1 || rep[3] != 12 {
		t.Fatal("invalid binding response")
	}
}
