//go:build linux

package main

import "testing"

func TestParseHelloLegacy(t *testing.T) {
 slot,id,ok:=parseHello([]byte("flow:5"))
 if !ok||slot!=5||id!="legacy" { t.Fatalf("got slot=%d id=%q ok=%v",slot,id,ok) }
}
func TestParseHelloDevice(t *testing.T) {
 want:="0123456789abcdef0123456789abcdef"
 slot,id,ok:=parseHello([]byte("flow:2:"+want))
 if !ok||slot!=2||id!=want { t.Fatalf("got slot=%d id=%q ok=%v",slot,id,ok) }
}
func TestParseHelloRejectsInvalid(t *testing.T) {
 cases:=[]string{"flow:-1","flow:6","flow:1:xyz","flow:1:0123456789ABCDEF0123456789ABCDEF","hello"}
 for _,p:=range cases { if _,_,ok:=parseHello([]byte(p));ok { t.Fatalf("accepted %q",p) } }
}
