//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"jolystun/protocol"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const tunSetIFF = 0x400454ca
const iffTUN = 0x0001
const iffNoPI = 0x1000
const maxFlows = 6
const packetQueueDepth = 256

type Settings struct {
	Listen    string `json:"listen"`
	Key       string `json:"key"`
	Interface string `json:"interface"`
	ServerIP  string `json:"server_ip"`
	ClientIP  string `json:"client_ip"`
	MTU       int    `json:"mtu"`
	Flows     int    `json:"flows"`
}
type packet struct {
	data []byte
	addr *net.UDPAddr
}

func openTUN(name string) (*os.File, error) {
	if len(name) > 15 {
		return nil, errors.New("TUN name too long")
	}
	f, e := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if e != nil {
		return nil, e
	}
	var ifr [40]byte
	copy(ifr[:16], name)
	ifr[16] = byte((iffTUN | iffNoPI) & 0xff)
	ifr[17] = byte((iffTUN | iffNoPI) >> 8)
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), tunSetIFF, uintptr(unsafe.Pointer(&ifr[0])))
	if errno != 0 {
		f.Close()
		return nil, errno
	}
	return f, nil
}
func command(parts ...string) error {
	b, e := exec.Command(parts[0], parts[1:]...).CombinedOutput()
	if e != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(parts, " "), e, string(b))
	}
	return nil
}
func flowNumber(p []byte) int {
	s := string(p)
	if !strings.HasPrefix(s, "flow:") {
		return -1
	}
	n, e := strconv.Atoi(strings.TrimPrefix(s, "flow:"))
	if e != nil || n < 0 || n >= maxFlows {
		return -1
	}
	return n
}
func main() {
	cfgPath := flag.String("config", "/etc/joly-orange-win/server.json", "configuration JSON")
	flag.Parse()
	raw, e := os.ReadFile(*cfgPath)
	if e != nil {
		log.Fatal(e)
	}
	var c Settings
	if e = json.Unmarshal(raw, &c); e != nil {
		log.Fatal(e)
	}
	if c.Listen == "" {
		c.Listen = ":19302"
	}
	if c.Interface == "" {
		c.Interface = "jolywin0"
	}
	if c.ServerIP == "" {
		c.ServerIP = "10.236.53.1/24"
	}
	if c.ClientIP == "" {
		c.ClientIP = "10.236.53.2"
	}
	if c.MTU == 0 {
		c.MTU = 1380
	}
	if c.MTU < 576 || c.MTU > 1420 {
		log.Fatal("invalid mtu")
	}
	if c.Flows == 0 {
		c.Flows = 6
	}
	if c.Flows < 1 || c.Flows > 6 {
		log.Fatal("flows must be 1..6")
	}
	codec, e := protocol.New(c.Key)
	if e != nil {
		log.Fatal(e)
	}
	tun, e := openTUN(c.Interface)
	if e != nil {
		log.Fatal("TUN:", e)
	}
	defer tun.Close()
	if e = command("ip", "address", "replace", c.ServerIP, "dev", c.Interface); e != nil {
		log.Fatal(e)
	}
	if e = command("ip", "link", "set", "dev", c.Interface, "mtu", fmt.Sprint(c.MTU), "up"); e != nil {
		log.Fatal(e)
	}
	addr, e := net.ResolveUDPAddr("udp", c.Listen)
	if e != nil {
		log.Fatal(e)
	}
	conn, e := net.ListenUDP("udp", addr)
	if e != nil {
		log.Fatal(e)
	}
	defer conn.Close()
	if e = conn.SetReadBuffer(16 << 20); e != nil {
		log.Printf("Read buffer: %v", e)
	}
	if e = conn.SetWriteBuffer(16 << 20); e != nil {
		log.Printf("Write buffer: %v", e)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Printf("JOLY Orange FAST6 experimental: listen=%s mtu=%d flows=%d", c.Listen, c.MTU, c.Flows)
	var mu sync.RWMutex
	var peers [maxFlows]*net.UDPAddr
	var seen [maxFlows]time.Time
	remoteSlot := map[string]int{}
	var tunWrite sync.Mutex
	var uplBytes, downBytes, drops atomic.Uint64
	send := func(typ byte, plain []byte, remote *net.UDPAddr) {
		b, err := codec.Seal(typ, plain)
		if err == nil {
			_, err = conn.WriteToUDP(b, remote)
		}
		if err != nil {
			drops.Add(1)
		}
	}
	// Authenticated data from UDP is processed in a per-flow ordered worker.
	upQ := make([]chan packet, c.Flows)
	for i := 0; i < c.Flows; i++ {
		upQ[i] = make(chan packet, packetQueueDepth)
		q := upQ[i]
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case pkt := <-q:
					typ, p, decryptErr := codec.Open(pkt.data)
					if decryptErr != nil || typ != protocol.TypeData || !protocol.ValidIPv4(p) || net.IP(p[12:16]).String() != c.ClientIP || len(p) > c.MTU {
						continue
					}
					tunWrite.Lock()
					n, er := tun.Write(p)
					tunWrite.Unlock()
					if er == nil {
						uplBytes.Add(uint64(n))
					} else {
						drops.Add(1)
					}
				}
			}
		}()
	}
	// Server responses: route each 5-tuple to a consistent outbound flow.
	downQ := make([]chan packet, c.Flows)
	for i := 0; i < c.Flows; i++ {
		downQ[i] = make(chan packet, packetQueueDepth)
		q := downQ[i]
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case pkt := <-q:
					send(protocol.TypeData, pkt.data, pkt.addr)
					downBytes.Add(uint64(len(pkt.data)))
				}
			}
		}()
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, er := tun.Read(buf)
			if er != nil {
				if ctx.Err() == nil {
					log.Printf("TUN read error: %v", er)
				}
				return
			}
			p := buf[:n]
			if !protocol.ValidIPv4(p) || n > c.MTU || net.IP(p[16:20]).String() != c.ClientIP {
				continue
			}
			slot := protocol.FlowSlot(p, c.Flows)
			mu.RLock()
			r, age := peers[slot], time.Since(seen[slot])
			if r == nil || age > 120*time.Second {
				r = peers[0]
				age = time.Since(seen[0])
			}
			mu.RUnlock()
			if r == nil || age > 120*time.Second {
				continue
			}
			item := packet{data: append([]byte(nil), p...), addr: r}
			select {
			case downQ[slot] <- item:
			default:
				drops.Add(1)
			}
		}
	}()
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				log.Printf("Traffic UP=%dMB DOWN=%dMB queueDrops=%d", uplBytes.Load()/1048576, downBytes.Load()/1048576, drops.Load())
			}
		}
	}()
	go func() { <-ctx.Done(); _ = conn.Close(); _ = tun.Close() }()
	buf := make([]byte, 4096)
	for {
		n, remote, er := conn.ReadFromUDP(buf)
		if er != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("UDP read: %v", er)
			continue
		}
		if protocol.IsBindingRequest(buf[:n]) {
			if resp := protocol.BindingResponse(buf[:n], remote); resp != nil {
				_, _ = conn.WriteToUDP(resp, remote)
			}
			continue
		}
		addrKey := remote.String()
		mu.RLock()
		slot, known := remoteSlot[addrKey]
		mu.RUnlock()
		if !known {
			typ, p, err := codec.Open(buf[:n])
			if err != nil || typ != protocol.TypeHello {
				continue
			}
			slot = flowNumber(p)
			if slot < 0 || slot >= c.Flows {
				continue
			}
			mu.Lock()
			if peers[slot] != nil {
				delete(remoteSlot, peers[slot].String())
			}
			peers[slot] = remote
			seen[slot] = time.Now()
			remoteSlot[addrKey] = slot
			mu.Unlock()
			log.Printf("Authenticated flow=%d remote=%s", slot, remote)
			send(protocol.TypePong, []byte("ok"), remote)
			continue
		}
		// Data packets are decrypted independently on six ordered per-flow workers.
		// The flow is bound only after an authenticated Hello. Authentication of
		// the data packet itself still occurs inside the worker.
		if n >= protocol.HeaderSize+16 && string(buf[:4]) == "JSU2" && buf[4] == protocol.TypeData {
			item := packet{data: append([]byte(nil), buf[:n]...)}
			select {
			case upQ[slot] <- item:
			default:
				drops.Add(1)
			}
			continue
		}
		typ, p, err := codec.Open(buf[:n])
		if err != nil {
			continue
		}
		if typ == protocol.TypeHello {
			if flowNumber(p) != slot {
				continue
			}
			mu.Lock()
			seen[slot] = time.Now()
			mu.Unlock()
			send(protocol.TypePong, []byte("ok"), remote)
			continue
		}
	}
}
