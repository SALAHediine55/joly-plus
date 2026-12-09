//go:build windows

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
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const tunName = "JOLY-Orange-UDP"
const maxFlows = 6

var dll = syscall.NewLazyDLL("wintun.dll")
var (
	openAdapter          = dll.NewProc("WintunOpenAdapter")
	createAdapter        = dll.NewProc("WintunCreateAdapter")
	closeAdapter         = dll.NewProc("WintunCloseAdapter")
	startSession         = dll.NewProc("WintunStartSession")
	endSession           = dll.NewProc("WintunEndSession")
	receivePacket        = dll.NewProc("WintunReceivePacket")
	releaseReceivePacket = dll.NewProc("WintunReleaseReceivePacket")
	allocateSendPacket   = dll.NewProc("WintunAllocateSendPacket")
	sendPacket           = dll.NewProc("WintunSendPacket")
	getReadWaitEvent     = dll.NewProc("WintunGetReadWaitEvent")
	waitForSingleObject  = syscall.NewLazyDLL("kernel32.dll").NewProc("WaitForSingleObject")
)

type Config struct {
	Server   string   `json:"server"`
	Key      string   `json:"key"`
	MTU      int      `json:"mtu"`
	Flows    int      `json:"flows"`
	ClientIP string   `json:"client_ip"`
	DNS      []string `json:"dns"`
}
type Adapter struct {
	device, session, event uintptr
	writeMu                sync.Mutex
}

func newAdapter() (*Adapter, error) {
	if err := dll.Load(); err != nil {
		return nil, fmt.Errorf("wintun.dll not found: %w", err)
	}
	name, _ := syscall.UTF16PtrFromString(tunName)
	tname, _ := syscall.UTF16PtrFromString("JOLY")
	h, _, _ := openAdapter.Call(uintptr(unsafe.Pointer(name)))
	if h == 0 {
		h, _, _ = createAdapter.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(tname)), 0)
	}
	if h == 0 {
		return nil, errors.New("cannot create Wintun adapter; run as Administrator")
	}
	session, _, _ := startSession.Call(h, 0x1000000) // 16 MiB Wintun ring
	if session == 0 {
		closeAdapter.Call(h)
		return nil, errors.New("WintunStartSession failed")
	}
	event, _, _ := getReadWaitEvent.Call(session)
	return &Adapter{device: h, session: session, event: event}, nil
}
func (a *Adapter) Close() {
	if a.session != 0 {
		endSession.Call(a.session)
	}
	if a.device != 0 {
		closeAdapter.Call(a.device)
	}
}
func (a *Adapter) Write(p []byte) error {
	if !protocol.ValidIPv4(p) || len(p) > 1500 {
		return errors.New("invalid IPv4 packet")
	}
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	ptr, _, _ := allocateSendPacket.Call(a.session, uintptr(len(p)))
	if ptr == 0 {
		return errors.New("Wintun send ring full")
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(ptr)), len(p)), p)
	sendPacket.Call(a.session, ptr)
	return nil
}
func (a *Adapter) ReadLoop(ctx context.Context, fn func([]byte)) {
	for ctx.Err() == nil {
		var size uint32
		ptr, _, _ := receivePacket.Call(a.session, uintptr(unsafe.Pointer(&size)))
		if ptr != 0 {
			if size >= 20 && size <= 1500 {
				p := make([]byte, int(size))
				copy(p, unsafe.Slice((*byte)(unsafe.Pointer(ptr)), int(size)))
				fn(p)
			}
			releaseReceivePacket.Call(a.session, ptr)
			continue
		}
		waitForSingleObject.Call(a.event, 100)
	}
}
func runPS(script string, args ...string) error {
	params := append([]string{"-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script}, args...)
	out, err := exec.Command("powershell.exe", params...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w (%s)", filepath.Base(script), err, out)
	}
	return nil
}

type session struct {
	conns  []*net.UDPConn
	queues []chan []byte
	ctx    context.Context
	cancel context.CancelFunc
}

func (s *session) close() {
	s.cancel()
	for _, c := range s.conns {
		_ = c.Close()
	}
}
func main() {
	cfgPath := flag.String("config", "config.json", "profile config file")
	flag.Parse()
	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	var cfg Config
	if err = json.Unmarshal(raw, &cfg); err != nil {
		log.Fatal(err)
	}
	if cfg.MTU == 0 {
		cfg.MTU = 1380
	}
	if cfg.MTU < 576 || cfg.MTU > 1420 {
		log.Fatal("invalid MTU (576..1420)")
	}
	if cfg.Flows == 0 {
		cfg.Flows = 6
	}
	if cfg.Flows < 1 || cfg.Flows > 6 {
		log.Fatal("invalid flows (1..6)")
	}
	if cfg.ClientIP == "" {
		cfg.ClientIP = "10.236.53.2"
	}
	codec, err := protocol.New(cfg.Key)
	if err != nil {
		log.Fatal(err)
	}
	remote, err := net.ResolveUDPAddr("udp4", cfg.Server)
	if err != nil {
		log.Fatal(err)
	}
	if remote.IP.To4() == nil {
		log.Fatal("IPv4 endpoint required")
	}
	adapter, err := newAdapter()
	if err != nil {
		log.Fatal(err)
	}
	defer adapter.Close()
	base := filepath.Dir(os.Args[0])
	setup := filepath.Join(base, "Setup-Routes.ps1")
	cleanup := filepath.Join(base, "Cleanup-Routes.ps1")
	if err = runPS(setup, remote.IP.String(), cfg.ClientIP, fmt.Sprint(cfg.MTU)); err != nil {
		log.Fatal("route setup: ", err)
	}
	defer func() {
		if e := runPS(cleanup, remote.IP.String()); e != nil {
			log.Printf("route cleanup: %v", e)
		}
	}()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var activeMu sync.RWMutex
	var active *session
	var sent, received, dropped atomic.Uint64
	go adapter.ReadLoop(ctx, func(p []byte) {
		if !protocol.ValidIPv4(p) || len(p) > cfg.MTU {
			return
		}
		activeMu.RLock()
		s := active
		activeMu.RUnlock()
		if s == nil {
			return
		}
		flow := protocol.FlowSlot(p, cfg.Flows)
		select {
		case s.queues[flow] <- p:
		default:
			dropped.Add(1)
		}
	})
	log.Printf("JOLY Orange FAST6 V5 server=%s mtu=%d flows=%d", cfg.Server, cfg.MTU, cfg.Flows)
	for ctx.Err() == nil {
		peerCtx, cancel := context.WithCancel(ctx)
		s := &session{ctx: peerCtx, cancel: cancel, conns: make([]*net.UDPConn, cfg.Flows), queues: make([]chan []byte, cfg.Flows)}
		success := true
		for i := 0; i < cfg.Flows; i++ {
			c, e := net.DialUDP("udp4", nil, remote)
			if e != nil {
				log.Printf("UDP connect: %v", e)
				success = false
				break
			}
			if e = c.SetReadBuffer(16 << 20); e != nil {
				log.Printf("read buffer: %v", e)
			}
			if e = c.SetWriteBuffer(16 << 20); e != nil {
				log.Printf("write buffer: %v", e)
			}
			s.conns[i] = c
			s.queues[i] = make(chan []byte, 2048)
		}
		if !success {
			s.close()
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
				continue
			}
		}
		var lastPong atomic.Int64
		lastPong.Store(time.Now().UnixNano())
		var connected atomic.Bool
		var workers sync.WaitGroup
		for i, c := range s.conns {
			idx := i
			conn := c
			q := s.queues[i]
			workers.Add(2)
			go func() {
				defer workers.Done()
				for {
					select {
					case <-peerCtx.Done():
						return
					case p := <-q:
						wire, e := codec.Seal(protocol.TypeData, p)
						if e != nil {
							dropped.Add(1)
							continue
						}
						if _, e = conn.Write(wire); e == nil {
							sent.Add(uint64(len(p)))
						} else {
							dropped.Add(1)
						}
					}
				}
			}()
			go func() {
				defer workers.Done()
				buf := make([]byte, 4096)
				for peerCtx.Err() == nil {
					_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
					n, e := conn.Read(buf)
					if e != nil {
						if ne, ok := e.(net.Error); ok && ne.Timeout() {
							continue
						}
						return
					}
					typ, p, e := codec.Open(buf[:n])
					if e != nil {
						continue
					}
					switch typ {
					case protocol.TypePong:
						lastPong.Store(time.Now().UnixNano())
						if connected.CompareAndSwap(false, true) {
							log.Println("Connected: authenticated pong received")
						}
					case protocol.TypeData:
						if !protocol.ValidIPv4(p) || len(p) > cfg.MTU || net.IP(p[16:20]).String() != cfg.ClientIP {
							continue
						}
						if adapter.Write(p) == nil {
							received.Add(uint64(len(p)))
						} else {
							dropped.Add(1)
						}
					}
				}
			}()
			sendHello := func() {
				_, _ = conn.Write(protocol.BindingRequest())
				msg, _ := codec.Seal(protocol.TypeHello, []byte(fmt.Sprintf("flow:%d", idx)))
				_, _ = conn.Write(msg)
			}
			sendHello()
		}
		activeMu.Lock()
		active = s
		activeMu.Unlock()
		keep := time.NewTicker(15 * time.Second)
		info := time.NewTicker(10 * time.Second)
		restart := false
		for !restart && ctx.Err() == nil {
			select {
			case <-ctx.Done():
				restart = true
			case <-keep.C:
				for i, c := range s.conns {
					_, _ = c.Write(protocol.BindingRequest())
					msg, _ := codec.Seal(protocol.TypeHello, []byte(fmt.Sprintf("flow:%d", i)))
					_, _ = c.Write(msg)
				}
				if time.Since(time.Unix(0, lastPong.Load())) > 45*time.Second {
					log.Println("Reconnecting: no pong for 45s")
					restart = true
				}
			case <-info.C:
				log.Printf("Traffic UP %d MB / DOWN %d MB; localQueueDrops=%d", sent.Load()/1048576, received.Load()/1048576, dropped.Load())
			}
		}
		keep.Stop()
		info.Stop()
		activeMu.Lock()
		active = nil
		activeMu.Unlock()
		s.close()
		workers.Wait()
		if ctx.Err() == nil {
			if e := runPS(filepath.Join(base, "Refresh-Uplink.ps1"), remote.IP.String()); e != nil {
				log.Printf("uplink check: %v", e)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
	}
}
