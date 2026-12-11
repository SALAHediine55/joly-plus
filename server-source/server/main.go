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
 "runtime"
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
const packetQueueDepth = 4096

type Settings struct {
 Listen string `json:"listen"`
 Key string `json:"key"`
 Interface string `json:"interface"`
 ServerIP string `json:"server_ip"`
 ClientIP string `json:"client_ip"`
 MTU int `json:"mtu"`
 Flows int `json:"flows"`
}
type clientSession struct {
 id string
 ip net.IP
 peers [maxFlows]*net.UDPAddr
 seen [maxFlows]time.Time
 lastSeen time.Time
}
type peerRef struct { session *clientSession; slot int }
type packet struct { data []byte; session *clientSession }

func openTUN(name string) (*os.File, error) {
 if len(name)>15 { return nil,errors.New("TUN name too long") }
 f,e:=os.OpenFile("/dev/net/tun",os.O_RDWR,0); if e!=nil{return nil,e}
 var ifr [40]byte; copy(ifr[:16],name)
 ifr[16]=byte((iffTUN|iffNoPI)&0xff); ifr[17]=byte((iffTUN|iffNoPI)>>8)
 _,_,errno:=syscall.Syscall(syscall.SYS_IOCTL,f.Fd(),tunSetIFF,uintptr(unsafe.Pointer(&ifr[0])))
 if errno!=0 { f.Close(); return nil,errno }; return f,nil
}
func command(parts ...string) error {
 b,e:=exec.Command(parts[0],parts[1:]...).CombinedOutput()
 if e!=nil{return fmt.Errorf("%s: %w: %s",strings.Join(parts," "),e,string(b))}; return nil
}
func parseHello(p []byte)(int,string,bool){
 parts:=strings.Split(string(p),":")
 if (len(parts)!=2&&len(parts)!=3)||parts[0]!="flow"{return -1,"",false}
 n,e:=strconv.Atoi(parts[1]); if e!=nil||n<0||n>=maxFlows{return -1,"",false}
 if len(parts)==2{return n,"legacy",true}
 if len(parts[2])!=32{return -1,"",false}
 for _,r:=range parts[2]{if !((r>='0'&&r<='9')||(r>='a'&&r<='f')){return -1,"",false}}
 return n,parts[2],true
}
func main(){
 cfgPath:=flag.String("config","/etc/joly-orange-win/server.json","configuration JSON"); flag.Parse()
 raw,e:=os.ReadFile(*cfgPath); if e!=nil{log.Fatal(e)}
 var c Settings; if e=json.Unmarshal(raw,&c);e!=nil{log.Fatal(e)}
 if c.Listen==""{c.Listen=":19302"}; if c.Interface==""{c.Interface="jolywin0"}
 if c.ServerIP==""{c.ServerIP="10.236.53.1/24"}; if c.ClientIP==""{c.ClientIP="10.236.53.2"}
 if c.MTU==0{c.MTU=1380}; if c.MTU<576||c.MTU>1420{log.Fatal("invalid mtu")}
 if c.Flows==0{c.Flows=6}; if c.Flows<1||c.Flows>maxFlows{log.Fatal("flows must be 1..6")}
 codec,e:=protocol.New(c.Key);if e!=nil{log.Fatal(e)}
 tun,e:=openTUN(c.Interface);if e!=nil{log.Fatal("TUN:",e)};defer tun.Close()
 if e=command("ip","address","replace",c.ServerIP,"dev",c.Interface);e!=nil{log.Fatal(e)}
 if e=command("ip","link","set","dev",c.Interface,"mtu",fmt.Sprint(c.MTU),"up");e!=nil{log.Fatal(e)}
 addr,e:=net.ResolveUDPAddr("udp",c.Listen);if e!=nil{log.Fatal(e)}
 conn,e:=net.ListenUDP("udp",addr);if e!=nil{log.Fatal(e)};defer conn.Close()
 _=conn.SetReadBuffer(32<<20);_=conn.SetWriteBuffer(32<<20)
 ctx,stop:=signal.NotifyContext(context.Background(),syscall.SIGINT,syscall.SIGTERM);defer stop()

 var mu sync.RWMutex
 sessions:=make(map[string]*clientSession)
 byIP:=make(map[string]*clientSession)
 remoteSlot:=make(map[string]peerRef)
 legacyIP:=net.ParseIP(c.ClientIP).To4();if legacyIP==nil{log.Fatal("client_ip must be IPv4")}
 legacy:=&clientSession{id:"legacy",ip:legacyIP};sessions["legacy"]=legacy;byIP[legacyIP.String()]=legacy
 var tunWrite sync.Mutex
 var uplBytes,downBytes,drops,authFailures atomic.Uint64

 getOrCreate:=func(id string)(*clientSession,error){
  if s:=sessions[id];s!=nil{return s,nil}
  serverIP,_,err:=net.ParseCIDR(c.ServerIP);if err!=nil{return nil,err}
  base:=serverIP.To4();if base==nil{return nil,errors.New("server_ip must be IPv4")}
  for host:=3;host<255;host++{
   ip:=append(net.IP(nil),base...);ip[3]=byte(host)
   if byIP[ip.String()]!=nil{continue}
   s:=&clientSession{id:id,ip:ip};sessions[id]=s;byIP[ip.String()]=s;return s,nil
  }
  return nil,errors.New("client address pool exhausted")
 }
 send:=func(typ byte,plain []byte,remote *net.UDPAddr){
  b,err:=codec.Seal(typ,plain);if err==nil{_,err=conn.WriteToUDP(b,remote)}
  if err!=nil{drops.Add(1)}
 }
 upQ:=make(chan packet,packetQueueDepth)
 workers:=runtime.NumCPU();if workers<2{workers=2};if workers>8{workers=8}
 for i:=0;i<workers;i++{go func(){
  for{select{case <-ctx.Done():return;case pkt:=<-upQ:
   typ,p,err:=codec.Open(pkt.data)
   if err!=nil||typ!=protocol.TypeData||!protocol.ValidIPv4(p)||len(p)>c.MTU||!net.IP(p[12:16]).Equal(pkt.session.ip){authFailures.Add(1);continue}
   tunWrite.Lock();n,we:=tun.Write(p);tunWrite.Unlock()
   if we==nil{uplBytes.Add(uint64(n))}else{drops.Add(1)}
  }}
 }()}

 go func(){
  buf:=make([]byte,65535)
  for{
   n,err:=tun.Read(buf);if err!=nil{if ctx.Err()==nil{log.Printf("TUN read: %v",err)};return}
   p:=buf[:n];if !protocol.ValidIPv4(p)||n>c.MTU{continue}
   dst:=net.IP(p[16:20]).String()
   mu.RLock();s:=byIP[dst];var remote *net.UDPAddr
   if s!=nil{
    slot:=protocol.FlowSlot(p,c.Flows);remote=s.peers[slot]
    if remote==nil||time.Since(s.seen[slot])>120*time.Second{remote=s.peers[0];if remote!=nil&&time.Since(s.seen[0])>120*time.Second{remote=nil}}
   }
   if remote!=nil{copyAddr:=*remote;remote=&copyAddr}
   mu.RUnlock()
   if s==nil||remote==nil{continue}
   send(protocol.TypeData,p,remote);downBytes.Add(uint64(n))
  }
 }()

 go func(){
  ticker:=time.NewTicker(30*time.Second);defer ticker.Stop()
  for{select{case <-ctx.Done():return;case now:=<-ticker.C:
   mu.Lock()
   for id,s:=range sessions{
    if id=="legacy"||now.Sub(s.lastSeen)<180*time.Second{continue}
    for i,r:=range s.peers{if r!=nil{delete(remoteSlot,r.String());s.peers[i]=nil}}
    delete(byIP,s.ip.String());delete(sessions,id)
   }
   sessionCount:=len(sessions)
   mu.Unlock()
   log.Printf("sessions=%d trafficUp=%dMB trafficDown=%dMB drops=%d authRejects=%d",sessionCount,uplBytes.Load()/1048576,downBytes.Load()/1048576,drops.Load(),authFailures.Load())
  }}
 }()

 go func(){<-ctx.Done();_=conn.Close();_=tun.Close()}()
 buf:=make([]byte,65535)
 for{
  n,remote,err:=conn.ReadFromUDP(buf)
  if err!=nil{if ctx.Err()!=nil{return};log.Printf("UDP read: %v",err);continue}
  raw:=append([]byte(nil),buf[:n]...)
  if protocol.IsBindingRequest(raw){if resp:=protocol.BindingResponse(raw,remote);resp!=nil{_,_=conn.WriteToUDP(resp,remote)};continue}
  addrKey:=remote.String()
  mu.RLock();ref,known:=remoteSlot[addrKey];mu.RUnlock()
  if !known{
   typ,p,oe:=codec.Open(raw);if oe!=nil||typ!=protocol.TypeHello{continue}
   slot,id,ok:=parseHello(p);if !ok||slot>=c.Flows{authFailures.Add(1);continue}
   mu.Lock()
   s,ce:=getOrCreate(id)
   if ce==nil{
    if old:=s.peers[slot];old!=nil{delete(remoteSlot,old.String())}
    s.peers[slot]=remote;s.seen[slot]=time.Now();s.lastSeen=time.Now()
    remoteSlot[addrKey]=peerRef{session:s,slot:slot}
   }
   mu.Unlock()
   if ce!=nil{authFailures.Add(1);continue}
   send(protocol.TypePong,[]byte(s.ip.String()),remote)
   continue
  }
  typ,p,oe:=codec.Open(raw);if oe!=nil{authFailures.Add(1);continue}
  if typ==protocol.TypeHello{
   slot,id,ok:=parseHello(p);if !ok||slot!=ref.slot||id!=ref.session.id{authFailures.Add(1);continue}
   mu.Lock();ref.session.seen[ref.slot]=time.Now();ref.session.lastSeen=time.Now();mu.Unlock()
   send(protocol.TypePong,[]byte(ref.session.ip.String()),remote);continue
  }
  if typ==protocol.TypeData{
   mu.Lock();ref.session.lastSeen=time.Now();mu.Unlock()
   select{case upQ<-packet{data:raw,session:ref.session}:default:drops.Add(1)}
  }
 }
}
