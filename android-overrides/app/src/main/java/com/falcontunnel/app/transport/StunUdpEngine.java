package com.falcontunnel.app.transport;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.Inet4Address;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * JOLY PLUS Android transport compatible with the Windows JSU2 protocol.
 * STUN Binding Request and encrypted JSU2 control/data are separate UDP datagrams.
 */
public final class StunUdpEngine {
    public interface TunFactory {
        ParcelFileDescriptor establish(String ip, int mtu, String[] dns) throws Exception;
    }

    private static volatile String state = "disconnected";
    private static volatile String lastError = "";
    private static final AtomicLong bytesUp = new AtomicLong();
    private static final AtomicLong bytesDown = new AtomicLong();
    private static final AtomicLong connectedSince = new AtomicLong();
    // Sample one packet in 64 to keep diagnostic overhead low.
    private static final StageMetric cipherSetupMetric = new StageMetric();
    private static final StageMetric cipherFinalMetric = new StageMetric();
    private static final StageMetric udpReceiveMetric = new StageMetric();
    private static final StageMetric tunWriteMetric = new StageMetric();
    private static final StageMetric packetCopyMetric = new StageMetric();
    private static final AtomicLong uplinkQueueDrops = new AtomicLong();
    private static final AtomicLong flowFailureCount = new AtomicLong();

    private static final int MAX_FLOWS = 6;
    private static final int TYPE_HELLO = 1, TYPE_PONG = 2, TYPE_DATA = 3;
    private static final int HEADER_SIZE = 17;
    private static final int MAX_PLAIN = 1500;
    private static final byte[] MAGIC = new byte[]{'J','S','U','2'};
    private static final SecureRandom RANDOM = new SecureRandom();

    private final VpnService vpn;
    private final TunFactory tunFactory;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final Object tunWriteLock = new Object();

    private ConnectivityManager connectivity;
    private volatile Network underlyingNetwork;
    private String serverHost, clientIp;
    private int serverPort = 19302, mtu = 1420, flowCount = 6, socketBufferBytes = 1 << 20;
    private int keepaliveSeconds = 15;
    private Jsu2Codec codec;
    private DatagramSocket[] sockets;
    private AtomicLong[] lastRxMs;
    private AtomicLong[] lastPongMs;
    private ArrayBlockingQueue<byte[]>[] txQueues;
    private ExecutorService workers;
    private ScheduledExecutorService timers;
    private ParcelFileDescriptor tun;
    private FileInputStream tunIn;
    private FileOutputStream tunOut;
    private volatile String assignedIp;

    public StunUdpEngine(VpnService vpn, TunFactory tunFactory) {
        this.vpn = vpn;
        this.tunFactory = tunFactory;
    }

    public static String getState() { return state; }

    public static String getStats() {
        return "{\"bytes_up\":" + bytesUp.get()
                + ",\"bytes_down\":" + bytesDown.get()
                + ",\"connected_since\":" + connectedSince.get()
                + ",\"last_error\":\"" + lastError.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
                + ",\"diag_cipher_setup_avg_us\":" + cipherSetupMetric.avgMicros()
                + ",\"diag_cipher_setup_max_us\":" + cipherSetupMetric.maxMicros()
                + ",\"diag_cipher_final_avg_us\":" + cipherFinalMetric.avgMicros()
                + ",\"diag_cipher_final_max_us\":" + cipherFinalMetric.maxMicros()
                + ",\"diag_udp_recv_avg_us\":" + udpReceiveMetric.avgMicros()
                + ",\"diag_udp_recv_max_us\":" + udpReceiveMetric.maxMicros()
                + ",\"diag_tun_write_avg_us\":" + tunWriteMetric.avgMicros()
                + ",\"diag_tun_write_max_us\":" + tunWriteMetric.maxMicros()
                + ",\"diag_packet_copy_avg_us\":" + packetCopyMetric.avgMicros()
                + ",\"diag_packet_copy_max_us\":" + packetCopyMetric.maxMicros()
                + ",\"diag_samples\":" + cipherFinalMetric.count.get()
                + ",\"diag_uplink_queue_drops\":" + uplinkQueueDrops.get()
                + ",\"diag_flow_failures\":" + flowFailureCount.get() + "}";
    }

    @SuppressWarnings("unchecked")
    public void start(String configJson) throws Exception {
        if (!running.compareAndSet(false, true)) return;
        state = "connecting";
        lastError = "";
        bytesUp.set(0);
        bytesDown.set(0);
        connectedSince.set(0);
        cipherSetupMetric.reset();
        cipherFinalMetric.reset();
        udpReceiveMetric.reset();
        tunWriteMetric.reset();
        packetCopyMetric.reset();
        uplinkQueueDrops.set(0);
        flowFailureCount.set(0);
        try {
            JSONObject root = new JSONObject(configJson);
            JSONObject srv = root.getJSONObject("server");
            JSONObject tcfg = root.optJSONObject("tunnel");
            serverHost = srv.getString("host");
            serverPort = srv.optInt("port", 19302);
            String secret = srv.optString("token", srv.optString("key", ""));
            if (secret.isEmpty()) throw new IllegalArgumentException("Missing server token/key");
            mtu = clamp(tcfg == null ? 1420 : tcfg.optInt("mtu", 1420), 576, 1500);
            flowCount = clamp(tcfg == null ? 6 : tcfg.optInt("udpFlows", 6), 1, MAX_FLOWS);
            keepaliveSeconds = clamp(tcfg == null ? 15 : tcfg.optInt("keepaliveSeconds", 15), 5, 30);
            socketBufferBytes = clamp(tcfg == null ? 1024 * 1024
                    : tcfg.optInt("socketBufferBytes", 1024 * 1024), 128 * 1024, 1024 * 1024);
            clientIp = tcfg == null ? "10.236.53.2" : tcfg.optString("clientIp", "10.236.53.2");
            codec = new Jsu2Codec(secret);

            connectivity = (ConnectivityManager) vpn.getSystemService(Context.CONNECTIVITY_SERVICE);
            underlyingNetwork = waitForUnderlyingNetwork(10000);
            if (underlyingNetwork == null) throw new IllegalStateException("No physical internet network");

            sockets = new DatagramSocket[flowCount];
            lastRxMs = new AtomicLong[flowCount];
            lastPongMs = new AtomicLong[flowCount];
            txQueues = (ArrayBlockingQueue<byte[]>[]) new ArrayBlockingQueue<?>[flowCount];
            // Moderate burst headroom for uplink while limiting bufferbloat.
            // Keep per-flow ordering and the existing flow mapping unchanged.
            for (int i = 0; i < flowCount; i++) {
                txQueues[i] = new ArrayBlockingQueue<>(128);
                lastRxMs[i] = new AtomicLong(0);
                lastPongMs[i] = new AtomicLong(0);
            }
            workers = Executors.newFixedThreadPool(2 + flowCount * 2);
            timers = Executors.newScheduledThreadPool(2);

            String ip = connectFlow(0);
            if (ip == null) throw new IllegalStateException("JSU2 hello/pong timeout");
            assignedIp = ip;
            tun = tunFactory.establish(assignedIp, mtu, parseDns(tcfg));
            if (tun == null) throw new IllegalStateException("TUN establish failed");
            tunIn = new FileInputStream(tun.getFileDescriptor());
            tunOut = new FileOutputStream(tun.getFileDescriptor());
            try { vpn.setUnderlyingNetworks(new Network[]{underlyingNetwork}); } catch (Throwable ignored) {}

            state = "connected";
            connectedSince.set(System.currentTimeMillis() / 1000L);
            workers.execute(this::tunReadLoop);
            startFlowWorkers(0);

            for (int i = 1; i < flowCount; i++) {
                final int idx = i;
                workers.execute(() -> {
                    if (!running.get()) return;
                    try {
                        if (connectFlow(idx) != null && running.get()) startFlowWorkers(idx);
                    } catch (Throwable e) {
                        lastError = "flow " + idx + ": " + e.getClass().getSimpleName();
                    }
                });
            }
            timers.scheduleAtFixedRate(this::sendKeepalives, keepaliveSeconds,
                    keepaliveSeconds, TimeUnit.SECONDS);
            // UDP send success is not proof that the remote path still works.
            // Monitor authenticated replies and rebuild silent UDP flows.
            timers.scheduleAtFixedRate(this::checkFlowHealth, 5, 5, TimeUnit.SECONDS);
        } catch (Throwable t) {
            lastError = t.toString();
            stop();
            if (t instanceof Exception) throw (Exception) t;
            throw new Exception(t);
        }
    }

    private String connectFlow(int idx) throws Exception {
        Network n = underlyingNetwork;
        if (n == null) throw new IllegalStateException("No physical network");
        DatagramSocket s = new DatagramSocket(null);
        try {
            s.setReuseAddress(true);
            s.setReceiveBufferSize(socketBufferBytes);
            s.setSendBufferSize(socketBufferBytes);
            s.bind(new InetSocketAddress(0));
            if (!vpn.protect(s)) throw new IllegalStateException("VpnService.protect failed");
            n.bindSocket(s);
            // The old working client used a literal IPv4 endpoint. On some
            // cellular networks DNS prefers AAAA; this server endpoint is IPv4.
            InetAddress address = resolveServerIPv4(n, serverHost);
            s.connect(address, serverPort);
            // Allow slower mobile-network UDP/NAT paths up to 15 seconds.
            s.setSoTimeout(1000);

            // The server treats STUN and JSU2 as two different packet types.
            sendStunBinding(s);
            byte[] hello = codec.seal(TYPE_HELLO,
                    ("flow:" + idx).getBytes(StandardCharsets.UTF_8));
            s.send(new DatagramPacket(hello, hello.length));

            byte[] buf = new byte[2048];
            long deadline = SystemClock.elapsedRealtime() + 15000;
            long nextHello = SystemClock.elapsedRealtime() + 2000;
            while (SystemClock.elapsedRealtime() < deadline && running.get()) {
                DatagramPacket p = new DatagramPacket(buf, buf.length);
                try {
                    s.receive(p);
                } catch (java.net.SocketTimeoutException timeout) {
                    // Keep waiting; resend HELLO periodically in case the first
                    // control datagram was lost on a mobile UDP path.
                    if (SystemClock.elapsedRealtime() >= nextHello) {
                        hello = codec.seal(TYPE_HELLO,
                                ("flow:" + idx).getBytes(StandardCharsets.UTF_8));
                        s.send(new DatagramPacket(hello, hello.length));
                        nextHello = SystemClock.elapsedRealtime() + 2000;
                    }
                    continue;
                }
                int len = p.getLength();
                if (len >= 20 && isStunPacket(buf, len)) continue;
                Jsu2Codec.Decoded d = codec.open(buf, len);
                if (d != null && d.type == TYPE_PONG) {
                    long pongAt = SystemClock.elapsedRealtime();
                    lastRxMs[idx].set(pongAt);
                    lastPongMs[idx].set(pongAt);
                    sockets[idx] = s;
                    s.setSoTimeout(0);
                    return assignedIp == null ? clientIp : assignedIp;
                }
            }
            throw new IllegalStateException("No JSU2 PONG after 15 seconds");
        } catch (Throwable t) {
            s.close();
            if (t instanceof Exception) throw (Exception) t;
            throw new Exception(t);
        }
    }

    private void startFlowWorkers(int idx) {
        final DatagramSocket s = sockets[idx];
        if (s == null || s.isClosed()) return;
        workers.execute(() -> uplinkLoop(idx, s));
        workers.execute(() -> downlinkLoop(idx, s));
    }

    private void uplinkLoop(int idx, DatagramSocket s) {
        try {
            while (running.get() && sockets[idx] == s && !s.isClosed()) {
                byte[] packet = txQueues[idx].poll(1, TimeUnit.SECONDS);
                if (packet == null) continue;
                byte[] frame = codec.seal(TYPE_DATA, packet);
                s.send(new DatagramPacket(frame, frame.length));
                bytesUp.addAndGet(packet.length);
            }
        } catch (Throwable t) {
            onFlowFailure(idx, s, t);
        }
    }

    private void downlinkLoop(int idx, DatagramSocket s) {
        byte[] buf = new byte[65535];
        try {
            while (running.get() && sockets[idx] == s && !s.isClosed()) {
                DatagramPacket p = new DatagramPacket(buf, buf.length);
                long recvStart = System.nanoTime();
                s.receive(p);
                udpReceiveMetric.record(System.nanoTime() - recvStart);
                Jsu2Codec.Decoded d = codec.open(buf, p.getLength());
                if (d == null) continue;
                long rxAt = SystemClock.elapsedRealtime();
                lastRxMs[idx].set(rxAt);
                if (d.type == TYPE_PONG) {
                    lastPongMs[idx].set(rxAt);
                    continue;
                }
                if (d.type != TYPE_DATA || !validIPv4(d.plain) || d.plain.length > mtu) continue;
                if (!clientIp.equals(ipv4(d.plain, 16))) continue;
                long writeStart = System.nanoTime();
                synchronized (tunWriteLock) {
                    if (tunOut != null) tunOut.write(d.plain);
                }
                tunWriteMetric.record(System.nanoTime() - writeStart);
                bytesDown.addAndGet(d.plain.length);
            }
        } catch (Throwable t) {
            onFlowFailure(idx, s, t);
        }
    }

    private void tunReadLoop() {
        byte[] buf = new byte[Math.max(2048, mtu + 128)];
        try {
            while (running.get()) {
                int n = tunIn.read(buf);
                if (n <= 0) continue;
                long copyStart = System.nanoTime();
                byte[] packet = Arrays.copyOf(buf, n);
                packetCopyMetric.record(System.nanoTime() - copyStart);
                if (!validIPv4(packet)) continue;
                int idx = flowSlot(packet, flowCount);
                DatagramSocket s = sockets[idx];
                if (s == null || s.isClosed()) {
                    idx = firstActiveFlow();
                    if (idx < 0) continue;
                }
                if (!txQueues[idx].offer(packet)) {
                    // Prefer fresh traffic over stale backlog when a flow is congested.
                    txQueues[idx].poll();
                    txQueues[idx].offer(packet);
                    uplinkQueueDrops.incrementAndGet();
                }
            }
        } catch (Throwable t) {
            if (running.get()) fail(t);
        }
    }

    private void sendKeepalives() {
        if (!running.get() || sockets == null) return;
        for (int i = 0; i < sockets.length; i++) {
            DatagramSocket s = sockets[i];
            if (s == null || s.isClosed()) continue;
            try {
                sendStunBinding(s);
                byte[] hello = codec.seal(TYPE_HELLO,
                        ("flow:" + i).getBytes(StandardCharsets.UTF_8));
                s.send(new DatagramPacket(hello, hello.length));
            } catch (Throwable t) {
                onFlowFailure(i, s, t);
            }
        }
    }

    private void checkFlowHealth() {
        if (!running.get() || sockets == null || lastPongMs == null) return;
        long now = SystemClock.elapsedRealtime();
        // Four missed keepalive replies trigger recovery; normal traffic alone
        // must not hide a broken control path on a UDP flow.
        long deadAfterMs = Math.max(15000L, keepaliveSeconds * 3000L);
        for (int i = 0; i < sockets.length; i++) {
            DatagramSocket s = sockets[i];
            if (s == null || s.isClosed()) continue;
            long last = lastPongMs[i].get();
            if (last > 0 && now - last > deadAfterMs) {
                onFlowFailure(i, s, new SocketTimeoutException("no keepalive PONG for " + (now - last) + "ms"));
            }
        }
    }

    private void onFlowFailure(int idx, DatagramSocket s, Throwable t) {
        if (!running.get() || sockets == null || sockets[idx] != s) return;
        flowFailureCount.incrementAndGet();
        lastError = "flow " + idx + ": " + t.getClass().getSimpleName();
        sockets[idx] = null;
        try { s.close(); } catch (Throwable ignored) {}
        if (idx == 0 && firstActiveFlow() < 0) state = "reconnecting";
        // Recover with a fresh local UDP port.
        if (workers != null && running.get()) workers.execute(() -> {
            while (running.get() && sockets[idx] == null) {
                try {
                    String ip = connectFlow(idx);
                    if (ip != null && running.get()) {
                        startFlowWorkers(idx);
                        state = "connected";
                        return;
                    }
                } catch (Throwable e) {
                    SystemClock.sleep(800);
                }
            }
        });
    }

    private int firstActiveFlow() {
        if (sockets == null) return -1;
        for (int i = 0; i < sockets.length; i++)
            if (sockets[i] != null && !sockets[i].isClosed()) return i;
        return -1;
    }

    private InetAddress resolveServerIPv4(Network n, String host) throws Exception {
        InetAddress[] addresses = n.getAllByName(host);
        for (InetAddress address : addresses) {
            if (address instanceof Inet4Address) return address;
        }
        throw new IllegalStateException("Server has no IPv4 address on selected network");
    }

    private Network waitForUnderlyingNetwork(long maxWaitMs) {
        long end = SystemClock.elapsedRealtime() + maxWaitMs;
        do {
            Network n = chooseUnderlyingNetwork();
            if (n != null) return n;
            SystemClock.sleep(150);
        } while (running.get() && SystemClock.elapsedRealtime() < end);
        return null;
    }

    private Network chooseUnderlyingNetwork() {
        if (connectivity == null) return null;
        Network active = connectivity.getActiveNetwork();
        if (usable(active)) return active;
        for (Network n : connectivity.getAllNetworks()) if (usable(n)) return n;
        return null;
    }

    private boolean usable(Network n) {
        if (n == null) return false;
        NetworkCapabilities c = connectivity.getNetworkCapabilities(n);
        // Match the previously working Android network fix: mobile data may
        // carry UDP even before Android marks the network INTERNET/VALIDATED.
        return c != null && !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                && (c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                || c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                || c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET));
    }

    private static void sendStunBinding(DatagramSocket s) throws Exception {
        byte[] request = new byte[20];
        request[0] = 0; request[1] = 1; // Binding Request
        request[2] = 0; request[3] = 0;
        request[4] = 0x21; request[5] = 0x12; request[6] = (byte) 0xA4; request[7] = 0x42;
        byte[] transaction = new byte[12];
        RANDOM.nextBytes(transaction);
        System.arraycopy(transaction, 0, request, 8, 12);
        s.send(new DatagramPacket(request, request.length));
    }

    private static boolean isStunPacket(byte[] b, int n) {
        return n >= 20 && b[0] == 0 && b[1] == 1 && b[4] == 0x21
                && b[5] == 0x12 && (b[6] & 255) == 0xA4 && b[7] == 0x42;
    }

    private static boolean validIPv4(byte[] p) {
        if (p == null || p.length < 20 || (p[0] >>> 4) != 4) return false;
        int ihl = (p[0] & 15) * 4;
        int total = ((p[2] & 255) << 8) | (p[3] & 255);
        return ihl >= 20 && ihl <= p.length && total == p.length && total >= ihl;
    }

    private static String ipv4(byte[] p, int off) {
        return (p[off] & 255) + "." + (p[off + 1] & 255) + "."
                + (p[off + 2] & 255) + "." + (p[off + 3] & 255);
    }

    private static int flowSlot(byte[] p, int slots) {
        if (slots <= 1 || !validIPv4(p)) return 0;
        int ihl = (p[0] & 15) * 4;
        int a = get32(p, 12), b = get32(p, 16);
        int proto = p[9] & 255;
        int x = a ^ b ^ proto;

        // All fragments of one IPv4 datagram must use the same UDP flow.
        // Non-initial fragments do not contain TCP/UDP ports, so hashing
        // ports only on the first fragment splits one datagram across flows.
        int fragmentField = get16(p, 6);
        boolean fragmented = (fragmentField & 0x3fff) != 0; // MF or non-zero offset

        if (!fragmented) {
            if ((proto == 6 || proto == 17) && p.length >= ihl + 4) {
                x ^= get16(p, ihl) ^ get16(p, ihl + 2);
            } else if (proto == 1 && p.length > ihl) {
                x ^= p[ihl] & 255;
            }
        }
        x ^= x >>> 16;
        x *= 0x7feb352d;
        x ^= x >>> 15;
        x *= 0x846ca68b;
        x ^= x >>> 16;
        return Integer.remainderUnsigned(x, slots);
    }

    private static int get16(byte[] b, int o) { return ((b[o] & 255) << 8) | (b[o + 1] & 255); }
    private static int get32(byte[] b, int o) {
        return ((b[o] & 255) << 24) | ((b[o + 1] & 255) << 16)
                | ((b[o + 2] & 255) << 8) | (b[o + 3] & 255);
    }

    private static String[] parseDns(JSONObject tcfg) {
        try {
            JSONArray a = tcfg == null ? null : tcfg.optJSONArray("dns");
            if (a == null || a.length() == 0) return new String[]{"1.1.1.1", "8.8.8.8"};
            String[] out = new String[a.length()];
            for (int i = 0; i < a.length(); i++) out[i] = a.getString(i);
            return out;
        } catch (Exception e) {
            return new String[]{"1.1.1.1", "8.8.8.8"};
        }
    }

    private static int clamp(int v, int lo, int hi) { return Math.max(lo, Math.min(hi, v)); }

    private void fail(Throwable t) {
        lastError = t.toString();
        state = "disconnected";
        stop();
    }

    public void stop() {
        if (!running.getAndSet(false) && "disconnected".equals(state)) return;
        state = "disconnected";
        if (sockets != null) for (DatagramSocket s : sockets)
            try { if (s != null) s.close(); } catch (Throwable ignored) {}
        try { if (tunIn != null) tunIn.close(); } catch (Throwable ignored) {}
        try { if (tunOut != null) tunOut.close(); } catch (Throwable ignored) {}
        try { if (tun != null) tun.close(); } catch (Throwable ignored) {}
        try { vpn.setUnderlyingNetworks(null); } catch (Throwable ignored) {}
        if (timers != null) timers.shutdownNow();
        if (workers != null) workers.shutdownNow();
        sockets = null; lastRxMs = null; lastPongMs = null; tun = null; tunIn = null; tunOut = null;
    }

    private static final class StageMetric {
        final AtomicLong seen = new AtomicLong();
        final AtomicLong count = new AtomicLong();
        final AtomicLong totalNanos = new AtomicLong();
        final AtomicLong maxNanos = new AtomicLong();

        void record(long nanos) {
            if ((seen.incrementAndGet() & 63L) != 0L) return;
            count.incrementAndGet();
            totalNanos.addAndGet(nanos);
            long old;
            do {
                old = maxNanos.get();
                if (nanos <= old) break;
            } while (!maxNanos.compareAndSet(old, nanos));
        }

        long avgMicros() {
            long n = count.get();
            return n == 0 ? 0 : (totalNanos.get() / n) / 1000L;
        }

        long maxMicros() { return maxNanos.get() / 1000L; }

        void reset() {
            seen.set(0); count.set(0); totalNanos.set(0); maxNanos.set(0);
        }
    }

    private static final class Jsu2Codec {
        private final javax.crypto.SecretKey key;
        // Cipher instances are not thread-safe: reuse one per worker thread.
        // Each packet still performs a fresh init with a unique nonce.
        private final ThreadLocal<javax.crypto.Cipher> cipherLocal = new ThreadLocal<javax.crypto.Cipher>() {
            @Override protected javax.crypto.Cipher initialValue() {
                try { return javax.crypto.Cipher.getInstance("AES/GCM/NoPadding"); }
                catch (Exception e) { throw new IllegalStateException("AES/GCM unavailable", e); }
            }
        };
        Jsu2Codec(String secretHex) throws Exception {
            if (secretHex == null || !secretHex.matches("(?i)[0-9a-f]{64}"))
                throw new IllegalArgumentException("Server key must be 64 hex characters");
            byte[] secret = new byte[32];
            for (int i = 0; i < 32; i++)
                secret[i] = (byte) Integer.parseInt(secretHex.substring(i * 2, i * 2 + 2), 16);
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update("JOLY-Orange-Win-V2:".getBytes(StandardCharsets.UTF_8));
            byte[] derived = md.digest(secret);
            key = new javax.crypto.spec.SecretKeySpec(derived, "AES");
        }
        byte[] seal(int type, byte[] plain) throws Exception {
            if (plain.length > MAX_PLAIN) throw new IllegalArgumentException("Packet too large");
            byte[] out = new byte[HEADER_SIZE + plain.length + 16];
            System.arraycopy(MAGIC, 0, out, 0, 4);
            out[4] = (byte) type;
            byte[] nonce = new byte[12];
            RANDOM.nextBytes(nonce);
            System.arraycopy(nonce, 0, out, 5, 12);
            long setupStart = System.nanoTime();
            javax.crypto.Cipher c = cipherLocal.get();
            c.init(javax.crypto.Cipher.ENCRYPT_MODE, key,
                    new javax.crypto.spec.GCMParameterSpec(128, nonce));
            c.updateAAD(out, 0, 5);
            cipherSetupMetric.record(System.nanoTime() - setupStart);
            long finalStart = System.nanoTime();
            byte[] encrypted = c.doFinal(plain);
            cipherFinalMetric.record(System.nanoTime() - finalStart);
            System.arraycopy(encrypted, 0, out, HEADER_SIZE, encrypted.length);
            return out;
        }
        Decoded open(byte[] raw, int len) {
            try {
                if (len < HEADER_SIZE + 16 || len > HEADER_SIZE + 16 + MAX_PLAIN) return null;
                for (int i = 0; i < 4; i++) if (raw[i] != MAGIC[i]) return null;
                byte[] nonce = Arrays.copyOfRange(raw, 5, 17);
                long setupStart = System.nanoTime();
                javax.crypto.Cipher c = cipherLocal.get();
                c.init(javax.crypto.Cipher.DECRYPT_MODE, key,
                        new javax.crypto.spec.GCMParameterSpec(128, nonce));
                c.updateAAD(raw, 0, 5);
                cipherSetupMetric.record(System.nanoTime() - setupStart);
                long finalStart = System.nanoTime();
                byte[] plain = c.doFinal(raw, HEADER_SIZE, len - HEADER_SIZE);
                cipherFinalMetric.record(System.nanoTime() - finalStart);
                return new Decoded(raw[4] & 255, plain);
            } catch (Throwable ignored) { return null; }
        }
        static final class Decoded {
            final int type; final byte[] plain;
            Decoded(int type, byte[] plain) { this.type = type; this.plain = plain; }
        }
    }
}
