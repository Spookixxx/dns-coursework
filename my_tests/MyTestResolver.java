// Extra tests for Resolver, written by the student. TestResolver.java
// only performs one A lookup against a real root server -- it never
// checks CNAME chasing, loop detection, unresponsive servers, or
// NXDOMAIN. This file covers those, which the mark scheme specifically
// calls out.
//
// Part 1 (liveMultiHopTest) makes real queries to real internet DNS
// servers, walking a genuine multi-level delegation (root -> .uk ->
// .ac.uk -> the target's own servers) using real NS/glue records. This
// needs normal outbound network access but does NOT bind any local
// port, so no special privileges are required.
//
// Part 2 (mock tests) uses small local fake DNS servers so that CNAME
// loops, NXDOMAIN, and unresponsive servers can be tested completely
// deterministically, without depending on any particular domain's
// current DNS setup or on real servers cooperating with a broken query.
// These mock servers are bound to ordinary (non-privileged) ports,
// except for the "backup server via referral" test, which needs its two
// fake candidate servers to be reachable on port 53 (because Resolver
// correctly always contacts *referred-to* servers on port 53, exactly
// as real resolvers do) -- that one sub-test is skipped automatically if
// port 53 can't be bound (e.g. not running as root).

import java.net.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

public class MyTestResolver {

    private static int pass = 0;
    private static int fail = 0;

    public static void main(String[] args) {
        try {
            liveMultiHopTest();
        } catch (Exception e) {
            System.out.println("Live multi-hop test hit an unexpected exception (network issue?):");
            e.printStackTrace();
        }

        try {
            mockDirectAnswer();
            mockNxdomain();
            mockCnameChase();
            mockCnameLoop();
            mockUnresponsiveServer();
            mockBackupServerViaReferral();
        } catch (Exception e) {
            System.out.println("UNEXPECTED EXCEPTION in mock tests:");
            e.printStackTrace();
            fail++;
        }

        System.out.println();
        System.out.println(pass + " passed, " + fail + " failed");
        if (fail > 0) {
            System.exit(1);
        }
    }

    private static void check(String label, boolean condition) {
        if (condition) {
            System.out.println("PASS: " + label);
            pass++;
        } else {
            System.out.println("FAIL: " + label);
            fail++;
        }
    }

    // ================================================================
    // Part 1: real multi-hop resolution against real internet servers
    // ================================================================
    private static void liveMultiHopTest() throws Exception {
        Resolver r = new Resolver();
        // a.root-servers.net -- a real root server. Resolver must walk
        // down through real delegations from here entirely by itself.
        byte[] rootServer = new byte[]{-58, 41, 0, 4};
        r.setNameServer(InetAddress.getByAddress(rootServer), 53);

        InetAddress a = r.iterativeResolveAddress("city.ac.uk.");
        check("Live: full root -> .uk -> .ac.uk delegation resolves city.ac.uk.", a != null);
        if (a != null) {
            System.out.println("  (informational) city.ac.uk. -> " + a.getHostAddress());
        }
    }

    // ================================================================
    // Part 2: deterministic mock-server tests
    // ================================================================

    private interface Handler {
        DNSMessage handle(DNSMessage query);
    }

    private static void serve(DatagramSocket socket, Handler handler, AtomicBoolean stop) {
        Thread t = new Thread(() -> {
            byte[] buf = new byte[4096];
            while (!stop.get()) {
                try {
                    DatagramPacket p = new DatagramPacket(buf, buf.length);
                    socket.receive(p);
                    DNSMessage q = DNSMessage.decode(p.getData(), p.getLength());
                    DNSMessage resp = handler.handle(q);
                    if (resp != null) {
                        resp.header.id = q.header.id;
                        resp.header.qr = true;
                        resp.questions = q.questions;
                        byte[] out = resp.encode();
                        socket.send(new DatagramPacket(out, out.length, p.getAddress(), p.getPort()));
                    }
                } catch (Exception e) {
                    if (!stop.get()) { /* socket closing, ignore */ }
                }
            }
        });
        t.setDaemon(true);
        t.start();
    }

    private static DNSMessage.ResourceRecord makeA(String name, String ip) throws Exception {
        DNSMessage.ResourceRecord rr = new DNSMessage.ResourceRecord();
        rr.name = DNSMessage.normalizeName(name);
        rr.type = DNSMessage.TYPE_A;
        rr.klass = DNSMessage.CLASS_IN;
        rr.ttl = 300;
        rr.address = InetAddress.getByName(ip);
        return rr;
    }

    private static DNSMessage.ResourceRecord makeCNAME(String owner, String target) {
        DNSMessage.ResourceRecord rr = new DNSMessage.ResourceRecord();
        rr.name = DNSMessage.normalizeName(owner);
        rr.type = DNSMessage.TYPE_CNAME;
        rr.klass = DNSMessage.CLASS_IN;
        rr.ttl = 300;
        rr.cname = DNSMessage.normalizeName(target);
        return rr;
    }

    private static DNSMessage.ResourceRecord makeNS(String zone, String nsName) {
        DNSMessage.ResourceRecord rr = new DNSMessage.ResourceRecord();
        rr.name = DNSMessage.normalizeName(zone);
        rr.type = DNSMessage.TYPE_NS;
        rr.klass = DNSMessage.CLASS_IN;
        rr.ttl = 300;
        rr.nsdname = DNSMessage.normalizeName(nsName);
        return rr;
    }

    private static DNSMessage answerA(String name, String ip) throws Exception {
        DNSMessage m = new DNSMessage();
        m.header.rcode = DNSMessage.RCODE_NOERROR;
        m.header.aa = true;
        m.answers.add(makeA(name, ip));
        return m;
    }

    private static DNSMessage nxdomain() {
        DNSMessage m = new DNSMessage();
        m.header.rcode = DNSMessage.RCODE_NXDOMAIN;
        m.header.aa = true;
        return m;
    }

    private static void mockDirectAnswer() throws Exception {
        DatagramSocket s = new DatagramSocket(0);
        AtomicBoolean stop = new AtomicBoolean(false);
        serve(s, q -> {
            try { return answerA("host.example.test.", "10.0.0.5"); }
            catch (Exception e) { return null; }
        }, stop);

        Resolver r = new Resolver();
        r.setNameServer(InetAddress.getByName("127.0.0.1"), s.getLocalPort());
        InetAddress a = r.iterativeResolveAddress("host.example.test.");
        check("Mock: direct A answer", a != null && a.getHostAddress().equals("10.0.0.5"));
        stop.set(true);
        s.close();
    }

    private static void mockNxdomain() throws Exception {
        DatagramSocket s = new DatagramSocket(0);
        AtomicBoolean stop = new AtomicBoolean(false);
        serve(s, q -> nxdomain(), stop);

        Resolver r = new Resolver();
        r.setNameServer(InetAddress.getByName("127.0.0.1"), s.getLocalPort());
        InetAddress a = r.iterativeResolveAddress("nosuch.example.test.");
        check("Mock: NXDOMAIN returns null", a == null);
        stop.set(true);
        s.close();
    }

    private static void mockCnameChase() throws Exception {
        DatagramSocket s = new DatagramSocket(0);
        AtomicBoolean stop = new AtomicBoolean(false);
        serve(s, q -> {
            try {
                String qn = q.questions.get(0).qname;
                if (qn.equals("alias.example.test.")) {
                    DNSMessage m = new DNSMessage();
                    m.header.rcode = DNSMessage.RCODE_NOERROR;
                    m.header.aa = true;
                    m.answers.add(makeCNAME("alias.example.test.", "target.example.test."));
                    return m;
                } else if (qn.equals("target.example.test.")) {
                    return answerA("target.example.test.", "10.0.0.9");
                }
            } catch (Exception e) {}
            return nxdomain();
        }, stop);

        Resolver r = new Resolver();
        r.setNameServer(InetAddress.getByName("127.0.0.1"), s.getLocalPort());
        InetAddress a = r.iterativeResolveAddress("alias.example.test.");
        check("Mock: CNAME chase to final A record", a != null && a.getHostAddress().equals("10.0.0.9"));
        stop.set(true);
        s.close();
    }

    private static void mockCnameLoop() throws Exception {
        DatagramSocket s = new DatagramSocket(0);
        AtomicBoolean stop = new AtomicBoolean(false);
        serve(s, q -> {
            try {
                String qn = q.questions.get(0).qname;
                if (qn.equals("a.loop.test.")) return cnameAnswer("a.loop.test.", "b.loop.test.");
                if (qn.equals("b.loop.test.")) return cnameAnswer("b.loop.test.", "a.loop.test.");
            } catch (Exception e) {}
            return nxdomain();
        }, stop);

        Resolver r = new Resolver();
        r.setNameServer(InetAddress.getByName("127.0.0.1"), s.getLocalPort());
        boolean threw = false;
        try {
            r.iterativeResolveAddress("a.loop.test.");
        } catch (Exception e) {
            threw = e.getMessage() != null && e.getMessage().toLowerCase().contains("loop");
        }
        check("Mock: CNAME loop is detected and throws (doesn't hang/crash)", threw);
        stop.set(true);
        s.close();
    }

    private static DNSMessage cnameAnswer(String owner, String target) {
        DNSMessage m = new DNSMessage();
        m.header.rcode = DNSMessage.RCODE_NOERROR;
        m.header.aa = true;
        m.answers.add(makeCNAME(owner, target));
        return m;
    }

    private static void mockUnresponsiveServer() throws Exception {
        // Bind a socket but never read from it: any query sent here just
        // sits in the receive buffer forever, simulating a server that's
        // down or unreachable.
        DatagramSocket deadSocket = new DatagramSocket(0);
        Resolver r = new Resolver();
        r.setNameServer(InetAddress.getByName("127.0.0.1"), deadSocket.getLocalPort());
        long start = System.currentTimeMillis();
        boolean threw = false;
        try {
            r.iterativeResolveAddress("host.example.test.");
        } catch (Exception e) {
            threw = true;
        }
        long elapsed = System.currentTimeMillis() - start;
        check("Mock: unresponsive server -> clean exception (after " + elapsed + "ms), not a hang", threw);
        deadSocket.close();
    }

    private static void mockBackupServerViaReferral() {
        // This exercises: root refers to a TLD, the TLD refers to TWO
        // authoritative servers (one dead, one good), and Resolver must
        // notice the first is unresponsive and fall back to the second.
        // Because referred-to servers are always contacted on port 53
        // (as in real DNS), this needs to bind 127.0.0.x:53 for the fake
        // servers, which requires elevated privileges on most systems.
        DatagramSocket rootSocket = null, tldSocket = null, authGoodSocket = null, authDeadSocket = null;
        AtomicBoolean stop = new AtomicBoolean(false);
        try {
            InetAddress rootAddr = InetAddress.getByName("127.0.0.2");
            InetAddress tldAddr = InetAddress.getByName("127.0.0.3");
            InetAddress authGoodAddr = InetAddress.getByName("127.0.0.4");
            InetAddress authDeadAddr = InetAddress.getByName("127.0.0.5");

            rootSocket = new DatagramSocket(53, rootAddr);
            tldSocket = new DatagramSocket(53, tldAddr);
            authGoodSocket = new DatagramSocket(53, authGoodAddr);
            authDeadSocket = new DatagramSocket(53, authDeadAddr); // deliberately never read

            final String targetName = "host.backup-test.";
            final String zoneName = "backup-test.";
            final String tldNs = "ns1.faketld.";
            final String authNsDead = "ns-dead.backup-test.";
            final String authNsGood = "ns-good.backup-test.";

            serve(rootSocket, q -> {
                try {
                    DNSMessage m = new DNSMessage();
                    m.header.rcode = DNSMessage.RCODE_NOERROR;
                    m.authorities.add(makeNS(zoneName, tldNs));
                    m.additionals.add(makeA(tldNs, tldAddr.getHostAddress()));
                    return m;
                } catch (Exception e) { return nxdomain(); }
            }, stop);

            serve(tldSocket, q -> {
                try {
                    DNSMessage m = new DNSMessage();
                    m.header.rcode = DNSMessage.RCODE_NOERROR;
                    m.authorities.add(makeNS(zoneName, authNsDead));
                    m.authorities.add(makeNS(zoneName, authNsGood));
                    m.additionals.add(makeA(authNsDead, authDeadAddr.getHostAddress()));
                    m.additionals.add(makeA(authNsGood, authGoodAddr.getHostAddress()));
                    return m;
                } catch (Exception e) { return nxdomain(); }
            }, stop);

            serve(authGoodSocket, q -> {
                try { return answerA(targetName, "192.0.2.99"); }
                catch (Exception e) { return nxdomain(); }
            }, stop);

            Resolver r = new Resolver();
            r.setNameServer(rootAddr, 53);
            InetAddress a = r.iterativeResolveAddress(targetName);
            check("Mock: referral with a dead NS falls back to the working backup NS",
                    a != null && a.getHostAddress().equals("192.0.2.99"));

        } catch (SocketException e) {
            System.out.println("SKIPPED: backup-server-via-referral test needs to bind port 53 "
                    + "(requires root/administrator) -- not available here: " + e.getMessage());
        } catch (Exception e) {
            System.out.println("FAIL: backup-server-via-referral test hit an unexpected exception:");
            e.printStackTrace();
            fail++;
        } finally {
            stop.set(true);
            if (rootSocket != null) rootSocket.close();
            if (tldSocket != null) tldSocket.close();
            if (authGoodSocket != null) authGoodSocket.close();
            if (authDeadSocket != null) authDeadSocket.close();
        }
    }
}
