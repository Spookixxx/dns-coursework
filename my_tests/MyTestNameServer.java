// Extra tests for NameServer, written by the student. TestNameServer.java
// only starts the server and lets you manually query it -- it doesn't
// check caching, TTL expiry, CNAME handling, malformed input, or
// multiple simultaneous clients, all of which are explicitly marked.
//
// This uses one small local mock "upstream" DNS server (bound to an
// ordinary, non-privileged port, chosen automatically) as the server
// NameServer.setNameServer() points at, so no special privileges are
// needed to run this file.

import java.net.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

public class MyTestNameServer {

    private static int pass = 0;
    private static int fail = 0;

    private static final int NS_PORT = 15900; // arbitrary unprivileged port for our NameServer under test

    public static void main(String[] args) throws Exception {
        AtomicBoolean stopMock = new AtomicBoolean(false);
        DatagramSocket mockUpstream = new DatagramSocket(0);
        InetAddress mockAddr = InetAddress.getByName("127.0.0.1");
        int mockPort = mockUpstream.getLocalPort();

        serveMock(mockUpstream, stopMock, mockAddr);

        NameServer ns = new NameServer();
        ns.setNameServer(mockAddr, mockPort);
        Thread serverThread = new Thread(() -> {
            try {
                ns.handleIncomingQueries(NS_PORT);
            } catch (Exception e) {
                e.printStackTrace();
            }
        });
        serverThread.setDaemon(true);
        serverThread.start();
        Thread.sleep(300); // give the socket a moment to bind

        try {
            testBasicAnswerAndCaching();
            testTtlExpiryTriggersFreshResolution();
            testCnameChaseThroughServer();
            testNegativeCaching();
            testUnsupportedQtype();
            testMalformedTwoQuestionQuery();
            testUnparseableGarbageIsSilentlyDropped();
            testConcurrentClients();
        } finally {
            stopMock.set(true);
            mockUpstream.close();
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
    // The mock upstream server NameServer.setNameServer() is pointed at.
    // Behaviour depends on the queried name, so a single mock server can
    // drive every scenario below.
    // ================================================================
    private static void serveMock(DatagramSocket socket, AtomicBoolean stop, InetAddress selfAddr) {
        Thread t = new Thread(() -> {
            byte[] buf = new byte[4096];
            while (!stop.get()) {
                try {
                    DatagramPacket p = new DatagramPacket(buf, buf.length);
                    socket.receive(p);
                    DNSMessage q = DNSMessage.decode(p.getData(), p.getLength());
                    DNSMessage resp = mockHandle(q);
                    if (resp != null) {
                        resp.header.id = q.header.id;
                        resp.header.qr = true;
                        resp.header.aa = true;
                        resp.questions = q.questions;
                        byte[] out = resp.encode();
                        socket.send(new DatagramPacket(out, out.length, p.getAddress(), p.getPort()));
                    }
                } catch (Exception e) {
                    if (!stop.get()) { /* ignore, socket closing */ }
                }
            }
        });
        t.setDaemon(true);
        t.start();
    }

    private static DNSMessage mockHandle(DNSMessage q) throws Exception {
        String qn = q.questions.get(0).qname;
        int qt = q.questions.get(0).qtype;

        if (qn.equals("host.short-ttl.test.") && qt == DNSMessage.TYPE_A) {
            DNSMessage m = new DNSMessage();
            m.header.rcode = DNSMessage.RCODE_NOERROR;
            DNSMessage.ResourceRecord rr = new DNSMessage.ResourceRecord();
            rr.name = qn; rr.type = DNSMessage.TYPE_A; rr.klass = DNSMessage.CLASS_IN;
            rr.ttl = 3; // deliberately short, so the test can wait for it to expire
            rr.address = InetAddress.getByName("192.0.2.55");
            m.answers.add(rr);
            return m;
        }

        if (qn.equals("alias.test.") && qt == DNSMessage.TYPE_A) {
            DNSMessage m = new DNSMessage();
            m.header.rcode = DNSMessage.RCODE_NOERROR;
            DNSMessage.ResourceRecord cname = new DNSMessage.ResourceRecord();
            cname.name = qn; cname.type = DNSMessage.TYPE_CNAME; cname.klass = DNSMessage.CLASS_IN; cname.ttl = 60;
            cname.cname = "target.test.";
            m.answers.add(cname);
            DNSMessage.ResourceRecord a = new DNSMessage.ResourceRecord();
            a.name = "target.test."; a.type = DNSMessage.TYPE_A; a.klass = DNSMessage.CLASS_IN; a.ttl = 60;
            a.address = InetAddress.getByName("192.0.2.77");
            m.answers.add(a);
            return m;
        }

        // Everything else: NXDOMAIN.
        DNSMessage m = new DNSMessage();
        m.header.rcode = DNSMessage.RCODE_NXDOMAIN;
        return m;
    }

    // ================================================================
    // Helpers for talking to the NameServer under test as a client
    // ================================================================
    private static DNSMessage queryNameServer(String name, int qtype) throws Exception {
        DNSMessage q = DNSMessage.buildQuery(name, qtype, true);
        byte[] bytes = q.encode();
        DatagramSocket s = new DatagramSocket();
        s.setSoTimeout(5000);
        s.send(new DatagramPacket(bytes, bytes.length, InetAddress.getByName("127.0.0.1"), NS_PORT));
        byte[] buf = new byte[4096];
        DatagramPacket p = new DatagramPacket(buf, buf.length);
        s.receive(p);
        DNSMessage resp = DNSMessage.decode(p.getData(), p.getLength());
        s.close();
        return resp;
    }

    // ================================================================
    // Tests
    // ================================================================

    private static void testBasicAnswerAndCaching() throws Exception {
        DNSMessage r1 = queryNameServer("host.short-ttl.test.", DNSMessage.TYPE_A);
        check("Basic A query answered correctly",
                r1.header.rcode == 0 && r1.answers.size() == 1
                        && r1.answers.get(0).address.getHostAddress().equals("192.0.2.55"));

        // Immediately query again -- should be served from cache. We
        // can't directly observe "did it hit the cache" from outside,
        // but we CAN observe that the TTL returned is <= the original
        // TTL (never larger), which would not hold if some bug caused
        // the TTL to be re-issued fresh every single time without
        // ever decrementing.
        DNSMessage r2 = queryNameServer("host.short-ttl.test.", DNSMessage.TYPE_A);
        check("Second immediate query still correct and TTL not increased",
                r2.header.rcode == 0 && r2.answers.size() == 1
                        && r2.answers.get(0).ttl <= r1.answers.get(0).ttl);
    }

    private static void testTtlExpiryTriggersFreshResolution() throws Exception {
        // The record above had TTL=3. Wait past that, then query again --
        // this must trigger a fresh resolution rather than serving a
        // stale/expired cached answer, and must come back with a TTL close
        // to the original 3 again (not a tiny leftover value).
        Thread.sleep(4000);
        DNSMessage r = queryNameServer("host.short-ttl.test.", DNSMessage.TYPE_A);
        check("After TTL expiry, a fresh resolution is performed (TTL resets, doesn't stay at ~0)",
                r.header.rcode == 0 && r.answers.size() == 1 && r.answers.get(0).ttl >= 2);
    }

    private static void testCnameChaseThroughServer() throws Exception {
        DNSMessage r = queryNameServer("alias.test.", DNSMessage.TYPE_A);
        boolean ok = r.header.rcode == 0
                && r.answers.size() == 2
                && r.answers.get(0).type == DNSMessage.TYPE_CNAME
                && r.answers.get(1).type == DNSMessage.TYPE_A
                && r.answers.get(1).address.getHostAddress().equals("192.0.2.77");
        check("CNAME is followed and both the CNAME and final A record are returned", ok);
    }

    private static void testNegativeCaching() throws Exception {
        DNSMessage r1 = queryNameServer("totally.nosuch.test.", DNSMessage.TYPE_A);
        DNSMessage r2 = queryNameServer("totally.nosuch.test.", DNSMessage.TYPE_A);
        check("NXDOMAIN reported correctly and consistently (negative caching doesn't corrupt the answer)",
                r1.header.rcode == DNSMessage.RCODE_NXDOMAIN && r2.header.rcode == DNSMessage.RCODE_NXDOMAIN);
    }

    private static void testUnsupportedQtype() throws Exception {
        // SOA (type 6) isn't one of the required types (A/NS/CNAME/MX/TXT).
        DNSMessage r = queryNameServer("alias.test.", 6);
        check("Unsupported query type gets NOTIMP, not silence or a crash",
                r.header.rcode == DNSMessage.RCODE_NOTIMP);
    }

    private static void testMalformedTwoQuestionQuery() throws Exception {
        DNSMessage twoQ = new DNSMessage();
        DNSMessage.Question q1 = new DNSMessage.Question();
        q1.qname = DNSMessage.normalizeName("alias.test.");
        q1.qtype = DNSMessage.TYPE_A;
        q1.qclass = DNSMessage.CLASS_IN;
        DNSMessage.Question q2 = new DNSMessage.Question();
        q2.qname = DNSMessage.normalizeName("host.short-ttl.test.");
        q2.qtype = DNSMessage.TYPE_A;
        q2.qclass = DNSMessage.CLASS_IN;
        twoQ.questions.add(q1);
        twoQ.questions.add(q2);
        twoQ.header.id = 4242;
        byte[] bytes = twoQ.encode(); // genuinely has QDCOUNT=2 on the wire

        DatagramSocket s = new DatagramSocket();
        s.setSoTimeout(3000);
        s.send(new DatagramPacket(bytes, bytes.length, InetAddress.getByName("127.0.0.1"), NS_PORT));
        byte[] buf = new byte[4096];
        DatagramPacket p = new DatagramPacket(buf, buf.length);
        try {
            s.receive(p);
            DNSMessage r = DNSMessage.decode(p.getData(), p.getLength());
            check("A query with two questions is rejected with FORMERR",
                    r.header.rcode == DNSMessage.RCODE_FORMERR);
        } catch (SocketTimeoutException e) {
            check("A query with two questions is rejected with FORMERR", false);
        } finally {
            s.close();
        }
    }

    private static void testUnparseableGarbageIsSilentlyDropped() throws Exception {
        byte[] garbage = new byte[]{9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9};
        DatagramSocket s = new DatagramSocket();
        s.setSoTimeout(2000);
        s.send(new DatagramPacket(garbage, garbage.length, InetAddress.getByName("127.0.0.1"), NS_PORT));
        boolean gotResponse;
        try {
            byte[] buf = new byte[4096];
            DatagramPacket p = new DatagramPacket(buf, buf.length);
            s.receive(p);
            gotResponse = true;
        } catch (SocketTimeoutException e) {
            gotResponse = false;
        }
        s.close();
        check("Unparseable garbage is silently dropped (no crash, no confused reply)", !gotResponse);

        // And the server must still be working afterwards.
        DNSMessage sanity = queryNameServer("alias.test.", DNSMessage.TYPE_A);
        check("Server is still functioning correctly after receiving garbage", sanity.header.rcode == 0);
    }

    private static void testConcurrentClients() throws Exception {
        int n = 10;
        Thread[] threads = new Thread[n];
        boolean[] ok = new boolean[n];
        for (int i = 0; i < n; i++) {
            final int idx = i;
            threads[i] = new Thread(() -> {
                try {
                    DNSMessage r = queryNameServer("host.short-ttl.test.", DNSMessage.TYPE_A);
                    ok[idx] = r.header.rcode == 0 && !r.answers.isEmpty();
                } catch (Exception e) {
                    ok[idx] = false;
                }
            });
        }
        for (Thread t : threads) t.start();
        for (Thread t : threads) t.join();
        int succeeded = 0;
        for (boolean b : ok) if (b) succeeded++;
        check(succeeded + "/" + n + " simultaneous clients all served correctly", succeeded == n);
    }
}
