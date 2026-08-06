// IN2011 Computer Networks
// Coursework 2024/2025 Resit

// Submission by
// Muhammed Ul Islam
// 240062395
// muhammed.ul-islam@city.ac.uk

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

// DO NOT EDIT starts
interface NameServerInterface {
    public void setNameServer(InetAddress ipAddress, int port) throws Exception;
    public void handleIncomingQueries(int port) throws Exception;
}
// DO NOT EDIT ends


public class NameServer implements NameServerInterface {

    // Query types we are willing to answer. Anything else gets NOTIMP.
    private static final Set<Integer> SUPPORTED_TYPES = new HashSet<>(List.of(
            DNSMessage.TYPE_A, DNSMessage.TYPE_NS, DNSMessage.TYPE_CNAME,
            DNSMessage.TYPE_MX, DNSMessage.TYPE_TXT));

    private static final long NEGATIVE_TTL_SECONDS = 300;

    private static final int MAX_PACKET_SIZE = 4096;

    private static final long CLEANUP_INTERVAL_MS = 30_000;

    private final Resolver resolver = new Resolver();
    private final ConcurrentHashMap<String, CacheEntry> cache = new ConcurrentHashMap<>();

    public void setNameServer(InetAddress ipAddress, int port) throws Exception {
        resolver.setNameServer(ipAddress, port);
    }

    public void handleIncomingQueries(int port) throws Exception {
        DatagramSocket socket = new DatagramSocket(port);
        startCacheSweeper();

        byte[] buf = new byte[MAX_PACKET_SIZE];
        while (true) {
            try {
                DatagramPacket packet = new DatagramPacket(buf, buf.length);
                socket.receive(packet);
                byte[] data = new byte[packet.getLength()];
                System.arraycopy(packet.getData(), 0, data, 0, packet.getLength());
                InetAddress clientAddress = packet.getAddress();
                int clientPort = packet.getPort();

                Thread worker = new Thread(() -> handleOneQuery(socket, data, clientAddress, clientPort));
                worker.setDaemon(true);
                worker.start();
            } catch (Exception e) {
                System.err.println("NameServer: error receiving packet: " + e);
            }
        }
    }

    // Per-query handling (runs on its own thread)
    private void handleOneQuery(DatagramSocket socket, byte[] data, InetAddress clientAddress, int clientPort) {
        DNSMessage query;
        try {
            query = DNSMessage.decode(data, data.length);
        } catch (Exception e) {
            return;
        }

        try {
            if (query.header.qr) {
                return;
            }
            // Only support standard queries.
            if (query.header.opcode != 0) {
                sendError(socket, query, clientAddress, clientPort, DNSMessage.RCODE_NOTIMP);
                return;
            }
            // We (like the rest of this coursework) only handle exactly
            // one question per message.
            if (query.header.qdcount != 1 || query.questions.size() != 1) {
                sendError(socket, query, clientAddress, clientPort, DNSMessage.RCODE_FORMERR);
                return;
            }

            DNSMessage.Question q = query.questions.get(0);

            if (q.qclass != DNSMessage.CLASS_IN) {
                sendError(socket, query, clientAddress, clientPort, DNSMessage.RCODE_NOTIMP);
                return;
            }
            if (!SUPPORTED_TYPES.contains(q.qtype)) {
                sendError(socket, query, clientAddress, clientPort, DNSMessage.RCODE_NOTIMP);
                return;
            }

            String qname = DNSMessage.normalizeName(q.qname);
            Answer answer = lookupOrResolve(qname, q.qtype);
            sendAnswer(socket, query, clientAddress, clientPort, answer);

        } catch (Exception e) {
            // Anything else that goes wrong is reported to client as SERVFAIL rather than silently dropped or
            // crashing this worker thread.
            try {
                sendError(socket, query, clientAddress, clientPort, DNSMessage.RCODE_SERVFAIL);
            } catch (Exception ignored) {
                // If even sending the error fails, there's nothing more
                // we can do for this particular request.
            }
        }
    }

    // Cache + resolution
    private static class CacheEntry {
        final boolean negative;
        final List<DNSMessage.ResourceRecord> records;
        final long ttlSeconds;
        final long cachedAtMillis;

        CacheEntry(boolean negative, List<DNSMessage.ResourceRecord> records, long ttlSeconds) {
            this.negative = negative;
            this.records = records;
            this.ttlSeconds = ttlSeconds;
            this.cachedAtMillis = System.currentTimeMillis();
        }

        /** Seconds of validity remaining right now, possibly negative if expired. */
        long remainingSeconds() {
            long elapsedMs = System.currentTimeMillis() - cachedAtMillis;
            return ttlSeconds - (elapsedMs / 1000);
        }
    }

    private static class Answer {
        boolean nxdomain;
        List<DNSMessage.ResourceRecord> records = new ArrayList<>(); // may include CNAME hops
    }

    private static String cacheKey(String name, int qtype) {
        return name.toLowerCase() + "|" + qtype;
    }

    /**
     * Returns the answer for (name, qtype), using the cache where
     * possible and falling back to iterative resolution (via Resolver)
     * on a cache miss, populating the cache with whatever is learned
     * along the way
     */
    private Answer lookupOrResolve(String name, int qtype) throws Exception {
        Answer answer = new Answer();
        String currentName = name;
        Set<String> visited = new HashSet<>();
        visited.add(currentName);

        for (int hops = 0; hops < 12; hops++) {
            CacheEntry cached = getFresh(cacheKey(currentName, qtype));
            if (cached != null) {
                if (cached.negative) {
                    answer.nxdomain = true;
                    return answer;
                }
                answer.records.addAll(withRemainingTtl(cached));
                return answer;
            }

            CacheEntry cachedCname = (qtype != DNSMessage.TYPE_CNAME)
                    ? getFresh(cacheKey(currentName, DNSMessage.TYPE_CNAME)) : null;
            if (cachedCname != null && !cachedCname.negative && !cachedCname.records.isEmpty()) {
                DNSMessage.ResourceRecord cnameRR = cachedCname.records.get(0);
                answer.records.addAll(withRemainingTtl(cachedCname));
                String target = DNSMessage.normalizeName(cnameRR.cname);
                if (visited.contains(target)) {
                    break; // cached loop (shouldn't happen, but don't hang if it does)
                }
                visited.add(target);
                currentName = target;
                continue;
            }

            // Genuine cache miss - go and resolve it for real.
            Resolver.ResolutionResult result = resolver.resolveRaw(currentName, qtype);
            populateCacheFromResult(result, currentName, qtype);

            if (result.nxdomain) {
                answer.records.addAll(result.records); // any CNAMEs seen before the dead end
                answer.nxdomain = true;
                return answer;
            }
            answer.records.addAll(result.records);
            return answer;
        }

        return answer; // gave up following an unexpectedly long/looping cached chain
    }

    /** Caches every CNAME hop individually, plus the final outcome (positive or negative). */
    private void populateCacheFromResult(Resolver.ResolutionResult result, String queriedName, int qtype) {
        String owner = queriedName;
        List<DNSMessage.ResourceRecord> finalMatches = new ArrayList<>();

        for (DNSMessage.ResourceRecord rr : result.records) {
            if (rr.type == DNSMessage.TYPE_CNAME) {
                List<DNSMessage.ResourceRecord> single = new ArrayList<>();
                single.add(rr);
                cache.put(cacheKey(rr.name, DNSMessage.TYPE_CNAME), new CacheEntry(false, single, Math.max(rr.ttl, 1)));
                owner = DNSMessage.normalizeName(rr.cname);
            } else {
                finalMatches.add(rr);
            }
        }

        String finalKey = cacheKey(owner, qtype);
        if (result.nxdomain) {
            cache.put(finalKey, new CacheEntry(true, null, NEGATIVE_TTL_SECONDS));
        } else if (!finalMatches.isEmpty()) {
            long minTtl = Long.MAX_VALUE;
            for (DNSMessage.ResourceRecord rr : finalMatches) {
                minTtl = Math.min(minTtl, Math.max(rr.ttl, 1));
            }
            cache.put(finalKey, new CacheEntry(false, finalMatches, minTtl));
        } else {
            // NODATA: the name exists, but has nothing of this type.
            cache.put(finalKey, new CacheEntry(true, null, NEGATIVE_TTL_SECONDS));
        }
    }

    /** Returns a still-valid cache entry for key, evicting it first if it has expired. */
    private CacheEntry getFresh(String key) {
        CacheEntry entry = cache.get(key);
        if (entry == null) return null;
        if (entry.remainingSeconds() <= 0) {
            cache.remove(key, entry);
            return null;
        }
        return entry;
    }

    /** Returns copies of the entry's records with their TTL fields set to what's actually left. */
    private List<DNSMessage.ResourceRecord> withRemainingTtl(CacheEntry entry) {
        long remaining = Math.max(entry.remainingSeconds(), 0);
        List<DNSMessage.ResourceRecord> out = new ArrayList<>();
        for (DNSMessage.ResourceRecord rr : entry.records) {
            out.add(copyWithTtl(rr, remaining));
        }
        return out;
    }

    private DNSMessage.ResourceRecord copyWithTtl(DNSMessage.ResourceRecord src, long newTtl) {
        DNSMessage.ResourceRecord copy = new DNSMessage.ResourceRecord();
        copy.name = src.name;
        copy.type = src.type;
        copy.klass = src.klass;
        copy.ttl = newTtl;
        copy.rdata = src.rdata;
        copy.address = src.address;
        copy.nsdname = src.nsdname;
        copy.cname = src.cname;
        copy.mxPreference = src.mxPreference;
        copy.mxExchange = src.mxExchange;
        copy.txtStrings = src.txtStrings;
        return copy;
    }

    private void startCacheSweeper() {
        Thread sweeper = new Thread(() -> {
            while (true) {
                try {
                    Thread.sleep(CLEANUP_INTERVAL_MS);
                } catch (InterruptedException e) {
                    return;
                }
                for (String key : cache.keySet()) {
                    CacheEntry entry = cache.get(key);
                    if (entry != null && entry.remainingSeconds() <= 0) {
                        cache.remove(key, entry);
                    }
                }
            }
        });
        sweeper.setDaemon(true);
        sweeper.start();
    }

    // Building and sending responses
    private void sendAnswer(DatagramSocket socket, DNSMessage query, InetAddress clientAddress, int clientPort, Answer answer) throws Exception {
        DNSMessage response = new DNSMessage();
        response.header.id = query.header.id;
        response.header.qr = true;
        response.header.opcode = 0;
        response.header.aa = false; // we are a caching/iterative resolver, not authoritative for anything
        response.header.rd = query.header.rd;
        response.header.ra = true; // we do perform resolution on the client's behalf
        response.header.rcode = answer.nxdomain ? DNSMessage.RCODE_NXDOMAIN : DNSMessage.RCODE_NOERROR;
        response.questions = query.questions;
        response.answers = answer.records;

        sendRaw(socket, response, clientAddress, clientPort);
    }

    private void sendError(DatagramSocket socket, DNSMessage query, InetAddress clientAddress, int clientPort, int rcode) throws Exception {
        DNSMessage response = new DNSMessage();
        response.header.id = query.header.id;
        response.header.qr = true;
        response.header.opcode = query.header.opcode;
        response.header.rd = query.header.rd;
        response.header.ra = true;
        response.header.rcode = rcode;

        if (query.questions.size() == 1) {
            response.questions = query.questions;
        }

        sendRaw(socket, response, clientAddress, clientPort);
    }

    private void sendRaw(DatagramSocket socket, DNSMessage response, InetAddress clientAddress, int clientPort) throws Exception {
        byte[] bytes = response.encode();
        DatagramPacket packet = new DatagramPacket(bytes, bytes.length, clientAddress, clientPort);
        socket.send(packet);
    }
}
