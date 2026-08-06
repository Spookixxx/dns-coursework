// IN2011 Computer Networks
// Coursework 2024/2025 Resit

// Submission by
// Muhammed Ul Islam
// 240062395
// muhammed.ul-islam@city.ac.uk

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

// DO NOT EDIT starts
interface ResolverInterface {
    public void setNameServer(InetAddress ipAddress, int port) throws Exception;

    public InetAddress iterativeResolveAddress(String domainName) throws Exception;
    public String iterativeResolveText(String domainName) throws Exception;
    public String iterativeResolveName(String domainName, int type) throws Exception;
}
// DO NOT EDIT ends


public class Resolver implements ResolverInterface {

    private static final int TIMEOUT_MS = 3000;
    private static final int ATTEMPTS_PER_SERVER = 2;
    private static final int MAX_PACKET_SIZE = 4096;
    private static final int DEFAULT_DNS_PORT = 53;

    private static final int MAX_CNAME_CHASE = 12;
    private static final int MAX_REFERRALS = 30;
    private static final int MAX_RECURSION_DEPTH = 8;
    private static final int MAX_SERVERS_TO_TRY_PER_HOP = 6;

    private InetAddress startAddress = null;
    private int startPort = -1;

    public void setNameServer(InetAddress ipAddress, int port) throws Exception {
        if (ipAddress == null) {
            throw new Exception("setNameServer: ipAddress must not be null");
        }
        this.startAddress = ipAddress;
        this.startPort = port;
    }

    public InetAddress iterativeResolveAddress(String domainName) throws Exception {
        List<DNSMessage.ResourceRecord> matches = resolveGeneric(domainName, DNSMessage.TYPE_A, 0);
        if (matches == null || matches.isEmpty()) {
            return null;
        }
        return matches.get(0).address;
    }

    public String iterativeResolveText(String domainName) throws Exception {
        List<DNSMessage.ResourceRecord> matches = resolveGeneric(domainName, DNSMessage.TYPE_TXT, 0);
        if (matches == null || matches.isEmpty()) {
            return null;
        }
        DNSMessage.ResourceRecord rr = matches.get(0);
        if (rr.txtStrings == null || rr.txtStrings.isEmpty()) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        for (String s : rr.txtStrings) {
            sb.append(s);
        }
        return sb.toString();
    }

    public String iterativeResolveName(String domainName, int type) throws Exception {

        if (type != DNSMessage.TYPE_NS && type != DNSMessage.TYPE_MX && type != DNSMessage.TYPE_CNAME) {
            throw new Exception("iterativeResolveName: unsupported type " + type);
        }
        List<DNSMessage.ResourceRecord> matches = resolveGeneric(domainName, type, 0);
        if (matches == null || matches.isEmpty()) {
            return null;
        }
        DNSMessage.ResourceRecord rr = matches.get(0);
        switch (type) {
            case DNSMessage.TYPE_NS:
                return rr.nsdname;
            case DNSMessage.TYPE_MX:
                return rr.mxExchange;
            case DNSMessage.TYPE_CNAME:
                return rr.cname;
            default:
                return null;
        }
    }

    // A candidate name server address to try during a referral chain
    private static class ServerAddr {
        final InetAddress address;
        final int port;
        ServerAddr(InetAddress address, int port) {
            this.address = address;
            this.port = port;
        }
    }

    /** Result of chasing referrals for a single (name, qtype) pair */
    private static class ZoneQueryResult {
        List<DNSMessage.ResourceRecord> matches; // non-null & non-empty if we found the answer
        String cnameTarget;                      // non-null if we should restart at this name
        DNSMessage.ResourceRecord cnameRecord;    // the CNAME RR (preserves its real TTL)
        List<DNSMessage.ResourceRecord> cnamesSeen = new ArrayList<>(); // every CNAME hop walked within this response
        boolean nxdomain;                         // true if the domain itself doesn't exist
    }


    /** Outcome of a full (possibly CNAME-chasing) iterative resolution */
    public static class ResolutionResult {
        public List<DNSMessage.ResourceRecord> records = new ArrayList<>(); // CNAMEs followed, then final matches
        public boolean nxdomain = false; // true only if the final name in the chain doesn't exist
    }

    public ResolutionResult resolveRaw(String domainName, int qtype) throws Exception {
        if (startAddress == null) {
            throw new Exception("setNameServer must be called before performing any resolution");
        }
        ResolutionResult out = new ResolutionResult();
        String currentName = DNSMessage.normalizeName(domainName);
        Set<String> visited = new HashSet<>();
        visited.add(currentName);

        for (int hop = 0; hop < MAX_CNAME_CHASE; hop++) {
            ZoneQueryResult zr = queryIteratively(currentName, qtype, 0);

            if (zr.matches != null && !zr.matches.isEmpty()) {
                out.records.addAll(zr.cnamesSeen);
                out.records.addAll(zr.matches);
                return out;
            }
            if (zr.cnameTarget != null) {
                String target = DNSMessage.normalizeName(zr.cnameTarget);
                if (visited.contains(target)) {
                    throw new Exception("CNAME loop detected while resolving " + domainName);
                }
                out.records.addAll(zr.cnamesSeen);
                if (zr.cnameRecord != null && zr.cnamesSeen.isEmpty()) {
                    out.records.add(zr.cnameRecord);
                }
                visited.add(target);
                currentName = target;
                continue;
            }
            if (zr.nxdomain) {
                out.nxdomain = true;
                return out;
            }
            return out; // NODATA: name exists, no records of this type, records list may already hold CNAMEs
        }
        throw new Exception("Too many CNAME redirects while resolving " + domainName);
    }

    // CNAME-chasing layer
    private List<DNSMessage.ResourceRecord> resolveGeneric(String domainName, int qtype, int depth) throws Exception {
        if (depth > MAX_RECURSION_DEPTH) {
            throw new Exception("Resolution aborted: exceeded maximum recursion depth "
                    + "(likely a circular dependency between name servers) while resolving " + domainName);
        }
        if (startAddress == null) {
            throw new Exception("setNameServer must be called before performing any resolution");
        }

        String currentName = DNSMessage.normalizeName(domainName);
        Set<String> visited = new HashSet<>();
        visited.add(currentName);

        for (int hop = 0; hop < MAX_CNAME_CHASE; hop++) {
            ZoneQueryResult zr = queryIteratively(currentName, qtype, depth);

            if (zr.matches != null && !zr.matches.isEmpty()) {
                return zr.matches;
            }
            if (zr.cnameTarget != null) {
                String target = DNSMessage.normalizeName(zr.cnameTarget);
                if (visited.contains(target)) {
                    throw new Exception("CNAME loop detected while resolving " + domainName
                            + " (revisited " + target + ")");
                }
                visited.add(target);
                currentName = target;
                continue;
            }
            if (zr.nxdomain) {
                return null;
            }

            return null;
        }

        throw new Exception("Too many CNAME redirects while resolving " + domainName);
    }

    // Referral-chasing layer (the actual "iterative resolution")
    private ZoneQueryResult queryIteratively(String name, int qtype, int depth) throws Exception {
        List<ServerAddr> currentServers = new ArrayList<>();
        currentServers.add(new ServerAddr(startAddress, startPort));

        Set<String> visitedServerKeys = new HashSet<>();

        for (int hop = 0; hop < MAX_REFERRALS; hop++) {
            if (currentServers.isEmpty()) {
                throw new Exception("No responsive or usable name server found while resolving " + name);
            }

            DNSMessage response = null;
            for (ServerAddr server : currentServers) {
                String key = server.address.getHostAddress() + "#" + server.port + "#" + name + "#" + qtype;
                if (!visitedServerKeys.add(key)) {

                    continue;
                }
                try {
                    response = sendIterativeQuery(server, name, qtype);
                    if (response != null) {
                        break;
                    }
                } catch (Exception e) {

                }
            }

            if (response == null) {
                throw new Exception("All candidate name servers were unresponsive or invalid while resolving "
                        + name + " (tried " + currentServers.size() + " server(s) at hop " + hop + ")");
            }

            AnswerExtraction ext = extractAnswer(response, name, qtype);
            if (!ext.matches.isEmpty()) {
                ZoneQueryResult zr = new ZoneQueryResult();
                zr.matches = ext.matches;
                zr.cnamesSeen = ext.cnamesSeen;
                return zr;
            }
            if (ext.cnameTarget != null) {
                ZoneQueryResult zr = new ZoneQueryResult();
                zr.cnameTarget = ext.cnameTarget;
                zr.cnameRecord = ext.cnameRecord;
                zr.cnamesSeen = ext.cnamesSeen;
                return zr;
            }
            if (response.header.rcode == DNSMessage.RCODE_NXDOMAIN) {
                ZoneQueryResult zr = new ZoneQueryResult();
                zr.nxdomain = true;
                return zr;
            }
            if (response.header.rcode != DNSMessage.RCODE_NOERROR) {
                throw new Exception("Name server " + describeServer(currentServers)
                        + " returned error RCODE " + response.header.rcode + " while resolving " + name);
            }

            List<String> referralNames = extractReferral(response, name);
            if (referralNames.isEmpty()) {
                // NOERROR, no matching answer, no CNAME, no referral:
                // authoritative NODATA.
                ZoneQueryResult zr = new ZoneQueryResult();
                return zr;
            }

            List<ServerAddr> nextServers = buildNextServers(referralNames, response.additionals, depth);
            if (nextServers.isEmpty()) {
                throw new Exception("Received a referral while resolving " + name
                        + " but could not determine the address of any of the delegated name servers");
            }
            currentServers = nextServers;
        }

        throw new Exception("Too many referrals (possible referral loop) while resolving " + name);
    }

    private String describeServer(List<ServerAddr> servers) {
        if (servers.isEmpty()) return "(unknown)";
        return servers.get(0).address.getHostAddress();
    }

    private DNSMessage sendIterativeQuery(ServerAddr server, String name, int qtype) throws Exception {
        DNSMessage queryMsg = DNSMessage.buildQuery(name, qtype, false);
        queryMsg.addEDNS0(MAX_PACKET_SIZE);
        byte[] queryBytes = queryMsg.encode();

        try (DatagramSocket socket = new DatagramSocket()) {
            for (int attempt = 0; attempt < ATTEMPTS_PER_SERVER; attempt++) {
                try {
                    DatagramPacket outPacket = new DatagramPacket(
                            queryBytes, queryBytes.length, server.address, server.port);
                    socket.send(outPacket);

                    long deadline = System.currentTimeMillis() + TIMEOUT_MS;
                    while (true) {
                        long remaining = deadline - System.currentTimeMillis();
                        if (remaining <= 0) {
                            throw new SocketTimeoutException("timed out waiting for response from "
                                    + server.address.getHostAddress());
                        }
                        socket.setSoTimeout((int) remaining);

                        byte[] buf = new byte[MAX_PACKET_SIZE];
                        DatagramPacket inPacket = new DatagramPacket(buf, buf.length);
                        socket.receive(inPacket);

                        if (!inPacket.getAddress().equals(server.address)) {
                            continue;
                        }

                        DNSMessage response;
                        try {
                            response = DNSMessage.decode(inPacket.getData(), inPacket.getLength());
                        } catch (Exception parseError) {
                            continue; // malformed packet, keep waiting
                        }

                        if (!response.header.qr) continue;
                        if (response.header.id != queryMsg.header.id) continue;
                        if (response.questions.isEmpty()
                                || !response.questions.get(0).qname.equalsIgnoreCase(queryMsg.questions.get(0).qname)
                                || response.questions.get(0).qtype != qtype) {
                            continue;
                        }

                        return response;
                    }
                } catch (SocketTimeoutException e) {
                    // retry, or fall through to caller after final attempt
                }
            }
        }
        return null; // unresponsive after all attempts -- caller will try a backup server
    }

    // ============================================================
    // Interpreting a response
    // ============================================================

    private static class AnswerExtraction {
        List<DNSMessage.ResourceRecord> matches = new ArrayList<>();
        String cnameTarget;
        DNSMessage.ResourceRecord cnameRecord; // the actual RR, so callers can preserve its real TTL
        List<DNSMessage.ResourceRecord> cnamesSeen = new ArrayList<>(); // every CNAME hop walked in this response, even if a final match was also found
    }

    private AnswerExtraction extractAnswer(DNSMessage response, String name, int qtype) {
        AnswerExtraction result = new AnswerExtraction();
        String expected = DNSMessage.normalizeName(name);

        for (DNSMessage.ResourceRecord rr : response.answers) {
            if (rr.klass != DNSMessage.CLASS_IN) continue;
            if (!rr.name.equalsIgnoreCase(expected)) continue;

            if (rr.type == qtype) {
                result.matches.add(rr);
            } else if (rr.type == DNSMessage.TYPE_CNAME && qtype != DNSMessage.TYPE_CNAME) {
                result.cnameTarget = rr.cname;
                result.cnameRecord = rr;
                result.cnamesSeen.add(rr);
                expected = DNSMessage.normalizeName(rr.cname);
            }
        }

        if (!result.matches.isEmpty()) {
            result.cnameTarget = null;
            result.cnameRecord = null;
        }
        return result;
    }

    private List<String> extractReferral(DNSMessage response, String name) {
        List<String> result = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        String qname = DNSMessage.normalizeName(name);

        for (DNSMessage.ResourceRecord rr : response.authorities) {
            if (rr.type != DNSMessage.TYPE_NS) continue;
            if (rr.klass != DNSMessage.CLASS_IN) continue;
            String owner = DNSMessage.normalizeName(rr.name);
            if (!isAncestorOrSelf(owner, qname)) continue;
            String nsName = DNSMessage.normalizeName(rr.nsdname);
            if (seen.add(nsName)) {
                result.add(nsName);
            }
        }
        return result;
    }

    private boolean isAncestorOrSelf(String ancestor, String name) {
        if (ancestor.equals(".")) return true;
        if (name.equalsIgnoreCase(ancestor)) return true;
        return name.toLowerCase().endsWith("." + ancestor.toLowerCase()); // True if ancestor is "." (root), equals name, or is a proper suffix of name
    }

    private List<ServerAddr> buildNextServers(List<String> nsNames, List<DNSMessage.ResourceRecord> additionals, int depth) {
        List<ServerAddr> result = new ArrayList<>();

        int considered = 0;
        for (String nsName : nsNames) {
            if (considered >= MAX_SERVERS_TO_TRY_PER_HOP) break;

            boolean foundGlue = false;
            for (DNSMessage.ResourceRecord rr : additionals) {
                if (rr.type == DNSMessage.TYPE_A && rr.klass == DNSMessage.CLASS_IN
                        && rr.name.equalsIgnoreCase(nsName)) {
                    result.add(new ServerAddr(rr.address, DEFAULT_DNS_PORT));
                    foundGlue = true;
                }
            }

            if (!foundGlue && depth < MAX_RECURSION_DEPTH) {
                try {
                    List<DNSMessage.ResourceRecord> addrs = resolveGeneric(nsName, DNSMessage.TYPE_A, depth + 1);
                    if (addrs != null) {
                        for (DNSMessage.ResourceRecord rr : addrs) {
                            result.add(new ServerAddr(rr.address, DEFAULT_DNS_PORT));
                        }
                    }
                } catch (Exception e) {
                    // Couldn't resolve this particular NS's address - skip
                }
            }

            considered++;
            if (result.size() >= MAX_SERVERS_TO_TRY_PER_HOP) break;
        }

        return result;
    }
}
