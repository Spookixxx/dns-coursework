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

// DO NOT EDIT starts
interface StubResolverInterface {
    public void setNameServer(InetAddress ipAddress, int port) throws Exception;

    public InetAddress recursiveResolveAddress(String domainName) throws Exception;
    public String recursiveResolveText(String domainName) throws Exception;
    public String recursiveResolveName(String domainName, int type) throws Exception;
}
// DO NOT EDIT ends


public class StubResolver implements StubResolverInterface {

    // How long to wait for a reply before giving up on this attempt.
    private static final int TIMEOUT_MS = 4000;
    // How many times to (re)send the query before giving up entirely.
    private static final int MAX_ATTEMPTS = 3;
    // Maximum size of a UDP DNS reply we will accept. Standard UDP DNS
    // messages are limited to 512 bytes (RFC 1035 4.2.1), but some modern
    // servers use EDNS0 to send larger replies, so we allow a generous
    // buffer to avoid spuriously truncating a good response.
    private static final int MAX_PACKET_SIZE = 4096;

    private InetAddress serverAddress = null;
    private int serverPort = -1;

    public void setNameServer(InetAddress ipAddress, int port) throws Exception {
        if (ipAddress == null) {
            throw new Exception("setNameServer: ipAddress must not be null");
        }
        this.serverAddress = ipAddress;
        this.serverPort = port;
    }

    public InetAddress recursiveResolveAddress(String domainName) throws Exception {
        DNSMessage response = query(domainName, DNSMessage.TYPE_A);
        DNSMessage.ResourceRecord rr = findFirstAnswer(response, DNSMessage.TYPE_A);
        if (rr == null) {
            return null;
        }
        return rr.address;
    }

    public String recursiveResolveText(String domainName) throws Exception {
        DNSMessage response = query(domainName, DNSMessage.TYPE_TXT);
        DNSMessage.ResourceRecord rr = findFirstAnswer(response, DNSMessage.TYPE_TXT);
        if (rr == null || rr.txtStrings == null || rr.txtStrings.isEmpty()) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        for (String s : rr.txtStrings) {
            sb.append(s);
        }
        return sb.toString();
    }

    public String recursiveResolveName(String domainName, int type) throws Exception {
        if (type != DNSMessage.TYPE_NS && type != DNSMessage.TYPE_MX && type != DNSMessage.TYPE_CNAME) {
            throw new Exception("recursiveResolveName: unsupported type " + type);
        }
        DNSMessage response = query(domainName, type);
        DNSMessage.ResourceRecord rr = findFirstAnswer(response, type);
        if (rr == null) {
            return null;
        }
        return switch (type) {
            case DNSMessage.TYPE_NS -> rr.nsdname;
            case DNSMessage.TYPE_MX -> rr.mxExchange;
            case DNSMessage.TYPE_CNAME -> rr.cname;
            default -> null;
        };
    }

    // Internal helpers
    private DNSMessage query(String domainName, int qtype) throws Exception {
        if (serverAddress == null) {
            throw new Exception("setNameServer must be called before performing any resolution");
        }

        DNSMessage queryMsg = DNSMessage.buildQuery(domainName, qtype, true);
        queryMsg.addEDNS0(MAX_PACKET_SIZE);
        byte[] queryBytes = queryMsg.encode();

        Exception lastError = null;

        try (DatagramSocket socket = new DatagramSocket()) {
            for (int attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
                try {
                    DatagramPacket outPacket = new DatagramPacket(
                            queryBytes, queryBytes.length, serverAddress, serverPort);
                    socket.send(outPacket);

                    // A single UDP socket can, in principle, receive a
                    // response that doesn't match our query 
                    // Loop until we get a matching, well-formed response or we
                    // time out.
                    long deadline = System.currentTimeMillis() + TIMEOUT_MS;
                    while (true) {
                        long remaining = deadline - System.currentTimeMillis();
                        if (remaining <= 0) {
                            throw new SocketTimeoutException("timed out waiting for matching response");
                        }
                        socket.setSoTimeout((int) remaining);

                        byte[] buf = new byte[MAX_PACKET_SIZE];
                        DatagramPacket inPacket = new DatagramPacket(buf, buf.length);
                        socket.receive(inPacket);

                        DNSMessage response;
                        try {
                            response = DNSMessage.decode(inPacket.getData(), inPacket.getLength());
                        } catch (Exception parseError) {
                            // Malformed packet from someone/something - ignore and keep waiting for the real response.
                            continue;
                        }

                        if (!response.header.qr) {
                            // Not a response (could be a stray query looped
                            // back to us) - ignore
                            continue;
                        }
                        if (response.header.id != queryMsg.header.id) {
                            // Doesn't match our outstanding query - ignore
                            // (defends against spoofed / unsolicited responses as well as stale retransmissions)
                            continue;
                        }
                        if (response.questions.isEmpty()
                                || !response.questions.get(0).qname.equalsIgnoreCase(queryMsg.questions.get(0).qname)
                                || response.questions.get(0).qtype != qtype) {
                            continue;
                        }

                        validateRcode(response, domainName);
                        return response;
                    }
                } catch (SocketTimeoutException e) {
                    lastError = e;
                    // retry
                }
            }
        }

        throw new Exception("No response from name server " + serverAddress.getHostAddress()
                + ":" + serverPort + " for " + domainName + " after " + MAX_ATTEMPTS + " attempts", lastError);
    }

    /** Throws if the response's RCODE indicates a real error (not "no data"). */
    private void validateRcode(DNSMessage response, String domainName) throws Exception {
        switch (response.header.rcode) {
            case DNSMessage.RCODE_NOERROR, DNSMessage.RCODE_NXDOMAIN -> {
                // both are "successful" outcomes for our purposes
            }

            case DNSMessage.RCODE_FORMERR -> throw new Exception("Name server reported a format error for query " + domainName);
            case DNSMessage.RCODE_SERVFAIL -> throw new Exception("Name server reported a server failure for query " + domainName);
            case DNSMessage.RCODE_NOTIMP -> throw new Exception("Name server does not implement the requested query type for " + domainName);
            case DNSMessage.RCODE_REFUSED -> throw new Exception("Name server refused to answer query for " + domainName);
            default -> throw new Exception("Name server returned unexpected RCODE " + response.header.rcode
                    + " for query " + domainName);
        }
    }

    /**
     * Looks in the answer section for the first RR of the given type.
     * Since recursive resolution is being delegated entirely to the
     * configured server, a CNAME chain (if any) will already have been
     * followed by that server and the final answer will appear in the
     * same answer section - take the first RR of the requested type
     * rather than trying to re-implement CNAME chasing here as well.
     */
    private DNSMessage.ResourceRecord findFirstAnswer(DNSMessage response, int type) {
        for (DNSMessage.ResourceRecord rr : response.answers) {
            if (rr.type == type && rr.klass == DNSMessage.CLASS_IN) {
                return rr;
            }
        }
        return null;
    }
}
