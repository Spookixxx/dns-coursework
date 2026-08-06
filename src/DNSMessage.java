// IN2011 Computer Networks
// Coursework 2024/2025

// Helper class: DNS wire-format message encoding/decoding as per RFC 1035.
// It reads and writes the byte format so that StubResolver, Resolver and NameServer can share one correct,
// tested implementation of the message format instead of three copies.

// Submission by
// Muhammed Ul Islam
// 240062395
// muhammed.ul-islam@city.ac.uk

import java.io.ByteArrayOutputStream;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

public class DNSMessage {

    // ---- RR TYPE values (RFC 1035 3.2.2 / 3.2.3) ----
    public static final int TYPE_A     = 1;
    public static final int TYPE_NS    = 2;
    public static final int TYPE_CNAME = 5;
    public static final int TYPE_SOA   = 6;
    public static final int TYPE_MX    = 15;
    public static final int TYPE_TXT   = 16;

    // ---- CLASS values (RFC 1035 3.2.4) ----
    public static final int CLASS_IN = 1;

    // ---- RCODE values (RFC 1035 4.1.1) ----
    public static final int RCODE_NOERROR  = 0;
    public static final int RCODE_FORMERR  = 1;
    public static final int RCODE_SERVFAIL = 2;
    public static final int RCODE_NXDOMAIN = 3;
    public static final int RCODE_NOTIMP   = 4;
    public static final int RCODE_REFUSED  = 5;

    // EDNS0 (RFC 6891) pseudo-RR type
    public static final int TYPE_OPT = 41;

    private static final Random RNG = new Random();

    // Header
    public static class Header {
        public int id;
        public boolean qr;      // false = query, true = response
        public int opcode;      // 0 = standard query
        public boolean aa;
        public boolean tc;
        public boolean rd;
        public boolean ra;
        public int rcode;
        public int qdcount;
        public int ancount;
        public int nscount;
        public int arcount;
    }

    // Question
    public static class Question {
        public String qname;   // fully-qualified, dot-terminated, lower-case
        public int qtype;
        public int qclass;
    }

    // Resource Record
    public static class ResourceRecord {
        public String name;
        public int type;
        public int klass;
        public long ttl;        // unsigned 32-bit, held in a long
        public byte[] rdata;    // raw rdata bytes (for reference / debugging)

        // Parsed forms, only the relevant ones are populated
        public InetAddress address;      // TYPE_A
        public String nsdname;           // TYPE_NS
        public String cname;             // TYPE_CNAME
        public int mxPreference;         // TYPE_MX
        public String mxExchange;        // TYPE_MX
        public List<String> txtStrings;  // TYPE_TXT
    }

    // The full message
    public Header header = new Header();
    public List<Question> questions = new ArrayList<>();
    public List<ResourceRecord> answers = new ArrayList<>();
    public List<ResourceRecord> authorities = new ArrayList<>();
    public List<ResourceRecord> additionals = new ArrayList<>();

    // Construction helpers
    /**
     * Builds a standard query message (OPCODE=0, single question).
     * The caller decides whether RD should be set (stub resolver: yes,
     * pure iterative resolver: no).
     */
    public static DNSMessage buildQuery(String domainName, int qtype, boolean recursionDesired) {
        DNSMessage m = new DNSMessage();
        m.header.id = RNG.nextInt(0x10000);
        m.header.qr = false;
        m.header.opcode = 0;
        m.header.rd = recursionDesired;
        m.header.qdcount = 1;

        Question q = new Question();
        q.qname = normalizeName(domainName);
        q.qtype = qtype;
        q.qclass = CLASS_IN;
        m.questions.add(q);

        return m;
    }

    /**
     * Appends an EDNS0 OPT pseudo-record to the additional section,
     * advertising that we can accept UDP responses up to payloadSize
     * bytes. This is purely a hint to the server so it doesn't need to
     * truncate legitimate answers over UDP; we don't request or parse
     * any EDNS options ourselves.
     */
    public void addEDNS0(int payloadSize) {
        ResourceRecord opt = new ResourceRecord();
        opt.name = ".";
        opt.type = TYPE_OPT;
        opt.klass = payloadSize;   // CLASS field is repurposed as requestor's UDP payload size
        opt.ttl = 0;               // extended-RCODE/version/flags, all zero (no DNSSEC, etc.)
        opt.rdata = new byte[0];
        additionals.add(opt);
    }

    /** Ensures the name is lower-case and ends with a single trailing dot */
    public static String normalizeName(String name) {
        String n = name.toLowerCase();
        if (n.isEmpty() || n.equals(".")) {
            return ".";
        }
        if (!n.endsWith(".")) {
            n = n + ".";
        }
        return n;
    }

    // Encoding (query to bytes)
    public byte[] encode() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();

        writeUint16(out, header.id);

        int flags = 0;
        if (header.qr) flags |= 0x8000;
        flags |= (header.opcode & 0xF) << 11;
        if (header.aa) flags |= 0x0400;
        if (header.tc) flags |= 0x0200;
        if (header.rd) flags |= 0x0100;
        if (header.ra) flags |= 0x0080;
        // Z bits (3 bits) always zero
        flags |= (header.rcode & 0xF);
        writeUint16(out, flags);

        writeUint16(out, questions.size());
        writeUint16(out, answers.size());
        writeUint16(out, authorities.size());
        writeUint16(out, additionals.size());

        for (Question q : questions) {
            writeName(out, q.qname);
            writeUint16(out, q.qtype);
            writeUint16(out, q.qclass);
        }

        for (ResourceRecord rr : answers) writeRR(out, rr);
        for (ResourceRecord rr : authorities) writeRR(out, rr);
        for (ResourceRecord rr : additionals) writeRR(out, rr);

        return out.toByteArray();
    }

    private static void writeUint16(ByteArrayOutputStream out, int v) {
        out.write((v >> 8) & 0xFF);
        out.write(v & 0xFF);
    }

    private static void writeUint32(ByteArrayOutputStream out, long v) {
        out.write((int) ((v >> 24) & 0xFF));
        out.write((int) ((v >> 16) & 0xFF));
        out.write((int) ((v >> 8) & 0xFF));
        out.write((int) (v & 0xFF));
    }

    private static void writeName(ByteArrayOutputStream out, String name) throws Exception {
        String n = normalizeName(name);
        if (n.equals(".")) {
            out.write(0);
            return;
        }
        String[] labels = n.split("\\.");
        for (String label : labels) {
            if (label.isEmpty()) continue; // trailing empty from split
            byte[] bytes = label.getBytes("US-ASCII");
            if (bytes.length > 63) {
                throw new Exception("Label too long: " + label);
            }
            out.write(bytes.length);
            out.write(bytes, 0, bytes.length);
        }
        out.write(0);
    }

    private static void writeRR(ByteArrayOutputStream out, ResourceRecord rr) throws Exception {
        writeName(out, rr.name);
        writeUint16(out, rr.type);
        writeUint16(out, rr.klass);
        writeUint32(out, rr.ttl);

        ByteArrayOutputStream rdata = new ByteArrayOutputStream();
        switch (rr.type) {
            case TYPE_A -> rdata.write(rr.address.getAddress(), 0, 4);
            case TYPE_NS -> writeName(rdata, rr.nsdname);
            case TYPE_CNAME -> writeName(rdata, rr.cname);
            case TYPE_MX -> {
                writeUint16(rdata, rr.mxPreference);
                writeName(rdata, rr.mxExchange);
            }
            case TYPE_TXT -> {
                if (rr.txtStrings != null) {
                    for (String s : rr.txtStrings) {
                        byte[] b = s.getBytes("US-ASCII");
                        rdata.write(Math.min(b.length, 255));
                        rdata.write(b, 0, Math.min(b.length, 255));
                    }
                }
            }
            default -> {
                if (rr.rdata != null) {
                    rdata.write(rr.rdata);
                }
            }
        }
        byte[] rdataBytes = rdata.toByteArray();
        writeUint16(out, rdataBytes.length);
        out.write(rdataBytes);
    }

    // Decoding (bytes to message)
    public static DNSMessage decode(byte[] data, int length) throws Exception {
        DNSMessage m = new DNSMessage();

        if (length < 12) {
            throw new Exception("DNS message too short to contain a header");
        }

        int id = readUint16(data, 0);
        int flags = readUint16(data, 2);
        int qdcount = readUint16(data, 4);
        int ancount = readUint16(data, 6);
        int nscount = readUint16(data, 8);
        int arcount = readUint16(data, 10);

        m.header.id = id;
        m.header.qr = (flags & 0x8000) != 0;
        m.header.opcode = (flags >> 11) & 0xF;
        m.header.aa = (flags & 0x0400) != 0;
        m.header.tc = (flags & 0x0200) != 0;
        m.header.rd = (flags & 0x0100) != 0;
        m.header.ra = (flags & 0x0080) != 0;
        m.header.rcode = flags & 0xF;
        m.header.qdcount = qdcount;
        m.header.ancount = ancount;
        m.header.nscount = nscount;
        m.header.arcount = arcount;

        int[] cursor = new int[]{12};

        for (int i = 0; i < qdcount; i++) {
            Question q = new Question();
            q.qname = readName(data, length, cursor);
            q.qtype = readUint16(data, cursor[0]); cursor[0] += 2;
            q.qclass = readUint16(data, cursor[0]); cursor[0] += 2;
            m.questions.add(q);
        }

        for (int i = 0; i < ancount; i++) {
            m.answers.add(readRR(data, length, cursor));
        }
        for (int i = 0; i < nscount; i++) {
            m.authorities.add(readRR(data, length, cursor));
        }
        for (int i = 0; i < arcount; i++) {
            m.additionals.add(readRR(data, length, cursor));
        }

        return m;
    }

    private static int readUint16(byte[] data, int offset) throws Exception {
        if (offset + 2 > data.length) throw new Exception("Truncated message (uint16)");
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }

    private static long readUint32(byte[] data, int offset) throws Exception {
        if (offset + 4 > data.length) throw new Exception("Truncated message (uint32)");
        long v = 0;
        for (int i = 0; i < 4; i++) {
            v = (v << 8) | (data[offset + i] & 0xFF);
        }
        return v;
    }

    /**
     * Reads a (possibly compressed) domain name starting at cursor[0],
     * following pointers per RFC 1035 4.1.4, and advances cursor[0] past
     * the name *as it appears at the original position* (i.e. past the
     * pointer, not into the jumped-to location).
     */
    private static String readName(byte[] data, int length, int[] cursor) throws Exception {
        StringBuilder sb = new StringBuilder();
        int pos = cursor[0];
        boolean jumped = false;
        int originalPosAfter = -1;
        int safety = 0;

        while (true) {
            if (safety++ > 128) {
                throw new Exception("Name decompression pointer loop detected");
            }
            if (pos < 0 || pos >= length) {
                throw new Exception("Truncated message while reading name");
            }
            int lenByte = data[pos] & 0xFF;

            if (lenByte == 0) {
                pos += 1;
                if (!jumped) originalPosAfter = pos;
                break;
            } else if ((lenByte & 0xC0) == 0xC0) {
                // Compression pointer
                if (pos + 2 > length) throw new Exception("Truncated compression pointer");
                int pointer = ((lenByte & 0x3F) << 8) | (data[pos + 1] & 0xFF);
                if (!jumped) {
                    originalPosAfter = pos + 2;
                    jumped = true;
                }
                if (pointer >= pos) {
                    // Pointers must point backwards; forward/self pointers
                    // would allow infinite loops.
                    throw new Exception("Invalid forward-pointing compression pointer");
                }
                pos = pointer;
            } else if ((lenByte & 0xC0) == 0x00) {
                int labelLen = lenByte & 0x3F;
                pos += 1;
                if (pos + labelLen > length) throw new Exception("Truncated label");
                if (sb.length() > 0) sb.append('.');
                for (int i = 0; i < labelLen; i++) {
                    char c = (char) (data[pos + i] & 0xFF);
                    sb.append(Character.toLowerCase(c));
                }
                pos += labelLen;
            } else {
                throw new Exception("Reserved/unsupported label type in name");
            }
        }

        cursor[0] = originalPosAfter;

        if (sb.length() == 0) {
            return ".";
        }
        return sb.toString() + ".";
    }

    private static ResourceRecord readRR(byte[] data, int length, int[] cursor) throws Exception {
        ResourceRecord rr = new ResourceRecord();
        rr.name = readName(data, length, cursor);
        rr.type = readUint16(data, cursor[0]); cursor[0] += 2;
        rr.klass = readUint16(data, cursor[0]); cursor[0] += 2;
        rr.ttl = readUint32(data, cursor[0]); cursor[0] += 4;
        int rdlength = readUint16(data, cursor[0]); cursor[0] += 2;

        int rdataStart = cursor[0];
        if (rdataStart + rdlength > length) {
            throw new Exception("Truncated RDATA");
        }
        rr.rdata = new byte[rdlength];
        System.arraycopy(data, rdataStart, rr.rdata, 0, rdlength);

        switch (rr.type) {
            case TYPE_A ->  {
                if (rdlength != 4) throw new Exception("Malformed A record (rdlength=" + rdlength + ")");
                byte[] addr = new byte[4];
                System.arraycopy(data, rdataStart, addr, 0, 4);
                try {
                    rr.address = InetAddress.getByAddress(addr);
                } catch (UnknownHostException e) {
                    throw new Exception("Malformed A record address");
                }
            }
            case TYPE_NS ->  {
                int[] c = new int[]{rdataStart};
                rr.nsdname = readName(data, length, c);
            }
            case TYPE_CNAME ->  {
                int[] c = new int[]{rdataStart};
                rr.cname = readName(data, length, c);
            }
            case TYPE_MX ->  {
                rr.mxPreference = readUint16(data, rdataStart);
                int[] c = new int[]{rdataStart + 2};
                rr.mxExchange = readName(data, length, c);
            }
            case TYPE_TXT ->  {
                rr.txtStrings = new ArrayList<>();
                int p = rdataStart;
                int end = rdataStart + rdlength;
                while (p < end) {
                    int strLen = data[p] & 0xFF;
                    p += 1;
                    if (p + strLen > end) throw new Exception("Malformed TXT record");
                    StringBuilder sb = new StringBuilder();
                    for (int i = 0; i < strLen; i++) {
                        sb.append((char) (data[p + i] & 0xFF));
                    }
                    rr.txtStrings.add(sb.toString());
                    p += strLen;
                }
            }
            default -> {
            }
        }
        // SOA and any other type: leave rr.rdata as the raw bytes;
        // resolvers in this coursework never need to inspect them.

        cursor[0] = rdataStart + rdlength;
        return rr;
    }
}
