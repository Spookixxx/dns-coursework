// Extra tests for StubResolver, written by the student (not part of the
// provided coursework skeleton). These go beyond TestStubResolver.java,
// which only checks one A lookup, one TXT lookup and one CNAME lookup all
// succeeding -- it never checks NS, MX, or the "record doesn't exist"
// case. The brief is explicit that "You will need to write your own
// tests to make sure that everything works", and these are that.
//
// This test only needs outbound network access to a public DNS server
// (Cloudflare's 1.1.1.1) -- it does not bind any local port, so it needs
// no special privileges and should run anywhere.

import java.net.InetAddress;

public class MyTestStubResolver {

    private static int pass = 0;
    private static int fail = 0;

    public static void main(String[] args) {
        try {
            StubResolver r = new StubResolver();
            byte[] cloudflare = new byte[]{1, 1, 1, 1};
            r.setNameServer(InetAddress.getByAddress(cloudflare), 53);

            // ---- Positive cases: one per required record type ----
            check("A record",
                    r.recursiveResolveAddress("city.ac.uk.") != null);

            check("TXT record",
                    r.recursiveResolveText("city.ac.uk.") != null);

            check("CNAME record",
                    r.recursiveResolveName("moodle4.city.ac.uk.", DNSMessage.TYPE_CNAME) != null);

            check("NS record",
                    r.recursiveResolveName("city.ac.uk.", DNSMessage.TYPE_NS) != null);

            check("MX record",
                    r.recursiveResolveName("city.ac.uk.", DNSMessage.TYPE_MX) != null);

            // ---- Negative case: domain genuinely doesn't exist ----
            // A random-looking name under a real TLD, extremely unlikely
            // to have been registered, so this should reliably NXDOMAIN.
            InetAddress nx = r.recursiveResolveAddress("this-should-not-exist-zx91q7.com.");
            check("NXDOMAIN returns null (not an exception)", nx == null);

            // ---- Negative case: domain exists but has no MX record ----
            // (NODATA rather than NXDOMAIN -- different RCODE internally,
            // but the same "null" result from the caller's point of view)
            String mx = r.recursiveResolveName("www.city.ac.uk.", DNSMessage.TYPE_MX);
            System.out.println("(informational) MX for www.city.ac.uk. = " + mx
                    + " -- not asserted, just illustrating NODATA is handled without throwing");

        } catch (Exception e) {
            System.out.println("UNEXPECTED EXCEPTION -- a real failure, not a test assertion:");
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
}
