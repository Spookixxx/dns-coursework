IN2011 Computer Networks - Coursework 2024/2025
DNS Resolver / Name Server Implementation

Submission by:
Muhammed Ul Islam
240062395
muhammed.ul-islam@city.ac.uk


1. HOW TO BUILD AND RUN

All required source files are in the src/ folder:
  - StubResolver.java   (required)
  - Resolver.java       (required)
  - NameServer.java     (required)
  - DNSMessage.java     (helper used by all three that reads/writes the
                         raw DNS wire format described in RFC 1035. It is
                         needed to build the project)
  - TestStubResolver.java, TestResolver.java, TestNameServer.java

Additional tests are in the separate my_tests/ folder,
kept apart from src/ so they cannot interfere with building the three required classes.

To build (from inside the src/ folder):

    javac *.java

This compiles all seven files in src/ together with no errors.

To run the provided example tests:

    java TestStubResolver
    java TestResolver

    java TestNameServer

TestNameServer starts a server that listens forever on port 7364
(non-standard port chosen so it can run without privileges) and
does not return control to the terminal. To query it, open a second
terminal/session and send it a query, e.g. using dig:

    dig @127.0.0.1 -p 7364 city.ac.uk A

To build and run my own additional tests (from inside src/, after the
first javac *.java above has already been run at least once):

    javac *.java ../my_tests/MyTestStubResolver.java -d out
    java -cp out MyTestStubResolver

    javac *.java ../my_tests/MyTestResolver.java -d out
    java -cp out MyTestResolver

    javac *.java ../my_tests/MyTestNameServer.java -d out
    java -cp out MyTestNameServer

Each prints PASS/FAIL per check and a final summary line, e.g.
"10 passed, 0 failed".

Java version: developed and tested against a JDK 21 environment. The
supplied source uses Java's arrow-style switch expressions, for example in StubResolver.java's
validateRcode() method and in DNSMessage.java's encode/decode switch
statements over record type. If the environment this is built on uses an
older JDK than Java 14, these will fail to compile and would need to be
rewritten as traditional switch statements with explicit "case: ... 
break;" blocks -- the logic itself does not depend on this syntax.


2. WHAT IS IMPLEMENTED AND WORKING

StubResolver.java -- COMPLETE
  - Sends and receives UDP DNS packets via DatagramSocket/DatagramPacket.
  - Sends a single recursive query (RD=1) to the configured name server
    and parses the answer, for record types A, NS, CNAME, MX and TXT.
  - Retries on timeout (up to 3 attempts) and defends against
    mismatched/unsolicited responses by checking the query ID and echoed
    question before accepting a reply.
  - Advertises EDNS0 (a larger accepted UDP payload size) on outgoing
    queries, since some real-world servers otherwise truncate legitimate
    answers (observed in practice against a public resolver's TXT
    response for city.ac.uk, which came back with TC=1 and no data
    without this).
  - Returns null for both NXDOMAIN and NODATA (a record type with no
    matching data), matching what the interface asks for; throws an
    informative exception for genuine failures (bad RCODE, no response
    after retries, etc).
  - Verified against a real public resolver (1.1.1.1) for all five
    required record types plus the not-found case. See my_tests/
    MyTestStubResolver.java.

Resolver.java -- COMPLETE
  - Performs genuine iterative resolution starting from the configured
    server: no DNS server address is hard-coded anywhere in the class.
  - Follows NS referrals down through the delegation hierarchy, using
    glue records (A records in the additional section) when present, and
    falling back to a fresh, depth-limited resolution of a name server's
    own address when no glue is supplied.
  - Follows CNAME chains transparently (restarting the iterative descent
    for the new name each time, as recommended by RFC 1034) and detects
    CNAME loops, raising an exception rather than looping forever.
  - Tries the next candidate server in a referral if one is unresponsive
    (does not give up because a single delegated server is down).
  - Ignores resource records that do not match the name/zone currently
    being resolved (e.g. an NS record in the authority section for an
    unrelated domain, or an answer-section RR for the wrong owner name),
    as a defence against irrelevant or malicious responses.
  - Verified two ways:
      (a) Live, against real internet infrastructure -- a genuine
          multi-hop resolution starting at a real root server and
          walking down through .uk and .ac.uk to reach city.ac.uk's own
          servers, landing on the correct final A record.
      (b) Deterministically, against small local mock DNS servers I
          wrote, to reliably exercise cases that are hard to trigger
          against real infrastructure on demand: CNAME chasing, CNAME
          loop detection, NXDOMAIN, an unresponsive server correctly
          producing a timeout/exception rather than hanging, and - the
          hardest case - a referral offering two candidate name servers
          where the first is dead, correctly falling back to the second.
    See my_tests/MyTestResolver.java for both.

NameServer.java - COMPLETE
  - Listens for incoming UDP queries on the given port and can serve many
    simultaneous clients: each incoming query is handed to its own
    worker thread, so one slow resolution never blocks any other client.
  - Maintains an in-memory cache of resource records (keyed by name and
    query type), used to answer repeat queries without going back out to
    the network. Cached answers are returned with their TTL correctly
    decremented by how long they have actually been sitting in the
    cache, never with a longer TTL than genuinely remains.
  - Also caches negative answers (both NXDOMAIN and NODATA), so repeated
    queries for a non-existent name do not repeatedly trigger a fresh
    resolution.
  - Expired entries are removed both lazily (checked and evicted the
    moment they are next looked up) and proactively, via a background
    sweeper thread that clears out anything past its expiry every 30
    seconds regardless of whether it is queried again.
  - When a name is an alias, both the CNAME record and the final target
    record are cached individually under their own owner names (exactly
    as a real caching server would), and both are returned together in
    the answer section.
  - Falls back to the Resolver class's iterative resolution logic on a
    cache miss (there is no separate, duplicated resolution logic here;
    NameServer reuses Resolver directly via a small additional public
    method, resolveRaw(), added to Resolver outside of its required
    interface - see the note in section 4 below).
  - Defends against malformed and malicious input: unparseable packets
    are silently dropped (never crash the server or produce a confused
    reply); queries that are not standard (OPCODE != 0) get NOTIMP;
    queries with anything other than exactly one question get FORMERR;
    unsupported query classes or types get NOTIMP; any other unexpected
    failure during resolution is reported to the client as SERVFAIL
    rather than crashing the handling thread or leaving the client
    hanging.
  - Verified with a dedicated local test: basic answer + caching, TTL
    expiry genuinely triggering a fresh resolution, CNAME chase-through
    with both records returned and cached, negative caching, rejection
    of unsupported query types and malformed multi-question queries,
    silent handling of unparseable garbage packets (with the server
    proven to still be working immediately afterwards), and ten
    simultaneous clients all served correctly. See my_tests/
    MyTestNameServer.java.


3. MY OWN TESTING (beyond the provided TestX.java files)

The provided TestStubResolver.java, TestResolver.java and
TestNameServer.java only exercise a single successful lookup each and
explicitly say further testing is needed. I wrote three additional test
files, kept in a separate my_tests/ folder so they are clearly distinct
from the required submission classes:

  my_tests/MyTestStubResolver.java
    Checks all five required record types succeed, plus that a
    genuinely non-existent domain correctly returns null rather than
    throwing.

  my_tests/MyTestResolver.java
    Part 1 performs one real, live multi-hop resolution against real
    internet DNS infrastructure. Part 2 uses small local mock DNS
    servers (built using DNSMessage directly) to deterministically test
    CNAME chasing, CNAME loop detection, NXDOMAIN, an unresponsive
    server, and referral-based backup-server fallback. The last of
    these needs to bind port 53 for its fake servers (since Resolver
    correctly always contacts referred-to servers on port 53, as real
    resolvers do) and will print "SKIPPED" rather than fail if run
    without sufficient privileges to bind that port.

  my_tests/MyTestNameServer.java
    Uses one local mock upstream server to test caching, TTL expiry,
    CNAME handling through the server, negative caching, malformed and
    unparseable input, and ten concurrent clients.

All three passed completely (6/6, 7/7, 10/10) when run against the final
submitted code.


4. KNOWN SIMPLIFICATIONS / DESIGN NOTES

  - Negative caching uses a fixed TTL (300 seconds) rather than the
    authoritative zone's real SOA MINIMUM value (which RFC 2308
    describes as the technically correct source for a negative TTL).
    Fetching and parsing the relevant SOA record was judged out of scope
    given the time available; a fixed, conservative default is used
    instead.

  - Resolver.java exposes one small extra public method, resolveRaw(),
    that is not part of the required ResolverInterface. This does not
    alter, remove, or bypass anything in the DO-NOT-EDIT interface block
    - it is purely additional. It exists so that NameServer can reuse
    Resolver's iterative resolution logic directly (rather than
    duplicating it) while getting back the full set of resource records
    involved (including any CNAMEs that were followed) and the
    NXDOMAIN/NODATA distinction, neither of which the required interface
    methods expose (they only return a single final address/name or
    null).

  - The course virtual lab machine's network, when tested, blocks
    outbound traffic (including plain ICMP ping and DNS queries) to
    arbitrary external IP addresses such as 1.1.1.1 and the real root
    servers, while resolution through the VM's own default resolver
    works normally. Because StubResolver and Resolver are specifically
    required to contact arbitrary external servers directly, this
    appears to prevent live testing of either class's live-network
    behaviour from that specific VM. All Wireshark captures accompanying
    this submission were therefore recorded on my own machine, where
    this restriction does not apply, running the identical, unmodified
    source files submitted here. The code was still confirmed to build
    successfully (javac *.java, no errors) on the course VM.