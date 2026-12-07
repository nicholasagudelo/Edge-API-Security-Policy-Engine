# Edge-API-Security-Policy-Engine

Purpose of program:
Java policy engine that evaluates trace-file requests using per-IP rate limiting,
authentication, resource ownership checks, and request schema validation.

There are two limitations that must be tackled within networking concerning its security:
1) Link-layer CRCs are unable to detect intentional tampering.
2) IP routers forward traffic without knowing whether an HTTP request is legitimate or abusive.
   
For this reason it is in our best interest to implement an API gateway / edge security proxy at the application perimeter in front of internal micro-services where every request must pass through the gateway’s policy engine before a back-end database or worker ever sees it. 

Architecture:
Main reads bucket configuration, token registrations, and requests from a trace
file, then calls EdgePolicy.evaluate sequentially for each request. The policy
checks rate limit, authentication/ownership, and schema in that order, returning
immediately on failure. Main prints an ALLOW or DENY line per request and a
final STATS summary. Token registrations and per-IP buckets are stored in memory;
refills use request timestamps.

Provided starter scaffold
- Main.java: Trace parsing, Request and Decision data classes, policy setup,
  sequential request evaluation, output formatting, and statistics counters.
- EdgePolicy.java: Existing TokenInfo and TokenBucket classes, configuration
  fields, maps, configureBucket, registerToken, and the four method stubs.
- Makefile and test_tr/: Compilation, cleanup, and five runnable example traces.
  
What I did:
- allowRateLimit: Creates full buckets for new IPs, refills existing buckets using nonnegative elapsed seconds up to capacity, and consumes one token when available. A token remains spent if a later check rejects the request.
- checkAuthAndBola: Rejects missing or unregistered tokens. Requires a route whose first segment is users or orders and whose second segment is a nonempty owner ID. Access requires a matching user ID or the admin role. Additional path segments are permitted.
- validateSchema: GET accepts only a null, empty, or - body. POST requires a path beginning with /orders/ and semicolon-separated key=value pairs with exactly the keys item and amount, each occurring once. item must match [A-Za-z0-9_-]{1,32}; amount must parse with Integer.parseInt and be in [1, 10000]. Other methods and malformed bodies are rejected.
-evaluate: Combines these checks into a Main.Decision. Allowed decisions
include the authenticated user's ID; denied decisions use -.

Build and run:

```sh
make
java Main test_tr/clean.trace
```

Run all provided traces:

```sh
make test
```
Sample output for rate limiter:
Test -> make && java Main test_tr/ratelimit.trace

Output ->
ALLOW req=0 ip=10.0.0.1 user=alice method=GET path=/users/alice/profile status=200
ALLOW req=1 ip=10.0.0.1 user=alice method=GET path=/users/alice/profile status=200
ALLOW req=2 ip=10.0.0.1 user=alice method=GET path=/users/alice/profile status=200
DENY req=3 ip=10.0.0.1 method=GET path=/users/alice/profile status=429 reason=RATE_LIMIT
DENY req=4 ip=10.0.0.1 method=GET path=/users/alice/profile status=429 reason=RATE_LIMIT
ALLOW req=5 ip=10.0.0.2 user=bob method=GET path=/users/bob/profile status=200
ALLOW req=6 ip=10.0.0.1 user=alice method=GET path=/users/alice/profile status=200
STATS total=7 allowed=5 denied=2 rate_limited=2 auth_denied=0 schema_denied=0

Sample output for BOLA:
Test -> java Main test_tr/bola.trace

Output ->
DENY req=0 ip=10.0.0.1 method=GET path=/users/alice/profile status=401 reason=UNAUTHENTICATED
DENY req=1 ip=10.0.0.1 method=GET path=/users/alice/profile status=401 reason=UNAUTHENTICATED
DENY req=2 ip=10.0.0.1 method=GET path=/users/bob/profile status=403 reason=BOLA_FORBIDDEN
DENY req=3 ip=10.0.0.2 method=POST path=/orders/alice status=403 reason=BOLA_FORBIDDEN
DENY req=4 ip=10.0.0.1 method=GET path=/internal/metrics status=403 reason=UNKNOWN_ROUTE
ALLOW req=5 ip=10.0.0.3 user=admin method=GET path=/users/bob/profile status=200
ALLOW req=6 ip=10.0.0.1 user=alice method=GET path=/users/alice/profile status=200
STATS total=7 allowed=2 denied=5 rate_limited=0 auth_denied=5 schema_denied=0

Sample output for SCHEMA:
test -> java Main test_tr/schema.trace

Output ->
ALLOW req=0 ip=10.0.0.1 user=alice method=POST path=/orders/alice status=200
DENY req=1 ip=10.0.0.1 method=POST path=/orders/alice status=400 reason=SCHEMA_INVALID
DENY req=2 ip=10.0.0.1 method=POST path=/orders/alice status=400 reason=SCHEMA_INVALID
DENY req=3 ip=10.0.0.1 method=POST path=/orders/alice status=400 reason=SCHEMA_INVALID
DENY req=4 ip=10.0.0.1 method=POST path=/orders/alice status=400 reason=SCHEMA_INVALID
DENY req=5 ip=10.0.0.1 method=DELETE path=/orders/alice status=400 reason=SCHEMA_INVALID
DENY req=6 ip=10.0.0.1 method=GET path=/users/alice/profile status=400 reason=SCHEMA_INVALID
STATS total=7 allowed=1 denied=6 rate_limited=0 auth_denied=0 schema_denied=6
