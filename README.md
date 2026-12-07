# Edge-API-Security-Policy-Engine

Purpose of program:
There are two limitations that must be tackled within networking concerning its security:
1) Link-layer CRCs are unable to detect intentional tampering.
2) IP routers forward traffic without knowing whether an HTTP request is legitimate or abusive.
For this reason it is in our best interest to implement an API gateway / edge security proxy at the application perimeter in front of internal micro-services where every request must pass through the gateway’s policy engine before a back-end database or worker ever sees it. 

Provided scaffolding:
I was provided all trace parsing, configuration, and output formatting. Tests were also provided.

What I did:
I implemented the policy engine which parses every request through the following stages in order:
1) Token bucket rate limiting.
2) Broken Object Level Authorization (BOLA).
3) Positive-allow list SCHEMA validation.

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
