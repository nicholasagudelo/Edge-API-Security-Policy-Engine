# Edge-API-Security-Policy-Engine

Purpose of program:
There are two concerning limitations that must be tackled in networking:
1) Link-layer CRCs are unable to detect intentional tampering.
2) IP routers forward traffic without knowing whether an HTTP request is legitimate or abusive.
For this reason it is in our best interest to implement an API gateway / edge security proxy at the application perimeter in front of internal micro-services where every request must pass through the gateway’s policy engine before a back-end database or worker ever sees it. 

Provided scaffolding:

Build and run:

```sh
make
java Main test_tr/clean.trace
```

Run all provided traces:

```sh
make test
```

Submit only `EdgePolicy.java`.
