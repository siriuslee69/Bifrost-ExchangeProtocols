# To do

What is still to do in this repo. Rules: Agent-Conventions/WORKFLOW.md, section 8.
An item that is done is removed here and named in PROGRESS.md.

- [ ] TCP calls that wait with a timeout still go through Nim's own `select`: tcp_ops.nim `sock.recv(n, timeoutMs)` (line ~220), `sock.connect(host, port, timeoutMs)` (line ~280), and udp_ops.nim `connectUdp` (`sock.connect(..., timeoutMs)`, line ~304).
  why: Nim's wait keeps a table of 1024 sockets (64 on Windows). A TCP server or client whose process holds a socket numbered above 1023 overruns it: a build with glibc's fortify checks is stopped, another overwrites memory next to it. The UDP receive path and `readAvailableSocket` already wait through transport/wait_readable.nim. Nebel's UDP programs do not reach these calls with high numbers; a TCP server with over 1000 connections (a mail or web server built on Bifrost) does.
  start: grep -rn "recv(.*timeout\|connect(.*timeoutMs" src/protocols/transport/*.nim
  done when: no transport routine hands a timeout to std/net's recv, connect or accept; evaluation/tests/test_wait_readable.nim has a TCP case with a socket above 1023.
  needs: nobody (the user decided on 2026-11-16: later, when a TCP server with over 1000 connections exists; AME and DAC run over UDP and do not reach these calls with high numbers)
  until then: a TCP server built on Bifrost must cap its open connections well below 1000 (the README issue playbook says so), or a stranger who opens enough of them can crash it.
  plan: wait with `waitReadable` (readable) and a short non-blocking connect loop for the connect (it needs a "writable" wait beside the readable one), then read what is there. A TLS socket must still be read through its own `recv`: only the WAIT moves, never the read. Keep the error texts the callers match on. Run every tls13 and http test after.

- [ ] Teaching project: this repo has items in ../Vegvisir-TeachingPlan/plan/repos/Backbone.md (B2 and B3; B1 is done).
  why: the class room, room share and mail for teaching stand on them; their order across repos is kept in one place, not here.
  start: read ../Vegvisir-TeachingPlan/plan/STATUS.md, then the file above
  done when: that file holds no item for this repo.
  needs: user (B2 waits for D2); B3 is needs: nobody now — D3 answered 2026-11-12
  plan: ../Vegvisir-TeachingPlan/README.md, "How to use this repo": claim one item, do it here, close it there. B3 (Fjord imports Bifrost's smtp and mail) is ready to claim; its crypto uses Tyr's native Nim protocols, not libsodium/OpenSSL (D3 answer).

- [ ] Check the same runtime revisions in sibling and isolated builds.
  why: config.nims can select sibling Tyr while Nebel selects its pin.
  start: compare gitlinks with sibling HEADs and run repo-check.sh .
  done when: a clean recursive build and workspace build both pass the same protocol and soak checks.
  needs: permission before publishing local pins
  plan: include the dependency revisions in build reports and test both layouts.

- [ ] The TLS 1.3 server signs every handshake with Tyr's P-256 signer, which leaks the nonce length through timing (found 2026-12-24).
  why: `signTls13CertificateVerifyEcdsaP256` (tls13/transcript.nim:107, called from server_session.nim:344) hands the certificate key to `ecdsaSignP256`. A stranger who opens a few thousand handshakes and keeps the fastest ones can recover that key (Minerva class). ACME JWS signing (acme/level0/jose_ops.nim) uses the same signer with the account key.
  start: in ../Tyr-Crypto: nim c -r -d:release evaluation/benchmarks/evaluate_p256_ladder_leakage.nim
  done when: Tyr's item "P-256 signing and ECDH leak the bit length" is done and its pin is moved here; tls13 suites pass.
  needs: nobody
  plan: the fix lives in Tyr (bottom first). Nothing to change here but the pin, unless a stop-gap is wanted before then: Open question in the 2026-12-24 report.
