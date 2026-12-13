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

- [ ] The little-endian helpers of protocols/byte_codec.nim are also written in Fylgia-Utils (io/byte_utils.nim: appenders only), in Eir (private copies in ten files of its src), and in Nebel and Geist (Nebel's TODO.md, item 2).
  why: Bifrost now has ONE copy; the workspace still has five. A fix in one never reaches the others.
  start: ../Otter-RepoEvaluation/tools/agent_hooks/dup-check.sh --workspace .
  done when: dup-check --workspace prints no ELSEWHERE for these helpers, and byte_codec.nim holds only what is specific to Bifrost (constantTimeEqual, isAllZero, readText).
  needs: nobody
  plan: after Nebel's item 2 puts the byte module into Fylgia-Utils (add readU16Le/readU32Le/readU64Le there; its own `ByteSeq` is the same type as ours, but a second symbol of that name makes every file that imports both ambiguous, so import with `from ... import`), Bifrost imports it and byte_codec loses its copies. Bifrost kept its own copy now because its src imports no Fylgia module yet and Fylgia has no readers.

- [ ] Check the same runtime revisions in sibling and isolated builds.
  why: config.nims can select sibling Tyr while Nebel selects its pin.
  start: compare gitlinks with sibling HEADs and run repo-check.sh .
  done when: a clean recursive build and workspace build both pass the same protocol and soak checks.
  needs: permission before publishing local pins
  plan: include the dependency revisions in build reports and test both layouts.
