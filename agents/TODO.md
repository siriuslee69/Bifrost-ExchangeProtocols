# To do

What is still to do in this repo. Rules: Agent-Conventions/WORKFLOW.md, section 8.
An item that is done is removed here and named in PROGRESS.md.

- [ ] The `iot` and `iot-min` presets build with `danger = true` (configs/iot.toml:28, configs/iot-min.toml:28): no bounds check, no overflow check, while the same code reads bytes from strangers.
  why: with the checks off, a length a stranger sends that reaches past a buffer is not stopped by the compiler; it reads or writes the neighbouring memory. Nim 2.4's `-d:release` keeps the checks, only `-d:danger` removes them (catalog row N25, run on a 12-line program).
  start: grep -n danger configs/*.toml
  done when: either the two presets build without `danger` and their size and speed are measured and written down, or every decoder they compile is shown to refuse a length past its end (test_fuzz run with `-d:danger`).
  needs: nobody
  plan: first measure what `danger` buys on the iot target (size, speed). If it buys little, drop it. If it buys much, keep it only for the routines that hold no outside bytes (math), through a per-routine pragma, not the whole build.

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

- [ ] Wire the enrollment trust (protocols/enrollment) into the group systems — the relay rmGroup and/or the archive spaces.
  why: groupMemberAllowed is a standalone primitive today; the relay GroupBook and the archive spaces still decide membership by identity strings, not by the enroller key + roster. The operator said this makes sense and deferred it (2026-11-13).
  start: grep -n "groupMemberAllowed" src/protocols/enrollment/level1/roster.nim; grep -n "groupAllows\|setGroup" src/protocols/relay/restriction_group.nim
  done when: the relay rmGroup and/or an archive space admits members through groupMemberAllowed (roster + enroller), with tests; the standalone primitive stays usable on its own.
  needs: nobody
  plan: bottom first. The relay GroupBook keys members by identity STRING while enrollment keys them by ameIdentityKeyId, so the caller must supply each member's public keys — give the relay a roster hook (like the restriction book's load/save) and gate group claims by groupMemberAllowed; then the archive space membership. Keep the protocol modules disk-free: the roster bytes come from the caller. Pick relay-first or archive-first when starting.

- [ ] The little-endian helpers of protocols/byte_codec.nim are also written in Fylgia-Utils (io/byte_utils.nim: appenders only), in Eir (private copies in ten files of its src), and in Nebel and Geist (Nebel's TODO.md, item 2).
  why: Bifrost now has ONE copy; the workspace still has five. A fix in one never reaches the others.
  start: ../Otter-RepoEvaluation/tools/agent_hooks/dup-check.sh --workspace .
  done when: dup-check --workspace prints no ELSEWHERE for these helpers, and byte_codec.nim holds only what is specific to Bifrost (constantTimeEqual, isAllZero, readText).
  needs: nobody
  plan: after Nebel's item 2 puts the byte module into Fylgia-Utils (add readU16Le/readU32Le/readU64Le there; its own `ByteSeq` is the same type as ours, but a second symbol of that name makes every file that imports both ambiguous, so import with `from ... import`), Bifrost imports it and byte_codec loses its copies. Bifrost kept its own copy now because its src imports no Fylgia module yet and Fylgia has no readers.

- [ ] Otter lists six oversized files: ame/level3/handshake_dac.nim (296 code lines, 10 routines), bfx2/reader.nim (397), ame/level3/handshake_tcp.nim (4 routines, avg 43 lines), tls13/controlled_handshake.nim (3 routines, avg 54 lines), tools/run_tls13_openssl_interop.nim and tools/run_tls13_openssl_client_interop.nim.
  why: long routines are where a missed case hides; controlled_handshake.nim's three routines are the whole TLS handshake driver.
  start: ../Otter-RepoEvaluation/tools/agent_hooks/otter-gate.sh --force . | grep -A8 "OVERSIZED FILES"
  done when: Otter no longer lists them.
  needs: nobody
  plan: controlled_handshake.nim first (cut each routine into the steps its comments already name; test_tls13_foundation and the interop tasks cover it).

- [ ] Otter lists 52 LAYOUT places (routines far from the one that calls them, mostly in ame/level1 and ame/level2) and 33 FAMILIES (groups of routines that differ in one type or one case).
  why: a reader has to jump through hundreds of lines to follow one routine.
  start: ../Otter-RepoEvaluation/tools/agent_hooks/otter-gate.sh --force . | grep -A30 "LAYOUT"
  done when: those two headings are gone, or each remaining line is answered in docs (a misreading of Otter, with the reason).
  needs: nobody
  plan: one file per pass, the longest spread first (ame/level2/epochs.nim: five routines spread over 494 lines). FAMILIES that are `case`-style dispatchers over build flags (ame/level1/symmetric) may stay: say so in the file's header.

- [ ] Otter lists 20 routines without a role, 35 dead and 30 never-set configurator fields, 13 entries written and never read (AmeSession.lastExchangeDenial, the chunk tasks' ok and err fields) and 7 unused public routines (sendAmeHandshakeDac, recvAmeHandshakeDac, dumpDelivered, dumpWaiting, openDacListenerShared, applyRelayLoad, clearArchiveSpace).
  why: dead fields and routines are claims nobody checks.
  start: ../Otter-RepoEvaluation/tools/agent_hooks/otter-gate.sh --force . | grep -A12 "ROLES\|CONFIG\|STATE\|DEAD CODE"
  done when: each is used, deleted or written down as meant for callers outside this repo (the README's public surface).
  needs: nobody
  plan: ask Nebel and Eris (grep their src) before deleting an exported routine; delete the unread chunk-task fields and AmeSession.lastExchangeDenial if nothing reads them.

- [ ] Otter reports SECRETS candidates and 5 EMBEDDED CODE strings, mostly test fixtures and documentation tables.
  why: a real key would hide among the false alarms.
  start: ../Otter-RepoEvaluation/tools/agent_hooks/otter-gate.sh --force . | grep -A10 "SECRETS\|EMBEDDED"
  done when: every line was looked at; real keys are removed, the rest are built at run time or marked as samples (see Otter's TODO.md, SECRETS item).
  needs: nobody
  plan: DONE 2026-11-12: every src/ candidate was looked at and marked `# otter:allow` — they are key-DERIVATION LABELS or a mode name, not keys (archive/level1/keys.nim, ame/level3/handshake_transcript.nim, fomke/level1/chain.nim, fomke/level1/jump.nim); test_attack_surface.nim's canary and test_xhkdf.nim's published vectors are marked too. REMAINING: the test fixtures (test_chunkyaead, test_mitm_and_loss, test_tls13_webpki, test_config_exact, tls_test_support, test_smtp, test_transport_ops, lowmem_probe, test_ame_tcp_handshake, test_task_contract, tools/*) and docs/chat-archive.md:188 (derivation labels in a diagram). NOTE: a fixture file that uses `let` must have its `let` turned into `var` blocks first, or nim-check flags the file the moment it is touched (test_chunkyaead was backed out for this reason). The two python-looking EMBEDDED blocks in dac/types.nim and dac/level3/link.nim are ASCII tables in doc comments — say so, do not hide them.

- [ ] `archiveFileCheckShape` checks the shape of an opened file (count, lengths, size) but no caller uses it yet, and nothing checks the content hash of the manifest.
  why: the archive's chunks each open on their own, so a server that hides the last chunk gives no error; only the sealed manifest notices. No caller in Nebel, Fjord or Geist calls the archive file routines yet (grep found none), so the check has no home today.
  start: grep -rn "openArchiveFileChunk\|archiveFileCheckShape" ../*/src --include='*.nim' | grep -v "^../Bifrost"
  done when: the first caller that opens archive files calls `archiveFileCheckShape` and compares `M.hash` with a streamed blake3 of the plain chunks; a test of that caller cuts the file and sees it refused.
  needs: nobody (waits for the first caller)
  plan: when a caller appears, add one routine `openArchiveFile` that does chunk opens, shape check and hash check in one call, so no caller can forget one.

- [ ] `evaluation/stress/soak/soak_client.nim` does not compile: `'soakClientThread' is not GC-safe as it calls 'reconnectPeer'`.
  why: `nimble soak` (real sockets for hours, with induced loss) cannot start. It was already broken at commit 0e9be8c, before the folder move.
  start: nimble soak --seconds=2   (the warnings end in Tyr-Crypto/src/tyr/kems/hqc/reed_solomon.nim, `computeRoots`)
  done when: `nimble soak --seconds=2` builds and runs to its summary.
  needs: nobody
  plan: find the global variable that `computeRoots` touches (Tyr's HQC) and make it local or thread-local, in Tyr first. Tyr keeps its algorithm routines separate and is optimised last: change that one place only.


- [ ] `src/clients/desktop/app.nim` does not compile: `Error: attempting to call routine: 'clean'` (app.nim line 193; the same error is in the committed version before 2026-11-19).
  why: the desktop client is listed in the repo and cannot be built; nobody notices because no test or task compiles it.
  start: nim check src/clients/desktop/app.nim
  done when: `nim check src/clients/desktop/app.nim` prints no error, or the client is removed because nothing uses it.
  needs: nobody
  plan: find where `clean` came from (a template of the UI library the file was written against, no longer imported); restore the import or replace the call. If the desktop client is dead, move it out and say so in the README.

- [ ] evaluation/tests/test_transport_ops.nim has 16 `var` lines with no start value (lines 34-36, 50, 61-63, 77, 89, 124, 144, 190, 222-224, 241).
  why: CONVENTIONS.md "give var definitions a default value"; the hook reports them on every edit of the file.
  start: tools via Otter: ../Otter-RepoEvaluation/tools/agent_hooks/nim-check.sh evaluation/tests/test_transport_ops.nim
  done when: nim-check prints nothing for the file.
  needs: nobody
  plan: `= nil` for Socket, `= default(T)` for objects; run the file after.

- [ ] The handshake is driven twice: ame/level3/handshake_tcp.nim and handshake_dac.nim each walk hello -> retry -> answer -> finish -> accept, and AmeTcpClient / AmeDacClient (ame/level2/carriers/) are two clients for one job.
  why: a fix to the step order in one driver does not reach the other. Seal, open and the exchange frames were already merged (carrier as a value, 2026-12-05); these two are what is left of the TCP/DAC twins.
  start: ../Otter-RepoEvaluation/tools/agent_hooks/otter-build.sh; then `<otter> kinds . | grep -A2 AmeDacClient`
  done when: one driver walks the steps and takes two hooks (send one frame, receive one frame with its deadline); the DAC hook adds packages, cookie shards and resend; one AmeClient {carrier, session, remote, socket by carrier}; test_ame_tcp_handshake and test_ame_dac_handshake pass unchanged, and a run between two machines (src/clients) still connects.
  needs: nobody
  plan: bottom first: write the driver against the hooks in a new level3/handshake_driver.nim, move the TCP side onto it (smaller), then the DAC side. Keep the client a `case carrier` object so a -d:bifrostCarriers=dac build still compiles no std/net stream socket.

- [ ] TcpAddress and UdpAddress are aliases of TransportAddress (transport/types.nim): three names for one type. DacAddress is gone (2026-12-05).
  why: a reader looks for three types where there is one; the conventions allow no alias kept for callers.
  start: grep -rnw 'TcpAddress\|UdpAddress' src | wc -l
  done when: only TransportAddress is left, in Bifrost and in Nebel, Eris and Fjord.
  needs: nobody
  plan: rename with sed across tls13, http, smtp, relay and transport in one commit; initTcpAddress / initUdpAddress go too (both call initTransportAddress).

- [ ] DacFrameBytesResult (dac/level0/transport.nim) and UdpDatagramResult (transport/types.nim) are the same {ok, payload, remote, err}; both want Answer[Datagram] with Datagram {payload, remote} (rawData) in transport/types.
  why: two result shapes for one received datagram; Otter KINDS lists them in one generic group.
  start: <otter> kinds . | grep -A2 DacFrameBytesResult
  done when: both are Answer[Datagram]; Nebel (about 50 call sites, mostly `raw.payload` / `raw.remote` on inferred variables) reads `.value.payload`.
  needs: nobody
  plan: change the two types, then let the compiler list every reader (nim check src/nebel.nim) and fix each line it names; one commit in Bifrost, one pin move plus the fixes in Nebel.
