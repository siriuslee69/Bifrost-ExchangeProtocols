# Tests

## Matrix

```text
+---------------------------+----------------------------------------------+
| Command                   | Coverage                                      |
+---------------------------+----------------------------------------------+
| nimble test               | full Nim suite                               |
| nimble testFomke          | XHKDF, standalone AEADs, the FOMKE ratchet, its forward-secrecy properties, and AME session composition |
| nimble testDowngrade      | every byte of every handshake record changed in all four trust modes; TLS 1.3 refuses an older version, a weaker suite or compression |
| nimble testChunkyAead    | CHUNKYAEAD chunk encryption, authentication, hash tree; 8 workers give what 1 worker gives, 40 rounds; a cut file, an edited chunk header and a hostile manifest never open |
| nimble testDac            | DAC defaults, wire codecs, ACK pacing and the five ACK modes, repair, scramble, path adaptation, link loop, link table, fuzz |
| nimble testDacFlag        | -d:bifrostDac=off keeps the wire and refuses the adaptive layer |
| nimble testFuzz           | every wire decoder under mutated frames: DAC, AME, BFX2, TLS 1.3 |
| nimble testTls            | TLS-enabled transport + AME TCP endpoint coverage; uses host OpenSSL or Nix fallback |
| nimble benchmarks         | release-mode protocol microbenchmark harness |
| nimble vectors            | explicit BFX2 deterministic vector regeneration |
| nimble examples           | runnable AME examples                    |
| nimble androidTest        | Android JVM tests + instrumented test APK assembly |
| nimble buildAndroid       | Android debug APK build                      |
| nimble androidConnectedTest| Android device/instrumented tests           |
+---------------------------+----------------------------------------------+
```

Nix / packaging:
- `nix-build nix/module-check.nix --no-out-link`
  -> NixOS module merge/replace/conflict contract
- `nix flake check path:$PWD`
  -> package build plus flake-wired TLS transport/AME TCP check and module contract check

Prerequisites:
- `nimble testTls` uses direct host OpenSSL build libraries when they are
  available; otherwise it falls back to
  `nix-build nix/tls-check.nix --no-out-link` when `nix-build` is installed.
- `nimble androidTest` / `nimble buildAndroid` need the local Android SDK/NDK
  paths configured or the repo wrapper environment that provides them.
- `nimble androidConnectedTest` additionally needs a connected device or
  emulator; `nimble androidTest` deliberately stops at JVM execution plus
  headless `assembleDebugAndroidTest` so it validates the full instrumented
  test APK without requiring a device in CI.

Connected Android verification:
- On June 11, 2026, `./gradlew :androidApp:connectedDebugAndroidTest --rerun-tasks`
  passed on `bifrost-x86_64(AVD) - 16` against `emulator-5554`.
- The authoritative result XML is
  `src/clients/android/app/build/outputs/androidTest-results/connected/debug/TEST-bifrost-x86_64(AVD) - 16-_androidApp-.xml`
  with `tests="9"` and `failures="0"`.

## Current Suite

```text
AME
  -> immutable layout and mask-tier encoding
  -> malformed and bounded exchange parsing
  -> atomic tier transitions and KEM slot add/rekey roundtrips
  -> external verified-trust handoff
  -> at-rest seal/open, and the wrong tier failing rather than raising
  -> authority root construction rejects incomplete pinning material
  -> zero session id refused by policy instead of raising

AME handshake (private identities)
  -> neither certificate appears anywhere on the wire in the clear
  -> both sides derive the same epoch, transcript salt, and working ratchet
  -> ONE broken authority algorithm is not enough to forge a certificate
  -> a dropped authority proof is refused, not judged on what remains
  -> a revoked serial is refused, and the same subject can be reissued
  -> validity window, and a clock too far outside it refusing to judge
  -> a pinned identity expires like any other
  -> reciprocal pins authenticate; the wrong pin and a mixed-up trust mode fail
  -> tampering with the nonce, the sealed block, or the tag all fail closed
  -> an unsupported layout or tier is refused before any key work
  -> the finish erases the handshake secrets it consumed
  -> the cookie verifies only for the address, hello, and window it was minted for
  -> handshake records ride AME frames and refuse to arrive out of order

AME authentication modes (AM1A / AM1S / AM1P / AM1P+S)
  -> the mode byte is carried in the hello, bound into the transcript, and
     (pre-shared modes) under the hello seal's tag
  -> a complete AM1P handshake runs with no certificate on either side
  -> the AM1P proof binds the provisioned name, the transcript, AND the
     direction, so the two proofs of one handshake are not interchangeable
  -> the wrong shared secret cannot open the sealed block at all, because
     the binder went into the key schedule and not just into a proof
  -> the right secret under the wrong name is refused
  -> a responder refuses a hello naming a mode it does not run
  -> AM1P rotates an epoch proved by the frame tag alone, having no
     signature keys to sign with
  -> proof bytes a frame-proved rotation should not carry are refused
  -> the same, over a real TCP socket, through the driver

relayFastExtraFrame: one or two relays     (test_relay_fast_extra_frame.nim)
  -> the Gimli address block opens only with its key and nonce
  -> an ART frame carries the payload untouched; an AME frame is not one
  -> a route frame seen once is refused the second time; one older than
     the 64-frame window is refused; a late one inside it is accepted
  -> an edited counter, hop count or length breaks the tag, and a failed
     tag does not move the replay window
  -> the payload's CONTENT is left to the end-to-end session (pinned)
  -> the directory question survives FOMKE; junk is refused, not raised
  -> a directory lists only what the asker may see, in pages of 24
  -> forward, deliver, and the answer back through one router
  -> "unknown" and "not yours" get the same refusal
  -> a client's own origin claim is overwritten with its proved id
  -> a replayed forward stops at the router
  -> an end-to-end AM1P handshake and session frame through two routers,
     which only ever re-seal the 16-byte address
  -> a return note answers only the one written to, and expires
  -> a refusal from the far router finds its way back to the sender
  -> two routers pointing at each other stop at the first bounce
  -> the sender's address names the neighbour; every frame out names the
     address it goes to; a stranger's datagram is dropped
  -> one address holds one neighbour; leaving frees it
  -> a directory question goes through the same feed call
  -> a neighbour's link keeps no inbox

relaySlowExtractEncrypt              (test_relay_slow_extract_encrypt.nim)
  -> the 22-byte envelope; short, foreign, unknown, reasonless ones refused
  -> forward, deliver and the answer back; the relay reads the payload
  -> a client's origin claim is overwritten; a hidden target is refused
  -> strangers, junk and a replayed AME frame are dropped
  -> the inspector sees the identity, may rewrite or refuse (arrNoRoute)
  -> a fast relay cannot be given an inspector

DAC brake: a relay slows a neighbour down        (test_dac_brake.nim)
  -> a brake body is one byte, 0..3; a stance body is one byte, 0 or 1
  -> the chunk shrinks by level and never below the floor
  -> a relay's order adds wait and shrinks the next package's chunks
  -> an order from a peer that is not a relay is ignored
  -> an order is a lease: it lapses unless it is repeated; level 0 resets
  -> a side that refuses ignores the order and says so, once
  -> over a real sealed link: order, repeat, reset; the stance reaches the
     relay; a lost stance is repaired; a client cannot order a relay
  -> relayForceRequest: on by default, readable from the config

relaySuperFastUDP control link         (test_super_fast_control.nim)
  -> forwarder -> server -> client, every hop a sealed frame; the level is sent
     on change, repeated while above 0, and reset by 0; load alone raises it
  -> a server or client that will not follow is not sent orders
  -> an order from a peer that is not the source reaches nobody; junk refused

relaySuperFastUDP brake                  (test_relay_super_fast_brake.nim)
  -> level 0 has no limit; a level limits ALL clients together per second
  -> lifting it, a level above 3, a negative rate; answers are not braked

Shared UDP port                          (test_udp_shared_port.nim)
  -> a held port is "in use"; a second sharing holder is allowed and warned
  -> one client always lands on the same holder; many clients are spread
     over the holders (Linux)

AM1P sealed hello, AM1P+S, and the session key   (test_ame_psk_modes.nim)
  -> no KEM public key of an AM1P hello crosses the wire in the clear
  -> two hellos under one secret never share a salt or a ciphertext
  -> a responder with another secret cannot even open the hello
  -> an edited session id or salt breaks the seal
  -> AM1P+S runs to the end, names both halves, and signs its rotations
  -> AM1P+S: the right secret with the wrong pin fails, and the reverse
  -> AM1P+S over a real TCP socket, through the driver
  -> session 1 hands out a session key that session 2 is keyed with
  -> session-key policy: missing, required, wrong, and a visible fallback
  -> only pre-shared modes take a session key, and only 32 bytes of it

FOMKE tight key (test_ame_psk_modes.nim)
  -> both sides hold the same TK, and it is not a lane key
  -> what leaves for the next handshake is a derivation, not TK itself
  -> a rotation replaces TK on both sides, whatever the lanes have done
  -> a checkpoint (encodeFomkeState / decodeFomkeState) keeps TK
  -> fomkeReorderCeiling is read from config, range-checked, and reaches
     the session

FOMKE tight key children and lane jumps          (test_fomke_jump.nim)
  -> EK, JK and SK are three different children of TK, equal on both sides
  -> a checkpoint keeps TK and both jump counters
  -> a loss burst wider than the window is refused as "behind", and a
     jump frees the lane (pinned: it used to end the lane for good)
  -> a bad tag is not mistaken for being behind
  -> a jump is used once; a lost jump costs nothing (numbers only go up)
  -> an edited jump, or one with other binding bytes, changes nothing
  -> wrong lane, wrong epoch, too long, and during a rotation: refused
  -> a jump to where the lane is moves nothing and keeps held keys
  -> a real jump drops the lane's held keys
  -> through AME: ask on the working lane, jump back, the lane opens
  -> an edited jump frame, or one from another session, is refused

FOMKE forward secrecy
  -> the state that sent a message cannot open it again afterwards
  -> a captured chain key opens nothing that came before it
  -> the chain key is replaced, not extended, on every step
  -> an epoch change destroys every key from the epoch before it
  -> a failed open leaves the ratchet exactly where it was
  -> a gap past the reorder window is refused, not absorbed
  -> a path that never reorders narrows the reorder window
  -> proved reordering widens the reorder window, up to the ceiling
  -> a forged message cannot widen the reorder window
  -> messages that never arrive can be given up on, and a rekey then runs
  -> a full skip cache stops receiving, and giving up starts it again
  -> a message given up on stays shut even if it does turn up later
  -> every switched-on KEM slot feeds the root, not just the first
  -> a tier naming a KEM slot with no secret is refused
  -> preparing ahead is bounded, and its cost in held key bytes is countable
  -> the nonce never repeats and never travels

MITM, loss, and repair
  -> no run of the plaintext survives anywhere into the frame, checked by
     scanning the wire for every four-byte window of the secret
  -> an observer may read the header fields, and nothing past them
  -> the same secret sent twice gives two unrelated blobs
  -> a captured frame opens for nobody who lacks the exchange secret
  -> changing ANY single byte of a frame, header included, breaks it
  -> a captured frame cannot be replayed or reflected at its sender
  -> a forged body under an honest header is refused
  -> padded traffic: the blob is longer than the secret, and a range of
     message sizes is one width on the wire
  -> no KEM secret, transcript salt, or signing key appears in the four
     handshake records
  -> a MITM offering his own certificate for the same subject is refused
  -> a sealed package leaks nothing through its chunks or its parity
  -> a relay holding no key rebuilds a lost chunk from XOR parity
  -> Reed-Solomon rebuilds a full parity budget of losses, from shards that
     made a real encode/decode round trip
  -> one loss past the budget is refused and the receiver is left untouched
  -> a damaged chunk is caught by the package digest and by the tag
  -> a dropped datagram does not stop the ones behind it
  -> the stream carrier refuses a gap instead of papering over it
  -> a dropped rotation commit stalls the rotation instead of splitting it

DAC
  -> defaults validation
  -> typed body encode/decode and manifest/ACK validation
  -> ACK receipts in run and bitmap form, and the encoder picking the shorter
  -> batch pacing: count bound, deadline bound, and a gap closing at once
  -> levers halve on loss and walk back only after a clean streak
  -> repair wait tracks measured ACK latency and never drops below the profile
  -> repair-group geometry, including the short final group
  -> XOR rebuilds one loss; Reed-Solomon rebuilds its whole parity budget
  -> one loss past the budget is refused with a reason, not guessed
  -> parity shards survive the wire and a partial parity set still repairs
  -> send delay and chunk-order scrambling stay a permutation of the package
  -> the link loop carries a package end to end and commits it
  -> loss inside the parity budget repairs with no round trip
  -> loss past it recovers through exact repair; reordering and duplication too
  -> a link that cannot finish reports failure instead of hanging forever
  -> the repair-round budget is spent, not looped

DAC ACK modes
  -> one payload, one flawless wire, five receivers, five different answers:
     silent sends nothing, NACK-only sends nothing, batch sends a handful,
     explicit sends one per chunk, verified paces like batch
  -> a NACK-only receiver stays quiet on a clean run and speaks the moment a
     chunk is really missing -- past the parity budget, not merely reordered
  -> only damVerified puts its commit count on the wire
  -> a verified receiver lets the sender release a package even when the
     commit message itself was lost
  -> a batching peer's fixed zero is never mistaken for a fresh commit

DAC path adaptation
  -> five flawless packages move the lane not at all -- the whole point of the
     "a zero means not measured" rule, and what used to walk a clean LAN down
     to the recovery lane in four packages
  -> losing one chunk in five walks the lane down and SETTLES, one step each
  -> an empty report asks for nothing, and cannot buy a promotion either
  -> a receiver genuinely out of room still reports it, guard and all
  -> a flawless 34-chunk delivery reports NO reordering: chunk order measures
     the sender's deliberate shuffle, not the path
  -> a perfectly steady stream has a gap but no jitter
  -> queue time runs from the manifest, not from the last chunk
  -> credit is floored at 1, so zero stays free to mean "not measured"
  -> a lane move leaves an open receive's ACK batch exactly where it was
  -> every delivered chunk is acknowledged on a wire that lost nothing, in a
     handful of receipts rather than one per arrival
  -> a flawless delivery leaves the ACK levers at the profile
  -> the ACK window stays open over a hole instead of sliding past it

AME DAC relay
  -> a peer with a session gets a slot; one without is dropped unparsed
  -> releasing or sweeping a peer erases its session with its slot
  -> a full relay refuses a new peer rather than evicting a live one
  -> a whole package crosses the relay, sealed the entire way
  -> every datagram is authenticated: a one-bit change to any of them is
     refused, and the count of refusals equals the count sent
  -> rubbish from an admitted peer is dropped, never raised
  -> a package survives one-in-four loss, repairing over the sealed lane
  -> a secure package crosses the relay and restores its plaintext
  -> the relay path carries no package seal, because it needs none
  -> a package that leaves through a file still carries its own seal
  -> every kind that opens a link is a kind the loop acts on
  -> the enum IS the list of kinds the loop acts on: eleven kinds, ten real words
  -> a completed package reports what this side measured
  -> a peer's report moves this side's lane, one step at a time
  -> a report cannot move a lane out from under a package in flight
  -> a finished package still reaches the caller when its commit will not
     seal: receiving and replying are two facts, and only one of them failed
  -> a send that cannot be sealed hands out nothing and leaves the link able
     to try again, instead of holding a phantom package forever
  -> abandoning a package is idempotent and frees the slot

AME DAC endpoint
  -> a package crosses two real loopback UDP sockets and commits
  -> a receive timeout is quiet, not an error
  -> a datagram from an unknown address is dropped, not admitted

DAC link table
  -> two peers get two links; one address on two carriers is two links
  -> a returning peer routes back to the link it already had
  -> rubbish, and valid frames that open nothing, consume no slot
  -> capacity is a hard number and the surplus is refused
  -> a flood cannot displace a peer that is mid-transfer
  -> an idle link's slot is reused only after its quiet window passes
  -> two tables carry a whole package between two peers
  -> each peer draws its own scramble stream from one table seed

Wire fuzz
  -> every DAC decoder survives thousands of mutated frames without a Defect
  -> the link loop never raises on arbitrary bytes, and still completes a real
     package interleaved with rubbish
  -> a hostile peer cannot make the link table raise or exceed its capacity
  -> AME frame headers, frames, and protected bodies, including a mutation at
     either depth of the nested pair
  -> BFX2 envelopes with and without checksums, and value packets
  -> TLS 1.3 records and handshake messages, including a mutation at either
     depth of a record wrapping a handshake
  -> TLS 1.3 ClientHello, ServerHello, EncryptedExtensions, Certificate, and
     CertificateVerify
  -> a certificate chain past the caller's bound is refused, not truncated

Transport
  -> IPv4/IPv6 address parse/format
  -> TCP length-prefixed loopback echo
  -> TCP framed receive timeouts surface as the `err` of the `Answer` instead of throwing
  -> `-d:ssl` TCP/TLS framed roundtrip with CA-backed hostname verification
  -> `-d:ssl` hostname mismatch rejection when peer verification stays enabled
  -> `-d:ssl` verification-disabled client mode skips hostname validation but still completes the TLS handshake
  -> UDP datagram loopback echo
  -> hostname clients reaching IPv6-only TCP and UDP listeners
  -> `::` TCP/UDP wildcard listeners accept IPv4 loopback peers
  -> raw-close stale localhost DAC peer state cannot poison a later reused socket fd
  -> pure stream-frame decode for complete, oversized, and partial buffers
  -> a read hands back what has arrived, not "all n bytes or time out",
     and bytes a line read left buffered come first   (test_socket_read)
  -> the async relay carries both directions and ends when either side
     leaves; a write to a vanished peer fails           (test_async_stream_ops)
  -> the TLS 1.3 socket driver: a handshake, one line each way, a clean
     close, over a real socket                     (test_tls13_socket_server)
  -> the server can start a key update, and both directions keep working

AME sending and the one-socket client
  -> a refused seal leaves the ratchet where it was
  -> a failed TCP write keeps the step used, closes, raises AmeConnectionLost
  -> a failed DAC write keeps the sealed bytes and repeats them, unchanged
  -> a given-up DAC frame is a lost message the receiver steps past
  -> in-session requests carry KEM ids on the wire, proved by the frame tag
     or, when asked, by signatures              (test_ame_change_requests)
  -> connectAmeClient(acrDac) sends, receives the answer, and closes
  -> a localhost DAC socket is pinned to the address that answered
                                                  (test_ame_dac_client)
  -> a DAC link rebuilds a hole from parity already held when swept
  -> a relay peer's send delay stays inside its policy

AME
  -> TCP carrier open/seal
  -> DAC carrier metadata binding
  -> full-width epoch and detached nonce/AAD binding
  -> authenticated Offer -> Reply -> EpochReady over TCP and DAC
  -> responder candidate epoch before confirmation
  -> retiring epoch outliving live traffic, and the DAC replay window

Attack surface (each test names the exact check that stops the attack)
  intercepting a package in flight
    -> holding EVERY chunk reveals none of the plaintext
    -> reassembling without a key yields sealed bytes, not text
    -> the manifest states the size, and that is a named leak
    -> a chunk swapped in from another package is refused
    -> a poisoned repair shard cannot be used to forge plaintext
  attacks on one AME frame
    -> a data frame relabelled as control is refused
    -> a frame from another session, or from before a rotation, is refused
    -> truncation, splicing, and a guessed session id are refused
    -> shifting the MASKED counter still breaks the tag
    -> a replay is stopped by the ratchet, one layer before the window
    -> the padded flag cannot be cleared to hand filler up as data
  attacks through the relay
    -> a flood from many addresses cannot exhaust it
    -> a reused tag CAN misdeliver; only the endpoint catches it
  what the relay does NOT hide
    -> an observer on BOTH sides can pair the flows (a recorded limitation)
    -> an observer on ONE side cannot follow the counter
  losing things, and getting them back
    -> XOR parity rebuilds its one lost chunk, byte for byte
    -> two losses in a one-shard group are refused, never guessed at
    -> Reed-Solomon covers losses in every group at once
    -> datagrams out of order all open, with the right payloads
    -> a datagram lost for good leaves its key held, the rest still open
    -> a session full of permanent losses can be freed and keeps working
    -> loss one way does not desynchronise the other
    -> a package survives loss AND reordering together

AME header protection
  -> the counter on the wire does not count, and the key puts it back
  -> masking twice returns the frame that went in
  -> the same payload twice gives two different masks
  -> editing the masked counter still breaks the frame
  -> a stranger's key recovers the wrong counter
  -> the two directions do not share a header key

AME session id rotation
  -> both sides end up answering to the same new id
  -> rotating the label re-derives no keys
  -> a frame sealed under the old id still opens for a while
  -> the old id is forgotten once the window runs out
  -> an assigned id is never zero and never the one in use

UDP forward (the blind VPS relay)
  -> a datagram reaches the NAS with its bytes untouched
  -> the answer finds its way back by tag, and two clients never share one
  -> an answer for a released slot is dropped, not redirected
  -> the client table has a ceiling and refuses past it
  -> a missing NAS buffers, a full buffer gives up the oldest
  -> a returning NAS drains in order, and may have moved address
  -> the NAS is poked only when a poke is due
  -> the loop acts on a fixed set of kinds and nothing else
  -> durable trigger cancellation and completion
  -> receive timeout errors without malformed-frame exceptions
  -> simultaneous rekey converges on one epoch instead of splitting it
  -> outgoing exchange refused while a peer candidate epoch is pending
  -> truncated authentication tags rejected at every length
  -> authority certificate validity and signature verification
  -> signed client/server hello and final transcript proof
  -> first-epoch equality after the initial KEM handshake
  -> bounded Eir compression and decompression-bomb rejection
  -> package loss, XOR recovery, exact repair, and commit
  -> a DAC datagram is exactly one AME frame, with no outer header
  -> the epoch lives only in the protected body, and tampering is caught
  -> an epoch past 65535 rides DAC, which the old u16 field refused
  -> a payload past 65535 needs no widened framing on any path lane
  -> a DAC control message round-trips with its kind authenticated
  -> the DAC kind sits inside the ciphertext, so an ACK and a repair hint are
     indistinguishable on the wire
  -> every single-bit change to a DAC control frame is refused
  -> a replayed DAC control message is refused

FOMKE
  -> sequential, indexed-block, multi-input, and memory-mixed XHKDF
  -> the TMEAEAD and GGAEAD presets, and that every slot they name matters
  -> payload padding: block rounding, malformed filler, and epoch agreement
  -> independent asynchronous lane chains and bounded out-of-order receive
  -> transactional authentication failure and replay rejection
  -> exact mask-order KEM upgrades and lane-counter race rejection
  -> automatic authenticated AME Offer -> Reply -> EpochReady composition

Android
  -> AME public descriptor parsing and compact discovery beacon roundtrip
  -> AME secret summary redaction
  -> AME secret bundle export requires explicit debug/provisioning approval

Desktop demo colours (test_ui_contrast)
  -> every text reaches 4.5 to 1 on what it stands on, in the dark theme and
     in the light theme, measured over all three stops of the gradient
  -> each theme defines every role the other defines
  -> app.css types no colour: it only names the tokens of tokens.css
```

## Rule

If a change touches:

- wire bytes
- framing lengths
- negotiation decisions
- trust validation
- example message flow

then update the matching tests or vectors in the same change.

Vector rule
  -> `nimble test` validates committed vector files without regenerating them
  -> run `nimble vectors` only when you intentionally accept a wire-format change

Cache rule
  -> nimble tasks compile into per-target `nimcache/` subdirectories
  -> do not point all Nim targets at one shared object cache

Config
  -> default config.toml parse/apply
  -> userconfig-style key spelling
  -> sanitizer rejection for unsafe values

NixOS module
  -> global config generation
  -> profile merge vs replace behavior
  -> `configFile` / `settings` conflict assertions
  -> disabled profiles omitted
  -> external config-file passthrough
