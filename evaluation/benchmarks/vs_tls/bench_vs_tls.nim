## -------------------------------------------------------------------------
## AME against TLS 1.3 <- the same work, over the same TCP sockets
## -------------------------------------------------------------------------
##
##   nimble benchVsTls            both builds: vector code, then plain code
##
## What is the same on both sides, so that the numbers can be compared:
##
##   connection   a new TCP connection on this machine for each handshake
##   proof        BOTH sides show a certificate signed by an authority and check the
##                other's; a full handshake each time, nothing is resumed
##   code         vector code against vector code, plain against plain
##                (-d:tyrSimd=native | scalar + tyrNoCpuWays; OPENSSL_ia32cap)
##   round trips  one for the handshake, then the question goes out (no cookie retry)
##
## Def. 1 (first answer): from "TCP is connected" to "the first answer is here": the
##   handshake, a question of 100 bytes, an answer of 1 KiB. It is what a visitor of an
##   https:// page waits for, without the network. Both sides' work is in it.
## Def. 2 (work): processor time of both sides together, for one handshake + answer.
## Def. 3 (sent, got): bytes the client's TCP connection carried, question and answer
##   (1124 bytes) included.
##
## A row is run until its time is over (--ms, 400 by default), at least 5 times; the middle
## value is shown, so one interrupted run does not move it.

import std/[algorithm, atomics, monotimes, net, os, posix, strutils, times]

import runePragmas
import protocols/containers/answer
import ../../../src/protocols/[config, types]
import ../../../src/protocols/ame/types
import ../../../src/protocols/ame/level1/[derivation, exchange_paths, path_triggers,
  secret_stack, signatures, suites, symmetric]
import ../../../src/protocols/ame/level2/[carriers, framing]
import ../../../src/protocols/ame/level3/[handshake, handshake_tcp]
import ../../../src/protocols/transport/tcp_ops
import ../../../src/protocols/transport/types as transport_types
import ./openssl_few

const
  nowUnix = 500'i64
  askBytes = 100
  answerBytes = 1024
  chunkBytes = 16 * 1024
    ## The largest record TLS has; ours gets the same.
  waitMs = 20_000
  tcpInfo = 11.cint
  leastRuns = 5

type
  Kind = enum
    kTls, kAme

  Plan {.role: configurator.} = object
    ## One row. tls*: OpenSSL's names. kems/sigs/cipher/mac: ours.
    kind: Kind
    name: string
    tlsGroup, tlsSig, tlsCipher, certs: string
    kems: seq[AmeKemAlgorithm]
    sigs: seq[AmeSignatureAlgorithm]
    cipher: AmeCipherAlgorithm
    mac: AmeMacAlgorithm

  Job = enum
    ## What a connection is for; its first question says so.
    jAnswer, jPing, jBulk

  Ends {.role: configurator, expectedCount: 1, lifeCycle: lcForever.} = object
    ## Keys and settings of both sides, made before anything is timed.
    plan: Plan
    tlsServer, tlsClient: TlsSide
    ameServer: AmeResponderPolicy
    ameClient: AmeInitiatorPolicy

  Link {.role: truthState.} = object
    kind: Kind
    sock: Socket
    tls: TlsConn
    ame: AmeSession

var
  ends: Ends = Ends()
  listener: Socket = nil
  stop: Atomic[bool] = default(Atomic[bool])
  bulkGot: Atomic[int] = default(Atomic[int])

## -------------------------------- links --------------------------------

proc openLink(kind: Kind, sock: Socket, server: bool): Link {.role: orchestrator.} =
  ## The full handshake, on either side.
  var o: AmeHandshakeOutcome = default(AmeHandshakeOutcome)
  result = Link(kind: kind, sock: sock)
  if kind == kTls:
    result.tls = openTls((if server: ends.tlsServer else: ends.tlsClient), sock)
    return
  o = (if server: ameTcpServerHandshake(sock, ends.ameServer,
      initTransportAddress("127.0.0.1", 1), nowUnix, waitMs)
    else: ameTcpClientHandshake(sock, ends.ameClient, 7'u64, nowUnix, waitMs))
  if not o.ok or not o.peerTrust.ok:
    raise newException(IOError, "AME handshake: " & o.err)
  result.ame = move(o.connection)

proc put(l: var Link, A: openArray[byte]) {.role: dataWriter.} =
  if l.kind == kTls:
    tlsSend(l.tls, A)
  else:
    sendAmeTcp(l.sock, l.ame, A)

proc get(l: var Link, B: var seq[byte], n: int): int {.role: dataFetcher.} =
  ## n bytes, as they were put; 0 at the end.
  var got: Answer[AmePacket] = default(Answer[AmePacket])
  if l.kind == kTls:
    return tlsRecv(l.tls, B, n)
  got = recvAmeTcp(l.sock, l.ame, waitMs)
  if got.ok:
    result = got.value.payload.len
    B[0] = (if result > 0: got.value.payload[0] else: 0)

proc shut(l: var Link) {.role: actor.} =
  if l.kind == kTls:
    closeTls(l.tls)
  else:
    clearAmeSession(l.ame)
  l.sock.close()

## -------------------------------- server -------------------------------

proc serveOne(l: var Link) {.role: orchestrator.} =
  ## The first byte of a question says what is wanted.
  var
    B: seq[byte] = newSeq[byte](chunkBytes)
    A: seq[byte] = newSeq[byte](answerBytes)
    n: int = l.get(B, askBytes)
  while n > 0 and B[0] != byte(jBulk):
    l.put(A)
    n = (if B[0] == byte(jPing): l.get(B, askBytes) else: 0)
  if n > 0:
    l.put(A)
    n = l.get(B, chunkBytes)
  while n > 0:
    discard bulkGot.fetchAdd(n)
    n = l.get(B, chunkBytes)

proc serveNext() {.role: orchestrator.} =
  ## The next connection, if one comes within 200 ms.
  var l: Link = Link()
  try:
    l = openLink(ends.plan.kind, acceptTcpClient(listener, timeoutMs = 200), true)
    serveOne(l)
    shut(l)
  except TimeoutError:
    discard
  except CatchableError as e:
    stderr.writeLine("server: ", e.msg.splitLines()[0])

proc serve() {.thread, role: orchestrator.} =
  ## Connection after connection, until `stop`.
  {.cast(gcsafe).}:
    while not stop.load():
      serveNext()

## -------------------------------- client -------------------------------

proc ms(a, b: MonoTime): float {.role: math.} =
  result = float((b - a).inNanoseconds) / 1e6

proc workMs(): float {.role: parser.} =
  ## Processor time of this whole program so far, both sides.
  var t: Timespec = default(Timespec)
  discard clock_gettime(CLOCK_PROCESS_CPUTIME_ID, t)
  result = float(t.tv_sec) * 1e3 + float(t.tv_nsec) / 1e6

proc wireBytes(sock: Socket): tuple[sent, got: int] {.role: parser.} =
  ## What went over this connection, from the kernel's own count (struct tcp_info).
  var
    B: array[256, byte] = default(array[256, byte])
    n: SockLen = SockLen(B.len)
    x: uint64 = 0
  if getsockopt(sock.getFd(), cint(IPPROTO_TCP), tcpInfo, addr B[0], addr n) != 0:
    return
  copyMem(addr x, addr B[128], 8)
  result.got = int(x)
  copyMem(addr x, addr B[200], 8)
  result.sent = int(x)

proc middle(A: seq[float]): float {.role: math.} =
  result = sorted(A)[A.len div 2]

proc dial(): Socket {.role: actor.} =
  result = connectTcp(initTransportAddress("127.0.0.1", uint16(listener.getLocalAddr()[1])),
    waitMs)

proc question(j: Job): seq[byte] {.role: helper.} =
  result = newSeq[byte](askBytes)
  result[0] = byte(j)

proc timeAnswers(forMs: float): string {.role: orchestrator.} =
  ## Def. 1 and 2 -> the columns of one row.
  var
    H, F: seq[float] = @[]
    B: seq[byte] = newSeq[byte](answerBytes)
    Q: seq[byte] = question(jAnswer)
    begun, a, b: MonoTime = getMonoTime()
    l: Link = Link()
    sock: Socket = nil
    w: tuple[sent, got: int] = (0, 0)
    work: float = workMs()
  while F.len < leastRuns or ms(begun, getMonoTime()) < forMs:
    sock = dial()
    a = getMonoTime()
    l = openLink(ends.plan.kind, sock, false)
    b = getMonoTime()
    l.put(Q)
    if l.get(B, answerBytes) != answerBytes:
      raise newException(IOError, "no answer")
    F.add(ms(a, getMonoTime()))
    H.add(ms(a, b))
    w = wireBytes(sock)
    shut(l)
  work = (workMs() - work) / float(F.len)
  result = formatFloat(middle(H), ffDecimal, 2).align(9) &
    formatFloat(middle(F), ffDecimal, 2).align(9) & formatFloat(work, ffDecimal, 2).align(9) &
    ($w.sent).align(9) & ($w.got).align(9) & ($F.len).align(6)

proc timeStream(forMs: float): string {.role: orchestrator.} =
  ## Small question and answer on an open connection, then one way at full speed.
  var
    B: seq[byte] = newSeq[byte](answerBytes)
    Q: seq[byte] = question(jPing)
    D: seq[byte] = newSeq[byte](chunkBytes)
    P: seq[float] = @[]
    begun, a: MonoTime = getMonoTime()
    l: Link = openLink(ends.plan.kind, dial(), false)
    sent: int = 0
    took: float = 0.0
  begun = getMonoTime()
  while ms(begun, getMonoTime()) < forMs:
    a = getMonoTime()
    l.put(Q)
    discard l.get(B, answerBytes)
    P.add(ms(a, getMonoTime()) * 1000)
  l.put(question(jBulk))
  discard l.get(B, answerBytes)
  bulkGot.store(0)
  begun = getMonoTime()
  while ms(begun, getMonoTime()) < forMs:
    l.put(D)
    sent = sent + D.len
  while bulkGot.load() < sent and ms(begun, getMonoTime()) < forMs + float(waitMs):
    sleep(0)
  took = ms(begun, getMonoTime())
  shut(l)
  result = formatFloat(middle(P), ffDecimal, 0).align(10) &
    formatFloat(float(bulkGot.load()) / 1e3 / took, ffDecimal, 0).align(10)

## --------------------------------- rows --------------------------------

proc tls(group, sig, certs, cipher: string): Plan {.role: configurator.} =
  result = Plan(kind: kTls, name: "TLS  " & group & " | " & sig & " | " &
    cipher.replace("TLS_", "").replace("_SHA256", "").replace("_SHA384", ""),
    tlsGroup: group, tlsSig: sig, certs: certs, tlsCipher: cipher)

proc ame(name: string, kems: openArray[AmeKemAlgorithm], sigs: openArray[
    AmeSignatureAlgorithm], cipher: AmeCipherAlgorithm = acaChaCha20,
    mac: AmeMacAlgorithm = amaPoly1305): Plan {.role: configurator.} =
  result = Plan(kind: kAme, name: "AME  " & name, kems: @kems, sigs: @sigs,
    cipher: cipher, mac: mac)

proc seeds(n, tag: int): seq[ByteSeq] {.role: helper.} =
  ## Test keys: the same numbers give the same keys.
  var s: ByteSeq = newSeq[byte](32)
  for i in 0 ..< n:
    for j in 0 ..< 32:
      s[j] = uint8((j * 7 + i * 31 + tag * 101) mod 251)
    result.add(s)

proc prepareAme(p: Plan) {.role: truthBuilder.} =
  var
    L: AmeSuiteLayout = initAmeSuiteLayout(initAmeAlgorithms(p.kems),
      initAmeAlgorithms([p.cipher]), initAmeAlgorithms([p.mac]),
      initAmeAlgorithms([ahaBlake3]), initAmeAlgorithms(p.sigs),
      initAmeAlgorithms([akfaBlake3]))
    t: AmeMaskTier = fullAmeMaskTier(L)
    S: AmeSignatureAlgorithms = initAmeAlgorithms(p.sigs)
    root: AmeAuthorityKey = initAmeAuthorityKey("root", S, seeds(p.sigs.len, 1))
    client: AmeIdentityKey = initAmeIdentityKey("client", S, seeds(p.sigs.len, 2))
    server: AmeIdentityKey = initAmeIdentityKey("server", S, seeds(p.sigs.len, 3))
  ends.ameServer = initAmeResponderPolicy([initAmeTierPath(L, [t])],
    initAmeCertificateAuthentication(initAmeAuthorityRoot(root)),
    issueAmeIdentityCertificate(root, server, 22'u64, 100, 1000), server, false)
  ends.ameClient = initAmeInitiatorPolicy(L, t,
    initAmeCertificateAuthentication(initAmeAuthorityRoot(root)),
    issueAmeIdentityCertificate(root, client, 11'u64, 100, 1000), client)

proc prepare(p: Plan) {.role: truthBuilder.} =
  var dir: string = getTempDir() / "bifrost_vs_tls" / p.certs
  ends.plan = p
  if p.kind == kAme:
    prepareAme(p)
    return
  makeCertificates(dir, p.certs)
  ends.tlsServer = newTlsSide(true, p.tlsGroup, p.tlsSig, p.tlsCipher, dir)
  ends.tlsClient = newTlsSide(false, p.tlsGroup, p.tlsSig, p.tlsCipher, dir)

proc runRow(p: Plan, stream: bool, forMs: float) {.role: orchestrator.} =
  var th: Thread[void] = default(Thread[void])
  prepare(p)
  listener = listenTcp(initTransportAddress("127.0.0.1", 0))
  stop.store(false)
  createThread(th, serve)
  echo p.name.alignLeft(58), (if stream: timeStream(forMs) else: timeAnswers(forMs))
  stop.store(true)
  joinThread(th)
  listener.close()

const
  chacha = "TLS_CHACHA20_POLY1305_SHA256"
  aes = "TLS_AES_256_GCM_SHA384"

proc main() {.role: metaOrchestrator.} =
  var
    c: BifrostConfig = currentBifrostConfig()
    forMs: float = 400.0
  for w in commandLineParams():
    if w.startsWith("--ms="):
      forMs = parseFloat(w[5 .. ^1])
  # one row runs with X25519 alone, as most of the web still does
  c.ameMinPqKems = 0
  applyBifrostConfig(c)
  echo tlsVersion(), "; code: ", (if defined(tyrNoCpuWays): "plain" else: "vector"),
    ", OPENSSL_ia32cap=", getEnv("OPENSSL_ia32cap", "(not set)")
  echo "\nFull handshake, both sides with a certificate".alignLeft(59),
    "shake ms  first ms  work ms    sent b    got b  runs"
  for p in [
      tls("X25519", "ed25519", "ED25519", chacha),
      ame("X25519 | Ed25519", [akaX25519], [asaEd25519]),
      tls("X25519MLKEM768", "ed25519", "ED25519", chacha),
      ame("X25519 + ML-KEM-768 | Ed25519", [akaX25519, akaMlKem768], [asaEd25519]),
      tls("X25519MLKEM768", "mldsa65", "ML-DSA-65", chacha),
      ame("X25519 + ML-KEM-768 | ML-DSA-65", [akaX25519, akaMlKem768], [asaDilithium65]),
      tls("SecP384r1MLKEM1024", "mldsa87", "ML-DSA-87", chacha),
      ame("X25519 + ML-KEM-1024 | ML-DSA-87", [akaX25519, akaMlKem1024], [asaDilithium87]),
      ame("… + FireSaber | ML-DSA-65", [akaX25519, akaMlKem1024, akaFireSaber],
        [asaDilithium65]),
      ame("… + FireSaber + NTRU-821 | ML-DSA-65", [akaX25519, akaMlKem1024, akaFireSaber,
        akaNtruHps4096821], [asaDilithium65]),
      ame("… + FireSaber + NTRU-821 + HQC-5 | ML-DSA-65", [akaX25519, akaMlKem1024,
        akaFireSaber, akaNtruHps4096821, akaHqc5], [asaDilithium65]),
      ame("X25519 + FireSaber | Ed25519+Falcon-512 (default)", [akaX25519, akaFireSaber],
        defaultAmeSigSlots(), defaultAmeCipherSlot(), defaultAmeMacSlot())]:
    runRow(p, false, forMs)
  echo "\nOn an open connection".alignLeft(59), " ask µs  MB/s one way"
  for p in [
      tls("X25519", "ed25519", "ED25519", chacha),
      ame("ChaCha20 + Poly1305", [akaX25519], [asaEd25519]),
      tls("X25519", "ed25519", "ED25519", aes),
      ame("AES-CTR + Poly1305", [akaX25519], [asaEd25519], acaAesCtr, amaPoly1305),
      ame("XChaCha20 + BLAKE3 (default)", [akaX25519], [asaEd25519], acaXChaCha20,
        amaBlake3)]:
    runRow(p, true, forMs)

main()
