## -----------------------------------------------------------------------
## TLS 1.3 Controlled Handshake <- in-memory Ed25519/X25519 state machine
## -----------------------------------------------------------------------

import tyr/certs/[x509, verify]
import tyr/kems/x25519

import ../types
import ./[types, codec, hello, key_schedule, transcript, handshake_messages]
import ../byte_codec
import runePragmas
import protocols/containers/answer

type
  Tls13HandshakeState* = enum
    thsStart,
    thsClientHello,
    thsServerHello,
    thsServerFlight,
    thsClientFinished,
    thsConnected,
    thsFailed

  Tls13ControlledConfig* {.role: configurator.} = object
    serverCertificateDer*: ByteSeq
    pinnedRootCertificateDer*: ByteSeq
    serverEd25519SecretKey*: ByteSeq
    serverName*: string
    alpn*: string
    nowUnix*: int64
    clientX25519Seed*: ByteSeq
    serverX25519Seed*: ByteSeq

  Tls13ControlledResult* {.role: decision.} = object
    ok*: bool
    clientState*: Tls13HandshakeState
    serverState*: Tls13HandshakeState ## otter:latest  the last step this end reached
    clientWriteKeys*: Tls13TrafficKeys
    clientReadKeys*: Tls13TrafficKeys
    serverWriteKeys*: Tls13TrafficKeys
    serverReadKeys*: Tls13TrafficKeys
    selectedAlpn*: string
    peerCertificate*: X509Certificate
    err*: string

  ControlledPeer {.role: truthState, expectedCount: 2, lifeCycle: lcJob.} = object
    transcript: Tls13Transcript
    secrets: Tls13HandshakeSecrets

proc failHandshake(R: var Tls13ControlledResult, e: string) {.role: actor.} =
  ## R/e: both peers stop at the same failure.
  R.clientState = thsFailed
  R.serverState = thsFailed
  R.err = e

proc record(client, server: var ControlledPeer, A: ByteSeq) {.role: truthBuilder.} =
  ## A: exact bytes accepted by both peers. Keep independent hash states.
  client.transcript.appendTls13Transcript(A)
  server.transcript.appendTls13Transcript(A)

proc exchangeHellos(C: Tls13ControlledConfig, client, server: var ControlledPeer,
    R: var Tls13ControlledResult) {.role: orchestrator.} =
  ## C: fixed random inputs for this in-memory profile.
  ## client/server: independent key schedules. R records progress or failure.
  var
    clientKp, serverKp: X25519TyrKeypair = default(X25519TyrKeypair)
    hello = Tls13ClientHello(serverName: C.serverName)
    reply = Tls13ServerHello()
    body, sharedClient, sharedServer: ByteSeq = @[]
  if C.clientX25519Seed.len != 32 or C.serverX25519Seed.len != 32:
    R.failHandshake("controlled TLS X25519 seeds must be 32 bytes")
    return
  clientKp = x25519TyrKeypairFromSeed(C.clientX25519Seed)
  serverKp = x25519TyrKeypairFromSeed(C.serverX25519Seed)
  if C.alpn.len > 0:
    hello.alpn = @[C.alpn]
  hello.x25519PublicKey = clientKp.publicKey
  reply.x25519PublicKey = serverKp.publicKey
  for i in 0 ..< 32:
    hello.random[i] = byte(i)
    reply.random[i] = byte(255 - i)
  body = encodeTls13ClientHello(hello)
  if not decodeTls13ClientHello(body).ok:
    R.failHandshake("server rejected controlled ClientHello")
    return
  record(client, server, encodeTls13Handshake(Tls13Handshake(
    messageType: thtClientHello, body: body)))
  R.clientState = thsClientHello
  R.serverState = thsClientHello
  record(client, server, encodeTls13Handshake(Tls13Handshake(
    messageType: thtServerHello, body: encodeTls13ServerHello(reply))))
  R.clientState = thsServerHello
  R.serverState = thsServerHello
  sharedClient = x25519TyrShared(clientKp.secretKey, serverKp.publicKey)
  sharedServer = x25519TyrShared(serverKp.secretKey, clientKp.publicKey)
  if not constantTimeEqual(sharedClient, sharedServer):
    R.failHandshake("controlled TLS X25519 shared secrets differ")
    return
  client.secrets = buildTls13HandshakeSecrets([], sharedClient,
    client.transcript.tls13TranscriptHash())
  server.secrets = buildTls13HandshakeSecrets([], sharedServer,
    server.transcript.tls13TranscriptHash())

proc serverIdentity(C: Tls13ControlledConfig, client, server: var ControlledPeer):
    Answer[X509Certificate] {.role: sanitizer.} =
  ## C/client/server: exchange the negotiated protocol and verify the pinned chain.
  var
    msg = encodeTls13EncryptedExtensions(C.alpn)
    parsed = decodeTls13Handshake(msg)
    extensions = decodeTls13EncryptedExtensions(parsed.value.body)
    flight = Tls13CertificateMessage(entries: @[Tls13CertificateEntry(
      certificateDer: C.serverCertificateDer)])
    decoded = default(Answer[Tls13CertificateMessage])
    leaf, root: X509ReadResult = default(X509ReadResult)
    policy = default(X509VerifyResult)
  if not parsed.ok or not extensions.ok or extensions.value != C.alpn:
    return refuse[X509Certificate]("client rejected EncryptedExtensions")
  record(client, server, msg)
  msg = encodeTls13Certificate(flight)
  parsed = decodeTls13Handshake(msg)
  decoded = decodeTls13Certificate(parsed.value.body)
  if not parsed.ok or not decoded.ok or decoded.value.entries.len != 1:
    return refuse[X509Certificate]("client rejected Certificate message")
  record(client, server, msg)
  leaf = parseX509CertificateDer(decoded.value.entries[0].certificateDer)
  root = parseX509CertificateDer(C.pinnedRootCertificateDer)
  if not leaf.ok or not root.ok:
    return refuse[X509Certificate]("client could not parse controlled certificate chain")
  policy = verifyPinnedEd25519ServerCertificate(leaf.certificate,
    root.certificate, C.nowUnix, C.serverName)
  if not policy.ok:
    return refuse[X509Certificate](policy.err)
  result = answer(move(leaf.certificate))

proc verifyServer(client, server: var ControlledPeer, secret, publicKey: ByteSeq):
    bool {.role: sanitizer.} =
  ## client/server: each hashes its own transcript before CertificateVerify.
  ## secret/publicKey: server signing key and the verified leaf's key.
  var
    signature = signTls13CertificateVerify(secret, true, server.transcript.tls13TranscriptHash())
    msg = encodeTls13CertificateVerify(signature)
    parsed = decodeTls13Handshake(msg)
    decoded = decodeTls13CertificateVerify(parsed.value.body)
  result = parsed.ok and decoded.ok and verifyTls13CertificateVerify(
    publicKey, decoded.signature, true, client.transcript.tls13TranscriptHash())
  if result:
    record(client, server, msg)

proc exchangeFinished(sender, receiver: var ControlledPeer,
    sendKey, readKey: Tls13Secret): bool {.role: sanitizer.} =
  ## sender/receiver: append Finished only after checking the preceding transcript.
  ## sendKey/readKey: each peer's traffic secret for this direction.
  var
    verify = tls13FinishedVerifyData(sendKey, sender.transcript.tls13TranscriptHash())
    msg = encodeTls13Finished(verify)
    parsed = decodeTls13Handshake(msg)
  result = parsed.ok and constantTimeEqual(parsed.value.body,
    tls13FinishedVerifyData(readKey, receiver.transcript.tls13TranscriptHash()))
  if result:
    record(sender, receiver, msg)

proc runControlledTls13Handshake*(C: Tls13ControlledConfig):
    Tls13ControlledResult {.role: metaOrchestrator,
    tag: "tls|orchestrator|cryptoBoundary".} =
  ## C: deterministic controlled-profile credentials, identity, and X25519 seeds.
  var
    client = ControlledPeer(transcript: initTls13Transcript())
    server = ControlledPeer(transcript: initTls13Transcript())
    identity = default(Answer[X509Certificate])
    Ac, As: Tls13ApplicationSecrets = default(Tls13ApplicationSecrets)
  exchangeHellos(C, client, server, result)
  if result.clientState == thsFailed:
    return
  identity = serverIdentity(C, client, server)
  if not identity.ok:
    result.failHandshake(identity.err)
    return
  if not verifyServer(client, server, C.serverEd25519SecretKey, identity.value.publicKey):
    result.failHandshake("client rejected server CertificateVerify")
    return
  if not exchangeFinished(server, client, server.secrets.serverHandshakeTraffic,
      client.secrets.serverHandshakeTraffic):
    result.failHandshake("client rejected server Finished")
    return
  # Application traffic is bound through server Finished only.
  Ac = buildTls13ApplicationSecrets(client.secrets.handshakeSecret,
    client.transcript.tls13TranscriptHash())
  As = buildTls13ApplicationSecrets(server.secrets.handshakeSecret,
    server.transcript.tls13TranscriptHash())
  result.clientState = thsServerFlight
  result.serverState = thsServerFlight
  if not exchangeFinished(client, server, client.secrets.clientHandshakeTraffic,
      server.secrets.clientHandshakeTraffic):
    result.failHandshake("server rejected client Finished")
    return
  result.clientState = thsClientFinished
  result.serverState = thsClientFinished
  result.clientWriteKeys = deriveTls13TrafficKeys(Ac.clientApplicationTraffic)
  result.clientReadKeys = deriveTls13TrafficKeys(Ac.serverApplicationTraffic)
  result.serverWriteKeys = deriveTls13TrafficKeys(As.serverApplicationTraffic)
  result.serverReadKeys = deriveTls13TrafficKeys(As.clientApplicationTraffic)
  result.selectedAlpn = C.alpn
  result.peerCertificate = move(identity.value)
  result.clientState = thsConnected
  result.serverState = thsConnected
  result.ok = constantTimeEqual(result.clientWriteKeys.key, result.serverReadKeys.key) and
    constantTimeEqual(result.clientReadKeys.key, result.serverWriteKeys.key)
  if not result.ok:
    result.failHandshake("controlled TLS application traffic keys differ")
