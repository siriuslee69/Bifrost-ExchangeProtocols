## -------------------------------------------------------------------------
## HTTPS Client <- Bifrost's own TLS 1.3 client, an HTTP reader and a bundle loader
## -------------------------------------------------------------------------
##
## Nothing here touches the internet. Three parts:
##
##   1  `parseHttpClientResponse`: Content-Length, chunked, "until close", and
##      every way a stranger's reply can be broken or too big;
##   2  `loadRootsFromPem`: a bundle with a good root, a certificate that is no
##      root, garbage and a cut block; and this machine's own bundle;
##   3  `httpsRequest` against a TLS 1.3 server on 127.0.0.1 (a thread using
##      Bifrost's server driver): a small reply, a 100 KB chunked reply, a
##      POST, a certificate for another name, a root that is not trusted, a
##      server that hangs up, one that says nothing, and requests that must be
##      refused before any connection is made.
##
## The two certificates are throwaway Ed25519 ones made with `openssl`; they
## protect nothing. They last 100 years from 2026-11-26.

import std/[net, options, os, strutils, times, unittest]

import tyr/certs/pem
import tyr/signatures/ed25519
import tyr/certs/keys

import ../../src/protocols/types
import ../../src/protocols/byte_codec
import ../../src/protocols/tls13
import ../../src/protocols/tls13/socket_server
import ../../src/protocols/tls13/trust_roots
import ../../src/protocols/http/level1/client_response
import ../../src/protocols/http/level2/https_client
import ../../src/protocols/http/types
import runePragmas

const
  testNow = 1_795_800_000'i64
    ## 2026-11-27: inside both certificates' life.
  localCert = """-----BEGIN CERTIFICATE-----
MIIBVTCCAQegAwIBAgIUd3LSRyJaptG2M/Hgdu8P+b2DegYwBQYDK2VwMBQxEjAQ
BgNVBAMMCWxvY2FsaG9zdDAgFw0yNjExMjYxNDE1MTZaGA8yMTI2MTEwMjE0MTUx
NlowFDESMBAGA1UEAwwJbG9jYWxob3N0MCowBQYDK2VwAyEA2chaa0O8i1qAD2S5
VTHhbZXUf62WY97JWqPTM6gj8JejaTBnMB0GA1UdDgQWBBTFbxU8nN9EVKdJbcW3
X8UUQhZhNjAfBgNVHSMEGDAWgBTFbxU8nN9EVKdJbcW3X8UUQhZhNjAPBgNVHRMB
Af8EBTADAQH/MBQGA1UdEQQNMAuCCWxvY2FsaG9zdDAFBgMrZXADQQBT6tOiIuXw
EV7N1fR048vJ9ydlVssa7/LQWQw3UJCVBdO2voI5ILjgHMReovYWl14FkfvwDiHf
zF6Y2Ekxxn8D
-----END CERTIFICATE-----"""
  localKey = """-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIOi9ijBpZhqAbOi5QC4mvVpNnlQsJ0d2afj7SmhXNO2B
-----END PRIVATE KEY-----"""
  otherCert = """-----BEGIN CERTIFICATE-----
MIIBYTCCAROgAwIBAgIUUV9aeoz52h2HUc+kJH4p/1lQm4gwBQYDK2VwMBgxFjAU
BgNVBAMMDW90aGVyLmV4YW1wbGUwIBcNMjYxMTI2MTQxNTE2WhgPMjEyNjExMDIx
NDE1MTZaMBgxFjAUBgNVBAMMDW90aGVyLmV4YW1wbGUwKjAFBgMrZXADIQA1/Vs9
p0dx3yyswYlNOPzYMdS1tvak8su/NapcyMfNMaNtMGswHQYDVR0OBBYEFG8yUOq+
P+/jnUJIwy+bg0dIkmh+MB8GA1UdIwQYMBaAFG8yUOq+P+/jnUJIwy+bg0dIkmh+
MA8GA1UdEwEB/wQFMAMBAf8wGAYDVR0RBBEwD4INb3RoZXIuZXhhbXBsZTAFBgMr
ZXADQQBTsm15jZNfwiAN13EJLRCTzHhYnAmdbFTtmS3KRScyh1sRY7c7DLWEccTX
s71R9kMSiKJ/7ZBOb2GI7QF/xVAA
-----END CERTIFICATE-----"""
  otherKey = """-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIG3AFjM8OQjjOR5beU/H2bFWX6u+e21aq1AluQVmclJK
-----END PRIVATE KEY-----"""

type
  ServerMode = enum
    smJson, smChunked, smPost, smClose, smSilent

  ServerPlan = object
    listener: Socket
    cfg: Tls13ServerConfig
    mode: ServerMode

var
  seen: Channel[string] = default(Channel[string])
    ## The request line the server thread read ("" when it read none).

proc configFor(certPem, keyPem: string): Tls13ServerConfig {.role: truthBuilder.} =
  ## certPem/keyPem: a certificate and its Ed25519 key -> a server config.
  var
    c: PemReadResult = readPemBlock(certPem, "CERTIFICATE")
    k = parseEd25519PrivateKeyPem(keyPem)
  result.certificateChainDer = @[c.pemBlock.der]
  result.ed25519SecretKey = ed25519TyrKeypairFromSeed(k.seed).secretKey
  result.alpn = @["http/1.1"]

proc rootOf(certPem: string): seq[ByteSeq] {.role: truthBuilder.} =
  ## certPem -> the certificate as a one-element list of trusted roots.
  result = @[readPemBlock(certPem, "CERTIFICATE").pemBlock.der]

proc bodyLine(i: int): string {.role: helper.} =
  ## i -> the i-th 1000-byte line of the big chunked reply.
  result = $i & ":" & repeat(char(ord('a') + i mod 26), 996 - len($i))
  result = result[0 ..< min(1000, result.len)] & repeat('.', max(0, 1000 - result.len))

proc readHead(sock: var Socket; S: var Tls13SocketSession): tuple[first: string,
    length: int] {.role: dataFetcher.} =
  ## sock/S: an upgraded connection -> the request line and the Content-Length
  ## of the head the client sent.
  var
    line: Option[string] = none(string)
    n: int = 0
  result = (first: "", length: 0)
  while n < 40:
    line = tls13SocketReadLine(sock, S, 5000, 4096)
    if line.isNone or line.get().len == 0:
      break
    if n == 0:
      result.first = line.get()
    if line.get().toLowerAscii().startsWith("content-length:"):
      result.length = parseInt(line.get().split(':')[1].strip())
    n = n + 1

proc reply(sock: var Socket; S: var Tls13SocketSession; mode: ServerMode;
    head: tuple[first: string, length: int]) {.role: dataWriter.} =
  ## What the server answers, by mode.
  var
    post: Option[string] = none(string)
  case mode
  of smJson:
    for l in ["HTTP/1.1 200 OK", "Content-Type: application/json",
        "Content-Length: 15", "Connection: close", "", "{\"status\":\"ok\"}"]:
      discard tls13SocketWriteLine(sock, S, l)
  of smChunked:
    for l in ["HTTP/1.1 200 OK", "Transfer-Encoding: chunked",
        "Connection: close", ""]:
      discard tls13SocketWriteLine(sock, S, l)
    for i in 0 ..< 100:
      discard tls13SocketWriteLine(sock, S, "3e8")
      discard tls13SocketWriteLine(sock, S, bodyLine(i))
    discard tls13SocketWriteLine(sock, S, "0")
    discard tls13SocketWriteLine(sock, S, "")
  of smPost:
    post = tls13SocketReadLine(sock, S, 5000, 4096)
    for l in ["HTTP/1.1 201 Created", "Content-Length: " & $(4 + post.get("").len),
        "Connection: close", "", "got " & post.get("")]:
      discard tls13SocketWriteLine(sock, S, l)
  else:
    discard

proc serve(a: ServerPlan) {.thread, role: orchestrator.} =
  ## a: one connection is accepted and handled by its mode.
  var
    client: Socket = nil
    S: Tls13SocketSession = initTls13SocketSession()
    started: tuple[ok: bool, err: string] = (false, "")
    head: tuple[first: string, length: int] = (first: "", length: 0)
  a.listener.accept(client)
  if a.mode == smClose:
    client.close()
    seen.send("")
    return
  if a.mode == smSilent:
    sleep(2500)
    client.close()
    seen.send("")
    return
  started = startTls13ServerSocket(client, S, a.cfg, 5000)
  if not started.ok:
    seen.send("handshake failed: " & started.err)
    client.close()
    return
  head = readHead(client, S)
  seen.send(head.first)
  reply(client, S, a.mode, head)
  tls13SocketClose(client, S)
  client.close()

proc ask(mode: ServerMode; serverCert, serverKey: string; roots: seq[ByteSeq];
    host: string = "localhost"; meth: string = "GET"; path: string = "/dir";
    body: string = ""; timeoutMs: int = 5000): tuple[r: HttpReply, line: string,
    clientSeconds: float] {.
    role: orchestrator.} =
  ## mode/serverCert/serverKey: the server's behaviour and certificate; roots:
  ## whom the client trusts; the rest: the request -> the reply and the request
  ## line the server saw, and how long the CLIENT call took.
  var
    l: Socket = newSocket()
    th: Thread[ServerPlan] = default(Thread[ServerPlan])
    port: int = 0
  l.setSockOpt(OptReuseAddr, true)
  l.bindAddr(Port(0), "127.0.0.1")
  l.listen()
  port = int(l.getLocalAddr()[1])
  createThread(th, serve, ServerPlan(listener: l, cfg: configFor(serverCert,
    serverKey), mode: mode))
  result.clientSeconds = epochTime()
  result.r = httpsRequest(host, port, meth, path, @[], body, roots, testNow, timeoutMs)
  result.clientSeconds = epochTime() - result.clientSeconds
  # A client that failed early may never have connected: connect once so the
  # waiting `accept` returns and the thread can be joined.
  try:
    var poke: Socket = newSocket()
    poke.connect("127.0.0.1", Port(port), 500)
    poke.close()
  except CatchableError:
    discard
  joinThread(th)
  l.close()
  result.line = seen.recv()

suite "the HTTP response reader":
  # {.testKind: tkUnit, covers: "parseHttpClientResponse".}
  test "a reply with Content-Length, chunked, or ended by close is read":
    var
      a: HttpReply = parseHttpClientResponse(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhelloEXTRA")
      b: HttpReply = parseHttpClientResponse(
        "HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
      c: HttpReply = parseHttpClientResponse(
        "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\nnothing here")
    check a.ok and a.status == 200 and a.body == "hello"
    check a.headerValue("content-type") == "text/plain"
    check b.ok and b.status == 201 and b.body == "hello world"
    check c.ok and c.status == 404 and c.body == "nothing here"

  # {.testKind: tkEdgeCase, covers: "parseHttpClientResponse".}
  test "a broken, cut or oversized reply is refused with a reason":
    check not parseHttpClientResponse("").ok
    check not parseHttpClientResponse("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n").ok       # no empty line
    check not parseHttpClientResponse("HTTP/2 200\r\n\r\n").ok                              # not HTTP/1.x
    check not parseHttpClientResponse("HTTP/1.1 2000 OK\r\n\r\n").ok
    check not parseHttpClientResponse("HTTP/1.1 200 OK\r\nbad header\r\n\r\n").ok
    check not parseHttpClientResponse("HTTP/1.1 200 OK\r\nX-A: a\x01b\r\n\r\n").ok
    check not parseHttpClientResponse("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort").ok
    check not parseHttpClientResponse("HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n").ok
    check not parseHttpClientResponse("HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n").ok
    check not parseHttpClientResponse("HTTP/1.1 200 OK\r\nContent-Length: 0x10\r\n\r\n").ok
    check not parseHttpClientResponse("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel").ok
    check not parseHttpClientResponse("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFF\r\n").ok
    check not parseHttpClientResponse("HTTP/1.1 200 OK\r\n\r\n" & repeat('x', 100), 50).ok
    var many: string = "HTTP/1.1 200 OK\r\n"
    for i in 0 .. maxResponseHeaders:
      many.add("X-" & $i & ": v\r\n")
    check not parseHttpClientResponse(many & "\r\n").ok

suite "trust roots from a bundle":
  # {.testKind: tkUnit, covers: "loadRootsFromPem".}
  test "a self-issued CA is a root; a leaf, garbage and a cut block are skipped and counted":
    var
      bundle: string = localCert & "\n" & "-----BEGIN CERTIFICATE-----\nnot base64 !!!\n-----END CERTIFICATE-----\n" &
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" &
        "-----BEGIN CERTIFICATE-----\nMIIB"
      r: TrustRoots = loadRootsFromPem(bundle)
    check r.ok
    check r.roots.len == 1
    check r.skipped == 3
    check not loadRootsFromPem("nothing").ok
    check not loadRootsFromPem("").ok

  # {.testKind: tkIntegration, covers: "loadRootsFile|systemRootsFile".}
  test "this machine's own bundle gives many roots, or the lack of one is said":
    var
      r: TrustRoots = loadRootsFile("")
    if systemRootsFile().len == 0:
      check not r.ok
      check r.err.contains("acme.caFile")
    else:
      check r.ok
      check r.roots.len > 50
    check not loadRootsFile("/no/such/bundle.crt").ok

suite "an HTTPS request, end to end":
  setup:
    seen.open()

  teardown:
    seen.close()

  # {.testKind: tkIntegration, covers: "httpsRequest|tlsClientExchange".}
  test "a small reply over a checked TLS 1.3 connection":
    var
      r: tuple[r: HttpReply, line: string, clientSeconds: float] = ask(smJson, localCert, localKey, rootOf(localCert))
    check r.r.ok
    check r.r.status == 200
    check r.r.body.strip() == "{\"status\":\"ok\"}"
    check r.line == "GET /dir HTTP/1.1"

  # {.testKind: tkIntegration, covers: "httpsRequest".}
  test "a 100 KB chunked reply arrives whole":
    var
      r: tuple[r: HttpReply, line: string, clientSeconds: float] = ask(smChunked, localCert, localKey, rootOf(localCert))
      expected: string = ""
    for i in 0 ..< 100:
      expected.add(bodyLine(i))
    check r.r.ok
    check r.r.body.len == 100_000
    check r.r.body == expected

  # {.testKind: tkIntegration, covers: "httpsRequest".}
  test "a POST carries its body and Content-Length":
    var
      r: tuple[r: HttpReply, line: string, clientSeconds: float] = ask(smPost, localCert, localKey,
        rootOf(localCert), meth = "POST", path = "/new", body = "ping\r\n")
    check r.r.ok
    check r.r.status == 201
    check r.line == "POST /new HTTP/1.1"
    check r.r.body.startsWith("got ping")

  # {.testKind: tkEdgeCase, covers: "tlsClientExchange".}
  test "a certificate for another name, and a root that is not trusted, are refused":
    var
      other: tuple[r: HttpReply, line: string, clientSeconds: float] = ask(smJson, otherCert, otherKey, rootOf(otherCert))
      untrusted: tuple[r: HttpReply, line: string, clientSeconds: float] = ask(smJson, localCert, localKey, rootOf(otherCert))
    check not other.r.ok                       # the server shows other.example; we asked for localhost
    check other.r.err.len > 0
    check not untrusted.r.ok                   # localhost's certificate, but a different root is trusted
    check untrusted.r.err.len > 0

  # {.testKind: tkEdgeCase, covers: "tlsClientExchange".}
  test "a server that hangs up, and one that says nothing, fail within the time given":
    var

      gone: tuple[r: HttpReply, line: string, clientSeconds: float] = ask(smClose, localCert, localKey, rootOf(localCert))
      quiet: tuple[r: HttpReply, line: string, clientSeconds: float] = default(tuple[r: HttpReply, line: string, clientSeconds: float])
    check not gone.r.ok

    quiet = ask(smSilent, localCert, localKey, rootOf(localCert), timeoutMs = 700)
    check not quiet.r.ok
    check quiet.r.err.contains("no answer in time") or quiet.r.err.contains("handshake")
    check quiet.clientSeconds < 1.5            # the 700 ms limit held; the server slept 2.5 s

  # {.testKind: tkEdgeCase, covers: "requestProblem|httpsRequest".}
  test "a request that could become a second request is refused before any connection":
    var
      roots: seq[ByteSeq] = rootOf(localCert)
    check not httpsRequest("localhost", 1, "GET", "/a b", @[], "", roots).ok
    check not httpsRequest("localhost", 1, "GET", "/a\r\nX: y", @[], "", roots).ok
    check not httpsRequest("localhost", 1, "GET", "a", @[], "", roots).ok
    check not httpsRequest("local host", 1, "GET", "/", @[], "", roots).ok
    check not httpsRequest("localhost/evil", 1, "GET", "/", @[], "", roots).ok
    check not httpsRequest("localhost", 1, "PUT", "/", @[], "", roots).ok
    check not httpsRequest("localhost", 1, "GET", "/", @[HeaderField(name: "X-A", value: "a\r\nB: c")], "", roots).ok
    check not httpsRequest("localhost", 1, "GET", "/", @[HeaderField(name: "X A", value: "a")], "", roots).ok
    check not httpsRequest("localhost", 0, "GET", "/", @[], "", roots).ok
    check not httpsRequest("localhost", 70000, "GET", "/", @[], "", roots).ok
    check httpsRequest("localhost", 1, "GET", "/a\r\nX: y", @[], "", roots).err.len > 0
