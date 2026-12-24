## ---------------------------------------------------
## Transport Ops Tests <- generic TCP/UDP transport helpers
## ---------------------------------------------------

import std/[os, net, strutils, times, unittest]
when defined(ssl):
  from ./tls_test_support import
    ensureTlsTestCertificate,
    initTlsTestServerConfig,
    initTlsTestClientConfig

import ../../src/protocols/types
import ../../src/protocols/dac/level0/transport
import ../../src/protocols/transport/types
import ../../src/protocols/transport/stream_framing
import ../../src/protocols/transport/tcp_ops
import ../../src/protocols/transport/udp_ops
import runePragmas
import ../../src/protocols/stream_read
import protocols/containers/answer

type
  TransportServerArgs = object
    a: TransportAddress

  UdpServerArgs = object
    a: TransportAddress

when defined(ssl):
  type
    TlsTransportServerArgs = object
      e: TcpEndpoint

proc runTransportServer(a: TransportServerArgs) {.thread.} =
  var
    server: Socket = default(Socket)
    client: Socket = default(Socket)
    recvRes: Answer[ByteSeq] = default(Answer[ByteSeq])
  server = listenTcp(a.a)
  defer:
    server.close()
  client = acceptTcpClient(server)
  defer:
    client.close()
  recvRes = recvTcpFrame(client, 4000)
  if recvRes.ok:
    sendTcpFrame(client, recvRes.value)

proc runUdpServer(a: UdpServerArgs) {.thread, role: orchestrator.} =
  var
    server: Socket = default(Socket)
    recvRes: Answer[Datagram] = default(Answer[Datagram])
  server = bindUdp(a.a)
  defer:
    server.close()
  recvRes = recvUdpDatagram(server, 4096, 4000)
  if recvRes.ok:
    sendUdpDatagram(server, recvRes.value.remote, recvRes.value.payload)

when defined(ssl):
  proc runTlsTransportServer(a: TlsTransportServerArgs) {.thread.} =
    var
      server: Socket = default(Socket)
      client: Socket = default(Socket)
      recvRes: Answer[ByteSeq] = default(Answer[ByteSeq])
    server = listenTcp(a.e)
    defer:
      server.close()
    client = acceptTcpClient(server, a.e)
    defer:
      client.close()
    recvRes = recvTcpFrame(client, 4000)
    if recvRes.ok:
      sendTcpFrame(client, recvRes.value)

proc ipv6LoopbackAvailable(): bool =
  ## ipv6LoopbackAvailable: detect whether the host can bind the IPv6 loopback.
  var
    sock: Socket = default(Socket)
  try:
    sock = bindUdp(initTransportAddress("::1", 0'u16))
    close(sock)
    result = true
  except CatchableError:
    result = false

proc nextUnusedTcpAddress(host: string): TransportAddress {.role: dataFetcher.} =
  ## nextUnusedTcpAddress: best-effort unused TCP endpoint on the requested host.
  var
    sock: Socket = default(Socket)
    bound: tuple[host: string, port: Port] = default(tuple[host: string, port: Port])
  sock = listenTcp(initTransportAddress(host, 0'u16))
  bound = sock.getLocalAddr()
  close(sock)
  result = initTransportAddress(bound.host, uint16(bound.port))

proc nextUnusedUdpAddress(host: string): TransportAddress =
  ## nextUnusedUdpAddress: best-effort unused UDP endpoint on the requested host.
  var
    sock: Socket = default(Socket)
    bound: tuple[host: string, port: Port] = default(tuple[host: string, port: Port])
  sock = bindUdp(initTransportAddress(host, 0'u16))
  bound = sock.getLocalAddr()
  close(sock)
  result = initTransportAddress(bound.host, uint16(bound.port))

proc reopenDacPeerUntilFd(remote: TransportAddress, wantedFd: int,
    attempts: int = 32): DacSocket {.role: orchestrator.} =
  ## remote: DAC endpoint to connect.
  ## wantedFd: socket fd that should be reused so the stale-registry path is exercised.
  ## attempts: bounded retry count to avoid an unbounded test loop.
  var
    i: int = 0
  while i < attempts:
    result = openDacPeer(remote, 4000)
    if int(result.getFd()) == wantedFd:
      return
    closeDac(result)
    i = i + 1
  raise newException(IOError, "failed to reuse DAC socket fd for localhost stale-registry test")

suite "transport ops":
  # {.testKind: tkIntegration.}
  test "parse and format tcp address":
    var
      p: tuple[ok: bool, a: TransportAddress] = default(tuple[ok: bool, a: TransportAddress])
    p = parseTcpAddress("tcp://127.0.0.1:49001")
    check p.ok
    check p.a.host == "127.0.0.1"
    check p.a.port == 49001'u16
    check formatTcpAddress(p.a) == "127.0.0.1:49001"

  # {.testKind: tkIntegration.}
  test "parse and format tcp ipv6 address":
    var
      p: tuple[ok: bool, a: TransportAddress] = default(tuple[ok: bool, a: TransportAddress])
    p = parseTcpAddress("tcp://[::1]:49005")
    check p.ok
    check p.a.host == "::1"
    check p.a.port == 49005'u16
    check formatTcpAddress(p.a) == "[::1]:49005"

  # {.testKind: tkIntegration.}
  test "parse and format udp address":
    var
      p: tuple[ok: bool, a: TransportAddress] = default(tuple[ok: bool, a: TransportAddress])
    p = parseUdpAddress("udp://127.0.0.1:49003")
    check p.ok
    check p.a.host == "127.0.0.1"
    check p.a.port == 49003'u16
    check formatUdpAddress(p.a) == "127.0.0.1:49003"

  # {.testKind: tkIntegration.}
  test "parse and format udp ipv6 address":
    var
      p: tuple[ok: bool, a: TransportAddress] = default(tuple[ok: bool, a: TransportAddress])
    p = parseUdpAddress("udp://[::1]:49006")
    check p.ok
    check p.a.host == "::1"
    check p.a.port == 49006'u16
    check formatUdpAddress(p.a) == "[::1]:49006"

  # {.testKind: tkEdgeCase.}
  test "tcp parser rejects mismatched scheme and ambiguous unbracketed ipv6 forms":
    var
      p: tuple[ok: bool, a: TransportAddress] = default(tuple[ok: bool, a: TransportAddress])
    p = parseTcpAddress("udp://127.0.0.1:49001")
    check not p.ok
    p = parseTcpAddress("tcp://udp://127.0.0.1:49001")
    check not p.ok
    p = parseTcpAddress("::1")
    check not p.ok
    p = parseTcpAddress("tcp://2001:db8::1:49005")
    check not p.ok

  # {.testKind: tkEdgeCase.}
  test "udp parser rejects mismatched scheme and ambiguous unbracketed ipv6 forms":
    var
      p: tuple[ok: bool, a: TransportAddress] = default(tuple[ok: bool, a: TransportAddress])
    p = parseUdpAddress("tcp://127.0.0.1:49003")
    check not p.ok
    p = parseUdpAddress("udp://tcp://127.0.0.1:49003")
    check not p.ok
    p = parseUdpAddress("::1")
    check not p.ok
    p = parseUdpAddress("udp://2001:db8::1:49006")
    check not p.ok

  # {.testKind: tkEdgeCase.}
  test "dac parser rejects mismatched carrier scheme and unbracketed ipv6 authorities":
    var
      p: tuple[ok: bool, a: TransportAddress] = default(tuple[ok: bool, a: TransportAddress])
    p = parseDacAddress("udp://127.0.0.1:49007")
    check not p.ok
    p = parseDacAddress("dac://udp://127.0.0.1:49007")
    check not p.ok
    p = parseDacAddress("dac://2001:db8::1:49007")
    check not p.ok
    p = parseDacAddress("dac://127.0.0.1:49007")
    check p.ok
    check p.a.host == "127.0.0.1"
    check p.a.port == 49007'u16

  # {.testKind: tkEdgeCase.}
  test "separate host constructors reject schemes and embedded ports":
    expect ValueError:
      discard initTransportAddress("tcp://127.0.0.1", 49001'u16)
    expect ValueError:
      discard initTransportAddress("127.0.0.1:49001", 49001'u16)
    expect ValueError:
      discard initTransportAddress("udp://127.0.0.1", 49003'u16)
    expect ValueError:
      discard initTransportAddress("dac://127.0.0.1", 49007'u16)

  # {.testKind: tkIntegration.}
  test "separate host constructors normalize bracketed ipv6":
    check initTransportAddress("[::1]", 49005'u16).host == "::1"
    check initTransportAddress("[::1]", 49006'u16).host == "::1"
    check initTransportAddress("[2001:db8::7]", 49007'u16).host == "2001:db8::7"

  # {.testKind: tkEdgeCase.}
  test "string parsers reject userinfo and path-like host junk":
    var
      tcp: tuple[ok: bool, a: TransportAddress] = default(tuple[ok: bool, a: TransportAddress])
      udp: tuple[ok: bool, a: TransportAddress] = default(tuple[ok: bool, a: TransportAddress])
      dac: tuple[ok: bool, a: TransportAddress] = default(tuple[ok: bool, a: TransportAddress])
    tcp = parseTcpAddress("tcp://user@127.0.0.1:49001")
    check not tcp.ok
    tcp = parseTcpAddress("tcp://127.0.0.1/path:49001")
    check not tcp.ok
    udp = parseUdpAddress("udp://user@127.0.0.1:49003")
    check not udp.ok
    udp = parseUdpAddress("udp://127.0.0.1?peer=a:49003")
    check not udp.ok
    dac = parseDacAddress("dac://user@127.0.0.1:49007")
    check not dac.ok
    dac = parseDacAddress("dac://127.0.0.1/path:49007")
    check not dac.ok

  # {.testKind: tkIntegration.}
  test "send and receive framed payload":
    var
      th: Thread[TransportServerArgs] = default(Thread[TransportServerArgs])
      args: TransportServerArgs = default(TransportServerArgs)
      sock: Socket = default(Socket)
      recvRes: Answer[ByteSeq] = default(Answer[ByteSeq])
      payload: ByteSeq = default(ByteSeq)
    args.a = initTransportAddress("127.0.0.1", 49002'u16)
    createThread(th, runTransportServer, args)
    sleep(250)
    sock = connectTcp(args.a, 4000)
    defer:
      sock.close()
    payload = @[9'u8, 8'u8, 7'u8, 6'u8]
    sendTcpFrame(sock, payload)
    recvRes = recvTcpFrame(sock, 4000)
    joinThread(th)
    check recvRes.ok
    check recvRes.value == payload

  # {.testKind: tkIntegration.}
  test "recv tcp frame timeout returns an error instead of throwing":
    var
      listener: Socket = default(Socket)
      serverSock: Socket = default(Socket)
      clientSock: Socket = default(Socket)
      bound: tuple[host: string, port: Port] = default(tuple[host: string, port: Port])
      recvRes: Answer[ByteSeq] = default(Answer[ByteSeq])
      payload: ByteSeq = @[byte 8, 5, 3]
    listener = listenTcp(initTransportAddress("127.0.0.1", 0'u16))
    defer:
      listener.close()
    bound = listener.getLocalAddr()
    clientSock = connectTcp(initTransportAddress("127.0.0.1", uint16(bound.port)), 4000)
    defer:
      clientSock.close()
    serverSock = acceptTcpClient(listener)
    defer:
      serverSock.close()

    recvRes = recvTcpFrame(serverSock, 50)
    check not recvRes.ok
    check recvRes.err.contains("timed out")

    sendTcpFrame(clientSock, payload)
    recvRes = recvTcpFrame(serverSock, 4000)
    check recvRes.ok
    check recvRes.value == payload

  # {.testKind: tkEdgeCase, covers: "readExactSocket".}
  test "a frame that comes in pieces is put together; one that breaks off is refused":
    var
      listener: Socket = listenTcp(initTransportAddress("127.0.0.1", 0'u16))
      clientSock: Socket = nil
      serverSock: Socket = nil
      recvRes: Answer[ByteSeq] = default(Answer[ByteSeq])
      started: float = 0.0
    defer:
      listener.close()
    clientSock = connectTcp(initTransportAddress("127.0.0.1",
      uint16(listener.getLocalAddr()[1])), 4000)
    serverSock = acceptTcpClient(listener)
    defer:
      serverSock.close()

    # the length in two halves, then the body
    clientSock.send("\x03\x00")
    clientSock.send("\x00\x00ab")
    clientSock.send("c")
    recvRes = recvTcpFrame(serverSock, 4000)
    check recvRes.ok
    check recvRes.value == @[byte 'a', byte 'b', byte 'c']

    # a frame of no bytes is a frame
    clientSock.send("\x00\x00\x00\x00")
    recvRes = recvTcpFrame(serverSock, 4000)
    check recvRes.ok
    check recvRes.value.len == 0

    # one that says it is longer than allowed is refused by its length alone
    clientSock.send("\xff\xff\xff\xff")
    recvRes = recvTcpFrame(serverSock, 4000, 100)
    check not recvRes.ok
    check recvRes.err.contains("exceeds maximum")

    # 100 bytes promised, 10 sent: first the time runs out, then the peer is gone
    clientSock.send("\x64\x00\x00\x00" & repeat('x', 10))
    started = epochTime()
    recvRes = recvTcpFrame(serverSock, 60)
    check not recvRes.ok
    check recvRes.err.contains("timed out")
    check epochTime() - started < 2.0
    clientSock.send("\x64\x00\x00\x00" & repeat('x', 10))
    clientSock.close()
    recvRes = recvTcpFrame(serverSock, 4000)
    check not recvRes.ok
    check recvRes.err.contains("closed")

  # {.testKind: tkEdgeCase, covers: "acceptTcpClient", pins: "accept waited forever for a client that never came".}
  test "acceptTcpClient gives up after its timeout when nobody connects":
    var
      listener: Socket = nil
      gaveUp: bool = false
      started: float = 0.0
      took: float = 0.0
    listener = listenTcp(initTransportAddress("127.0.0.1", 0'u16))
    defer:
      listener.close()
    started = epochTime()
    try:
      discard acceptTcpClient(listener, defaultTlsConfig(), 80)
    except TimeoutError:
      gaveUp = true
    took = epochTime() - started
    check gaveUp
    check took >= 0.05
    check took < 2.0

  # {.testKind: tkIntegration.}
  test "tcp localhost reaches an ipv6-only listener":
    if not ipv6LoopbackAvailable():
      skip()
    else:
      var
        th: Thread[TransportServerArgs] = default(Thread[TransportServerArgs])
        args: TransportServerArgs = default(TransportServerArgs)
        sock: Socket = default(Socket)
        recvRes: Answer[ByteSeq] = default(Answer[ByteSeq])
        payload: ByteSeq = default(ByteSeq)
      args.a = nextUnusedTcpAddress("::1")
      createThread(th, runTransportServer, args)
      sleep(250)
      sock = connectTcp(initTransportAddress("localhost", args.a.port), 4000)
      defer:
        sock.close()
      payload = @[byte 3, 1, 4, 1, 5]
      sendTcpFrame(sock, payload)
      recvRes = recvTcpFrame(sock, 4000)
      joinThread(th)
      check recvRes.ok
      check recvRes.value == payload

  # {.testKind: tkIntegration.}
  test "tcp ipv6 wildcard listener accepts an ipv4 client":
    if not ipv6LoopbackAvailable():
      skip()
    else:
      var
        listener: Socket = default(Socket)
        serverSock: Socket = default(Socket)
        clientSock: Socket = default(Socket)
        bound: tuple[host: string, port: Port] = default(tuple[host: string, port: Port])
        recvRes: Answer[ByteSeq] = default(Answer[ByteSeq])
        payload: ByteSeq = default(ByteSeq)
      listener = listenTcp(initTransportAddress("::", 0'u16))
      defer:
        listener.close()
      bound = listener.getLocalAddr()
      clientSock = connectTcp(initTransportAddress("127.0.0.1", uint16(bound.port)),
        4000)
      defer:
        clientSock.close()
      serverSock = acceptTcpClient(listener)
      defer:
        serverSock.close()
      payload = @[byte 6, 2, 6, 4]
      sendTcpFrame(clientSock, payload)
      recvRes = recvTcpFrame(serverSock, 4000)
      check recvRes.ok
      check recvRes.value == payload

  when defined(ssl):
    # {.testKind: tkIntegration.}
    test "tls tcp frame roundtrip succeeds with verified localhost certificate":
      var
        th: Thread[TlsTransportServerArgs] = default(Thread[TlsTransportServerArgs])
        args: TlsTransportServerArgs = default(TlsTransportServerArgs)
        certs: tuple[certFile: string, keyFile: string] = default(tuple[certFile: string, keyFile: string])
        sock: Socket = default(Socket)
        recvRes: Answer[ByteSeq] = default(Answer[ByteSeq])
        payload: ByteSeq = default(ByteSeq)
      certs = ensureTlsTestCertificate()
      args.e = initTcpEndpoint("127.0.0.1", nextUnusedTcpAddress("127.0.0.1").port,
        initTlsTestServerConfig(certs.certFile, certs.keyFile))
      createThread(th, runTlsTransportServer, args)
      sleep(250)
      sock = connectTcp(initTcpEndpoint("127.0.0.1", args.e.address.port,
        initTlsTestClientConfig(tvmPeer, serverName = "localhost",
        caFile = certs.certFile)), 4000)
      defer:
        sock.close()
      payload = @[byte 2, 0, 2, 6]
      sendTcpFrame(sock, payload)
      recvRes = recvTcpFrame(sock, 4000)
      joinThread(th)
      check recvRes.ok
      check recvRes.value == payload

    # {.testKind: tkEdgeCase.}
    test "tls tcp peer verification rejects a mismatched server name":
      var
        th: Thread[TlsTransportServerArgs] = default(Thread[TlsTransportServerArgs])
        args: TlsTransportServerArgs = default(TlsTransportServerArgs)
        certs: tuple[certFile: string, keyFile: string] = default(tuple[certFile: string, keyFile: string])
      certs = ensureTlsTestCertificate()
      args.e = initTcpEndpoint("127.0.0.1", nextUnusedTcpAddress("127.0.0.1").port,
        initTlsTestServerConfig(certs.certFile, certs.keyFile))
      createThread(th, runTlsTransportServer, args)
      sleep(250)
      expect CatchableError:
        discard connectTcp(initTcpEndpoint("127.0.0.1", args.e.address.port,
          initTlsTestClientConfig(tvmPeer, serverName = "wrong-host.invalid",
          caFile = certs.certFile)), 4000)
      joinThread(th)

    # {.testKind: tkEdgeCase.}
    test "tls tcp verification-disabled mode ignores hostname mismatch":
      var
        th: Thread[TlsTransportServerArgs] = default(Thread[TlsTransportServerArgs])
        args: TlsTransportServerArgs = default(TlsTransportServerArgs)
        certs: tuple[certFile: string, keyFile: string] = default(tuple[certFile: string, keyFile: string])
        sock: Socket = default(Socket)
        recvRes: Answer[ByteSeq] = default(Answer[ByteSeq])
        payload: ByteSeq = default(ByteSeq)
      certs = ensureTlsTestCertificate()
      args.e = initTcpEndpoint("127.0.0.1", nextUnusedTcpAddress("127.0.0.1").port,
        initTlsTestServerConfig(certs.certFile, certs.keyFile))
      createThread(th, runTlsTransportServer, args)
      sleep(250)
      sock = connectTcp(initTcpEndpoint("127.0.0.1", args.e.address.port,
        initTlsTestClientConfig(tvmDisabled, serverName = "wrong-host.invalid")),
        4000)
      defer:
        sock.close()
      payload = @[byte 9, 2, 6, 5]
      sendTcpFrame(sock, payload)
      recvRes = recvTcpFrame(sock, 4000)
      joinThread(th)
      check recvRes.ok
      check recvRes.value == payload

  # {.testKind: tkEdgeCase.}
  test "send tcp frame rejects payload above caller maximum before write":
    var
      sock: Socket = default(Socket)
      payload: ByteSeq = default(ByteSeq)
    payload = @[1'u8, 2'u8, 3'u8, 4'u8]
    expect ValueError:
      sendTcpFrame(sock, payload, maxFrameBytes = 3'u32)

  # {.testKind: tkEdgeCase.}
  test "send tcp frame rejects payload above default maximum before write":
    var
      sock: Socket = default(Socket)
      payload: ByteSeq = default(ByteSeq)
    payload = newSeq[uint8](int(maxTcpFrameBytes) + 1)
    expect ValueError:
      sendTcpFrame(sock, payload)

  # {.testKind: tkIntegration.}
  test "protocol stream frame roundtrips and reports consumed bytes":
    var
      payload: ByteSeq = default(ByteSeq)
      frame: ByteSeq = default(ByteSeq)
      tail: ByteSeq = default(ByteSeq)
      decoded: StreamRead[ByteSeq] = default(StreamRead[ByteSeq])
    payload = @[1'u8, 2'u8, 3'u8, 4'u8]
    tail = @[99'u8, 100'u8]
    frame = encodeProtocolStreamFrame(payload)
    for b in tail:
      frame.add(b)
    decoded = decodeProtocolStreamFrame(frame)
    check decoded.ok
    check not decoded.needMore
    check decoded.consumed == 8
    check decoded.value == payload

  # {.testKind: tkEdgeCase.}
  test "protocol stream frame rejects oversized declared lengths":
    var
      frame: ByteSeq = default(ByteSeq)
      decoded: StreamRead[ByteSeq] = default(StreamRead[ByteSeq])
    frame = @[5'u8, 0'u8, 0'u8, 0'u8, 1'u8, 2'u8, 3'u8, 4'u8, 5'u8]
    decoded = decodeProtocolStreamFrame(frame, maxFrameBytes = 4'u32)
    check not decoded.ok
    check not decoded.needMore
    check decoded.err == "stream frame length exceeds maximum"

  # {.testKind: tkIntegration.}
  test "protocol stream batch handles many frames and trailing partial data":
    var
      first: ByteSeq = default(ByteSeq)
      second: ByteSeq = default(ByteSeq)
      buffer: ByteSeq = default(ByteSeq)
      decoded: StreamRead[seq[ByteSeq]] = default(StreamRead[seq[ByteSeq]])
    first = encodeProtocolStreamFrame(@[9'u8, 8'u8])
    second = encodeProtocolStreamFrame(@[7'u8])
    buffer = @[]
    for b in first:
      buffer.add(b)
    for b in second:
      buffer.add(b)
    buffer.add(3'u8)
    buffer.add(0'u8)
    decoded = decodeProtocolStreamFrames(buffer)
    check decoded.ok
    check decoded.needMore
    check decoded.consumed == first.len + second.len
    check decoded.value.len == 2
    check decoded.value[0] == @[9'u8, 8'u8]
    check decoded.value[1] == @[7'u8]

  # {.testKind: tkIntegration.}
  # {.testKind: tkRegression, covers: "recvUdpDatagram", pins: "peers are looked up by this text".}
  test "an IPv4 sender on an IPv6 socket is named without the ::ffff: in front":
    var
      listener: Socket = bindUdp(initTransportAddress("::", 0'u16))
      port: uint16 = uint16(listener.getLocalAddr()[1])
      client: Socket = connectUdp(initTransportAddress("127.0.0.1", port))
      got: Answer[Datagram] = default(Answer[Datagram])
    defer:
      listener.close()
      client.close()
    client.sendUdpDatagram(@[7'u8])
    got = listener.recvUdpDatagram(100, 1000)
    check got.ok
    check got.value.remote.host == "127.0.0.1"
    check got.value.remote.port == uint16(client.getLocalAddr()[1])
    listener.sendUdpDatagram(got.value.remote, @[9'u8])
    check client.recvUdpDatagram(100, 1000).value.payload == @[9'u8]

  test "send and receive udp datagram":
    var
      th: Thread[UdpServerArgs] = default(Thread[UdpServerArgs])
      args: UdpServerArgs = default(UdpServerArgs)
      sock: Socket = default(Socket)
      recvRes: Answer[Datagram] = default(Answer[Datagram])
      payload: ByteSeq = default(ByteSeq)
    args.a = initTransportAddress("127.0.0.1", 49004'u16)
    createThread(th, runUdpServer, args)
    sleep(250)
    sock = connectUdp(args.a, 4000)
    defer:
      sock.close()
    payload = @[4'u8, 5'u8, 6'u8, 7'u8]
    sendUdpDatagram(sock, payload)
    recvRes = recvUdpDatagram(sock, 4096, 4000)
    joinThread(th)
    check recvRes.ok
    check recvRes.value.payload == payload

  # {.testKind: tkIntegration.}
  test "udp localhost reaches an ipv6-only listener":
    if not ipv6LoopbackAvailable():
      skip()
    else:
      var
        th: Thread[UdpServerArgs] = default(Thread[UdpServerArgs])
        args: UdpServerArgs = default(UdpServerArgs)
        sock: Socket = default(Socket)
        recvRes: Answer[Datagram] = default(Answer[Datagram])
        payload: ByteSeq = default(ByteSeq)
      args.a = nextUnusedUdpAddress("::1")
      createThread(th, runUdpServer, args)
      sleep(250)
      sock = connectUdp(initTransportAddress("localhost", args.a.port), 4000)
      defer:
        sock.close()
      payload = @[byte 2, 7, 1, 8]
      sendUdpDatagram(sock, payload)
      recvRes = recvUdpDatagram(sock, 4096, 4000)
      joinThread(th)
      check recvRes.ok
      check recvRes.value.payload == payload

  # {.testKind: tkIntegration.}
  test "udp explicit localhost sendTo reaches an ipv6-only listener":
    if not ipv6LoopbackAvailable():
      skip()
    else:
      var
        th: Thread[UdpServerArgs] = default(Thread[UdpServerArgs])
        args: UdpServerArgs = default(UdpServerArgs)
        sock: Socket = default(Socket)
        recvRes: Answer[Datagram] = default(Answer[Datagram])
        payload: ByteSeq = default(ByteSeq)
      args.a = nextUnusedUdpAddress("::1")
      createThread(th, runUdpServer, args)
      sleep(250)
      sock = bindUdp(initTransportAddress("::", 0'u16))
      defer:
        sock.close()
      payload = @[byte 5, 0, 5, 0]
      sendUdpDatagram(sock, initTransportAddress("localhost", args.a.port), payload)
      recvRes = recvUdpDatagram(sock, 4096, 4000)
      joinThread(th)
      check recvRes.ok
      check recvRes.value.payload == payload

  # {.testKind: tkIntegration.}
  test "udp ipv6 wildcard listener accepts an ipv4 client":
    if not ipv6LoopbackAvailable():
      skip()
    else:
      var
        server: Socket = default(Socket)
        client: Socket = default(Socket)
        bound: tuple[host: string, port: Port] = default(tuple[host: string, port: Port])
        recvRes: Answer[Datagram] = default(Answer[Datagram])
        payload: ByteSeq = default(ByteSeq)
      server = bindUdp(initTransportAddress("::", 0'u16))
      defer:
        server.close()
      bound = server.getLocalAddr()
      client = connectUdp(initTransportAddress("127.0.0.1", uint16(bound.port)), 4000)
      defer:
        client.close()
      payload = @[byte 1, 6, 1, 8]
      sendUdpDatagram(client, payload)
      recvRes = recvUdpDatagram(server, 4096, 4000)
      check recvRes.ok
      check recvRes.value.payload == payload

  # {.testKind: tkIntegration.}
  test "raw close on localhost DAC peer does not poison a later reused fd":
    var
      staleListener: DacSocket = default(DacSocket)
      targetListener: DacSocket = default(DacSocket)
      staleBound: tuple[host: string, port: Port] = default(tuple[host: string, port: Port])
      targetBound: tuple[host: string, port: Port] = default(tuple[host: string, port: Port])
      staleSock: DacSocket = default(DacSocket)
      candidate: DacSocket = default(DacSocket)
      staleFd: int = -1
      payload: ByteSeq = @[byte 0xD0, byte 0xAC, byte 0x7F]
      staleRecv: Answer[Datagram] = default(Answer[Datagram])
      targetRecv: Answer[Datagram] = default(Answer[Datagram])
    staleListener = openDacListener(initTransportAddress("127.0.0.1", 0'u16))
    defer:
      closeDac(staleListener)
    targetListener = openDacListener(initTransportAddress("127.0.0.1", 0'u16))
    defer:
      closeDac(targetListener)
    staleBound = staleListener.getLocalAddr()
    targetBound = targetListener.getLocalAddr()

    staleSock = openDacPeer(initTransportAddress("localhost", uint16(staleBound.port)), 4000)
    staleFd = int(staleSock.getFd())
    staleSock.close()

    candidate = reopenDacPeerUntilFd(
      initTransportAddress("127.0.0.1", uint16(targetBound.port)), staleFd)
    defer:
      closeDac(candidate)

    sendDacFrameBytes(candidate, payload)
    staleRecv = recvDacFrameBytes(staleListener, 1024, 50)
    targetRecv = recvDacFrameBytes(targetListener, 1024, 4000)
    check not staleRecv.ok
    check targetRecv.ok
    if targetRecv.ok:
      check targetRecv.value.payload == payload
