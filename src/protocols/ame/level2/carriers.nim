## -------------------------------------------------------------------------
## AME Carriers <- which transports this build carries, and how to pick one
## -------------------------------------------------------------------------
##
## AME rides on one of two carriers:
##
##   tcp   one ordered stream. Nim's stream sockets, plus the TLS setup.
##   dac   Bifrost's own datagram transport, with its own peer registry.
##
## With no flag both are compiled, exactly as before. For a small target,
## name the one you use and the other's socket code never enters the build:
##
##     nim c -d:bifrostCarriers=dac firmware.nim
##
##   -d:bifrostCarriers=<list>   compiles          leaves out
##   -------------------------   ---------------   -----------------------
##   (omitted)                   both              nothing
##   tcp                         stream sockets    the DAC transport
##   dac                         DAC transport     std/net and TLS setup
##   tcp,dac                     both              nothing
##
## Two ways to say which carrier you mean
## --------------------------------------
##
##   connectAmeClient(acrDac, ...)   <- by VALUE. The carrier is a field of
##   sealAmeFrame(S, carrier, p)        the client (or an argument), so it may
##                                      come from a config file or a peer's
##                                      hint; one `case` decides while running.
##
##   -d:bifrostCarriers=dac          <- by BUILD. Decides what exists at all.
##                                      A carrier left out raises here rather
##                                      than reaching a socket it lacks.

import std/net

import ../types
import ../../transport/types as transport_types
import ../level1/carrier_set
import ./framing
import runePragmas

export carrier_set
export framing

when acrTcp in ameCarriersBuilt:
  import ../../transport/tcp_ops
  import ./carriers/tcp as ame_tcp
  export ame_tcp
when acrDac in ameCarriersBuilt:
  import ../../dac/level0/transport as dac_transport
  import ./carriers/dac as ame_dac
  export ame_dac

## One client for both carriers
## ----------------------------
##
## Def. 2 (client): one AME session plus the socket that carries it.
##
##   field        tcp                        dac
##   -----------  -------------------------  ---------------------------
##   carrier      acrTcp                     acrDac
##   connection   the AME session            the AME session
##   socket       a connected stream socket  a datagram socket
##   remote       the peer                   the peer
##   tls          stream setup (or default)  not used
##
##   var C: AmeClient = connectAmeClient(acrDac, peer, session)
##   C.send(payload)
##   var got: Answer[AmePacket] = C.receive()
##   C.close()
##
## A carrier this build left out raises at connect, send and receive; its
## socket code is not compiled at all.

type
  AmeClient* {.role: truthState.} = object
    ## Def. 2: one AME session and the socket carrying it.
    carrier*: AmeCarrier
    connection*: AmeSession
    socket*: Socket
    remote*: TransportAddress
    tls*: TlsConfig
      ## tcp only: how the stream was set up; a reconnect reuses it.

proc wrapAmeClient*(c: AmeCarrier, sock: Socket, S: AmeSession,
    remote: TransportAddress = default(TransportAddress),
    tls: TlsConfig = default(TlsConfig)): AmeClient {.role: truthBuilder.} =
  ## c: the carrier `sock` speaks. sock: a socket the caller opened (and,
  ## for tcp, connected). S: a session with keys. remote: the peer.
  ## tls: tcp only, how the stream was set up.
  requireAmeCarrierBuilt(c)
  if sock == nil:
    raise newException(ValueError, "AME client socket is nil")
  requireAmeAuth(S.auth)
  result = AmeClient(carrier: c, connection: S, socket: sock, remote: remote,
    tls: tls)

proc openCarrierSocket(c: AmeCarrier, remote: TransportAddress,
    timeoutMs: int, tls: TlsConfig): Socket {.role: dataFetcher.} =
  ## c/remote/timeoutMs/tls: a socket to `remote` on carrier `c`.
  requireAmeCarrierBuilt(c)
  case c
  of acrTcp:
    when acrTcp in ameCarriersBuilt:
      result = connectTcp(remote, timeoutMs, tls)
  of acrDac:
    when acrDac in ameCarriersBuilt:
      result = openDacPeer(remote, timeoutMs)

proc connectAmeClient*(c: AmeCarrier, remote: TransportAddress,
    S: AmeSession, timeoutMs: int = 4000,
    tls: TlsConfig = default(TlsConfig)): AmeClient {.role: orchestrator.} =
  ## c: the carrier. remote: the peer. S: a session with keys (restored, or
  ## from a handshake). timeoutMs: how long the connect may take.
  ## tls: tcp only.
  requireAmeAuth(S.auth)
  result = wrapAmeClient(c, openCarrierSocket(c, remote, timeoutMs, tls), S,
    remote, tls)

proc close*(client: var AmeClient) {.role: orchestrator.} =
  ## client: its socket is closed and its session keys erased.
  if client.socket != nil:
    client.socket.close()
    client.socket = nil
  clearAmeSession(client.connection)

proc send*(client: var AmeClient, payload: openArray[uint8]) {.
    role: orchestrator.} =
  ## client/payload: seal and send one payload on the client's carrier.
  requireAmeCarrierBuilt(client.carrier)
  case client.carrier
  of acrTcp:
    when acrTcp in ameCarriersBuilt:
      sendAmeTcp(client.socket, client.connection, payload)
  of acrDac:
    when acrDac in ameCarriersBuilt:
      sendAmeDac(client.socket, client.connection, payload)

proc receive*(client: var AmeClient, timeoutMs: int = 4000,
    maxFrameBytes: int = defaultAmeMaxFrameBytes): Answer[AmePacket] {.
    role: orchestrator.} =
  ## client/timeoutMs/maxFrameBytes: receive and open one frame.
  requireAmeCarrierBuilt(client.carrier)
  case client.carrier
  of acrTcp:
    when acrTcp in ameCarriersBuilt:
      result = recvAmeTcp(client.socket, client.connection, timeoutMs,
        uint32(maxFrameBytes))
  of acrDac:
    when acrDac in ameCarriersBuilt:
      result = recvAmeDac(client.socket, client.connection, timeoutMs,
        maxFrameBytes)
