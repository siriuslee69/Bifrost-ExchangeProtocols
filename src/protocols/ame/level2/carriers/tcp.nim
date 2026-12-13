## -------------------------------------------------------------------------
## AME TCP Carrier <- sealed AME frames over one stream socket
## -------------------------------------------------------------------------
##
## Everything here needs a real socket, which is why it lives apart from the
## session core: a build that speaks only DAC never imports this file and so
## never compiles Nim's stream-socket stack or the TLS setup behind it.

import std/net

import ../../../transport/tcp_ops
import ../../../types
import ../../types
import ../framing
import runePragmas
import protocols/containers/answer

proc loseAmeTcpConnection(sock: Socket, S: var AmeSession, err: string) {.
    role: actor.} =
  ## sock/S/err: a write failed after sealing. The ratchet step stays used
  ## (never sealed twice), the half-written stream is closed, and the caller
  ## learns it has to reconnect.
  S.lastErr = "AME TCP write failed after sealing; connection closed: " & err
  try:
    sock.close()
  except CatchableError:
    discard
  raise newException(AmeConnectionLost, S.lastErr)

proc sendAmeTcp*(sock: Socket, S: var AmeSession,
    payload: openArray[uint8]) {.role: orchestrator.} =
  ## sock/S/payload: seal (undone if it fails), then write (never undone;
  ## a failed write closes the connection -- see framing.nim, "sending one
  ## frame").
  var
    frame: ByteSeq = @[]
  ameSealTransaction(S):
    frame = sealAmeFrame(S, acrTcp, payload)
    requireTcpFrameSendable(frame.len)
  try:
    sendTcpFrame(sock, frame)
  except CatchableError as e:
    loseAmeTcpConnection(sock, S, e.msg)
  discard recordTransferredBytes(S, uint64(payload.len))

proc recvAmeTcp*(sock: Socket, S: var AmeSession, timeoutMs: int = 4000,
    maxFrameBytes: uint32 = uint32(defaultAmeMaxFrameBytes)):
    Answer[AmePacket] {.role: orchestrator.} =
  ## sock/S/timeout/max: receive one framed TCP AME2 payload.
  var frame = recvTcpFrame(sock, timeoutMs, maxFrameBytes)
  if not frame.ok:
    result.err = frame.err
    return
  result = openAmeFrame(S, acrTcp, frame.value)
