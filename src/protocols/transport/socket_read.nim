## -------------------------------------------------------------------------
## Socket Read <- whatever has arrived, up to a limit, within a time
## -------------------------------------------------------------------------
##
## Nim's `recv(sock, n, timeout)` (std/net, Nim 2.2) keeps reading until it
## has ALL `n` bytes, buffered socket or not. A caller that wants "the next
## chunk, however big" waits the whole timeout instead:
##
##   asked for    peer sent            std recv(4096, 15000)   readAvailable
##   ----------   ------------------   ---------------------   -------------
##   4096 bytes   one 300-byte hello   waits 15 s, times out   300 bytes, now
##
## That stalled every TLS handshake in `tls13/socket_server.nim`.
##
## Two routines, one for each question:
##
##   "what has come?"          readAvailableSocket   a chunk of any size
##   "give me these n bytes"   readExactSocket       a frame of known length
##
## `readAvailableSocket` hands back what is there:
##
##   1. bytes the Socket already holds in its own buffer come first. After
##      a line read (`STARTTLS\r\n`) the next bytes -- a ClientHello -- may
##      already sit there; reading the OS socket directly would skip them.
##   2. otherwise it waits until the OS socket is readable, then reads once.

import std/[monotimes, nativesockets, net, os, times]
when defined(windows):
  import std/winlean
else:
  import std/posix
import runePragmas
import protocols/containers/answer
import ./wait_readable

type
  SocketReadResult* {.role: preparedData,
      expectedCount: [0, 1024], lifeCycle: lcJob.} = object
    ok*: bool          ## false: the peer closed, the time ran out, or an error
    timedOut*: bool
    data*: string

proc takeSocketBuffer(sock: Socket, maxBytes: int): string {.
    role: dataFetcher.} =
  ## sock/maxBytes: what the Socket already buffered, at most `maxBytes`.
  result = ""
  while result.len < maxBytes and sock.hasDataBuffered():
    result.add(sock.recv(1, 1))

proc socketReadable(sock: Socket, timeoutMs: int): bool {.role: dataFetcher.} =
  ## sock/timeoutMs: true once the OS socket has bytes (or was closed).
  ## timeoutMs <= 0 waits without limit.
  var
    fds: seq[SocketHandle] = @[sock.getFd()]
  if timeoutMs <= 0:
    return waitReadable(fds, -1) > 0
  result = waitReadable(fds, timeoutMs) > 0

proc readOnce(sock: Socket, maxBytes: int): string {.role: dataFetcher.} =
  ## sock/maxBytes: one OS read. "" means the peer closed or it failed.
  var
    n: int = 0
  result = newString(maxBytes)
  when defined(windows):
    n = int(winlean.recv(sock.getFd(), addr result[0], cint(maxBytes), 0))
  else:
    # otter: door deadline its only caller, readAvailableSocket, asks socketReadable (waitReadable with the caller's timeoutMs) first, so this read returns what is already there
    n = int(posix.recv(sock.getFd(), addr result[0], maxBytes, 0'i32))
  if n < 0:
    n = 0
  result.setLen(n)

proc readAvailableSocket*(sock: Socket, maxBytes: int,
    timeoutMs: int): SocketReadResult {.role: dataFetcher.} =
  ## sock: connected socket   maxBytes: most bytes to hand back (> 0)
  ## timeoutMs: how long to wait for the first byte; <= 0 waits forever.
  result = SocketReadResult(ok: false, timedOut: false, data: "")
  if maxBytes <= 0:
    return
  result.data = takeSocketBuffer(sock, maxBytes)
  if result.data.len > 0:
    result.ok = true
    return
  if not socketReadable(sock, timeoutMs):
    result.timedOut = true
    return
  result.data = readOnce(sock, maxBytes)
  result.ok = result.data.len > 0

## ╭⟢ exactly n bytes
##
## Nim's own `recv(sock, n, timeout)` could do this too, but it goes through a
## buffer of 4000 bytes and asks the system twice for each of them, so a frame
## of 16 KiB cost ten calls. It also waits with `select`, which cannot be used
## on a socket whose number is above 1023 (see wait_readable.nim).
##
##   ask for all that is missing ──> some bytes  ──> ask for the rest
##            │ nothing there yet
##            └──> wait until something comes, or the time is up ──> ask again

when not defined(windows):
  var
    dontWait {.importc: "MSG_DONTWAIT", header: "<sys/socket.h>".}: cint

proc askSystem(sock: Socket, p: pointer, n, msLeft: int): int {.
    role: dataFetcher.} =
  ## sock/p/n/msLeft: one read of at most n bytes. -1: nothing came in time.
  ## 0: the peer closed. Raises OSError on a broken connection.
  var
    fds: seq[SocketHandle] = @[]
    e: OSErrorCode = OSErrorCode(0)
  when not defined(windows):
    ## Bytes that are already there need no waiting at all.
    # otter: door deadline dontWait: this read comes back at once, with or without bytes
    result = int(posix.recv(sock.getFd(), p, n, dontWait))
    if result >= 0:
      return
    e = osLastError()
    if e.int32 notin [EAGAIN, EWOULDBLOCK, EINTR]:
      raiseOSError(e, "socket read failed")
  fds = @[sock.getFd()]
  if msLeft == 0 or waitReadable(fds, msLeft) <= 0:
    return -1
  when defined(windows):
    result = int(winlean.recv(sock.getFd(), p, cint(n), 0))
  else:
    # otter: door deadline waitReadable(fds, msLeft) answered just above: bytes are there, and dontWait never waits
    result = int(posix.recv(sock.getFd(), p, n, dontWait))
  if result < 0:
    raiseOSError(osLastError(), "socket read failed")

proc timeLeft(ends: MonoTime, timeoutMs: int): int {.role: helper.} =
  ## ends/timeoutMs: the milliseconds still allowed; -1 (no limit) stays -1.
  if timeoutMs < 0:
    return -1
  result = int(max(0, (ends - getMonoTime()).inMilliseconds))

proc readSome(sock: Socket, p: pointer, n, msLeft: int): int {.role: dataFetcher.} =
  ## sock/p/n/msLeft: at most n bytes. What the Socket holds in its own buffer (left there by
  ## a line read) comes first, one byte at a time; else see askSystem.
  if sock.hasDataBuffered():
    return sock.recv(p, 1)
  result = askSystem(sock, p, n, msLeft)

proc fillFrom(sock: Socket, A: var openArray[uint8], timeoutMs: int): Outcome {.
    role: dataFetcher.} =
  ## sock/A/timeoutMs: see readExactSocket. Raises OSError on a broken connection.
  var
    ends: MonoTime = getMonoTime() + initDuration(milliseconds = max(0, timeoutMs))
    done: int = 0
    n: int = 0
  while done < A.len:
    n = readSome(sock, addr A[done], A.len - done, timeLeft(ends, timeoutMs))
    if n == 0:
      return failed("the peer closed the connection")
    if n < 0 and timeLeft(ends, timeoutMs) == 0:
      return failed("the read timed out")
    done = done + max(n, 0)
  result = succeeded()

proc readExactSocket*(sock: Socket, A: var openArray[uint8],
    timeoutMs: int): Outcome {.role: dataFetcher.} =
  ## sock: connected socket   A: filled to its last byte, or refused.
  ## timeoutMs: the most ALL of it may take; a negative time waits for ever.
  if A.len == 0:
    return succeeded()
  try:
    if not sock.isSsl():
      result = fillFrom(sock, A, timeoutMs)
    elif sock.recv(addr A[0], A.len, timeoutMs) == A.len:
      result = succeeded()
    else:
      result = failed("the peer closed the connection")
  except CatchableError as e:
    result = failed(e.msg)
