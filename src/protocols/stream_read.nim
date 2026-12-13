## ==============================================================
## | stream_read.nim  <-  one thing taken off a stream            |
## |------------------------------------------------------------|
## | Bytes of a stream arrive in pieces, so reading one thing off |
## | it has three endings and not two:                            |
## |                                                             |
## |   [05 00 00 00 h e l l o | 03 00 ..]                         |
## |    `----- one frame ----'  `- the next one, half here        |
## |                                                             |
## |   it is there      ok        value, and `consumed` bytes go  |
## |   not all of it    needMore  wait for more, drop nothing     |
## |   it is broken     err       close the stream                |
## ==============================================================

import runePragmas

type
  StreamRead*[T] {.role: preparedData, tag: "parsing|types".} = object
    ## What reading a T off the front of a buffer gave. A TLS record, a TLS
    ## handshake message, one length-prefixed frame and all whole frames use it.
    ok*: bool
    needMore*: bool
    consumed*: int
      ## Bytes of the buffer the value took, counted from its start.
    value*: T
    err*: string
