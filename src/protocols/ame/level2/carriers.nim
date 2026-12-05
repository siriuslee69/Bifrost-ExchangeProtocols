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
## Three ways to say which carrier you mean
## ----------------------------------------
##
##   client.send(payload)            <- by TYPE. An AmeTcpClient sends over
##                                      TCP, an AmeDacClient over DAC; the
##                                      compiler picks, and costs nothing.
##
##   sealAmeFrame(S, carrier, p)     <- by VALUE. `carrier` may come from a
##                                      config file or a peer's hint, so one
##                                      `case` decides while running.
##
##   -d:bifrostCarriers=dac          <- by BUILD. Decides what exists at all.
##                                      A carrier left out raises here rather
##                                      than reaching a socket it lacks.

import ../types
import ../level1/carrier_set
import ./framing
import runePragmas

export carrier_set
export framing

when acrTcp in ameCarriersBuilt:
  import ./carriers/tcp as ame_tcp
  export ame_tcp
when acrDac in ameCarriersBuilt:
  import ./carriers/dac as ame_dac
  export ame_dac
