## ---------------------------------------------------------------------
## carrier_set <- which carriers this build speaks (-d:bifrostCarriers)
## ---------------------------------------------------------------------
##
## Def. 1 (carrier): how AME frames travel. `acrTcp` is one stream, `acrDac`
##   is one datagram per frame. Seal and open take the carrier as a value
##   (seal_open.nim, framing.nim); only the sockets differ (level2/carriers).
##
##   -d:bifrostCarriers=        both (the default)
##   -d:bifrostCarriers=dac     no stream sockets, no TLS setup compiled
##   -d:bifrostCarriers=tcp     no DAC datagram transport compiled
##
## A carrier this build left out is refused before a session is touched.

import std/strutils

import ../types
import runePragmas

const
  bifrostCarriers* {.strdefine.}: string = ""
    ## Comma-separated carriers to compile. Empty (the default) is both.

proc parseAmeCarriers(s: string): set[AmeCarrier] {.role: parser.} =
  ## s: comma-separated carrier names from `-d:bifrostCarriers=`.
  ## Runs while compiling; an unknown name stops the build.
  var
    t: string = ""
  if s.strip().len == 0:
    return {acrTcp, acrDac}
  for raw in s.split(','):
    t = raw.strip()
    case t
    of "tcp": result.incl(acrTcp)
    of "dac": result.incl(acrDac)
    else:
      raise newException(ValueError, "unknown -d:bifrostCarriers entry '" & t &
        "' (expected: tcp, dac, or omit the flag for both)")
  if result == {}:
    raise newException(ValueError,
      "-d:bifrostCarriers= selected no carrier; omit the flag to keep both")

const
  ameCarriersBuilt* = parseAmeCarriers(bifrostCarriers)
    ## The carriers this build actually carries.

proc ameCarrierBuilt*(c: AmeCarrier): bool {.role: parser, inline.} =
  ## c: carrier. True when this build can actually speak it.
  result = c in ameCarriersBuilt

proc ameCarrierWord*(c: AmeCarrier): string {.role: parser, inline.} =
  ## c: carrier. Its name in a refusal: "TCP" or "DAC".
  result = if c == acrTcp: "TCP" else: "DAC"

proc requireAmeCarrierBuilt*(c: AmeCarrier) {.role: parser.} =
  ## c: carrier. Refused when this build left it out.
  if c notin ameCarriersBuilt:
    raise newException(ValueError, "AME carrier '" &
      ameCarrierWord(c).toLowerAscii() &
      "' is not in this build; add it to -d:bifrostCarriers= or omit the flag")
