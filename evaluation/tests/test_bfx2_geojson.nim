## --------------------------------------------------------
## BFX2 GeoJSON Tests <- geojson packet and envelope helpers
## --------------------------------------------------------

import std/[json, unittest]

import bifrost_exchange_protocols

suite "BFX2 GeoJSON":
  # {.testKind: tkIntegration.}
  test "feature collection packet roundtrip":
    var
      g0: JsonNode = default(JsonNode)
      enc: Answer[ByteSeq] = default(Answer[ByteSeq])
      dec: Answer[JsonNode] = default(Answer[JsonNode])
    g0 = %*{
      "type": "FeatureCollection",
      "features": [
        {
          "type": "Feature",
          "properties": {"name": "alpha"},
          "geometry": {
            "type": "Point",
            "coordinates": [13.4050, 52.5200]
          }
        },
        {
          "type": "Feature",
          "properties": {"name": "lane"},
          "geometry": {
            "type": "LineString",
            "coordinates": [
              [7.0, 50.0],
              [8.0, 51.0]
            ]
          }
        }
      ]
    }
    enc = encodeGeoJsonPacket(g0)
    check enc.ok
    dec = decodeGeoJsonPacket(enc.value)
    check dec.ok
    check dec.value["type"].getStr() == "FeatureCollection"
    check dec.value["features"].len == 2
    check dec.value["features"][0]["geometry"]["type"].getStr() == "Point"

  # {.testKind: tkUnit.}
  test "feature with null geometry is valid":
    var
      g0: JsonNode = default(JsonNode)
      v: tuple[ok: bool, err: string] = default(tuple[ok: bool, err: string])
    g0 = %*{
      "type": "Feature",
      "properties": {"id": 12},
      "geometry": nil
    }
    v = validateGeoJsonNode(g0)
    check v.ok

  # {.testKind: tkIntegration.}
  test "geojson envelope roundtrip":
    var
      g0: JsonNode = default(JsonNode)
      enc: Answer[ByteSeq] = default(Answer[ByteSeq])
      dec: tuple[ok: bool, header: BfxHeader, geoJson: JsonNode, err: string] = default(tuple[ok: bool, header: BfxHeader, geoJson: JsonNode, err: string])
    g0 = %*{
      "type": "Point",
      "coordinates": [9.9937, 53.5511]
    }
    enc = encodeGeoJsonEnvelope(450'u16, 1'u16, g0, bfxFlagChecksum)
    check enc.ok
    dec = decodeGeoJsonEnvelope(enc.value)
    check dec.ok
    check dec.header.schemaId == 450'u16
    check dec.geoJson["type"].getStr() == "Point"

  # {.testKind: tkUnit.}
  test "feature collection must provide features array":
    var
      bad: JsonNode = default(JsonNode)
      v: tuple[ok: bool, err: string] = default(tuple[ok: bool, err: string])
    bad = %*{
      "type": "FeatureCollection",
      "features": "nope"
    }
    v = validateGeoJsonNode(bad)
    check not v.ok
    check v.err == bfxGeoJsonErrFeaturesInvalid

  # {.testKind: tkUnit.}
  test "point geometry requires coordinates":
    var
      bad: JsonNode = default(JsonNode)
      v: tuple[ok: bool, err: string] = default(tuple[ok: bool, err: string])
    bad = %*{
      "type": "Point"
    }
    v = validateGeoJsonNode(bad)
    check not v.ok
    check v.err == bfxGeoJsonErrCoordinatesMissing

  # {.testKind: tkEdgeCase.}
  test "feature collection rejects bare geometry entries":
    var
      bad: JsonNode = default(JsonNode)
      v: tuple[ok: bool, err: string] = default(tuple[ok: bool, err: string])
    bad = %*{
      "type": "FeatureCollection",
      "features": [
        {
          "type": "Point",
          "coordinates": [11.0, 48.0]
        }
      ]
    }
    v = validateGeoJsonNode(bad)
    check not v.ok
    check v.err == bfxGeoJsonErrFeaturesInvalid

  # {.testKind: tkEdgeCase.}
  test "decode rejects non-geojson packet":
    var
      bs: ByteSeq = default(ByteSeq)
      dec: Answer[JsonNode] = default(Answer[JsonNode])
    bs = encodeJsonNodePacket(%*{"name": "alpha"})
    dec = decodeGeoJsonPacket(bs)
    check not dec.ok
    check dec.err == bfxGeoJsonErrTypeMissing
