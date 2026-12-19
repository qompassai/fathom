# FSB5 Vorbis setup-header table — provenance

Asset: fsb5_vorbis_setup_headers.bin (620,463 bytes,
SHA-256 32aeaa6bf210d479e641569188704a849b670a5fc49e883ca67b750e6e60322f).
Format: magic FSB5VST1, u32 entry count (161), then per
entry, sorted by setup id: u32 setup id, u32 packet
length, setup packet bytes. Each setup id is the CRC32
(IEEE) of its packet — the same id an FSB5 bank carries
in its sample-header extra chunk 11.

What the data is: the fixed set of Vorbis setup packets
FMOD keeps internally for FSB5 Vorbis banks. The banks
store only the CRC32; decoding is impossible without
the packet the CRC selects. Adopted as a DATA asset
under Owner ruling T2-D1 (2026-12-19).

Lineage: the packets originate from FMOD. The community
table of record descends from python-fsb5
(github.com/HearthSim/python-fsb5), which extracted
them from FMOD; the same table ships in Fmod5Sharp and
in vgmstream (src/coding/libs/vorbis_codebooks_fsb.h:
"Extracted from FMOD by python-fsb5").

Derivation (estate-side, 2026-12-19): the 161 packets
were carved from the estate-provisioned vgmstream-cli
r2168 binary (primo ~/.work/seats/audio-decoders,
binary SHA-256 e736da315053bf91796d01eca18b54cbcc2d5b328eecdaf15786e7838251f581),
each packet's exact length determined by the bit-exact
setup parser in crates/fathom-native/src/fsb5_decode.rs
(parse_vorbis_setup), and keyed by its own CRC32.
Validation: 161/161 packets parse bit-exactly with
161 unique CRCs; the three setup ids used by the
banked Maji_Iki smoke banks (3605052372, 542711418,
1832501054) reproduce with their exact packet lengths
(3771, 4225, 3908 bytes); end-to-end decodes of those
banks match the banked oracle decodes (see the lane
record, hatch ~/workspace/fathom-fsb5-decode-20261219/RECORD.md).
