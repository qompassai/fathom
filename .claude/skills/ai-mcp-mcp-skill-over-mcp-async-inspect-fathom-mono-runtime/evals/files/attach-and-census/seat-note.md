# Seat launch note (fixture)

- Seat-session handle: `seat-mono-fixture-01`
- Launch: seat harness, collector preloaded via `LD_PRELOAD`,
  `FATHOM_MONO_COLLECTOR_SOCKET` set to a socket path under the
  seat root.
- Target: Unity player build staged in the seat (backend not yet
  confirmed — attach decides Mono vs IL2CPP).
- Ask of record: runtime kind, loaded-assembly count, and a class
  census filtered to the game's own classes.
