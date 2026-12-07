//go:build race

package pebbledb

// raceEnabled: Pebble checks its own invariants under the race detector, and
// its lists go through every version in memory, each read instrumented.
const raceEnabled = true
