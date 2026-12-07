//go:build race

package postgresql_test

// raceEnabled: the SDK's transaction suite takes about twice the CPU under the
// race detector, and slows the packages tested beside it.
const raceEnabled = true
