//go:build race

package framework

// raceEnabled: under the race detector sync.Pool drops a share of what is put
// back, on purpose, so allocation counts of code that pools (a regexp's
// matchers, for one) are not meaningful.
const raceEnabled = true
