//go:build race

package message

// raceEnabled is set in race builds, which are many times slower, to skip timing checks.
const raceEnabled = true
