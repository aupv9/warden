//go:build race

package reach

// The race detector makes the byte loops about 30 times slower.
const raceFactor = 12
