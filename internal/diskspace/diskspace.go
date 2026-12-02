// Package diskspace reports the free and total bytes of the file system
// holding a directory, portably (statfs on Unix, GetDiskFreeSpaceExW on
// Windows, an error elsewhere). Same implementation as the diagnostics
// module's disk check.
package diskspace
