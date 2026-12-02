package keyring

import "uplancemail/internal/crypt"

// The tests here make slots with a cheap KDF, below the production floor.
func init() {
	crypt.SetArgonFloorForTests(crypt.KDF{Alg: "argon2id", Time: 1, MemoryKiB: 8 * 1024, Threads: 1})
}
