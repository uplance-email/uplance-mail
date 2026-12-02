//go:build !(js && wasm)

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "davcore-wasm runs in the browser: build it with GOOS=js GOARCH=wasm (see web/scripts/build-wasm.mjs)")
	os.Exit(2)
}
