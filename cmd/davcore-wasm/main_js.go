//go:build js && wasm

package main

import (
	"syscall/js"

	"uplancemail/internal/dav/davcore"
)

func main() {
	api := js.Global().Get("Object").New()
	call := func(name string, args []js.Value) any {
		in := "{}"
		if len(args) > 0 && args[0].Type() == js.TypeString {
			in = args[0].String()
		}
		return string(davcore.Call(name, []byte(in)))
	}
	api.Set("call", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) == 0 || args[0].Type() != js.TypeString {
			return string(davcore.Call("", nil))
		}
		return call(args[0].String(), args[1:])
	}))
	for _, name := range davcore.Functions() {
		api.Set(name, js.FuncOf(func(_ js.Value, args []js.Value) any { return call(name, args) }))
	}
	api.Set("version", davcore.APIVersion)
	js.Global().Set("davcore", api)
	// The functions are called from JavaScript; main must not return.
	select {}
}
