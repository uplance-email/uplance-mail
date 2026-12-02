// Command davcore-wasm is internal/dav/davcore built for the browser
// (GOOS=js GOARCH=wasm): the web app reads, edits, imports and exports
// sealed contacts and calendars with the same code the server runs for
// plaintext ones (docs/E2EE.md, stage D).
//
// Build (web/scripts/build-wasm.mjs does this before `vite build`):
//
//	GOOS=js GOARCH=wasm go build -trimpath -buildvcs=false -ldflags="-s -w" -o davcore.wasm ./cmd/davcore-wasm
//
// Load it with Go's wasm_exec.js (from $(go env GOROOT)/lib/wasm, the same
// Go version):
//
//	const go = new Go();
//	const { instance } = await WebAssembly.instantiateStreaming(fetch(url), go.importObject);
//	go.run(instance);              // returns once globalThis.davcore is set
//	const answer = JSON.parse(globalThis.davcore.call("parseVCard", JSON.stringify({ data })));
//
// globalThis.davcore has call(name, json) and one function per name
// (davcore.parseVCard(json), ...); each takes a JSON string and returns a
// JSON string {"ok": true, "result": ...} or {"ok": false, "error": {code,
// message, fields?}}. The functions and their JSON are listed in
// internal/dav/davcore/jsonapi.go. globalThis.davcore.version is the API
// version (davcore.APIVersion). Calls are synchronous; run them in a Web
// Worker for large imports.
//
// On other platforms the command only says how to build it.
package main
