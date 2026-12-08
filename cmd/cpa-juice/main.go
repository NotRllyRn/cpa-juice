// cpa-juice is a native CLIProxyAPI (v8.1+) C-ABI plugin that pools TryJuice API keys.
package main

/*
#include <stdlib.h>
#include "abi_trampoline.h"
*/
import "C"

import (
	"encoding/json"
	"errors"
	"unsafe"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

// 128 MiB accommodates CPA's dual base64-encoded request body copies for Juice's 32 MiB limit.
const maxRPCPayloadBytes = 128 << 20

var app = newApplication(callHost)

func main() {}

//export goPluginInit
func goPluginInit() C.int {
	return 0
}

//export goPluginCall
func goPluginCall(isOwner C.int, method *C.char, req *C.uint8_t, n C.size_t, out *C.cliproxy_buffer) (rc C.int) {
	if out == nil {
		return 1
	}
	out.ptr = nil
	out.len = 0
	defer func() {
		if recover() != nil {
			writeResponse(out, errorEnvelope(&pluginabi.Error{
				Code:       "internal_error",
				Message:    "cpa-juice plugin recovered from panic",
				HTTPStatus: 500,
			}))
		}
	}()
	if method == nil || n > maxRPCPayloadBytes || (n > 0 && req == nil) {
		writeResponse(out, errorEnvelope(&pluginabi.Error{
			Code:       "invalid_rpc_request",
			Message:    "invalid RPC call arguments",
			HTTPStatus: 400,
		}))
		return 0
	}
	m := C.GoString(method)
	if isOwner == 0 {
		if m == pluginabi.MethodPluginShutdown || m == pluginabi.MethodPluginQuiesce {
			writeResponse(out, okEnvelope(map[string]any{}))
			return 0
		}
		writeResponse(out, errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "plugin client retired",
			HTTPStatus: 503,
		}))
		return 0
	}
	var raw []byte
	if n > 0 {
		raw = C.GoBytes(unsafe.Pointer(req), C.int(n))
	}
	writeResponse(out, app.handle(m, raw))
	return 0
}

//export goPluginFree
func goPluginFree(ptr unsafe.Pointer, _ C.size_t) {
	if ptr != nil {
		C.free(ptr)
	}
}

//export goPluginShutdown
func goPluginShutdown() {
	defer func() {
		_ = recover()
	}()
	app.stop()
}

func writeResponse(out *C.cliproxy_buffer, raw []byte) {
	if out == nil {
		return
	}
	if out.ptr != nil {
		C.free(out.ptr)
	}
	out.ptr = C.CBytes(raw)
	out.len = C.size_t(len(raw))
}

func callHost(method string, payload any, dst any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return errors.New("marshal host callback payload failed")
	}
	cm := C.CString(method)
	defer C.free(unsafe.Pointer(cm))
	var p unsafe.Pointer
	if len(raw) > 0 {
		p = C.CBytes(raw)
		defer C.free(p)
	}
	var out C.cliproxy_buffer
	rc := C.cpa_juice_host_call(cm, (*C.uint8_t)(p), C.size_t(len(raw)), &out)
	if out.ptr != nil {
		defer C.cpa_juice_host_free(out.ptr, out.len)
	}
	if rc != 0 || out.ptr == nil || out.len > maxRPCPayloadBytes {
		return errors.New("host callback failed")
	}
	var env pluginabi.Envelope
	if err := json.Unmarshal(C.GoBytes(out.ptr, C.int(out.len)), &env); err != nil {
		return errors.New("invalid host callback envelope")
	}
	if !env.OK {
		if env.Error != nil && env.Error.Message != "" {
			return errors.New(env.Error.Message)
		}
		return errors.New("host callback returned error")
	}
	if dst != nil && len(env.Result) > 0 && string(env.Result) != "null" {
		if err := json.Unmarshal(env.Result, dst); err != nil {
			return errors.New("decode host callback result failed")
		}
	}
	return nil
}
