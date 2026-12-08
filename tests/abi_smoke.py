#!/usr/bin/env python3
import base64
import ctypes
import json
import sys


class Buffer(ctypes.Structure):
    _fields_ = [("ptr", ctypes.c_void_p), ("len", ctypes.c_size_t)]


HOST_CALL_FN = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_void_p,
    ctypes.c_char_p,
    ctypes.POINTER(ctypes.c_uint8),
    ctypes.c_size_t,
    ctypes.POINTER(Buffer),
)
HOST_FREE_FN = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_size_t)


class HostAPI(ctypes.Structure):
    _fields_ = [
        ("abi_version", ctypes.c_uint32),
        ("host_ctx", ctypes.c_void_p),
        ("call", HOST_CALL_FN),
        ("free_buffer", HOST_FREE_FN),
    ]


PLUGIN_CALL_FN = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.POINTER(ctypes.c_uint8),
    ctypes.c_size_t,
    ctypes.POINTER(Buffer),
)
PLUGIN_FREE_FN = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_size_t)
PLUGIN_SHUTDOWN_FN = ctypes.CFUNCTYPE(None)


class PluginAPI(ctypes.Structure):
    _fields_ = [
        ("abi_version", ctypes.c_uint32),
        ("call", PLUGIN_CALL_FN),
        ("free_buffer", PLUGIN_FREE_FN),
        ("shutdown", PLUGIN_SHUTDOWN_FN),
    ]


_ALLOCS = {}


@HOST_CALL_FN
def mock_host_call(_ctx, method_ptr, _req, _len, out_ptr):
    method = method_ptr.decode("utf-8") if method_ptr else ""
    if method == "host.auth.list":
        payload = json.dumps({"ok": True, "result": {"files": []}}).encode("utf-8")
    else:
        payload = json.dumps({"ok": True, "result": {}}).encode("utf-8")
    buf = ctypes.create_string_buffer(payload)
    addr = ctypes.addressof(buf)
    _ALLOCS[addr] = buf
    out_ptr.contents.ptr = addr
    out_ptr.contents.len = len(payload)
    return 0


@HOST_FREE_FN
def mock_host_free(ptr, _len):
    _ALLOCS.pop(ptr, None)


def rpc_call(plugin, method: str, payload: dict) -> dict:
    raw = json.dumps(payload).encode("utf-8")
    buf = (ctypes.c_uint8 * len(raw)).from_buffer_copy(raw)
    out = Buffer()
    rc = plugin.call(method.encode("utf-8"), buf, len(raw), ctypes.byref(out))
    assert rc == 0, f"{method} returned rc={rc}"
    assert out.ptr and out.len > 0, f"{method} returned empty buffer"
    try:
        data = ctypes.string_at(out.ptr, out.len)
        return json.loads(data.decode("utf-8"))
    finally:
        plugin.free_buffer(out.ptr, out.len)


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: abi_smoke.py <path-to-so>", file=sys.stderr)
        return 2

    lib = ctypes.CDLL(sys.argv[1])
    lib.cliproxy_plugin_init.argtypes = [ctypes.POINTER(HostAPI), ctypes.POINTER(PluginAPI)]
    lib.cliproxy_plugin_init.restype = ctypes.c_int

    host = HostAPI(abi_version=1, host_ctx=None, call=mock_host_call, free_buffer=mock_host_free)
    plugin = PluginAPI()
    rc = lib.cliproxy_plugin_init(ctypes.byref(host), ctypes.byref(plugin))
    assert rc == 0, f"cliproxy_plugin_init failed: {rc}"
    assert plugin.abi_version == 1

    reg = rpc_call(plugin, "plugin.register", {"schema_version": 10, "config_yaml": ""})
    assert reg["ok"] is True, reg
    assert reg["result"]["metadata"]["Name"] == "cpa-juice"
    assert reg["result"]["capabilities"]["executor"] is True
    assert reg["result"]["capabilities"]["scheduler_across_priorities"] is True
    assert reg["result"]["capabilities"]["quota_provider"] is True

    # Invalid reconfigure must keep plugin registered (ok=True) and surface config_error in status.
    bad_yaml = base64.b64encode(b"base_url: http://evil.example.com\n").decode("ascii")
    bad_cfg = rpc_call(plugin, "plugin.reconfigure", {"schema_version": 10, "config_yaml": bad_yaml})
    assert bad_cfg["ok"] is True, bad_cfg
    st = rpc_call(plugin, "management.handle", {"Method": "GET", "Path": "/v0/management/cpa-juice/status"})
    assert st["ok"] is True
    st_body = json.loads(base64.b64decode(st["result"]["Body"]).decode("utf-8"))
    assert st_body.get("config_error"), f"expected config_error in status, got {st_body}"

    # Clear error with valid reconfigure.
    ok_cfg = rpc_call(plugin, "plugin.reconfigure", {"schema_version": 10, "config_yaml": ""})
    assert ok_cfg["ok"] is True, ok_cfg

    auth_id = rpc_call(plugin, "auth.identifier", {})
    assert auth_id["ok"] is True and auth_id["result"]["identifier"] == "juice"

    exec_id = rpc_call(plugin, "executor.identifier", {})
    assert exec_id["ok"] is True and exec_id["result"]["identifier"] == "juice"

    quota_id = rpc_call(plugin, "quota.identifier", {})
    assert quota_id["ok"] is True and quota_id["result"]["identifier"] == "juice"

    # Non-juice scheduler request must pass through untouched.
    pick_other = rpc_call(
        plugin,
        "scheduler.pick",
        {"Provider": "codex", "Candidates": [{"ID": "codex-1", "Provider": "codex"}]},
    )
    assert pick_other["ok"] is True and pick_other["result"]["Handled"] is False

    # Mixed-provider request must NOT hijack selection.
    pick_mixed = rpc_call(
        plugin,
        "scheduler.pick",
        {
            "Provider": "juice",
            "Candidates": [
                {"ID": "juice-1.json", "Provider": "juice"},
                {"ID": "codex-1.json", "Provider": "codex"},
            ],
        },
    )
    assert pick_mixed["ok"] is True and pick_mixed["result"]["Handled"] is False

    # Juice-only scheduler request must pick a Juice candidate.
    pick_juice = rpc_call(
        plugin,
        "scheduler.pick",
        {"Provider": "juice", "Candidates": [{"ID": "juice-1.json", "Provider": "juice"}]},
    )
    assert pick_juice["ok"] is True
    assert pick_juice["result"]["Handled"] is True
    assert pick_juice["result"]["AuthID"] == "juice-1.json"

    mgmt = rpc_call(plugin, "management.register", {})
    assert mgmt["ok"] is True and len(mgmt["result"]["routes"]) >= 3

    dash = rpc_call(
        plugin,
        "management.handle",
        {"Method": "GET", "Path": "/v0/resource/plugins/cpa-juice/status"},
    )
    assert dash["ok"] is True and dash["result"]["StatusCode"] == 200
    csp = dash["result"]["Headers"]["Content-Security-Policy"][0]
    assert "script-src 'sha256-" in csp and "script-src 'unsafe-inline'" not in csp

    shut = rpc_call(plugin, "plugin.shutdown", {})
    assert shut["ok"] is True
    plugin.shutdown()

    # Round 28 C-ABI lifecycle regressions:
    # 1. Retired client receiving an ordinary RPC while B is owner must NOT
    #    reclaim ownership or clear its quiesced flag and block C's reload.
    pA, pB, pC = PluginAPI(), PluginAPI(), PluginAPI()
    assert lib.cliproxy_plugin_init(ctypes.byref(host), ctypes.byref(pA)) == 0
    assert rpc_call(pA, "plugin.register", {"schema_version": 10, "config_yaml": ""})["ok"]
    assert rpc_call(pA, "plugin.quiesce", {})["ok"]
    assert lib.cliproxy_plugin_init(ctypes.byref(host), ctypes.byref(pB)) == 0
    assert rpc_call(pB, "plugin.register", {"schema_version": 10, "config_yaml": ""})["ok"]
    # Late ordinary/executor RPCs on retired client A while B owns the plugin must be rejected (503)
    # without reclaiming ownership or unquiescing A.
    late_pick = rpc_call(pA, "scheduler.pick", {"Provider": "codex", "Candidates": [{"ID": "c1", "Provider": "codex"}]})
    assert late_pick["ok"] is False and late_pick["error"]["http_status"] == 503, late_pick
    late_exec = rpc_call(pA, "executor.execute", {"AuthID": "juice-1.json"})
    assert late_exec["ok"] is False and late_exec["error"]["http_status"] == 503, late_exec
    assert rpc_call(pB, "plugin.quiesce", {})["ok"]
    # Next same-image reload C must still succeed even though A was never shut down yet.
    assert lib.cliproxy_plugin_init(ctypes.byref(host), ctypes.byref(pC)) == 0
    assert rpc_call(pC, "plugin.register", {"schema_version": 10, "config_yaml": ""})["ok"]
    pA.shutdown()
    pB.shutdown()
    pC.shutdown()

    # 3. Round 29 regression: rollback via plugin.reconfigure must clear quiesced on the active owner
    #    so a concurrent same-image init is rejected.
    pRe, pBlocked = PluginAPI(), PluginAPI()
    assert lib.cliproxy_plugin_init(ctypes.byref(host), ctypes.byref(pRe)) == 0
    assert rpc_call(pRe, "plugin.register", {"schema_version": 10, "config_yaml": ""})["ok"]
    assert rpc_call(pRe, "plugin.quiesce", {})["ok"]
    assert rpc_call(pRe, "plugin.reconfigure", {"schema_version": 10, "config_yaml": ""})["ok"]
    assert lib.cliproxy_plugin_init(ctypes.byref(host), ctypes.byref(pBlocked)) != 0
    pRe.shutdown()

    # 2. 17+ sequential reloads + delayed shutdown of client 0 after partial unload
    #    must NOT recycle slot 0 or stop the newly loaded client.
    clients = []
    for _ in range(18):
        p = PluginAPI()
        assert lib.cliproxy_plugin_init(ctypes.byref(host), ctypes.byref(p)) == 0
        assert rpc_call(p, "plugin.register", {"schema_version": 10, "config_yaml": ""})["ok"]
        assert rpc_call(p, "plugin.quiesce", {})["ok"]
        clients.append(p)
    # Shut down all except client 0 (simulating delayed shutdown of client 0).
    for p in clients[1:]:
        p.shutdown()
    # Reload fresh client while client 0's shutdown is still pending.
    pFresh = PluginAPI()
    assert lib.cliproxy_plugin_init(ctypes.byref(host), ctypes.byref(pFresh)) == 0
    assert rpc_call(pFresh, "plugin.register", {"schema_version": 10, "config_yaml": ""})["ok"]
    # Now client 0's delayed shutdown finally runs; pFresh must remain operational!
    clients[0].shutdown()
    st_fresh = rpc_call(pFresh, "management.handle", {"Method": "GET", "Path": "/v0/management/cpa-juice/status"})
    assert st_fresh["ok"] is True, st_fresh
    pFresh.shutdown()

    print("ABI smoke test passed:", sys.argv[1])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
