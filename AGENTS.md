# cpa-juice

Native CLIProxyAPI (CPA v8.1+) C-ABI plugin that pools TryJuice (`tryjuice.ai`) API keys behind `juice-1` / `juice-latest` on CPA's OpenAI-compatible API, with live balance/`designs_left` tracking via Juice's stateless MCP `get_account` endpoint.

## Commands
- Test: `make test`
- Race: `make race`
- Vet: `make vet`
- Build `.so`: `make build` (outputs `dist/cpa-juice.so`)
- ABI smoke test: `make abi`
- Full check: `make check`

## Done check
`make check` passes (unit tests, race detector, `go vet`, and `dist/cpa-juice.so` C-ABI smoke test).
