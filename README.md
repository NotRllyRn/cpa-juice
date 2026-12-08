# cpa-juice

A native [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) (v8.1+) C-ABI plugin that pools multiple [TryJuice](https://tryjuice.ai/) API keys (`ms_live_...`) behind CPA's OpenAI-compatible `/v1/chat/completions` endpoint (`juice-1`, `juice-latest`).

## What it does
- **Multi-account pooling**: Stores Juice API keys as native CPA auth files and routes requests across accounts with available credits and concurrency headroom (`< 12` active jobs).
- **Balance & `designs_left` tracking**: Queries Juice's stateless MCP `get_account` endpoint for live `balance_usd`, `available_usd`, `held_usd`, `designs_left`, and `active_jobs`, surfaced in CPA's Quota UI and the plugin status dashboard.
- **Automatic failover on exhaustion (`designs_left == 0` / `402`)**: Distinguishes temporarily held credits (in-flight designs) from depleted accounts (`balance_usd < $0.60`), cools depleted accounts, and fails over to the next funded key.
- **Streaming & non-streaming**: Supports both standard JSON and SSE streaming (with keepalives while Juice renders a page) and cancels in-flight Juice jobs if the client disconnects.

## Quick start
1. Build on Linux amd64:
   ```sh
   make check
   ```
2. Copy `dist/cpa-juice.so` into your CPA plugins directory (`plugins/linux/amd64/cpa-juice.so`).
3. Enable `cpa-juice` in CPA and add Juice API keys as auth files or via `POST /v0/management/cpa-juice/accounts`.
4. Send OpenAI chat-completion requests to CPA with `model: "juice-1"` (or `"juice-latest"`).

See [docs/setup.md](docs/setup.md) for configuration options, auth file format, management endpoints, and routing behavior.
