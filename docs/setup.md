# Setup & Reference

## Configuration (`plugins.configs.cpa-juice`)

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | Enable or disable the plugin |
| `base_url` | string | `https://api.tryjuice.ai` | Juice API base URL (must be `https://`, or `http://127.0.0.1` / `localhost` for testing) |
| `routing_strategy` | enum | `drain_lowest` | `drain_lowest` (burn smallest positive balance first), `highest_balance`, or `round_robin` |
| `poll_interval_seconds` | integer | `3` | Polling interval while waiting for a generation (`1`–`30`) |
| `wait_timeout_ms` | integer | `55000` | Reserved for create-wait tuning (`1000`–`60000`); creates use `wait: "none"` + polling |
| `max_wait_seconds` | integer | `900` | Maximum total wait time per generation (`30`–`3600`) |
| `quota_cache_seconds` | integer | `60` | Background reconciliation and quota cache interval (`5`–`3600`) |
| `exhausted_cooldown_seconds` | integer | `3600` | Cooldown when an account has `0` designs left and no in-flight holds (`30`–`86400`) |
| `held_cooldown_seconds` | integer | `30` | Cooldown when credits are temporarily held by in-flight jobs (`5`–`600`) |

## Auth file format

Place JSON files in CPA's auth directory (or use `POST /v0/management/cpa-juice/accounts`):

```json
{
  "type": "juice",
  "api_key": "ms_live_example_key_here",
  "label": "juice-account-1"
}
```

> **Note:** Multiple API keys created under the **same** TryJuice account share one wallet balance. Only add one key per TryJuice account so pooled totals stay accurate.

## Management endpoints

All management routes require CPA's management key:
- `GET /v0/management/cpa-juice/status` — Pool totals (`total_balance_usd`, `total_available_usd`, `total_designs_left`, `total_active_jobs`) and per-account state (key prefix only; secrets are never returned).
- `POST /v0/management/cpa-juice/refresh` — Refreshes live balance and `designs_left` for all Juice accounts via `get_account` and resets CPA cooldowns for recovered accounts.
- `POST /v0/management/cpa-juice/accounts` — Validates a `ms_live_...` key via `get_account` and saves it as a CPA auth file (`{"api_key":"ms_live_...","label":"acct-1"}`). Adding an already-registered key is idempotent (`200`); overwriting a different key on a colliding filename requires `"replace": true`.
- `GET /v0/resource/plugins/cpa-juice/status` — Read-only status dashboard UI (keeps the management key in page memory only).

## Request mapping (`/v1/chat/completions`)

- `model`: `juice-1` or `juice-latest`
- `messages`: Text parts are formatted into the Juice `prompt` (1–32,000 chars); up to 4 `image_url` parts (`https://` or `data:image/...;base64,...`) are forwarded as Juice `images`.
- `seed`: Forwarded to Juice `seed` (`0`–`2147483647`).
- `reference_ids`: Rejected (`400`) because Juice reference IDs are scoped to a single account and incompatible with pooled multi-account routing.
- `stream`: When `true`, sends an initial assistant role chunk, periodic empty-delta heartbeat chunks while polling, the final HTML content chunk, finish chunk, optional usage chunk (when `stream_options.include_usage` is `true`), and `[DONE]`. You can also enable CPA's downstream `streaming.keepalive-seconds` setting for additional proxy keepalives.
