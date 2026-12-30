# Release gates

The requirements in [issue #1](https://github.com/dceoy/arcana/issues/1) define three gates. This
page tracks what the repository still needs from them. Record dated evidence in the private
deployment record, not here.

## Gate A: platform facts

`crates/arcana-agent/src/baseline.rs` holds every fact as an `Option`. All of them are `None` today.
While any blocker is `None`, `run` and `validate --config` fail and name the missing facts.

The candidates below come from reading Cloudflare's public documentation source on 2026-12-30. They
have not been checked against the live API and are not approved.

| Baseline field                     | Blocks startup | Candidate             | Still needed                                                                                                                             |
| :--------------------------------- | :------------- | :-------------------- | :--------------------------------------------------------------------------------------------------------------------------------------- |
| `attempts_base`                    | Yes            | None                  | The pull documentation does not say whether the first delivery reports `0` or `1`                                                        |
| `push_result`                      | Yes            | `Absent`              | The documented example response is `{"success":true}`; capture a live response                                                           |
| `max_supported_batch_size`         | Yes            | `100`                 | Choose a ceiling that also fits the memory budget; each entry may need about 776 KB                                                      |
| `api_block_max_secs`               | Yes            | `300`                 | The API rate limit documentation says that exceeding the limit blocks all calls for five minutes, longer than the provisional 60 seconds |
| `initial_delay_max_secs`           | Yes            | `0`                   | The edge sends an explicit zero delay, which is documented to override a queue-level default                                             |
| `effective_delay`                  | Yes            | `PerMessageOverrides` | Documented for send and retry; confirm for HTTP pull                                                                                     |
| `retry_convention`                 | No             | None                  | The pull documentation suggests total deliveries, while other pages describe retries                                                     |
| `terminal_delay`                   | No             | None                  | Without it, retention sizing charges one more delay                                                                                      |
| `extra_deliveries`, `extra_delays` | No             | None                  | Without them, retention sizing is nominal and `validate` warns                                                                           |

These assumptions are not configurable. Changing one means changing code:

- A `429` pauses every Queue API operation, not only pulls. The documented blocking applies to all
  calls. A pause longer than the lease causes redelivery.
- `text` bodies arrive as JSON strings; `json` and `bytes` bodies arrive as base64. A message without
  a recognized `CF-Content-Type` is skipped, not dead-lettered.
- `ack` and `retry` report `ackCount` and `retryCount` as integers and `warnings` as an array.
- The 128,000-byte message limit applies to the decoded text.

Also outstanding:

- Workers behavior: duplicate header handling, visibility of `Connection`, CPU limits and any time
  bound on `queue.send()`.
- Queue behavior: token permissions, automatic dead-lettering, DLQ retention after a transfer, and
  what an abandoned pull does to a lease.
- The preliminary capacity calculation for the intended workload.

## Gate B: deployment prerequisites

- [ ] `wrangler` commands for queues, consumers and secrets
- [ ] How long secret and code rollouts take to converge
- [ ] Rate limiting and HTTPS enforcement on every public hostname
- [ ] DLQ backlog monitoring and alerting

## Gate C: staging checks

- [ ] The full live smoke test, including rotation, recovery and drift checks
- [ ] Both 24-hour outage objectives, or recorded acceptance of a reduced guarantee
- [ ] Measured capacity and peak memory

Outage objectives, capacity approval, resend waivers and drift checks are manual. No command in this
repository evaluates them.
