# Benchmarks

`beast benchmark` measures one thing: the cargo output filter applied 200 times to a fixed compiler fixture.

The report includes:

- `duration_us` from `Instant`
- `bytes_in`, the fixture length once
- `bytes_out`, the filtered length
- `exit_code`, which stays 101
- `measured: true`

That number is not a token saving, not a cost per successful task, and not a comparison with another harness. Token estimates elsewhere are characters divided by four unless the provider response includes usage.

No SWE-bench, Terminal-Bench, or ablation suite is wired. A comparison against another product requires the same model, permissions, budget, and environment, and this tree does not contain that run.
