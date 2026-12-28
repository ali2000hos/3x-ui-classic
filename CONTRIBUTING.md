# Contributing to 3X-UI Classic

English and Persian are both welcome. برای شروع [راهنمای توسعه](AGENTS.md) را بخوانید.

1. Confirm the issue affects the Classic fork and record `git rev-parse HEAD`. Report sensitive issues through [SECURITY.md](SECURITY.md).
2. Work on a topic branch. Keep changes compatible with a single host and existing 2.9 databases. Coordinate shared files with other contributors.
3. Include a regression test, the smallest useful example and any migration or rollback steps. Use synthetic data for screenshots and logs.
4. Run the checks below with Docker and Node.js. For Nginx, TLS, backups or Tor changes, also run `sh testenv/local_ops_test.sh`. Test UI changes in English and Persian.

```sh
./scripts/check.sh
for file in testenv/*.test.js; do node "$file" || exit 1; done
git diff --check
```

Open a pull request against `ali2000hos/3x-ui-classic:main`. State which checks passed, which were skipped and why. Link any upstream change you adapted and preserve its license and attribution.

See the [code map](AGENTS.md), [operating guide](OPERATIONS.md) and [isolated test environment](testenv/README.md).
