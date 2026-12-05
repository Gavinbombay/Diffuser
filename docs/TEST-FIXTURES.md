# Diffuser full-suite runtime fixture prerequisites

The full Rust test suite includes runtime integration checks that require
externally provisioned private fixtures. They are not shipped in this checkout,
and setting a private `TMPDIR` does not provision them.

- Six scoped controller/worker lifecycle tests in `cosp::la_tests` use
  `/tmp/diffuser-fixture/runtime/turn-003-p-fixture/keeper.py` and
  `/tmp/diffuser-fixture/runtime/turn-003-p-fixture/connect.py`. Use the matching
  trusted fixture bundle from the runtime integration harness. These tests also
  require the expected Linux user systemd manager, cgroup v2, bubblewrap,
  namespace support and Python 3. The harness expects the user manager at
  `/run/user/1000/bus`.
- `cosp::la_tests::bridge_v2_integration::bridge_v2_ordinary_p_startup` uses
  the matching protected bridge driver, by default
  `/tmp/diffuser-fixture/runtime/turn-016-bridge/fixture_driver-normal.py`.
  `DIFFUSER_LA_BRIDGE_DRIVER` can identify an alternate location of that same
  trusted driver; its runtime dependencies must also be provisioned.

Missing fixtures are test failures, not passing or ignored tests. Do not replace
fixtures with stubs or relax lifecycle, isolation, or cleanup assertions to
obtain a green run. The error catalog coverage test invokes the suite again, so
it also fails if any required runtime fixture is missing. The existing nested
suite stdout is saved to `target/run21-catalog-child.log` (or the configured
Cargo target directory).

Run `CARGO_BUILD_JOBS=2 cargo test -- --test-threads=1` with an independently
created private, short-path `TMPDIR` under `/var/tmp` and a private umask
(`umask 077`) in the test shell. Several custody fixtures check that the
resulting fixture directories are not accessible to group or other users.
Use `CARGO_PROFILE_TEST_DEBUG=0` to match the verified test profile. The
private worker startup checks hash the test executable within fixed deadlines;
large debug-symbol builds can exceed those deadlines. This setting removes
debug symbols only, not debug assertions, resource limits, or test checks.
Remove the private temporary directory after the run. Run `cargo fmt --check`
separately. A fixture-incomplete run is not full runtime qualification, even if
every other test passes.
