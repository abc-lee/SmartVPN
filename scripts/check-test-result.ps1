param([string]$Package = 'sv-cli')

# Test-runner integrity gate. A unit test that swaps the process's own std
# handles (SetStdHandle is process-global) swallows libtest's own output: the
# run prints "running N tests", never a final "test result:" line, and still
# exits 0 -- a green-looking run whose tail was thrown away. This gate turns
# that shape red: every "running N tests" the harness started must be answered
# by a matching "test result: ok." summary. Exit 1 when cargo claims success
# but the summaries do not cover every started run.
$log = & cargo test -p $Package 2>&1 | ForEach-Object { "$_" }
$exit = $LASTEXITCODE

if ($exit -ne 0) {
    "cargo test -p $Package failed (exit $exit)"
    $log | Select-Object -Last 30
    exit 1
}

$started = @($log | Where-Object { $_ -match '^running \d+ tests?$' })
$summarized = @($log | Where-Object { $_ -match '^test result: ok\. \d+ passed' })

if ($started.Count -eq 0) {
    "test-runner integrity: cargo exited 0 but no test run started for package '$Package':"
    $log | Select-Object -Last 30
    exit 1
}

if ($started.Count -ne $summarized.Count) {
    "test-runner integrity: $($started.Count) test run(s) started but only $($summarized.Count) final summary line(s) printed; the run was truncated (cargo exited 0):"
    $log | Where-Object { $_ -match '^(running |test result:|     Running)' }
    exit 1
}

"test-runner integrity: ok ($($summarized.Count)/$($started.Count) runs ended with a test result: summary)"
exit 0
