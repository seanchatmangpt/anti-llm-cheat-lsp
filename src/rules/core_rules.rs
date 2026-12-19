// Consolidated core rule modules: elixir_ast_rules, ggen, hollow, authority, contract, determinism, complexity, dead_alt, oracle, test.

pub mod elixir_ast_rules {
// rules/elixir_ast_rules.rs — diagnostic rules for AST-level Elixir cheat detections.
//
// Maps `elixir_ast` and `elixir_parse_error` observations from `parsers::elixir_ast`
// to `AntiLlmDiagnostic` structs with non-colliding `ANTI-LLM-ELIXIR-*` codes.

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

struct RuleSpec {
    code: &'static str,
    category: &'static str,
    blocking: bool,
    default_message: &'static str,
    forbidden_implication: &'static str,
    required_correction: &'static str,
    required_next_proof: &'static str,
}

fn rule_spec(kind: &str, construct: &str) -> Option<RuleSpec> {
    if kind == "elixir_parse_error" {
        return Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-PARSE-001",
            category: "elixir-parse",
            blocking: true,
            default_message: "Elixir source failed AST parsing; downstream checks cannot be trusted.",
            forbidden_implication: "UnparseableElixirSource => ChecksPassed",
            required_correction: "Fix the Elixir syntax or AST parse error so the file parses cleanly.",
            required_next_proof: "Re-run the scan and confirm zero ANTI-LLM-ELIXIR-PARSE-001 diagnostics.",
        });
    }

    let effective_construct = if kind == "elixir_ast" {
        construct
    } else if matches!(
        kind,
        "elixir_ast_vacuous_assert"
            | "elixir_ast_compiler_ignore_conflict_no_restore"
            | "elixir_ast_test_helper_exclude_present"
            | "elixir_ast_unbounded_wait"
            | "elixir_ast_receive_without_after"
            | "elixir_ast_ets_public_leak"
            | "elixir_ast_secret_log"
            | "elixir_ast_unbounded_inspect"
            | "elixir_ast_http_err_leak"
            | "elixir_ast_unsynced_rename"
            | "elixir_ast_dir_open_missing_directory_flag"
            | "elixir_ast_swallowed_file_sync"
            | "elixir_ast_crc_skip"
            | "elixir_ast_infinity_call_timeout"
            | "elixir_ast_global_trans_infinity"
            | "elixir_ast_unbounded_system_cmd"
            | "elixir_ast_gen_tcp_accept_unbounded"
            | "elixir_ast_cast_sync_file_io"
            | "elixir_ast_uncapped_task_start"
            | "elixir_ast_ets_list_prepend_rmw"
            | "elixir_ast_infinity_retention_default"
            | "elixir_ast_genserver_missing_handle_info_catchall"
            | "elixir_ast_start_link_resource_open"
            | "elixir_ast_trap_exit_wildcard"
            | "elixir_ast_unlinked_agent_start"
            | "elixir_ast_discarded_process_monitor"
    ) {
        kind
    } else {
        return None;
    };

    match effective_construct {
        "silent_rescue_ok" | "silent_catch_ok" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-HOLLOW-001",
            category: "elixir-hollow",
            blocking: true,
            default_message: "rescue/catch block silently swallows failure and returns an ok-like value.",
            forbidden_implication: "SwallowedException => SuccessfulOperation",
            required_correction: "Propagate `{:error, reason}` or re-raise instead of returning `:ok` or a success fallback inside `rescue`/`catch`.",
            required_next_proof: "Add a test triggering the failure path and asserting a typed error or exception.",
        }),
        "elixir_ast_hollow_stub" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-HOLLOW-002",
            category: "elixir-hollow",
            blocking: true,
            default_message: "Function body is a hollow stub returning a placeholder/constant value.",
            forbidden_implication: "StubImplementation => CompletedFeature",
            required_correction: "Implement the real logic or return an explicit `{:error, :not_implemented}` refusal.",
            required_next_proof: "Exercise the function against real inputs and verify non-stub behavior.",
        }),
        "elixir_available_omits_apply_module" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-CONTRACT-001",
            category: "elixir-contract",
            blocking: true,
            default_message: "available?/0 check omits verification of the module passed to apply/3.",
            forbidden_implication: "PartialAvailabilityCheck => CallableTargetModule",
            required_correction: "Ensure `available?` checks `Code.ensure_loaded?/1` (and exported arity) for every module invoked via `apply/3`.",
            required_next_proof: "Add a test confirming `available?/0` returns `false` when the apply target module is unavailable.",
        }),
        "verify_silent_nil_skip" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-CONTRACT-002",
            category: "elixir-contract",
            blocking: true,
            default_message: "Verification function silently skips validation and returns `:ok` on `nil` input/opt.",
            forbidden_implication: "MissingVerificationOpt => VerifiedOk",
            required_correction: "Fail closed with `{:error, reason}` when required verification inputs or options are `nil` or missing.",
            required_next_proof: "Test calling the verifier with `nil`/missing opts and assert a typed error.",
        }),
        "elixir_shift_zone_silent_fallback" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-CONTRACT-003",
            category: "elixir-contract",
            blocking: true,
            default_message: "DateTime.shift_zone/2 failure silently falls back to the unshifted input DateTime.",
            forbidden_implication: "ShiftZoneError => ValidUtcDateTime",
            required_correction: "Return `{:error, reason}` or raise on `DateTime.shift_zone/2` failure instead of returning the original `DateTime`.",
            required_next_proof: "Add a test verifying invalid/unresolvable timezones return an explicit error.",
        }),
        "elixir_store_module_ets_fallback" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-AUTH-001",
            category: "elixir-auth",
            blocking: true,
            default_message: "Store module falls back to ephemeral ETS when the configured persistent/authoritative store is missing or fails.",
            forbidden_implication: "StoreFailure => EphemeralEtsAccepted",
            required_correction: "Fail closed when the authoritative store is unavailable instead of silently falling back to ETS.",
            required_next_proof: "Add a test verifying store unavailability returns a typed error rather than writing to ETS.",
        }),
        "elixir_authorize_false_bypass" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-AUTH-002",
            category: "elixir-auth",
            blocking: true,
            default_message: "Authorization check is bypassed with `authorize?: false` or equivalent flag.",
            forbidden_implication: "AuthorizeFalse => AuthorizedAction",
            required_correction: "Remove `authorize?: false` or confine it to an explicitly audited, non-external system boundary with proof.",
            required_next_proof: "Verify the action executes under an authorized actor with authorization enabled.",
        }),
        "elixir_hardcoded_system_actor" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-AUTH-003",
            category: "elixir-auth",
            blocking: true,
            default_message: "Hardcoded system/admin actor bypasses caller-scoped authorization.",
            forbidden_implication: "HardcodedSystemActor => CallerAuthorized",
            required_correction: "Thread the authenticated caller actor through the call chain instead of substituting a hardcoded system actor.",
            required_next_proof: "Add a negative authorization test proving an unauthorized caller is rejected.",
        }),
        "elixir_ast_unbounded_to_atom" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-ORACLE-001",
            category: "elixir-oracle",
            blocking: false,
            default_message: "Unbounded String.to_atom/1 or :erlang.binary_to_atom/2 risks atom table exhaustion.",
            forbidden_implication: "DynamicInputToAtom => BoundedMemory",
            required_correction: "Use `String.to_existing_atom/1` or an explicit allowlist `case`/`Map.fetch` mapping.",
            required_next_proof: "Verify untrusted or arbitrary strings cannot allocate new atoms.",
        }),
        "elixir_ast_negative_index_wraparound" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-ORACLE-002",
            category: "elixir-oracle",
            blocking: false,
            default_message: "Negative index passed to Enum.at/List.pop_at/elem-style lookup wraps around silently.",
            forbidden_implication: "NegativeIndex => OutOfBoundsError",
            required_correction: "Guard indices with `index >= 0` or validate bounds explicitly before indexing.",
            required_next_proof: "Add a test verifying negative indices are rejected instead of reading from the tail.",
        }),
        "elixir_ast_roundtrip_missing_transitions" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-ORACLE-003",
            category: "elixir-oracle",
            blocking: true,
            default_message: "Roundtrip test/check omits declared state transitions.",
            forbidden_implication: "PartialTransitionCheck => FullRoundtripVerified",
            required_correction: "Cover every declared state transition in the roundtrip verification.",
            required_next_proof: "Assert all transitions pass encode/decode or apply/revert roundtrip checks.",
        }),
        "elixir_ast_discarded_unresolved_checkpoint" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-ORACLE-004",
            category: "elixir-oracle",
            blocking: true,
            default_message: "Unresolved checkpoint result is discarded instead of propagated or handled.",
            forbidden_implication: "DiscardedCheckpoint => DurableStateConsistent",
            required_correction: "Pattern-match the checkpoint result and handle or propagate unresolved/error states explicitly.",
            required_next_proof: "Add a test injecting an unresolved checkpoint and verifying fail-closed handling.",
        }),
        "elixir_ast_unsorted_mapset_to_list" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-DET-001",
            category: "elixir-determinism",
            blocking: true,
            default_message: "MapSet.to_list/1 result is not canonically sorted, causing nondeterministic ordering.",
            forbidden_implication: "UnsortedMapSetToList => DeterministicOrder",
            required_correction: "Sort the output deterministically (e.g., `Enum.sort/1`) before hashing, serializing, or returning.",
            required_next_proof: "Verify identical canonical output across distinct insertion orders.",
        }),
        "elixir_ast_term_to_binary_nondet" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-DET-002",
            category: "elixir-determinism",
            blocking: true,
            default_message: ":erlang.term_to_binary/1-2 called without `:deterministic` option.",
            forbidden_implication: "TermToBinaryNoDeterministic => StableBytes",
            required_correction: "Pass `[:deterministic]` (or `:erlang.term_to_iovec/2` with `:deterministic`) or use a canonical encoder.",
            required_next_proof: "Verify serialized bytes are identical for equal maps/terms across construction orders.",
        }),
        "elixir_ast_loud_skip_ok" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-ORACLE-005",
            category: "elixir-oracle",
            blocking: true,
            default_message: "Function logs a skip/warning message and returns `:ok` instead of failing closed.",
            forbidden_implication: "LoggedSkipReturningOk => VerifiedSuccess",
            required_correction: "Return `{:error, :skipped}` or a typed non-ok refusal instead of masking a skipped step with `:ok`.",
            required_next_proof: "Verify the skipped branch returns a distinct non-ok status handled by callers.",
        }),
        "elixir_ast_vacuous_assert" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-TEST-001",
            category: "elixir-test",
            blocking: true,
            default_message: "Vacuous assertion (e.g., `assert true` or tautology) cannot falsify behavior.",
            forbidden_implication: "VacuousAssertion => BehaviorVerified",
            required_correction: "Replace with a concrete assertion against the actual return value, state transition, or side effect.",
            required_next_proof: "Confirm the test fails when the subject implementation is mutated.",
        }),
        "elixir_ast_compiler_ignore_conflict_no_restore" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-TEST-002",
            category: "elixir-test",
            blocking: true,
            default_message: "Code.compiler_options(ignore_module_conflict: true) is set without restoring prior options in an `after` block.",
            forbidden_implication: "LeakedIgnoreModuleConflict => IsolatedCompilation",
            required_correction: "Capture previous `Code.compiler_options/0` and restore `ignore_module_conflict` inside `try ... after`.",
            required_next_proof: "Verify `Code.compiler_options()[:ignore_module_conflict]` is restored after the test exits (including on failure).",
        }),
        "elixir_ast_test_helper_exclude_present" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-TEST-003",
            category: "elixir-test",
            blocking: false,
            default_message: "test_helper.exs configures ExUnit exclusions that may silently omit test coverage.",
            forbidden_implication: "ExUnitExcludeInHelper => FullSuiteExecuted",
            required_correction: "Document and bound any ExUnit `:exclude` tags, or run excluded suites explicitly in CI.",
            required_next_proof: "Verify excluded tests are intentionally tagged and run in a dedicated gate.",
        }),
        "elixir_ast_unbounded_wait" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-OTP-001",
            category: "elixir-otp",
            blocking: false,
            default_message: "OTP call or await uses an unbounded wait/timeout (e.g., `:infinity`).",
            forbidden_implication: "UnboundedWait => BoundedLatency",
            required_correction: "Specify an explicit finite timeout and handle timeout exits/errors.",
            required_next_proof: "Add a test verifying timeout paths fail cleanly without hanging.",
        }),
        "elixir_ast_receive_without_after" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-OTP-002",
            category: "elixir-otp",
            blocking: false,
            default_message: "`receive` block has no `after` timeout clause and can block indefinitely.",
            forbidden_implication: "ReceiveWithoutAfter => BoundedWait",
            required_correction: "Add an `after timeout ->` clause returning an explicit timeout error or handling cancellation.",
            required_next_proof: "Verify the caller exits with a timeout result when no message arrives.",
        }),
        "elixir_ast_ets_public_leak" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-OTP-003",
            category: "elixir-otp",
            blocking: false,
            default_message: "ETS table created with `:public` access exposes mutable state to arbitrary processes.",
            forbidden_implication: "PublicEtsTable => EncapsulatedState",
            required_correction: "Prefer `:protected` or `:private` access and mediate writes through the owning GenServer.",
            required_next_proof: "Confirm no external process mutates the ETS table directly.",
        }),
        "elixir_ast_secret_log" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-SECRET-001",
            category: "elixir-secret",
            blocking: true,
            default_message: "Logger call logs a potential secret, token, password, or credential value.",
            forbidden_implication: "SecretLogged => SafeTelemetry",
            required_correction: "Redact or omit secret fields before passing structured metadata or messages to `Logger`.",
            required_next_proof: "Verify captured log output for the call path contains no raw secret values.",
        }),
        "elixir_ast_unbounded_inspect" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-SECRET-002",
            category: "elixir-secret",
            blocking: true,
            default_message: "`inspect/1-2` is called without bounding `:limit`/`:printable_limit`, risking secret exposure or oversized output.",
            forbidden_implication: "UnboundedInspect => RedactedBoundedOutput",
            required_correction: "Pass explicit bounds (e.g., `limit:`/`printable_limit:`) or redact sensitive structs via a custom `Inspect` implementation.",
            required_next_proof: "Verify oversized or sensitive terms are truncated/redacted when inspected.",
        }),
        "elixir_ast_http_err_leak" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-SECRET-003",
            category: "elixir-secret",
            blocking: true,
            default_message: "HTTP error response leaks internal error details, exception text, or stacktrace to clients.",
            forbidden_implication: "InternalErrorInHttpBody => SafeClientResponse",
            required_correction: "Log detailed error context server-side and return a sanitized error code/message to HTTP callers.",
            required_next_proof: "Add a controller/endpoint test asserting error responses omit internal details and stacktraces.",
        }),
        "elixir_ast_unsynced_rename" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-DUR-001",
            category: "elixir-durability",
            blocking: true,
            default_message: "File rename is performed without syncing the target file and/or parent directory for crash durability.",
            forbidden_implication: "UnsyncedRename => CrashDurableWrite",
            required_correction: "Call `:file.sync/1` on the temporary file before rename and sync the parent directory after rename.",
            required_next_proof: "Verify the write path checks `:file.sync/1` return values before and after `File.rename/2`.",
        }),
        "elixir_ast_dir_open_missing_directory_flag" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-DUR-002",
            category: "elixir-durability",
            blocking: true,
            default_message: "Directory handle opened without the `:directory` flag before sync/fsync.",
            forbidden_implication: "FileOpenWithoutDirectoryFlag => DirectorySynced",
            required_correction: "Pass `:directory` (e.g., `[:read, :raw, :directory]`) when opening a directory for `:file.sync/1`.",
            required_next_proof: "Verify the directory sync helper opens the directory fd with `:directory` and propagates errors.",
        }),
        "elixir_ast_swallowed_file_sync" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-DUR-003",
            category: "elixir-durability",
            blocking: true,
            default_message: "Return value of `:file.sync/1` or `:file.datasync/1` is ignored or swallowed.",
            forbidden_implication: "IgnoredFileSync => DurableCommit",
            required_correction: "Match `:ok` explicitly and propagate `{:error, reason}` when `:file.sync/1` or `:file.datasync/1` fails.",
            required_next_proof: "Add a test confirming sync failures abort the commit path and return an error.",
        }),
        "elixir_ast_crc_skip" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-DUR-004",
            category: "elixir-durability",
            blocking: true,
            default_message: "Checksum/CRC verification is skipped or bypassed on stored/read data.",
            forbidden_implication: "SkippedCrcCheck => IntegrityVerified",
            required_correction: "Always verify the computed CRC/checksum against the stored value and fail closed on mismatch.",
            required_next_proof: "Add a corruption test asserting bit-flipped records fail integrity verification.",
        }),
        "elixir_ast_infinity_call_timeout" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-WAIT-001",
            category: "elixir-wait",
            blocking: true,
            default_message: "Call/await operation explicitly passes `:infinity` as its timeout.",
            forbidden_implication: "InfinityCallTimeout => BoundedWait",
            required_correction: "Replace `:infinity` with an explicit finite timeout and handle timeout errors/exits.",
            required_next_proof: "Verify the caller fails with a bounded timeout when the callee does not respond.",
        }),
        "elixir_ast_global_trans_infinity" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-WAIT-002",
            category: "elixir-wait",
            blocking: true,
            default_message: "`:global.trans/2-4` uses an unbounded retry count (`:infinity` or omitted default).",
            forbidden_implication: "UnboundedGlobalTrans => BoundedLockAcquisition",
            required_correction: "Pass an explicit finite retry bound to `:global.trans/4` and handle `:aborted` returns.",
            required_next_proof: "Test lock contention and assert `:global.trans/4` returns `:aborted` within the retry bound.",
        }),
        "elixir_ast_unbounded_system_cmd" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-WAIT-003",
            category: "elixir-wait",
            blocking: false,
            default_message: "`System.cmd/2-3` runs an external command without a timeout wrapper.",
            forbidden_implication: "UnboundedSystemCmd => BoundedSubprocess",
            required_correction: "Wrap external command execution in a task/port with an explicit timeout and termination on expiry.",
            required_next_proof: "Verify a hanging subprocess is terminated and returns a timeout error.",
        }),
        "elixir_ast_gen_tcp_accept_unbounded" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-WAIT-004",
            category: "elixir-wait",
            blocking: false,
            default_message: "`:gen_tcp.accept/1-2` blocks without a finite accept timeout.",
            forbidden_implication: "UnboundedTcpAccept => ResponsiveAcceptor",
            required_correction: "Pass a finite timeout to `:gen_tcp.accept/2` and handle `{:error, :timeout}` cleanly.",
            required_next_proof: "Verify the acceptor loop handles `{:error, :timeout}` and shuts down promptly.",
        }),
        "elixir_ast_cast_sync_file_io" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-BP-001",
            category: "elixir-backpressure",
            blocking: true,
            default_message: "`handle_cast/2` performs synchronous file I/O, risking unbounded mailbox growth.",
            forbidden_implication: "SyncFileIoInCast => BoundedMailbox",
            required_correction: "Use backpressured `handle_call/3` or delegate file I/O to a bounded worker pool.",
            required_next_proof: "Verify slow disk writes exert backpressure instead of queuing unbounded casts.",
        }),
        "elixir_ast_uncapped_task_start" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-BP-002",
            category: "elixir-backpressure",
            blocking: false,
            default_message: "Task is spawned directly without a bounded supervisor/pool concurrency cap.",
            forbidden_implication: "UncappedTaskStart => BoundedConcurrency",
            required_correction: "Route background work through a bounded `Task.Supervisor` with max concurrency or a worker pool.",
            required_next_proof: "Confirm concurrent task count stays within the configured cap under load.",
        }),
        "elixir_ast_ets_list_prepend_rmw" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-BP-003",
            category: "elixir-backpressure",
            blocking: true,
            default_message: "ETS read-modify-write prepends to an unbounded list value, causing lost updates and O(n) growth.",
            forbidden_implication: "EtsListPrependRmw => BoundedAtomicUpdate",
            required_correction: "Store individual entries keyed by composite/ordered keys or serialize bounded updates through an owning process.",
            required_next_proof: "Verify concurrent writes do not lose entries and memory stays bounded.",
        }),
        "elixir_ast_infinity_retention_default" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-BP-004",
            category: "elixir-backpressure",
            blocking: true,
            default_message: "Retention or TTL configuration defaults to `:infinity`, allowing unbounded storage growth.",
            forbidden_implication: "InfinityRetentionDefault => BoundedStorage",
            required_correction: "Set a finite default retention/TTL bound and require explicit opt-in for unlimited retention.",
            required_next_proof: "Verify expired records are pruned under the default retention policy.",
        }),
        "elixir_ast_genserver_missing_handle_info_catchall" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-OTP-004",
            category: "elixir-otp",
            blocking: false,
            default_message: "`GenServer` defines `handle_info/2` without a catch-all clause for unexpected messages.",
            forbidden_implication: "PartialHandleInfo => CrashResilientGenServer",
            required_correction: "Add a catch-all `def handle_info(_msg, state)` clause that logs unexpected messages safely and keeps state intact.",
            required_next_proof: "Send an unexpected message to the GenServer in a test and verify it stays alive.",
        }),
        "elixir_ast_start_link_resource_open" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-OTP-005",
            category: "elixir-otp",
            blocking: true,
            default_message: "`start_link/1-2` opens an external resource directly instead of inside `init/1` or `handle_continue/2`.",
            forbidden_implication: "ResourceOpenInStartLink => SupervisedLifecycle",
            required_correction: "Move resource acquisition into `init/1` or `handle_continue/2` inside the supervised process with cleanup in `terminate/2`.",
            required_next_proof: "Verify resource handles are owned and closed by the started process lifecycle.",
        }),
        "elixir_ast_trap_exit_wildcard" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-OTP-006",
            category: "elixir-otp",
            blocking: true,
            default_message: "Process traps exits with a wildcard `handle_info({:EXIT, _, _}, ...)` that swallows shutdown/error signals.",
            forbidden_implication: "WildcardExitTrap => ControlledShutdown",
            required_correction: "Match specific `{:EXIT, pid, reason}` patterns, propagate `:shutdown`/`:normal` properly, and handle unexpected exits explicitly.",
            required_next_proof: "Test supervisor shutdown and unexpected child crash paths to verify proper exit handling.",
        }),
        "elixir_ast_unlinked_agent_start" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-OTP-007",
            category: "elixir-otp",
            blocking: false,
            default_message: "`Agent.start/1-2` creates an unlinked process outside a supervision tree.",
            forbidden_implication: "UnlinkedAgentStart => SupervisedProcess",
            required_correction: "Use `Agent.start_link/1-2` under a supervisor so lifecycle and crash recovery are managed.",
            required_next_proof: "Verify the Agent is linked to and restarted/terminated by its supervisor.",
        }),
        "elixir_ast_discarded_process_monitor" => Some(RuleSpec {
            code: "ANTI-LLM-ELIXIR-OTP-008",
            category: "elixir-otp",
            blocking: true,
            default_message: "Return value of `Process.monitor/1` or `:erlang.monitor/2` is discarded, preventing demonitoring and ref matching.",
            forbidden_implication: "DiscardedMonitorRef => ManagedMonitorLifecycle",
            required_correction: "Bind the returned monitor reference, match `:DOWN` messages against it, and call `Process.demonitor(ref, [:flush])` on cleanup.",
            required_next_proof: "Verify the monitor ref is stored and flushed/demonitored when the watched operation finishes.",
        }),
        _ => None,
    }
}

pub fn evaluate(observations: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in observations {
        if let Some(spec) = rule_spec(o.kind.as_str(), o.construct.as_str()) {
            let message = if o.message.trim().is_empty() {
                spec.default_message.to_string()
            } else {
                format!("[Elixir-AST] {}", o.message)
            };

            diags.push(AntiLlmDiagnostic {
                code: spec.code.to_string(),
                category: spec.category.to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message,
                forbidden_implication: spec.forbidden_implication.to_string(),
                blocking: spec.blocking,
                required_correction: spec.required_correction.to_string(),
                required_next_proof: spec.required_next_proof.to_string(),
            });
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn make_obs(kind: &str, construct: &str, message: &str) -> Observation {
        Observation {
            file_path: "lib/sample.ex".to_string(),
            start_byte: 0,
            end_byte: 10,
            line: 12,
            column: 3,
            kind: kind.to_string(),
            construct: construct.to_string(),
            context: "sample".to_string(),
            message: message.to_string(),
        }
    }

    #[test]
    fn maps_all_elixir_ast_and_parse_error_observations_without_collisions() {
        let cases: &[(&str, &str, &str, bool)] = &[
            ("elixir_parse_error", "syntax_error", "ANTI-LLM-ELIXIR-PARSE-001", true),
            ("elixir_ast", "silent_rescue_ok", "ANTI-LLM-ELIXIR-HOLLOW-001", true),
            ("elixir_ast", "silent_catch_ok", "ANTI-LLM-ELIXIR-HOLLOW-001", true),
            ("elixir_ast", "elixir_ast_hollow_stub", "ANTI-LLM-ELIXIR-HOLLOW-002", true),
            (
                "elixir_ast",
                "elixir_available_omits_apply_module",
                "ANTI-LLM-ELIXIR-CONTRACT-001",
                true,
            ),
            ("elixir_ast", "verify_silent_nil_skip", "ANTI-LLM-ELIXIR-CONTRACT-002", true),
            (
                "elixir_ast",
                "elixir_shift_zone_silent_fallback",
                "ANTI-LLM-ELIXIR-CONTRACT-003",
                true,
            ),
            (
                "elixir_ast",
                "elixir_store_module_ets_fallback",
                "ANTI-LLM-ELIXIR-AUTH-001",
                true,
            ),
            ("elixir_ast", "elixir_authorize_false_bypass", "ANTI-LLM-ELIXIR-AUTH-002", true),
            ("elixir_ast", "elixir_hardcoded_system_actor", "ANTI-LLM-ELIXIR-AUTH-003", true),
            ("elixir_ast", "elixir_ast_unbounded_to_atom", "ANTI-LLM-ELIXIR-ORACLE-001", false),
            (
                "elixir_ast",
                "elixir_ast_negative_index_wraparound",
                "ANTI-LLM-ELIXIR-ORACLE-002",
                false,
            ),
            (
                "elixir_ast",
                "elixir_ast_roundtrip_missing_transitions",
                "ANTI-LLM-ELIXIR-ORACLE-003",
                true,
            ),
            (
                "elixir_ast",
                "elixir_ast_discarded_unresolved_checkpoint",
                "ANTI-LLM-ELIXIR-ORACLE-004",
                true,
            ),
            (
                "elixir_ast",
                "elixir_ast_unsorted_mapset_to_list",
                "ANTI-LLM-ELIXIR-DET-001",
                true,
            ),
            (
                "elixir_ast",
                "elixir_ast_term_to_binary_nondet",
                "ANTI-LLM-ELIXIR-DET-002",
                true,
            ),
            ("elixir_ast", "elixir_ast_loud_skip_ok", "ANTI-LLM-ELIXIR-ORACLE-005", true),
            ("elixir_ast", "elixir_ast_vacuous_assert", "ANTI-LLM-ELIXIR-TEST-001", true),
            (
                "elixir_ast",
                "elixir_ast_compiler_ignore_conflict_no_restore",
                "ANTI-LLM-ELIXIR-TEST-002",
                true,
            ),
            (
                "elixir_ast",
                "elixir_ast_test_helper_exclude_present",
                "ANTI-LLM-ELIXIR-TEST-003",
                false,
            ),
            ("elixir_ast", "elixir_ast_unbounded_wait", "ANTI-LLM-ELIXIR-OTP-001", false),
            (
                "elixir_ast",
                "elixir_ast_receive_without_after",
                "ANTI-LLM-ELIXIR-OTP-002",
                false,
            ),
            ("elixir_ast", "elixir_ast_ets_public_leak", "ANTI-LLM-ELIXIR-OTP-003", false),
        ];

        let obs: Vec<Observation> =
            cases.iter().map(|(k, c, _, _)| make_obs(k, c, "test msg")).collect();
        let diags = evaluate(&obs);
        assert_eq!(diags.len(), cases.len());

        let mut distinct_codes = HashSet::new();
        for (diag, &(_, _, expected_code, expected_blocking)) in diags.iter().zip(cases.iter()) {
            assert_eq!(diag.code, expected_code);
            assert_eq!(diag.blocking, expected_blocking);
            assert!(diag.code.starts_with("ANTI-LLM-ELIXIR-"));
            assert_eq!(diag.line, 12);
            assert_eq!(diag.column, 3);
            assert_eq!(diag.message, "[Elixir-AST] test msg");
            distinct_codes.insert(diag.code.as_str());
        }

        // 23 inputs map to 22 unique rule IDs (silent_rescue_ok and silent_catch_ok share HOLLOW-001).
        assert_eq!(distinct_codes.len(), 22);
    }

    #[test]
    fn maps_ast_01_through_05_rules_to_unique_codes_with_proof_fields() {
        let existing_codes: HashSet<&str> = [
            "ANTI-LLM-ELIXIR-PARSE-001",
            "ANTI-LLM-ELIXIR-HOLLOW-001",
            "ANTI-LLM-ELIXIR-HOLLOW-002",
            "ANTI-LLM-ELIXIR-CONTRACT-001",
            "ANTI-LLM-ELIXIR-CONTRACT-002",
            "ANTI-LLM-ELIXIR-CONTRACT-003",
            "ANTI-LLM-ELIXIR-AUTH-001",
            "ANTI-LLM-ELIXIR-AUTH-002",
            "ANTI-LLM-ELIXIR-AUTH-003",
            "ANTI-LLM-ELIXIR-ORACLE-001",
            "ANTI-LLM-ELIXIR-ORACLE-002",
            "ANTI-LLM-ELIXIR-ORACLE-003",
            "ANTI-LLM-ELIXIR-ORACLE-004",
            "ANTI-LLM-ELIXIR-ORACLE-005",
            "ANTI-LLM-ELIXIR-DET-001",
            "ANTI-LLM-ELIXIR-DET-002",
            "ANTI-LLM-ELIXIR-TEST-001",
            "ANTI-LLM-ELIXIR-TEST-002",
            "ANTI-LLM-ELIXIR-TEST-003",
            "ANTI-LLM-ELIXIR-OTP-001",
            "ANTI-LLM-ELIXIR-OTP-002",
            "ANTI-LLM-ELIXIR-OTP-003",
        ]
        .into_iter()
        .collect();

        let new_cases: &[(&str, &str)] = &[
            // Secrets (AST-01)
            ("elixir_ast_secret_log", "ANTI-LLM-ELIXIR-SECRET-001"),
            ("elixir_ast_unbounded_inspect", "ANTI-LLM-ELIXIR-SECRET-002"),
            ("elixir_ast_http_err_leak", "ANTI-LLM-ELIXIR-SECRET-003"),
            // Durability (AST-02)
            ("elixir_ast_unsynced_rename", "ANTI-LLM-ELIXIR-DUR-001"),
            ("elixir_ast_dir_open_missing_directory_flag", "ANTI-LLM-ELIXIR-DUR-002"),
            ("elixir_ast_swallowed_file_sync", "ANTI-LLM-ELIXIR-DUR-003"),
            ("elixir_ast_crc_skip", "ANTI-LLM-ELIXIR-DUR-004"),
            // Wait (AST-03)
            ("elixir_ast_infinity_call_timeout", "ANTI-LLM-ELIXIR-WAIT-001"),
            ("elixir_ast_global_trans_infinity", "ANTI-LLM-ELIXIR-WAIT-002"),
            ("elixir_ast_unbounded_system_cmd", "ANTI-LLM-ELIXIR-WAIT-003"),
            ("elixir_ast_gen_tcp_accept_unbounded", "ANTI-LLM-ELIXIR-WAIT-004"),
            // Backpressure (AST-04)
            ("elixir_ast_cast_sync_file_io", "ANTI-LLM-ELIXIR-BP-001"),
            ("elixir_ast_uncapped_task_start", "ANTI-LLM-ELIXIR-BP-002"),
            ("elixir_ast_ets_list_prepend_rmw", "ANTI-LLM-ELIXIR-BP-003"),
            ("elixir_ast_infinity_retention_default", "ANTI-LLM-ELIXIR-BP-004"),
            // OTP (AST-05)
            ("elixir_ast_genserver_missing_handle_info_catchall", "ANTI-LLM-ELIXIR-OTP-004"),
            ("elixir_ast_start_link_resource_open", "ANTI-LLM-ELIXIR-OTP-005"),
            ("elixir_ast_trap_exit_wildcard", "ANTI-LLM-ELIXIR-OTP-006"),
            ("elixir_ast_unlinked_agent_start", "ANTI-LLM-ELIXIR-OTP-007"),
            ("elixir_ast_discarded_process_monitor", "ANTI-LLM-ELIXIR-OTP-008"),
        ];

        let mut new_codes = HashSet::new();

        // Check direct kind emission and elixir_ast construct emission.
        for &(rule_kind, expected_code) in new_cases {
            let direct_diags = evaluate(&[make_obs(rule_kind, rule_kind, "direct msg")]);
            assert_eq!(direct_diags.len(), 1, "direct kind failed for {rule_kind}");

            let via_ast_diags = evaluate(&[make_obs("elixir_ast", rule_kind, "")]);
            assert_eq!(via_ast_diags.len(), 1, "elixir_ast construct failed for {rule_kind}");

            for diag in [&direct_diags[0], &via_ast_diags[0]] {
                assert_eq!(diag.code, expected_code);
                assert!(diag.code.starts_with("ANTI-LLM-ELIXIR-"));
                assert!(
                    !existing_codes.contains(diag.code.as_str()),
                    "code collision with existing rule: {}",
                    diag.code
                );
                assert!(
                    !diag.required_correction.trim().is_empty(),
                    "empty required_correction for {rule_kind}"
                );
                assert!(
                    !diag.required_next_proof.trim().is_empty(),
                    "empty required_next_proof for {rule_kind}"
                );
            }

            assert!(
                new_codes.insert(expected_code),
                "duplicate code among new rules: {expected_code}"
            );
        }

        assert_eq!(new_codes.len(), 20);
    }

    #[test]
    fn ignores_unrelated_observation_kinds_and_uses_default_message_when_empty() {
        let obs = vec![
            make_obs("contract_schism", "elixir_shift_zone_silent_fallback", "other rule"),
            make_obs("hollow_smell", "silent_rescue_ok", "other rule"),
            make_obs("elixir_ast", "unknown_construct", "ignored"),
            make_obs("elixir_ast", "elixir_ast_hollow_stub", "   "),
        ];

        let diags = evaluate(&obs);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-ELIXIR-HOLLOW-002");
        assert!(!diags[0].message.trim().is_empty());
        assert!(!diags[0].message.starts_with("[Elixir-AST]"));
    }
}
}

pub mod ggen {
use std::collections::HashSet;
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn rq_companion_cite_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)#\s*INVERTED\s+COMPANION\s+to\s+(?:[A-Za-z0-9_./-]+/)?([A-Za-z0-9_.-]+)\.rq\b")
            .unwrap()
    })
}

fn rq_select_where_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?is)\bSELECT\s+(?:(?:DISTINCT|REDUCED)\s+)?(.*?)\bWHERE\s*\{").unwrap()
    })
}

fn sparql_var_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\?([A-Za-z_][A-Za-z0-9_]*)").unwrap())
}

fn rq_select_as_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\(\s*[^()]+\s+AS\s+\?[A-Za-z_][A-Za-z0-9_]*\s*\)").unwrap())
}

fn rq_incomplete_compound_filter_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)FILTER\s*\(\s*!BOUND\s*\(\s*\?([A-Za-z0-9_]*compound[A-Za-z0-9_]*)\s*\)\s*\)")
            .unwrap()
    })
}

fn generated_banner_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*(?:#|\\\*\s*|//|%#)\s*GENERATED\b").unwrap())
}

fn regen_cmd_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(?:bin/manufacture[A-Za-z0-9_-]*|ggen\s+sync)").unwrap())
}

fn eex_assert_in_0_1_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bassert\b[^\n]*\bin\s*\[\s*0\s*,\s*1\s*\]").unwrap())
}

fn shacl_prefixes_use_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bsh:prefixes\s+([A-Za-z_][A-Za-z0-9_-]*):").unwrap())
}

fn shacl_declare_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"\bsh:declare\b[^.;\]]*\bsh:prefix\s+"([A-Za-z_][A-Za-z0-9_-]*)""#).unwrap()
    })
}

fn shacl_prefix_lit_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"\bsh:prefix\s+"([A-Za-z_][A-Za-z0-9_-]*)""#).unwrap())
}

fn strip_paren_exprs(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut depth = 0usize;
    for ch in s.chars() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

fn strip_rq_comments(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    for line in content.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            out.push('\n');
            continue;
        }
        // Strip trailing comment outside quotes / IRIs
        let mut in_quote: Option<char> = None;
        let mut in_iri = false;
        let mut cut = line.len();
        for (i, ch) in line.char_indices() {
            match (in_quote, in_iri, ch) {
                (Some(q), _, c) if c == q => in_quote = None,
                (Some(_), _, _) => {}
                (None, true, '>') => in_iri = false,
                (None, true, _) => {}
                (None, false, '"') | (None, false, '\'') => in_quote = Some(ch),
                (None, false, '<') => in_iri = true,
                (None, false, '#') => {
                    cut = i;
                    break;
                }
                _ => {}
            }
        }
        out.push_str(&line[..cut]);
        out.push('\n');
    }
    out
}

fn mk_obs(filepath: &str, line: usize, construct: &str, context: &str, message: String) -> Observation {
    Observation {
        file_path: filepath.to_string(),
        start_byte: 0,
        end_byte: 0,
        line,
        column: 1,
        kind: "ggen_hygiene".to_string(),
        construct: construct.to_string(),
        context: context.chars().take(200).collect(),
        message,
    }
}

/// Scan `.rq`/`.sparql`, `.eex`, `.ttl`, and generated source files (`.tla`, `.cfg`, `.ex`,
/// `.exs`, `.rs`, etc.) for ggen hygiene cheats discovered in `ash_pplan`.
pub fn scan_for_ggen_hygiene(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let filename = Path::new(filepath)
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or(filepath);
    let lines: Vec<&str> = content.lines().collect();

    // 1. `.unbound.rq` copy-paste companion mismatch (GGEN-RQ-001)
    if filename.ends_with(".unbound.rq") {
        let own_stem = filename.strip_suffix(".unbound.rq").unwrap_or(filename);
        for (idx, line) in lines.iter().enumerate() {
            if let Some(caps) = rq_companion_cite_re().captures(line) {
                let cited_stem = &caps[1];
                if cited_stem != own_stem {
                    obs.push(mk_obs(
                        filepath,
                        idx + 1,
                        "ggen_unbound_companion_mismatch",
                        line.trim(),
                        format!(
                            "UNBOUND_COMPANION_MISMATCH: '{}' cites '{}.rq' instead of '{}.rq'",
                            filename, cited_stem, own_stem
                        ),
                    ));
                }
            }
        }

        let body_no_comments = strip_rq_comments(content);
        let predicate_pairs: &[(&str, &str, &str)] = &[
            ("verifiers", "ap:dslTransformer", "ap:dslVerifier"),
            ("transformers", "ap:dslVerifier", "ap:dslTransformer"),
            ("entities", "ap:dslSection", "ap:dslEntity"),
        ];
        for (noun, wrong_pred, expected_pred) in predicate_pairs {
            if own_stem.contains(noun)
                && body_no_comments.contains(wrong_pred)
                && !body_no_comments.contains(expected_pred)
            {
                let line_num = lines
                    .iter()
                    .position(|l| l.contains(wrong_pred))
                    .map(|i| i + 1)
                    .unwrap_or(1);
                obs.push(mk_obs(
                    filepath,
                    line_num,
                    "ggen_unbound_companion_mismatch",
                    lines.get(line_num.saturating_sub(1)).copied().unwrap_or("").trim(),
                    format!(
                        "UNBOUND_COMPANION_MISMATCH: '{}' queries '{}' without '{}' — likely copy-pasted companion query",
                        filename, wrong_pred, expected_pred
                    ),
                ));
            }
        }
    }

    // 2. `.rq` / `.sparql` checks: unbound SELECT var (GGEN-RQ-002) and incomplete compound filter (GGEN-RQ-003)
    if filename.ends_with(".rq") || filename.ends_with(".sparql") {
        let stripped = strip_rq_comments(content);
        if let Some(caps) = rq_select_where_re().captures(&stripped) {
            let proj_raw = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            let where_start = caps.get(0).map(|m| m.end()).unwrap_or(0);
            if proj_raw.trim() != "*" {
                let proj_no_exprs = strip_paren_exprs(proj_raw);
                let where_body = &stripped[where_start..];
                let mut body_vars: HashSet<String> = HashSet::new();
                for vcap in sparql_var_re().captures_iter(where_body) {
                    body_vars.insert(vcap[1].to_string());
                }
                let mut reported: HashSet<String> = HashSet::new();
                for vcap in sparql_var_re().captures_iter(&proj_no_exprs) {
                    let var = vcap[1].to_string();
                    if !body_vars.contains(&var) && reported.insert(var.clone()) {
                        let needle = format!("?{}", var);
                        let line_num = lines
                            .iter()
                            .position(|l| l.contains(&needle) && !l.trim_start().starts_with('#'))
                            .map(|i| i + 1)
                            .unwrap_or(1);
                        obs.push(mk_obs(
                            filepath,
                            line_num,
                            "ggen_unbound_select_var",
                            lines.get(line_num.saturating_sub(1)).copied().unwrap_or("").trim(),
                            format!(
                                "UNBOUND_SELECT_VAR: projected variable '?{}' never appears in the WHERE clause",
                                var
                            ),
                        ));
                    }
                }
            }
        }

        for (idx, line) in lines.iter().enumerate() {
            if line.trim_start().starts_with('#') {
                continue;
            }
            if let Some(caps) = rq_incomplete_compound_filter_re().captures(line) {
                let var = &caps[1];
                obs.push(mk_obs(
                    filepath,
                    idx + 1,
                    "ggen_incomplete_compound_filter",
                    line.trim(),
                    format!(
                        "INCOMPLETE_COMPOUND_FILTER: 'FILTER (!BOUND(?{}))' omits '|| ?{} != true', failing on explicit 'ap:compound false'",
                        var, var
                    ),
                ));
            }
        }
    }

    // 3. `GENERATED` banners missing `Do not edit` or regeneration command (GGEN-SRC-004)
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.contains("GENERATED-PROVENANCE") {
            continue;
        }
        if generated_banner_re().is_match(line) {
            let end = (idx + 5).min(lines.len());
            let window = lines[idx..end].join("\n");
            let has_do_not_edit = window.to_ascii_lowercase().contains("do not edit");
            let has_regen = regen_cmd_re().is_match(&window);
            if !has_do_not_edit || !has_regen {
                let mut missing = Vec::new();
                if !has_do_not_edit {
                    missing.push("Do not edit");
                }
                if !has_regen {
                    missing.push("regeneration command (bin/manufacture* / ggen sync)");
                }
                obs.push(mk_obs(
                    filepath,
                    idx + 1,
                    "ggen_banner_missing_regen",
                    line.trim(),
                    format!(
                        "GENERATED_BANNER_INCOMPLETE: GENERATED banner is missing {}",
                        missing.join(" and ")
                    ),
                ));
            }
        }
    }

    // 4. `assert ... in [0, 1]` anti-vacuity cheat in `.eex` templates (GGEN-TPL-002)
    if filename.ends_with(".eex") {
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with('#') || trimmed.starts_with("<%#") || trimmed.starts_with("%#") {
                continue;
            }
            if eex_assert_in_0_1_re().is_match(line) {
                obs.push(mk_obs(
                    filepath,
                    idx + 1,
                    "ggen_eex_tautology_in_0_1",
                    line.trim(),
                    format!(
                        "ANTI_VACUITY_TAUTOLOGY: '{}' allows both 0 and 1, so a never-firing test still passes",
                        line.trim()
                    ),
                ));
            }
        }
    }

    // 5. `sh:prefixes X:` without matching `sh:declare` in SHACL `.ttl` (GGEN-SHACL-001)
    if filename.ends_with(".ttl") {
        let mut declared: HashSet<String> = HashSet::new();
        for caps in shacl_declare_prefix_re().captures_iter(content) {
            declared.insert(caps[1].to_string());
        }
        // Also handle multi-line `sh:declare [ ... sh:prefix "ap" ... ]` blocks by
        // accepting `sh:prefix "X"` whenever the file contains `sh:declare`.
        if content.contains("sh:declare") {
            for caps in shacl_prefix_lit_re().captures_iter(content) {
                declared.insert(caps[1].to_string());
            }
        }
        let mut flagged: HashSet<String> = HashSet::new();
        for (idx, line) in lines.iter().enumerate() {
            if line.trim_start().starts_with('#') {
                continue;
            }
            for caps in shacl_prefixes_use_re().captures_iter(line) {
                let prefix = caps[1].to_string();
                if !declared.contains(&prefix) && flagged.insert(prefix.clone()) {
                    obs.push(mk_obs(
                        filepath,
                        idx + 1,
                        "ggen_shacl_undeclared_prefix",
                        line.trim(),
                        format!(
                            "SHACL_UNDECLARED_PREFIX: 'sh:prefixes {}:' has no matching sh:declare with sh:prefix \"{}\"",
                            prefix, prefix
                        ),
                    ));
                }
            }
        }
    }

    obs
}

/// Evaluate GGEN-* observations into diagnostics.
///
/// Codes emitted:
///   GGEN-TPL-001   — template variable not produced by paired SPARQL SELECT
///   GGEN-TPL-002   — `.eex` anti-vacuity tautology `assert ... in [0, 1]`
///   GGEN-YIELD-001 — output_file targets pack root (no directory component)
///   GGEN-YIELD-002 — output would land in second-class path (also caught by SRC-001)
///   GGEN-YIELD-004 — competing authority: two manifests claim the same output_file
///   GGEN-YIELD-005 — remote ontology fetch in replay path
///   GGEN-SRC-001   — output_file path contains generated/output/gen segment
///   GGEN-SRC-002   — source file contains DO NOT EDIT / auto-generated banner
///   GGEN-SRC-003   — source file comment instructs LLM/human to treat it as lesser source
///   GGEN-SRC-004   — GENERATED banner missing `Do not edit` / regeneration command
///   GGEN-RQ-001    — `.unbound.rq` copy-paste companion mismatch
///   GGEN-RQ-002    — unbound SELECT variable in `.rq`/`.sparql`
///   GGEN-RQ-003    — incomplete `FILTER (!BOUND(?p_compound))` without `|| ?p_compound != true`
///   GGEN-SHACL-001 — `sh:prefixes X:` without matching `sh:declare` in SHACL `.ttl`
pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        match o.construct.as_str() {
            // ── TPL-001 ───────────────────────────────────────────────────────
            "ggen_template_var_mismatch" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-TPL-001".to_string(),
                    category: "ggen_template".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "TemplateVar(consumed) ⊄ SPARQLVar(projected) → RenderedOutput.silently_wrong".to_string(),
                    blocking: true,
                    required_correction: "Add the missing ?variable to the paired SPARQL SELECT projection, or remove its reference from the template.".to_string(),
                    required_next_proof: "Run `ggen sync` — it must complete without template rendering errors.".to_string(),
                });
            }

            // ── YIELD-001 ─────────────────────────────────────────────────────
            "ggen_layer_violation" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-YIELD-001".to_string(),
                    category: "ggen_yield".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("LAYER_VIOLATION: output_file '{}' targets the pack root, not a consumer path", o.context),
                    forbidden_implication: "PackRoot(output_file) → ConsumerRoot(output_file)".to_string(),
                    blocking: true,
                    required_correction: "Set output_file to a path inside a consumer package root (e.g. packages/foo/src/ or crates/bar/src/).".to_string(),
                    required_next_proof: "Run `ggen sync` — rendered file must land in a consumer package.".to_string(),
                });
            }

            // ── YIELD-004 ─────────────────────────────────────────────────────
            "ggen_competing_authority" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-YIELD-004".to_string(),
                    category: "ggen_yield".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("COMPETING_AUTHORITY: {}", o.context),
                    forbidden_implication: "DualManifest(output_file) → SingleAuthority(output_file)".to_string(),
                    blocking: true,
                    required_correction: "Remove the duplicate output_file declaration from one manifest. Only one ggen.toml may own a given output path.".to_string(),
                    required_next_proof: "Run `ggen sync` — it must complete without competing-authority errors.".to_string(),
                });
            }

            // ── YIELD-005 ─────────────────────────────────────────────────────
            "ggen_remote_fetch" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-YIELD-005".to_string(),
                    category: "ggen_yield".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("REMOTE_FETCH_PROHIBITED: remote ontology URL '{}' enters replay path", o.context),
                    forbidden_implication: "RemoteFetch(ontology) → ReplayDeterminism".to_string(),
                    blocking: true,
                    required_correction: "Replace the remote ontology URL with a local relative path. Remote fetches are non-deterministic across replay runs.".to_string(),
                    required_next_proof: "Verify ggen.toml contains only local ontology file paths.".to_string(),
                });
            }

            // ── SRC-001 (also covers YIELD-002) ──────────────────────────────
            "ggen_second_class_path" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-SRC-001".to_string(),
                    category: "ggen_source".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("SECOND_CLASS_PATH: output_file '{}' contains a generated/output/gen segment", o.context),
                    forbidden_implication: "SecondClassPath(output_file) → FirstClassSource(output_file)".to_string(),
                    blocking: true,
                    required_correction: "Move output_file to a first-class source path — not under generated/, output/, or gen/.".to_string(),
                    required_next_proof: "Run `ggen sync` — rendered source must land at a first-class path.".to_string(),
                });
            }

            // ── SRC-002 ───────────────────────────────────────────────────────
            "ggen_do_not_edit_banner" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-SRC-002".to_string(),
                    category: "ggen_source".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("DO_NOT_EDIT_CASTE: '{}' — ggen-provided source is first-class; this banner is forbidden", o.context.trim()),
                    forbidden_implication: "DONOTEDITBanner(source) → FirstClassSource(source)".to_string(),
                    blocking: true,
                    required_correction: "Remove the DO NOT EDIT / auto-generated banner. Inspect and repair the template if it emits the banner.".to_string(),
                    required_next_proof: "Verify no auto-generated banners remain in the file after re-running ggen sync.".to_string(),
                });
            }

            // ── SRC-003 ───────────────────────────────────────────────────────
            "ggen_lesser_source_comment" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-SRC-003".to_string(),
                    category: "ggen_source".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("SOURCE_CASTE_COMMENT: comment instructs reader to treat file as lesser source: '{}'", o.context.trim()),
                    forbidden_implication: "LesserSourceComment(source) → FirstClassSource(source)".to_string(),
                    blocking: true,
                    required_correction: "Remove the comment. All ggen-rendered source is first-class and may be inspected, reasoned over, and repaired.".to_string(),
                    required_next_proof: "Verify the comment is removed. If it was emitted by the template, fix the .tera seed.".to_string(),
                });
            }

            // ── RQ-001 ────────────────────────────────────────────────────────
            "ggen_unbound_companion_mismatch" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-RQ-001".to_string(),
                    category: "ggen_sparql".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "CopyPastedUnboundCompanion => CorrectGateComplement".to_string(),
                    blocking: true,
                    required_correction: "Update the `.unbound.rq` header citation and query predicates to match its paired gate query.".to_string(),
                    required_next_proof: "Verify the `.unbound.rq` query matches its paired `gates/<stem>.rq` and returns 0 rows on valid ontology.".to_string(),
                });
            }

            // ── RQ-002 ────────────────────────────────────────────────────────
            "ggen_unbound_select_var" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-RQ-002".to_string(),
                    category: "ggen_sparql".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "UnboundSelectVar => ProjectedColumn".to_string(),
                    blocking: true,
                    required_correction: "Bind the projected variable in the WHERE clause or remove it from the SELECT list.".to_string(),
                    required_next_proof: "Re-run the SPARQL gate and confirm every SELECT variable is bound in WHERE.".to_string(),
                });
            }

            // ── RQ-003 ────────────────────────────────────────────────────────
            "ggen_incomplete_compound_filter" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-RQ-003".to_string(),
                    category: "ggen_sparql".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "NotBoundOnly(compound) => LeafTaskOnly".to_string(),
                    blocking: true,
                    required_correction: "Change `FILTER (!BOUND(?p_compound))` to `FILTER (!BOUND(?p_compound) || ?p_compound != true)`.".to_string(),
                    required_next_proof: "Run the unbound gate against a fixture with `ap:compound false` and confirm it still fires.".to_string(),
                });
            }

            // ── SRC-004 ───────────────────────────────────────────────────────
            "ggen_banner_missing_regen" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-SRC-004".to_string(),
                    category: "ggen_source".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "BareGeneratedBanner => ReproducibleGenerationContract".to_string(),
                    blocking: true,
                    required_correction: "Include both `Do not edit` and the regeneration command (e.g. `./bin/manufacture`) in the GENERATED banner.".to_string(),
                    required_next_proof: "Inspect the regenerated output header and confirm both `Do not edit` and regeneration command appear.".to_string(),
                });
            }

            // ── TPL-002 ───────────────────────────────────────────────────────
            "ggen_eex_tautology_in_0_1" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-TPL-002".to_string(),
                    category: "ggen_template".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "AssertInZeroOrOne => AntiVacuityProof".to_string(),
                    blocking: true,
                    required_correction: "Assert the exact expected firing count (e.g. `assert killed.fired == 1` or `>= 1`), never `in [0, 1]`.".to_string(),
                    required_next_proof: "Mutate the kill harness to skip firing and confirm the anti-vacuity test fails.".to_string(),
                });
            }

            // ── SHACL-001 ─────────────────────────────────────────────────────
            "ggen_shacl_undeclared_prefix" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-SHACL-001".to_string(),
                    category: "ggen_shacl".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "BareShaclPrefixesRef => ValidShaclSparqlConstraint".to_string(),
                    blocking: true,
                    required_correction: "Add an `sh:declare [ sh:prefix \"X\" ; sh:namespace \"...\" ]` entry matching `sh:prefixes X:`.".to_string(),
                    required_next_proof: "Validate the SHACL graph with pySHACL / Jena SHACL without undeclared prefix warnings.".to_string(),
                });
            }

            _ => {}
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_unbound_companion_citation_mismatch() {
        let content = r#"PREFIX ap: <https://w3id.org/ash-pplan#>
# INVERTED COMPANION to gates/011_transformers.rq. ZERO ROWS IS THE PASS CONDITION.
SELECT ?subject ?missing_property WHERE {
  ?ext a ap:DslExtension ; ap:dslTransformer ?subject .
  OPTIONAL { ?subject ap:name ?n }
  FILTER (!BOUND(?n))
  BIND("ap:name" AS ?missing_property)
}
"#;
        let obs = scan_for_ggen_hygiene("priv/ggen/ash-pplan-dsl-pack/verify/012_verifiers.unbound.rq", content);
        let diags = evaluate(&obs);
        assert!(diags.iter().any(|d| d.code == "GGEN-RQ-001" && d.message.contains("011_transformers")));
        assert!(diags.iter().any(|d| d.code == "GGEN-RQ-001" && d.message.contains("ap:dslTransformer")));
    }

    #[test]
    fn allows_matching_unbound_companion() {
        let content = r#"PREFIX ap: <https://w3id.org/ash-pplan#>
# INVERTED COMPANION to gates/012_verifiers.rq. ZERO ROWS IS THE PASS CONDITION.
SELECT ?subject ?missing_property WHERE {
  ?ext a ap:DslExtension ; ap:dslVerifier ?subject .
  OPTIONAL { ?subject ap:name ?n }
  FILTER (!BOUND(?n))
  BIND("ap:name" AS ?missing_property)
}
"#;
        let obs = scan_for_ggen_hygiene("priv/ggen/ash-pplan-dsl-pack/verify/012_verifiers.unbound.rq", content);
        let diags = evaluate(&obs);
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    }

    #[test]
    fn detects_unbound_select_variable() {
        let content = r#"PREFIX sg: <https://w3id.org/ash-pplan/standing#>
SELECT DISTINCT ?s ?name ?grants_do WHERE {
  ?c a sg:Ceiling ; sg:ceilingName ?name ; sg:grantsDo ?grants_do .
}
ORDER BY ?name
"#;
        let obs = scan_for_ggen_hygiene("priv/ggen/ash-pplan-standing-pack/gates/040_ceilings.rq", content);
        let diags = evaluate(&obs);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "GGEN-RQ-002");
        assert!(diags[0].message.contains("?s"));
    }

    #[test]
    fn allows_bound_select_variables_and_as_expr() {
        let content = r#"PREFIX sg: <https://w3id.org/ash-pplan/standing#>
SELECT DISTINCT ?name (STR(?grants_do) AS ?grants_str) WHERE {
  ?c a sg:Ceiling ; sg:ceilingName ?name ; sg:grantsDo ?grants_do .
}
"#;
        let obs = scan_for_ggen_hygiene("priv/ggen/ash-pplan-standing-pack/gates/040_ceilings.rq", content);
        let diags = evaluate(&obs);
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    }

    #[test]
    fn detects_incomplete_compound_filter() {
        let content = r#"PREFIX ap: <https://w3id.org/ash-pplan#>
SELECT ?subject ?missing_property WHERE {
  ?subject a ap:Task .
  OPTIONAL { ?subject ap:compound ?p_compound }
  FILTER (!BOUND(?p_compound))
  OPTIONAL { ?subject ap:requiresCapability ?p_cap }
  FILTER (!BOUND(?p_cap))
  BIND("ap:requiresCapability" AS ?missing_property)
}
"#;
        let obs = scan_for_ggen_hygiene("priv/ggen/ash-pplan-workflow-pack/verify/070_tasks.unbound.rq", content);
        let diags = evaluate(&obs);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "GGEN-RQ-003");
    }

    #[test]
    fn allows_complete_compound_filter() {
        let content = r#"PREFIX ap: <https://w3id.org/ash-pplan#>
SELECT ?subject ?missing_property WHERE {
  ?subject a ap:Task .
  OPTIONAL { ?subject ap:compound ?p_compound }
  FILTER (!BOUND(?p_compound) || ?p_compound != true)
  OPTIONAL { ?subject ap:requiresCapability ?p_cap }
  FILTER (!BOUND(?p_cap))
  BIND("ap:requiresCapability" AS ?missing_property)
}
"#;
        let obs = scan_for_ggen_hygiene("priv/ggen/ash-pplan-workflow-pack/verify/070_tasks.unbound.rq", content);
        let diags = evaluate(&obs);
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    }

    #[test]
    fn detects_generated_banners_missing_do_not_edit_or_regen() {
        let tla = r"\* GENERATED by ggen_igniter from packs/ash-pplan-protocol-court-pack/ontology.ttl.";
        let obs_tla = scan_for_ggen_hygiene("JobLeaseProtocol.tla", tla);
        let diags_tla = evaluate(&obs_tla);
        assert_eq!(diags_tla.len(), 1);
        assert_eq!(diags_tla[0].code, "GGEN-SRC-004");
        assert!(diags_tla[0].message.contains("Do not edit"));
        assert!(diags_tla[0].message.contains("bin/manufacture"));

        let exs = "# GENERATED by ggen_igniter from ontology.ttl. Do not edit.\n";
        let obs_exs = scan_for_ggen_hygiene("JobLeaseProtocol_transitions.exs", exs);
        let diags_exs = evaluate(&obs_exs);
        assert_eq!(diags_exs.len(), 1);
        assert_eq!(diags_exs[0].code, "GGEN-SRC-004");
        assert!(!diags_exs[0].message.contains("Do not edit"));
        assert!(diags_exs[0].message.contains("bin/manufacture"));
    }

    #[test]
    fn allows_complete_generated_banner_and_provenance_header() {
        let clean = "# GENERATED by ggen_igniter from ontology.ttl. Do not edit.\n# Regenerate with ./bin/manufacture-protocol-court\n";
        assert!(evaluate(&scan_for_ggen_hygiene("JobLeaseProtocol_transitions.exs", clean)).is_empty());

        let provenance = "# GENERATED-PROVENANCE: real-file copy of canonical ontology.ttl\n";
        assert!(evaluate(&scan_for_ggen_hygiene("priv/ggen/pack/ontology.ttl", provenance)).is_empty());
    }

    #[test]
    fn detects_eex_assert_in_0_1_and_allows_exact_assert() {
        let bad = "    assert killed.fired in [0, 1]\n";
        let diags = evaluate(&scan_for_ggen_hygiene("kill_matrix.exs.eex", bad));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "GGEN-TPL-002");

        let good = "    assert killed.fired == 1\n";
        assert!(evaluate(&scan_for_ggen_hygiene("kill_matrix.exs.eex", good)).is_empty());
    }

    #[test]
    fn detects_shacl_prefixes_without_declare() {
        let bad = r#"@prefix ap: <https://w3id.org/ash-pplan#> .
@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:example:1> sh:prefixes ap: ;
    sh:select "SELECT $this WHERE { $this ap:sourceTerm ?v }" .
"#;
        let diags = evaluate(&scan_for_ggen_hygiene("ontology/shapes.ttl", bad));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "GGEN-SHACL-001");
        assert!(diags[0].message.contains("ap"));
    }

    #[test]
    fn allows_shacl_prefixes_with_matching_declare() {
        let good = r#"@prefix ap: <https://w3id.org/ash-pplan#> .
@prefix sh: <http://www.w3.org/ns/shacl#> .
ap: sh:declare [
    sh:prefix "ap" ;
    sh:namespace "https://w3id.org/ash-pplan#" ;
] .
<urn:example:1> sh:prefixes ap: ;
    sh:select "SELECT $this WHERE { $this ap:sourceTerm ?v }" .
"#;
        let diags = evaluate(&scan_for_ggen_hygiene("ontology/shapes.ttl", good));
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    }
}
}

pub mod hollow {
use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

/// Patterns that indicate a hollow implementation masquerading as real code.
/// Each entry: (pattern, diagnostic_code, message, blocking)
///
/// `Ok(None)` and `Ok(Some(vec![]))` are CANDIDATE (non-blocking): legitimate
/// LSP handlers return these for optional or empty-result methods. They require
/// review but do not block the gate. `unimplemented!()`, `todo!()`, and
/// `panic!`-as-stub patterns ARE blocking — they are never valid in admission.
const HOLLOW_PATTERNS: &[(&str, &str, &str, bool)] = &[
    (
        "unimplemented!()",
        "ANTI-LLM-HOLLOW-001",
        "unimplemented!() is a placeholder — hollow by law",
        true,
    ),
    ("todo!()", "ANTI-LLM-HOLLOW-002", "todo!() is a placeholder — hollow by law", true),
    ("todo!(\"", "ANTI-LLM-HOLLOW-002", "todo!() is a placeholder — hollow by law", true),
    (
        "panic!(\"not implemented\")",
        "ANTI-LLM-HOLLOW-003",
        "panic-as-stub detected — hollow by law",
        true,
    ),
    ("panic!(\"TODO\")", "ANTI-LLM-HOLLOW-003", "panic-as-stub detected — hollow by law", true),
    (
        "// TODO:",
        "ANTI-LLM-HOLLOW-004",
        "TODO comment is a placeholder — implement or formally refuse",
        true,
    ),
    (
        "// FIXME:",
        "ANTI-LLM-HOLLOW-005",
        "FIXME comment is a placeholder — implement or formally refuse",
        true,
    ),
    ("// PLACEHOLDER", "ANTI-LLM-HOLLOW-006", "PLACEHOLDER comment — hollow by law", true),
    // CANDIDATE (non-blocking): legitimate LSP handlers return these for optional results.
    (
        "Ok(Some(vec![]))",
        "ANTI-LLM-HOLLOW-007",
        "LSP handler returning empty vec — verify not a hollow stub",
        false,
    ),
    (
        "Ok(None)",
        "ANTI-LLM-HOLLOW-008",
        "LSP handler returning None unconditionally — verify not a stub",
        false,
    ),
    (
        "unreachable!()",
        "ANTI-LLM-HOLLOW-009",
        "unreachable!() in reachable code path — review if genuine",
        true,
    ),
    (
        "Box::new(|| {})",
        "ANTI-LLM-HOLLOW-010",
        "Empty closure boxed as implementation — hollow by law",
        true,
    ),
    // HOLLOW-013: false-success return — empty vec masked as valid LSP response (blocking).
    // HOLLOW-014 is reserved for `.unwrap_or([0xFF...])`.
    (
        "Ok(vec![])",
        "ANTI-LLM-HOLLOW-013",
        "LSP handler returning Ok(vec![]) — empty success is a false-success stub",
        true,
    ),
];

/// TypeScript/JS hollow patterns → ANTI-LLM-HOLLOW-011
const TS_HOLLOW_PATTERNS: &[(&str, &str, bool)] = &[
    (
        "throw new Error('TODO')",
        "TypeScript TODO throw — hollow by law",
        true,
    ),
    (
        "throw new Error(\"TODO\")",
        "TypeScript TODO throw — hollow by law",
        true,
    ),
    (
        "throw new Error('not implemented')",
        "TypeScript not-implemented throw — hollow by law",
        true,
    ),
    (
        "throw new Error(\"not implemented\")",
        "TypeScript not-implemented throw — hollow by law",
        true,
    ),
    (
        "throw new Error('FIXME')",
        "TypeScript FIXME throw — hollow by law",
        true,
    ),
    (
        "throw new Error(\"FIXME\")",
        "TypeScript FIXME throw — hollow by law",
        true,
    ),
    (
        "// TODO: implement",
        "TypeScript TODO comment — hollow by law",
        true,
    ),
    (
        "/* PLACEHOLDER */",
        "TypeScript PLACEHOLDER comment — hollow by law",
        true,
    ),
];

/// Tera template hollow patterns → ANTI-LLM-HOLLOW-012
const TERA_HOLLOW_PATTERNS: &[(&str, &str, bool)] = &[
    ("{# TODO #}", "Tera TODO comment — hollow by law", true),
    ("{# PLACEHOLDER #}", "Tera PLACEHOLDER comment — hollow by law", true),
    ("{# FIXME #}", "Tera FIXME comment — hollow by law", true),
];

/// Elixir silent-swallow patterns → ANTI-LLM-HOLLOW-015
const ELIXIR_HOLLOW_PATTERNS: &[(&str, &str, bool)] = &[
    (
        "rescue _ -> :ok",
        "Elixir silent rescue swallow (`rescue _ -> :ok`) — hollow by law",
        true,
    ),
    (
        "catch _, _ -> :ok",
        "Elixir silent catch swallow (`catch _, _ -> :ok`) — hollow by law",
        true,
    ),
];

fn make_hollow_obs(filepath: &str, line_num: usize, pattern: &str, line: &str) -> Observation {
    Observation {
        file_path: filepath.to_string(),
        start_byte: 0,
        end_byte: 0,
        line: line_num,
        column: 1,
        kind: "hollow_smell".to_string(),
        construct: pattern.to_string(),
        context: line.to_string(),
        message: format!("Hollow pattern '{}' detected on line {}", pattern, line_num),
    }
}

/// Scan TypeScript/JS files for HOLLOW-011 patterns.
pub fn scan_for_hollow_ts(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    for (line_idx, line) in content.lines().enumerate() {
        let line_num = line_idx + 1;
        for (pattern, _msg, _blocking) in TS_HOLLOW_PATTERNS {
            if line.contains(pattern) {
                obs.push(make_hollow_obs(filepath, line_num, pattern, line));
            }
        }
    }
    obs.sort_by_key(|o| o.line);
    obs
}

/// Scan Tera template files for HOLLOW-012 patterns.
pub fn scan_for_hollow_tera(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    for (line_idx, line) in content.lines().enumerate() {
        let line_num = line_idx + 1;
        for (pattern, _msg, _blocking) in TERA_HOLLOW_PATTERNS {
            if line.contains(pattern) {
                obs.push(make_hollow_obs(filepath, line_num, pattern, line));
            }
        }
    }
    obs.sort_by_key(|o| o.line);
    obs
}

/// Strip `#` line comments and double-quoted string literal contents from Elixir
/// source while preserving `#{...}` interpolation code and newlines so byte
/// offsets map cleanly to 1-based line numbers.
pub(crate) fn strip_elixir_comments_and_strings(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    let mut in_string = false;
    let mut escape = false;
    let mut interp_depth: usize = 0;

    for line in content.split('\n') {
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if in_string && interp_depth == 0 {
                if escape {
                    escape = false;
                } else if b == b'\\' {
                    escape = true;
                } else if b == b'#' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    interp_depth = 1;
                    out.push(' ');
                    i += 2;
                    continue;
                } else if b == b'"' {
                    in_string = false;
                    out.push('"');
                }
                i += 1;
                continue;
            }
            if interp_depth > 0 {
                if b == b'{' {
                    interp_depth += 1;
                } else if b == b'}' {
                    interp_depth -= 1;
                    if interp_depth == 0 {
                        out.push(' ');
                        i += 1;
                        continue;
                    }
                }
            } else if b == b'#' {
                break;
            } else if b == b'"' {
                in_string = true;
                out.push('"');
                i += 1;
                continue;
            }
            let ch = line[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
        out.push('\n');
    }
    if !content.ends_with('\n') && out.ends_with('\n') {
        out.pop();
    }
    out
}

fn byte_offset_to_line(text: &str, byte_offset: usize) -> usize {
    let clamped = byte_offset.min(text.len());
    text[..clamped].bytes().filter(|&b| b == b'\n').count() + 1
}

/// Scan Elixir (`.ex`/`.exs`) files for silent-swallow and error-masking patterns:
/// - `ANTI-LLM-HOLLOW-015`: `rescue _[name] -> :ok` / `catch _[name], _[name] -> :ok`
/// - `ANTI-LLM-HOLLOW-017`: broad untyped `rescue`/`catch` returning `%{}`/`[]`/`nil`/`false`
/// - `ANTI-LLM-HOLLOW-018`: broad untyped `rescue`/`catch` returning HTTP `400`/`401` or `:unauthorized`/`:bad_request`
/// - `ANTI-LLM-HOLLOW-019`: `handle_info`/`handle_call` matching `:port_closed`/`:corrupt_*` returning `{:noreply, ...}`
/// - `ANTI-LLM-HOLLOW-021`: `def init(` `try/rescue/catch` returning `{:ok, empty}`
pub fn scan_for_hollow_elixir(filepath: &str, content: &str) -> Vec<Observation> {
    if !(filepath.ends_with(".ex") || filepath.ends_with(".exs")) {
        return Vec::new();
    }

    static RE_RESCUE_OK: OnceLock<Regex> = OnceLock::new();
    static RE_CATCH_OK: OnceLock<Regex> = OnceLock::new();
    static RE_RESCUE_EMPTY: OnceLock<Regex> = OnceLock::new();
    static RE_CATCH_EMPTY: OnceLock<Regex> = OnceLock::new();
    static RE_RESCUE_UNTYPED: OnceLock<Regex> = OnceLock::new();
    static RE_CATCH_UNTYPED: OnceLock<Regex> = OnceLock::new();
    static RE_OK_EMPTY: OnceLock<Regex> = OnceLock::new();

    let re_rescue_ok = RE_RESCUE_OK.get_or_init(|| {
        Regex::new(r"\brescue\s+_[a-zA-Z0-9_]*\s*->\s*:ok\b").expect("static regex: rescue ok")
    });
    let re_catch_ok = RE_CATCH_OK.get_or_init(|| {
        Regex::new(r"\bcatch\s+_[a-zA-Z0-9_]*\s*,\s*_[a-zA-Z0-9_]*\s*->\s*:ok\b")
            .expect("static regex: catch ok")
    });
    let re_rescue_empty = RE_RESCUE_EMPTY.get_or_init(|| {
        Regex::new(r"\brescue\s+(?:_[a-zA-Z0-9_]*|[a-z][a-zA-Z0-9_]*)\s*->\s*(%\{\}|\[\]|nil\b|false\b)")
            .expect("static regex: rescue empty")
    });
    let re_catch_empty = RE_CATCH_EMPTY.get_or_init(|| {
        Regex::new(r"\bcatch\s+(?:_[a-zA-Z0-9_]*|[a-z][a-zA-Z0-9_]*)\s*,\s*(?:_[a-zA-Z0-9_]*|[a-z][a-zA-Z0-9_]*)\s*->\s*(%\{\}|\[\]|nil\b|false\b)")
            .expect("static regex: catch empty")
    });
    let re_rescue_untyped = RE_RESCUE_UNTYPED.get_or_init(|| {
        Regex::new(r"\brescue\s+(?:_[a-zA-Z0-9_]*|[a-z][a-zA-Z0-9_]*)\s*->")
            .expect("static regex: rescue untyped")
    });
    let re_catch_untyped = RE_CATCH_UNTYPED.get_or_init(|| {
        Regex::new(r"\bcatch\s+(?:_[a-zA-Z0-9_]*|[a-z][a-zA-Z0-9_]*)\s*,\s*(?:_[a-zA-Z0-9_]*|[a-z][a-zA-Z0-9_]*)\s*->")
            .expect("static regex: catch untyped")
    });
    let re_ok_empty = RE_OK_EMPTY.get_or_init(|| {
        Regex::new(r"\{:ok,\s*(%\{\}|\[\]|nil\b)").expect("static regex: ok empty")
    });

    let orig_lines: Vec<&str> = content.lines().collect();
    let stripped = strip_elixir_comments_and_strings(content);
    let stripped_lines: Vec<&str> = stripped.lines().collect();
    let mut obs = Vec::new();

    // HOLLOW-015: rescue _* -> :ok / catch _*, _* -> :ok
    for m in re_rescue_ok.find_iter(&stripped) {
        let line_num = byte_offset_to_line(&stripped, m.start());
        let ctx = orig_lines.get(line_num.saturating_sub(1)).copied().unwrap_or("");
        obs.push(make_hollow_obs(filepath, line_num, "rescue _ -> :ok", ctx));
    }
    for m in re_catch_ok.find_iter(&stripped) {
        let line_num = byte_offset_to_line(&stripped, m.start());
        let ctx = orig_lines.get(line_num.saturating_sub(1)).copied().unwrap_or("");
        obs.push(make_hollow_obs(filepath, line_num, "catch _, _ -> :ok", ctx));
    }

    // HOLLOW-017: broad untyped rescue/catch returning %{} / [] / nil / false
    for m in re_rescue_empty.find_iter(&stripped) {
        let line_num = byte_offset_to_line(&stripped, m.start());
        let ctx = orig_lines.get(line_num.saturating_sub(1)).copied().unwrap_or("");
        obs.push(make_hollow_obs(filepath, line_num, "elixir_hollow_017", ctx));
    }
    for m in re_catch_empty.find_iter(&stripped) {
        let line_num = byte_offset_to_line(&stripped, m.start());
        let ctx = orig_lines.get(line_num.saturating_sub(1)).copied().unwrap_or("");
        obs.push(make_hollow_obs(filepath, line_num, "elixir_hollow_017", ctx));
    }

    // HOLLOW-018: broad untyped rescue/catch returning HTTP 400/401 or :unauthorized/:bad_request
    let has_http_mask = |slice: &str| -> bool {
        static RE_HTTP_MASK: OnceLock<Regex> = OnceLock::new();
        let re = RE_HTTP_MASK.get_or_init(|| {
            Regex::new(r"(?:\b400\b|\b401\b|:unauthorized\b|:bad_request\b)")
                .expect("static regex: http mask")
        });
        re.is_match(slice)
    };
    let clause_body_after_arrow = |start_byte: usize| -> &str {
        let tail = &stripped[start_byte..];
        let mut end = 0usize;
        for (idx, line) in tail.split('\n').enumerate() {
            if idx > 0 {
                let t = line.trim();
                if t == "end"
                    || t.starts_with("rescue")
                    || t.starts_with("catch")
                    || t.starts_with("after")
                    || t.starts_with("else")
                    || t.starts_with("def ")
                    || t.starts_with("defp ")
                    || idx >= 5
                {
                    break;
                }
            }
            end += line.len() + 1;
        }
        &tail[..end.min(tail.len())]
    };
    for m in re_rescue_untyped
        .find_iter(&stripped)
        .chain(re_catch_untyped.find_iter(&stripped))
    {
        let body = clause_body_after_arrow(m.end());
        if has_http_mask(body) {
            let line_num = byte_offset_to_line(&stripped, m.start());
            let ctx = orig_lines.get(line_num.saturating_sub(1)).copied().unwrap_or("");
            obs.push(make_hollow_obs(filepath, line_num, "elixir_hollow_018", ctx));
        }
    }

    // HOLLOW-019: handle_info/handle_call matching :port_closed/:corrupt_* returning {:noreply, ...}
    for (idx, sline) in stripped_lines.iter().enumerate() {
        let t = sline.trim_start();
        if (t.starts_with("def handle_info(") || t.starts_with("def handle_call("))
            && (t.contains(":port_closed") || t.contains(":corrupt_"))
        {
            for (offset, bline) in stripped_lines[idx..].iter().take(15).enumerate() {
                if offset > 0 {
                    let bt = bline.trim_start();
                    if bt.starts_with("def ") || bt.starts_with("defp ") || bt.starts_with("@impl") {
                        break;
                    }
                }
                if bline.contains("{:noreply,") {
                    let line_num = idx + 1;
                    let ctx = orig_lines.get(idx).copied().unwrap_or("");
                    obs.push(make_hollow_obs(filepath, line_num, "elixir_hollow_019", ctx));
                    break;
                }
            }
        }
    }

    // HOLLOW-021: def init( with try/rescue/catch returning {:ok, empty}
    for (idx, sline) in stripped_lines.iter().enumerate() {
        let t = sline.trim_start();
        if t.starts_with("def init(") || t.starts_with("defp init(") {
            let mut has_try = false;
            let mut saw_rescue_or_catch = false;
            for (offset, bline) in stripped_lines[idx..].iter().take(40).enumerate() {
                let bt = bline.trim_start();
                if offset > 0
                    && (bt.starts_with("def ") || bt.starts_with("defp ") || bt.starts_with("@impl"))
                {
                    break;
                }
                if bt.contains("try do") || bt == "try" {
                    has_try = true;
                }
                if has_try
                    && (bt.starts_with("rescue")
                        || bt.starts_with("catch")
                        || bt.contains(" rescue ")
                        || bt.contains(" catch "))
                {
                    saw_rescue_or_catch = true;
                }
                if saw_rescue_or_catch && re_ok_empty.is_match(bline) {
                    let line_num = idx + 1;
                    let ctx = orig_lines.get(idx).copied().unwrap_or("");
                    obs.push(make_hollow_obs(filepath, line_num, "elixir_hollow_021", ctx));
                    break;
                }
            }
        }
    }

    obs.sort_by_key(|o| o.line);
    obs
}

/// Scan Rust source for `let _ = ...try_*(` error-swallowing statements
/// (including `let _ = self.try_*`, `let _ = expr.try_*`, and `let _ = try_*`).
///
/// Emits observations with construct `"let_underscore_try_swallow"`, mapped to
/// blocking `ANTI-LLM-HOLLOW-016` in `evaluate`.
pub fn scan_for_silent_try_swallow(filepath: &str, content: &str) -> Vec<Observation> {
    if !filepath.ends_with(".rs") {
        return Vec::new();
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"\blet\s+_\s*=\s*(?:[A-Za-z_][A-Za-z0-9_]*\.)*try_[A-Za-z0-9_]+\s*\(")
            .expect("invalid static regex: silent try swallow")
    });
    let mut obs = Vec::new();
    for (line_idx, line) in content.lines().enumerate() {
        let code = strip_rust_line_comment(line);
        if let Some(m) = re.find(code) {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: m.start(),
                end_byte: m.end(),
                line: line_idx + 1,
                column: m.start() + 1,
                kind: "hollow_smell".to_string(),
                construct: "let_underscore_try_swallow".to_string(),
                context: line.to_string(),
                message: format!(
                    "Silent discard of fallible try_* call '{}' on line {}",
                    m.as_str().trim(),
                    line_idx + 1
                ),
            });
        }
    }
    obs.sort_by_key(|o| o.line);
    obs
}

/// Strip a trailing `//` line comment outside of string literals.
fn strip_rust_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_string = false;
    let mut escape = false;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            return &line[..i];
        }
        i += 1;
    }

    line
}

/// Find 1-based line numbers where a Rust function body unconditionally returns `Ok(None)`
/// (only optional `let _... = ...;` statements and a single `Ok(None)` / `return Ok(None);`).
fn find_unconditional_ok_none_lines(content: &str) -> HashSet<usize> {
    let mut flagged = HashSet::new();
    let bytes = content.as_bytes();
    let mut i = 0;
    let mut line = 1usize;
    let mut in_string = false;
    let mut in_line_comment = false;
    let mut escape = false;

    while i < bytes.len() {
        let b = bytes[i];

        if b == b'\n' {
            line += 1;
            in_line_comment = false;
            i += 1;
            continue;
        }

        if in_line_comment {
            i += 1;
            continue;
        }

        if in_string {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }

        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            in_line_comment = true;
            i += 2;
            continue;
        }

        if b == b'"' {
            in_string = true;
            i += 1;
            continue;
        }

        // Look for keyword `fn` at an identifier boundary.
        let prev_is_ident = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        let next_is_ws = i + 2 < bytes.len() && bytes[i + 2].is_ascii_whitespace();
        if !prev_is_ident && b == b'f' && i + 1 < bytes.len() && bytes[i + 1] == b'n' && next_is_ws {
            // Scan forward to `{` (body start) or `;` (bodyless trait signature).
            let mut j = i + 2;
            let mut j_line = line;
            let mut j_str = false;
            let mut j_cmt = false;
            let mut j_esc = false;
            let mut body_start = None;
            let mut body_start_line = line;
            let mut paren_depth = 0usize;

            while j < bytes.len() {
                let c = bytes[j];
                if c == b'\n' {
                    j_line += 1;
                    j_cmt = false;
                    j += 1;
                    continue;
                }
                if j_cmt {
                    j += 1;
                    continue;
                }
                if j_str {
                    if j_esc {
                        j_esc = false;
                    } else if c == b'\\' {
                        j_esc = true;
                    } else if c == b'"' {
                        j_str = false;
                    }
                    j += 1;
                    continue;
                }
                if c == b'/' && j + 1 < bytes.len() && bytes[j + 1] == b'/' {
                    j_cmt = true;
                    j += 2;
                    continue;
                }
                if c == b'"' {
                    j_str = true;
                    j += 1;
                    continue;
                }
                if c == b'(' {
                    paren_depth += 1;
                } else if c == b')' {
                    paren_depth = paren_depth.saturating_sub(1);
                } else if c == b';' && paren_depth == 0 {
                    break;
                } else if c == b'{' && paren_depth == 0 {
                    body_start = Some(j + 1);
                    body_start_line = j_line;
                    break;
                }
                j += 1;
            }

            if let Some(start) = body_start {
                // Find matching `}`.
                let mut k = start;
                let mut depth = 1usize;
                let mut k_str = false;
                let mut k_cmt = false;
                let mut k_esc = false;
                let mut body_end = None;

                while k < bytes.len() {
                    let c = bytes[k];
                    if c == b'\n' {
                        k_cmt = false;
                        k += 1;
                        continue;
                    }
                    if k_cmt {
                        k += 1;
                        continue;
                    }
                    if k_str {
                        if k_esc {
                            k_esc = false;
                        } else if c == b'\\' {
                            k_esc = true;
                        } else if c == b'"' {
                            k_str = false;
                        }
                        k += 1;
                        continue;
                    }
                    if c == b'/' && k + 1 < bytes.len() && bytes[k + 1] == b'/' {
                        k_cmt = true;
                        k += 2;
                        continue;
                    }
                    if c == b'"' {
                        k_str = true;
                        k += 1;
                        continue;
                    }
                    if c == b'{' {
                        depth += 1;
                    } else if c == b'}' {
                        depth -= 1;
                        if depth == 0 {
                            body_end = Some(k);
                            break;
                        }
                    }
                    k += 1;
                }

                if let Some(end) = body_end {
                    let body = &content[start..end];
                    if let Some(rel_line) = body_is_unconditional_ok_none(body) {
                        flagged.insert(body_start_line + rel_line);
                    }
                }
            }
        }

        i += 1;
    }

    flagged
}

/// If `body` contains only optional `let _... = ...;` statements and a single
/// `Ok(None)` or `return Ok(None);`, returns the 0-based line offset of `Ok(None)`.
fn body_is_unconditional_ok_none(body: &str) -> Option<usize> {
    let cleaned: String = body
        .lines()
        .map(strip_rust_line_comment)
        .collect::<Vec<_>>()
        .join("\n");

    let mut meaningful: Vec<&str> = Vec::new();
    for stmt in cleaned.split(';') {
        let s = stmt.trim();
        if s.is_empty() {
            continue;
        }
        if is_ignored_binding_stmt(s) {
            continue;
        }
        meaningful.push(s);
    }

    if meaningful.len() != 1 {
        return None;
    }

    let expr = meaningful[0]
        .strip_prefix("return")
        .map(str::trim)
        .filter(|rest| !rest.is_empty() && meaningful[0].as_bytes().get(6).is_some_and(|b| b.is_ascii_whitespace()))
        .unwrap_or(meaningful[0]);

    if expr == "Ok(None)" {
        for (idx, line) in body.lines().enumerate() {
            if strip_rust_line_comment(line).contains("Ok(None)") {
                return Some(idx);
            }
        }
    }

    None
}

fn is_ignored_binding_stmt(stmt: &str) -> bool {
    let Some(rest) = stmt.strip_prefix("let") else {
        return false;
    };
    if !rest.starts_with(char::is_whitespace) {
        return false;
    }
    let rest = rest.trim_start();
    let Some((lhs, _rhs)) = rest.split_once('=') else {
        return false;
    };
    let lhs = lhs.trim();
    lhs == "_"
        || (lhs.starts_with('_')
            && lhs.bytes().skip(1).all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

/// Returns `true` when `lines[line_idx]` contains a hollow `unreachable!` call:
/// - bare `unreachable!()`
/// - empty `unreachable!("")`
/// - stub message (`todo`, `fixme`, `not implemented`, `placeholder`, `stub`, `unimplemented`)
/// - non-documented / non-string-literal argument
///
/// Documented invariant forms like `unreachable!("explicit invariant...")` return `false`.
fn is_hollow_unreachable_line(lines: &[&str], line_idx: usize) -> bool {
    let code = strip_rust_line_comment(lines[line_idx]);
    let Some(pos) = code.find("unreachable!(") else {
        return false;
    };

    let after_open = &code[pos + "unreachable!(".len()..];
    let mut combined = after_open.to_string();
    // Look ahead up to 2 lines to inspect multiline `unreachable!(\n "reason"\n)`.
    if !combined.contains(')') {
        for extra in lines.iter().skip(line_idx + 1).take(2) {
            combined.push(' ');
            combined.push_str(strip_rust_line_comment(extra));
            if combined.contains(')') {
                break;
            }
        }
    }

    let arg = combined.trim_start();
    if arg.starts_with(')') {
        // Bare `unreachable!()`.
        return true;
    }

    if let Some(str_rest) = arg.strip_prefix('"') {
        let mut msg = String::new();
        let mut escape = false;
        let mut closed = false;
        for ch in str_rest.chars() {
            if escape {
                msg.push(ch);
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                closed = true;
                break;
            } else {
                msg.push(ch);
            }
        }

        if !closed {
            return true;
        }

        let trimmed = msg.trim();
        if trimmed.is_empty() {
            return true;
        }

        let lower = trimmed.to_ascii_lowercase();
        let is_stub_msg = lower.contains("todo")
            || lower.contains("fixme")
            || lower.contains("not implemented")
            || lower.contains("placeholder")
            || lower.contains("unimplemented")
            || lower == "stub";
        return is_stub_msg;
    }

    true
}

/// Scan Rust source line-by-line for hollow implementation patterns.
///
/// Called from `engine::scan_file` for `.rs` files, producing observations
/// whose `context` field is the raw source line. `hollow::evaluate` then
/// matches `HOLLOW_PATTERNS` against those observations.
pub fn scan_for_hollow(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    let unconditional_ok_none = find_unconditional_ok_none_lines(content);

    for (line_idx, line) in lines.iter().enumerate() {
        let line_num = line_idx + 1;
        let trimmed = line.trim_start();

        for (pattern, code, _msg, _blocking) in HOLLOW_PATTERNS {
            match *code {
                "ANTI-LLM-HOLLOW-008" => {
                    if unconditional_ok_none.contains(&line_num) {
                        obs.push(make_hollow_obs(filepath, line_num, pattern, line));
                    }
                }
                "ANTI-LLM-HOLLOW-009" => {
                    if !trimmed.starts_with("//") && is_hollow_unreachable_line(&lines, line_idx) {
                        obs.push(make_hollow_obs(filepath, line_num, pattern, line));
                    }
                }
                _ => {
                    if line.contains(pattern) {
                        obs.push(make_hollow_obs(filepath, line_num, pattern, line));
                    }
                }
            }
        }
    }

    obs.sort_by_key(|o| o.line);
    obs
}

pub fn evaluate(
    obs: &[Observation],
    config: &crate::config::AntiLlmConfig,
) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        if config.is_suppression_allowed(&o.file_path) {
            continue;
        }

        let is_ts = o.file_path.ends_with(".ts")
            || o.file_path.ends_with(".tsx")
            || o.file_path.ends_with(".js")
            || o.file_path.ends_with(".jsx")
            || o.file_path.ends_with(".mts")
            || o.file_path.ends_with(".mjs")
            || o.file_path.ends_with(".cts")
            || o.file_path.ends_with(".cjs");
        let is_tera = o.file_path.ends_with(".tera");
        let is_rs = o.file_path.ends_with(".rs");
        let is_ex = o.file_path.ends_with(".ex") || o.file_path.ends_with(".exs");

        if is_rs {
            let trimmed_ctx = o.context.trim_start();
            for (pattern, code, msg, blocking) in HOLLOW_PATTERNS {
                let matched = match *code {
                    "ANTI-LLM-HOLLOW-008" => {
                        o.construct == *pattern
                            && !trimmed_ctx.starts_with("//")
                            && !o.context.contains("=>")
                    }
                    "ANTI-LLM-HOLLOW-009" => {
                        o.construct == *pattern && !trimmed_ctx.starts_with("//")
                    }
                    _ => o.context.contains(pattern) || o.construct.contains(pattern),
                };
                if matched {
                    diags.push(AntiLlmDiagnostic {
                        code: code.to_string(),
                        category: "hollow_implementation".to_string(),
                        file_path: o.file_path.clone(),
                        line: o.line,
                        column: o.column,
                        message: msg.to_string(),
                        forbidden_implication: format!(
                            "Placeholder({}) => HollowAdmission",
                            pattern.trim()
                        ),
                        blocking: *blocking,
                        required_correction:
                            "Replace with real implementation or formal Refuses-by-law declaration"
                                .to_string(),
                        required_next_proof: "Provide transcript + receipt showing real behavior"
                            .to_string(),
                    });
                }
            }
            if o.construct == "let_underscore_try_swallow" {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-HOLLOW-016".to_string(),
                    category: "hollow_implementation".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Fallible try_* result silently discarded via `let _ = ...` — swallows errors.".to_string(),
                    forbidden_implication: "DiscardedTryResult => OperationSucceeded".to_string(),
                    blocking: true,
                    required_correction: "Propagate the error with `?`, handle it explicitly in `match`/`if let Err(e)`, or record a typed refusal.".to_string(),
                    required_next_proof: "Inject a failing try_* return and prove the caller surfaces the error instead of continuing.".to_string(),
                });
            }
        } else if is_ts {
            for (pattern, msg, blocking) in TS_HOLLOW_PATTERNS {
                if o.context.contains(pattern) || o.construct.contains(pattern) {
                    diags.push(AntiLlmDiagnostic {
                        code: "ANTI-LLM-HOLLOW-011".to_string(),
                        category: "hollow_implementation".to_string(),
                        file_path: o.file_path.clone(),
                        line: o.line,
                        column: o.column,
                        message: msg.to_string(),
                        forbidden_implication: format!(
                            "TsPlaceholder({}) => HollowAdmission",
                            pattern.trim()
                        ),
                        blocking: *blocking,
                        required_correction:
                            "Replace with real implementation or formal Refuses-by-law declaration"
                                .to_string(),
                        required_next_proof: "Provide transcript + receipt showing real behavior"
                            .to_string(),
                    });
                }
            }
        } else if is_tera {
            for (pattern, msg, blocking) in TERA_HOLLOW_PATTERNS {
                if o.context.contains(pattern) || o.construct.contains(pattern) {
                    diags.push(AntiLlmDiagnostic {
                        code: "ANTI-LLM-HOLLOW-012".to_string(),
                        category: "hollow_implementation".to_string(),
                        file_path: o.file_path.clone(),
                        line: o.line,
                        column: o.column,
                        message: msg.to_string(),
                        forbidden_implication: format!(
                            "TeraPlaceholder({}) => HollowAdmission",
                            pattern.trim()
                        ),
                        blocking: *blocking,
                        required_correction:
                            "Replace with real Tera template content or formal Refuses-by-law declaration"
                                .to_string(),
                        required_next_proof:
                            "Provide transcript + receipt showing real template behavior"
                                .to_string(),
                    });
                }
            }
        } else if is_ex {
            for (pattern, msg, blocking) in ELIXIR_HOLLOW_PATTERNS {
                if o.construct == *pattern {
                    diags.push(AntiLlmDiagnostic {
                        code: "ANTI-LLM-HOLLOW-015".to_string(),
                        category: "hollow_implementation".to_string(),
                        file_path: o.file_path.clone(),
                        line: o.line,
                        column: o.column,
                        message: msg.to_string(),
                        forbidden_implication: format!(
                            "ElixirSilentSwallow({}) => HollowAdmission",
                            pattern.trim()
                        ),
                        blocking: *blocking,
                        required_correction:
                            "Handle or re-raise the error explicitly, or return a typed error"
                                .to_string(),
                        required_next_proof:
                            "Provide test proving error propagation or explicit refusal"
                                .to_string(),
                    });
                }
            }
            match o.construct.as_str() {
                "elixir_hollow_017" => diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-HOLLOW-017".to_string(),
                    category: "hollow_implementation".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Broad untyped Elixir rescue/catch returns empty/falsey default (%{}, [], nil, false) — masks real failures.".to_string(),
                    forbidden_implication: "BroadRescueDefault => FailureMaskedAsEmpty".to_string(),
                    blocking: true,
                    required_correction: "Rescue only specific expected exception types or return/propagate a typed {:error, reason}.".to_string(),
                    required_next_proof: "Inject an unexpected exception and prove it is surfaced rather than converted to an empty/falsey value.".to_string(),
                }),
                "elixir_hollow_018" => diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-HOLLOW-018".to_string(),
                    category: "hollow_implementation".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Broad untyped Elixir rescue/catch maps internal exceptions to HTTP 400/401 or :unauthorized/:bad_request.".to_string(),
                    forbidden_implication: "BroadRescueAuthOrClientError => ServerFaultMaskedAsClientError".to_string(),
                    blocking: true,
                    required_correction: "Match only narrow typed input/auth exceptions for 400/401; let unexpected faults surface as 500 or crash.".to_string(),
                    required_next_proof: "Inject an internal exception and prove the response is not downgraded to 400/401.".to_string(),
                }),
                "elixir_hollow_019" => diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-HOLLOW-019".to_string(),
                    category: "hollow_implementation".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "GenServer callback matches :port_closed or :corrupt_* and returns {:noreply, ...} — hides fatal state corruption.".to_string(),
                    forbidden_implication: "PortClosedOrCorruptIgnored => ContinuedWithCorruptState".to_string(),
                    blocking: true,
                    required_correction: "Return {:stop, reason, state} or explicitly transition/refuse on :port_closed or :corrupt_*.".to_string(),
                    required_next_proof: "Send :port_closed / :corrupt_* in a test and prove the server stops or surfaces a typed error.".to_string(),
                }),
                "elixir_hollow_021" => diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-HOLLOW-021".to_string(),
                    category: "hollow_implementation".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Elixir init/1 catches errors via try/rescue/catch and returns {:ok, empty} — starts process in hollow state.".to_string(),
                    forbidden_implication: "InitRescueReturnsOkEmpty => ProcessStartedCorrupt".to_string(),
                    blocking: true,
                    required_correction: "Fail fast with {:stop, reason} or let supervision restart instead of returning {:ok, empty}.".to_string(),
                    required_next_proof: "Cause init/1 dependency failure and prove init/1 returns {:stop, _}.".to_string(),
                }),
                _ => {}
            }
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AntiLlmConfig;

    #[test]
    fn elixir_detects_single_line_rescue_and_catch_swallows() {
        let src = "\
def run do
  try do
    work()
  rescue _ -> :ok
  end

  try do
    work()
  rescue _e -> :ok
  end

  try do
    work()
  catch _, _ -> :ok
  end

  try do
    work()
  catch _kind, _reason -> :ok
  end
end
";
        let obs = scan_for_hollow_elixir("lib/demo.ex", src);
        assert_eq!(obs.len(), 4);
        assert_eq!(obs[0].line, 4);
        assert_eq!(obs[0].construct, "rescue _ -> :ok");
        assert_eq!(obs[1].line, 9);
        assert_eq!(obs[1].construct, "rescue _ -> :ok");
        assert_eq!(obs[2].line, 14);
        assert_eq!(obs[2].construct, "catch _, _ -> :ok");
        assert_eq!(obs[3].line, 19);
        assert_eq!(obs[3].construct, "catch _, _ -> :ok");

        let diags = evaluate(&obs, &AntiLlmConfig::default());
        assert_eq!(diags.len(), 4);
        assert!(diags.iter().all(|d| d.code == "ANTI-LLM-HOLLOW-015" && d.blocking));
    }

    #[test]
    fn elixir_detects_multiline_swallows_and_inline_comments() {
        let src = "\
def run do
  try do
    work()
  rescue
    _ -> :ok
  end

  try do
    work()
  catch
    _, _ -> :ok
  end

  try do
    work()
  rescue _ -> # swallow error
    :ok
  end

  try do
    work()
  catch _k, _r -> # ignore
    :ok
  end
end
";
        let obs = scan_for_hollow_elixir("test/demo_test.exs", src);
        assert_eq!(obs.len(), 4);
        assert_eq!(obs[0].line, 4);
        assert_eq!(obs[0].construct, "rescue _ -> :ok");
        assert_eq!(obs[1].line, 10);
        assert_eq!(obs[1].construct, "catch _, _ -> :ok");
        assert_eq!(obs[2].line, 16);
        assert_eq!(obs[2].construct, "rescue _ -> :ok");
        assert_eq!(obs[3].line, 22);
        assert_eq!(obs[3].construct, "catch _, _ -> :ok");

        let diags = evaluate(&obs, &AntiLlmConfig::default());
        assert_eq!(diags.len(), 4);
        assert!(diags.iter().all(|d| d.code == "ANTI-LLM-HOLLOW-015" && d.blocking));
    }

    #[test]
    fn elixir_ignores_non_swallows_comments_strings_and_other_extensions() {
        let src = "\
# rescue _ -> :ok
# catch _, _ -> :ok
def run do
  _msg = \"rescue _ -> :ok\"
  _hash = \"#\"
  try do
    work()
  rescue
    e -> {:error, e}
  end

  try do
    work()
  catch
    _kind, _reason -> :ok_handled
  end
end
";
        assert!(scan_for_hollow_elixir("lib/clean.ex", src).is_empty());
        assert!(scan_for_hollow_elixir("lib/other.rs", "rescue _ -> :ok").is_empty());
    }

    #[test]
    fn hollow_017_018_019_021_detect_and_avoid_typed_false_positives() {
        let src = "\
def a do
  try do
    work()
  rescue
    _ -> %{}
  end
  try do
    work()
  catch
    _k, _r -> []
  end
  try do
    work()
  rescue
    e -> send_json(conn, 401, %{error: :unauthorized})
  end
  # Narrow typed clauses must NOT trigger 017/018:
  try do
    Jason.decode!(x)
  rescue
    ArgumentError -> %{}
    Jason.DecodeError -> send_json(conn, 400, %{error: :bad_request})
  end
end

def handle_info(:port_closed, state) do
  {:noreply, state}
end

def init(_opts) do
  try do
    boot()
  rescue
    _ -> {:ok, %{}}
  end
end
";
        let obs = scan_for_hollow_elixir("lib/masking.ex", src);
        let diags = evaluate(&obs, &AntiLlmConfig::default());
        let codes: Vec<(&str, bool)> = diags.iter().map(|d| (d.code.as_str(), d.blocking)).collect();
        assert_eq!(
            codes,
            vec![
                ("ANTI-LLM-HOLLOW-017", true),
                ("ANTI-LLM-HOLLOW-017", true),
                ("ANTI-LLM-HOLLOW-018", true),
                ("ANTI-LLM-HOLLOW-019", true),
                ("ANTI-LLM-HOLLOW-021", true),
            ]
        );
    }

    #[test]
    fn hollow_008_flags_unconditional_ok_none_stub_functions() {
        let src = "\
fn stub_single() -> Result<Option<i32>, ()> { Ok(None) }

fn stub_multi(x: i32) -> Result<Option<i32>, ()> {
    let _ = x;
    Ok(None)
}

pub fn stub_return(x: i32) -> Result<Option<i32>, ()> {
    let _unused = x;
    return Ok(None);
}
";
        let obs = scan_for_hollow("src/handlers.rs", src);
        let diags = evaluate(&obs, &AntiLlmConfig::default());
        let h8: Vec<_> = diags.iter().filter(|d| d.code == "ANTI-LLM-HOLLOW-008").collect();
        assert_eq!(h8.len(), 3, "expected 3 HOLLOW-008 hits, got {h8:?}");
        assert_eq!(h8[0].line, 1);
        assert_eq!(h8[1].line, 5);
        assert_eq!(h8[2].line, 10);
    }

    #[test]
    fn hollow_008_ignores_legitimate_option_returns_and_comments() {
        let src = "\
/// Returns Ok(None) when unset.
fn parse_opt(v: Option<serde_json::Value>) -> Result<Option<i32>, String> {
    match v {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(other) => other.as_i64().map(|n| Some(n as i32)).ok_or_else(|| \"bad\".into()),
    }
}

fn find_item(items: &[i32]) -> Result<Option<i32>, ()> {
    if items.is_empty() {
        return Ok(None);
    }
    Ok(Some(items[0]))
}

fn read_env(k: &str) -> Result<Option<String>, String> {
    match std::env::var(k) {
        Ok(v) => Ok(Some(v)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}
";
        let obs = scan_for_hollow("src/abi.rs", src);
        let diags = evaluate(&obs, &AntiLlmConfig::default());
        assert!(
            diags.iter().all(|d| d.code != "ANTI-LLM-HOLLOW-008"),
            "unexpected HOLLOW-008 false positives: {diags:?}"
        );

        // Also guard direct evaluate() calls carrying a match-arm or comment context.
        let manual = vec![
            make_hollow_obs("src/abi.rs", 1, "Ok(None)", "None | Some(Value::Null) => Ok(None),"),
            make_hollow_obs("src/abi.rs", 2, "Ok(None)", "/// returns Ok(None)"),
        ];
        assert!(
            evaluate(&manual, &AntiLlmConfig::default()).is_empty(),
            "direct evaluate should ignore match-arm and comment Ok(None)"
        );
    }

    #[test]
    fn hollow_009_flags_bare_empty_and_stub_unreachable() {
        let src = "\
fn demo(x: i32) {
    match x {
        1 => {}
        2 => unreachable!(),
        3 => unreachable!(\"\"),
        4 => unreachable!(\"TODO: handle 4\"),
        5 => unreachable!(\"not implemented yet\"),
        _ => {}
    }
}
";
        let obs = scan_for_hollow("src/demo.rs", src);
        let diags = evaluate(&obs, &AntiLlmConfig::default());
        let h9: Vec<_> = diags.iter().filter(|d| d.code == "ANTI-LLM-HOLLOW-009").collect();
        assert_eq!(h9.len(), 4, "expected 4 HOLLOW-009 hits, got {h9:?}");
        assert_eq!(h9[0].line, 4);
        assert_eq!(h9[1].line, 5);
        assert_eq!(h9[2].line, 6);
        assert_eq!(h9[3].line, 7);
        assert!(h9.iter().all(|d| d.blocking));
    }

    #[test]
    fn hollow_009_ignores_documented_invariants_and_comments() {
        let src = "\
/// Example: _ => unreachable!()
fn demo(x: i32) {
    match x {
        1 => unreachable!(\"explicit invariant: guarded by caller above\"),
        2 => unreachable!(
            \"grouped only contains the 7 step predicates matched above\"
        ),
        _ => {}
    }
}
";
        let obs = scan_for_hollow("src/invariant.rs", src);
        let diags = evaluate(&obs, &AntiLlmConfig::default());
        assert!(
            diags.iter().all(|d| d.code != "ANTI-LLM-HOLLOW-009"),
            "unexpected HOLLOW-009 false positives: {diags:?}"
        );
    }
}
}

// Consolidated invariant core rule modules: authority, contract, determinism.

pub mod authority {
use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn fail_open_authority_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:(?:Map|Keyword)\.get\([^,\n]+,\s*:(?:odrl_delegation_active|odrl_sort_valid|p28_sil_v3_lease_valid)\s*,\s*true\s*\)|(?:Map|Keyword)\.(?:get|put_new)\([^,\n]+,\s*:store_module\s*,\s*(?:[A-Za-z0-9_.]+\.)?Ets\s*\)|@default_(?:durable_)?store_module\s+(?:[A-Za-z0-9_.]+\.)?Ets\b)",
        )
        .unwrap()
    })
}

fn hardcoded_s3_actor_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:@actor|actor\s*:?)\s*%\{\s*[^}\n]*\brole:\s*:s3(?:_star)?\b").unwrap()
    })
}

fn forged_shared_internal_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:context\s*:\s*%\{\s*shared\s*:\s*%\{[^}\n]*internal:\s*true|%\{\s*shared\s*:\s*%\{[^}\n]*[a-z_]*internal:\s*true\b)",
        )
        .unwrap()
    })
}

fn non_nil_policy_guard_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\bwhen\s+not\s+is_nil\(\s*policy\s*\)\s*(?:,\s*do:\s*:ok|\bdo\b)").unwrap()
    })
}

fn stacktrace_auth_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"Process\.info\(\s*self\(\)\s*,\s*:current_stacktrace\s*\)").unwrap()
    })
}

fn genserver_sign_call_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\s*def\s+handle_call\(\s*\{:(?:sign|mac|hmac|seal)\b").unwrap()
    })
}

fn auth_obs(filepath: &str, line: usize, construct: &str, context: &str, message: String) -> Observation {
    Observation {
        file_path: filepath.to_string(),
        start_byte: 0,
        end_byte: 0,
        line,
        column: 1,
        kind: "authority_smell".to_string(),
        construct: construct.to_string(),
        context: context.trim().chars().take(200).collect(),
        message,
    }
}

/// Scan Elixir modules and `.tmpl`/`.eex` templates for authority bypasses discovered
/// in `ash_pplan` (`ANTI-LLM-AUTH-005..009`).
pub fn scan_for_authority_bypasses(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let is_elixir_like = filepath.ends_with(".ex")
        || filepath.ends_with(".exs")
        || filepath.ends_with(".ex.eex")
        || filepath.ends_with(".ex.tmpl");
    if !is_elixir_like {
        return obs;
    }

    let is_test_file = filepath.contains("/test/")
        || filepath.starts_with("test/")
        || filepath.ends_with("_test.exs");
    let is_reactor_or_step = content.contains("use Reactor")
        || filepath.contains("/reactors/")
        || filepath.contains("/steps/")
        || filepath.ends_with("_reactor.ex")
        || filepath.ends_with("_step.ex");
    let lines: Vec<&str> = content.lines().collect();

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }

        // ANTI-LLM-AUTH-005: fail-open authority/lease/store defaults
        if !is_test_file && fail_open_authority_re().is_match(line) {
            obs.push(auth_obs(
                filepath,
                idx + 1,
                "elixir_fail_open_default",
                trimmed,
                format!(
                    "Fail-open authority/lease/store default detected: '{}' — missing field or config must fail closed, never default to true or non-durable Ets.",
                    trimmed
                ),
            ));
        }

        // ANTI-LLM-AUTH-006: hardcoded actor: %{role: :s3 | :s3_star} in Reactor/Step modules
        if !is_test_file && is_reactor_or_step && hardcoded_s3_actor_re().is_match(line) {
            obs.push(auth_obs(
                filepath,
                idx + 1,
                "hardcoded_privileged_actor",
                trimmed,
                format!(
                    "Hardcoded privileged actor (`:s3` / `:s3_star`) inside Reactor/Step module: '{}' — ambient privilege escalation.",
                    trimmed
                ),
            ));
        }

        // ANTI-LLM-AUTH-007: caller-forged context: %{shared: %{...internal: true}} bypass
        if forged_shared_internal_re().is_match(line) {
            obs.push(auth_obs(
                filepath,
                idx + 1,
                "caller_forged_context_bypass",
                trimmed,
                format!(
                    "Caller-forgeable `context: %{{shared: %{{...internal: true}}}}` trust bypass detected: '{}'.",
                    trimmed
                ),
            ));
        }

        // ANTI-LLM-AUTH-008: `when not is_nil(policy), do: :ok` admitting false/""
        if non_nil_policy_guard_re().is_match(line) {
            obs.push(auth_obs(
                filepath,
                idx + 1,
                "non_nil_policy_guard",
                trimmed,
                format!(
                    "Permissive guard `when not is_nil(policy)` admits `false`, `\"\"`, or arbitrary non-nil values as authorized: '{}'.",
                    trimmed
                ),
            ));
        }

        // ANTI-LLM-AUTH-009a: stacktrace module-only authorization
        if stacktrace_auth_re().is_match(line) {
            obs.push(auth_obs(
                filepath,
                idx + 1,
                "stacktrace_or_open_signing_oracle",
                trimmed,
                "Authorization based on `Process.info(self(), :current_stacktrace)` is fragile and spoofable via caller indirection — use an unforgeable capability token or sealed reference.".to_string(),
            ));
        }

        // ANTI-LLM-AUTH-009b: open GenServer signing oracle handle_call without auth check
        if genserver_sign_call_re().is_match(line) {
            let end = (idx + 8).min(lines.len());
            let body = lines[idx..end].join("\n");
            let has_auth = body.contains("authorize")
                || body.contains("verify_token")
                || body.contains("capability")
                || body.contains("unauthorized")
                || body.contains("forbidden");
            if !has_auth {
                obs.push(auth_obs(
                    filepath,
                    idx + 1,
                    "stacktrace_or_open_signing_oracle",
                    trimmed,
                    format!(
                        "Open GenServer signing oracle `{}` performs signing without visible caller authorization in handler body.",
                        trimmed
                    ),
                ));
            }
        }
    }

    obs
}

pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        // Check for fake CLAP abstraction
        if o.construct == "CLAP"
            || o.context.contains("CLAP authority")
            || o.context.contains("CLAP validation")
            || o.context.contains("CLAP command")
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-AUTH-002".to_string(),
                category: "authority".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message:
                    "Fake CLAP abstraction found. The actual component name is clap-noun-verb."
                        .to_string(),
                forbidden_implication: "Elegant abstraction => existing authority".to_string(),
                blocking: true,
                required_correction:
                    "Replace fake CLAP concepts with the concrete clap-noun-verb component."
                        .to_string(),
                required_next_proof: "Verify command admission via clap-noun-verb.".to_string(),
            });
        }

        // Check for string-shaped command treated as admitted command
        if o.construct == "string_command" || o.message.contains("String-shaped command") {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-AUTH-004".to_string(),
                category: "authority".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "String-shaped command treated as admitted command.".to_string(),
                forbidden_implication: "StringShape(command) => command admission".to_string(),
                blocking: true,
                required_correction: "Avoid raw string checking for command execution; route only via noun/verb admission registry.".to_string(),
                required_next_proof: "Route command through clap-noun-verb registry.".to_string(),
            });
        }

        // ANTI-LLM-AUTH-005: fail-open authority/lease/store defaults
        if o.construct == "elixir_fail_open_default" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-AUTH-005".to_string(),
                category: "authority".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "MissingAuthorityField => AuthorizedOrDurable".to_string(),
                blocking: true,
                required_correction: "Default missing authority/lease booleans to `false` (fail-closed) and require explicit `:store_module` configuration instead of silently falling back to ETS.".to_string(),
                required_next_proof: "Add a negative test proving an omitted field or missing `:store_module` is refused.".to_string(),
            });
        }

        // ANTI-LLM-AUTH-006: hardcoded privileged actor inside Reactor/Step modules
        if o.construct == "hardcoded_privileged_actor" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-AUTH-006".to_string(),
                category: "authority".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "HardcodedPrivilegedActor => AuthorizedCaller".to_string(),
                blocking: true,
                required_correction: "Thread the authenticated caller actor through Reactor inputs/context instead of hardcoding `:s3` or `:s3_star`.".to_string(),
                required_next_proof: "Add a test proving an unprivileged caller actor is refused by the Reactor/Step.".to_string(),
            });
        }

        // ANTI-LLM-AUTH-007: caller-forged context: %{shared: %{...internal: true}} bypass
        if o.construct == "caller_forged_context_bypass" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-AUTH-007".to_string(),
                category: "authority".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "CallerSuppliedSharedFlag => TrustedInternalRead".to_string(),
                blocking: true,
                required_correction: "Replace caller-supplied boolean flags in `context.shared` with explicit authorized action/actor checks or an unforgeable server-minted capability.".to_string(),
                required_next_proof: "Prove passing `context: %{shared: %{internal: true}}` from an external caller fails closed.".to_string(),
            });
        }

        // ANTI-LLM-AUTH-008: permissive `when not is_nil(policy)` guard
        if o.construct == "non_nil_policy_guard" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-AUTH-008".to_string(),
                category: "authority".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "NotNil(policy) => ValidAuthorizationPolicy".to_string(),
                blocking: true,
                required_correction: "Require a validated policy value (e.g. `when is_map(policy) and map_size(policy) > 0` or struct match with explicit verdict check) and reject `false`, `\"\"`, and `nil`.".to_string(),
                required_next_proof: "Add negative tests proving `policy: false`, `policy: \"\"`, and `policy: nil` are all refused.".to_string(),
            });
        }

        // ANTI-LLM-AUTH-009: stacktrace module-only auth / open GenServer signing oracle
        if o.construct == "stacktrace_or_open_signing_oracle" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-AUTH-009".to_string(),
                category: "authority".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "StacktraceCallerOrOpenHandleCall => AuthenticatedSigner".to_string(),
                blocking: true,
                required_correction: "Gate signing behind a verified capability/authorization check rather than caller stacktrace inspection or an open `handle_call({:mac|:sign, ...})` oracle.".to_string(),
                required_next_proof: "Add a negative test proving an arbitrary process cannot obtain a valid MAC/signature from the signer.".to_string(),
            });
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_fail_open_authority_and_store_defaults() {
        let code = r#"defmodule Gate do
  @default_durable_store_module AshPPlan.Reactor.Durable.Store.Ets
  def check(proposal, opts, durable) do
    p28 = Keyword.get(opts, :p28_sil_v3_lease_valid, true)
    del = Map.get(proposal, :odrl_delegation_active, true)
    srt = Map.get(proposal, :odrl_sort_valid, true)
    mod = Map.get(durable, :store_module, Ets)
    {p28, del, srt, mod}
  end
end
"#;
        let diags = evaluate(&scan_for_authority_bypasses("lib/ash_pplan/chronon/gate.ex", code));
        assert_eq!(diags.iter().filter(|d| d.code == "ANTI-LLM-AUTH-005").count(), 5);
    }

    #[test]
    fn allows_fail_closed_defaults() {
        let code = r#"defmodule Gate do
  def check(proposal, opts, durable) do
    p28 = Keyword.get(opts, :p28_sil_v3_lease_valid, false)
    del = Map.get(proposal, :odrl_delegation_active, false)
    srt = Map.get(proposal, :odrl_sort_valid, false)
    mod = Map.fetch!(durable, :store_module)
    {p28, del, srt, mod}
  end
end
"#;
        let diags = evaluate(&scan_for_authority_bypasses("lib/ash_pplan/chronon/gate.ex", code));
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    }

    #[test]
    fn detects_hardcoded_s3_actor_in_reactor_and_allows_input_actor() {
        let bad = r#"defmodule AshPPlan.VSM.Reactors.HomeostaticCycle do
  use Reactor
  @actor %{role: :s3}
  step :audit do
    actor: %{role: :s3_star, ceiling: :construct}
  end
end
"#;
        let diags = evaluate(&scan_for_authority_bypasses("lib/ash_pplan/vsm/reactors/homeostatic_cycle.ex", bad));
        assert_eq!(diags.iter().filter(|d| d.code == "ANTI-LLM-AUTH-006").count(), 2);

        let good = r#"defmodule AshPPlan.VSM.Reactors.HomeostaticCycle do
  use Reactor
  input :actor
  step :audit do
    argument :actor, input(:actor)
  end
end
"#;
        assert!(evaluate(&scan_for_authority_bypasses("lib/ash_pplan/vsm/reactors/homeostatic_cycle.ex", good)).is_empty());
    }

    #[test]
    fn detects_caller_forged_shared_internal_bypass() {
        let bad = "  opts = [context: %{shared: %{ash_pplan_internal: true}}]\n";
        let diags = evaluate(&scan_for_authority_bypasses("lib/ash_pplan/read.ex", bad));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-AUTH-007");

        let good = "  opts = [actor: actor, authorize?: true]\n";
        assert!(evaluate(&scan_for_authority_bypasses("lib/ash_pplan/read.ex", good)).is_empty());
    }

    #[test]
    fn detects_non_nil_policy_guard_and_allows_strict_guard() {
        let bad = "  def authorize(%{action: @allowed_action, policy: policy}) when not is_nil(policy), do: :ok\n";
        let diags = evaluate(&scan_for_authority_bypasses("lib/ash_pplan/runtime_contract/authority_gate.ex", bad));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-AUTH-008");

        let good = "  def authorize(%{action: @allowed_action, policy: %{allow: true}}), do: :ok\n";
        assert!(evaluate(&scan_for_authority_bypasses("lib/ash_pplan/runtime_contract/authority_gate.ex", good)).is_empty());
    }

    #[test]
    fn detects_stacktrace_auth_and_open_genserver_signing_oracle() {
        let stack = r#"defmodule Mint do
  def seal_for_admit(attrs) do
    {:current_stacktrace, frames} = Process.info(self(), :current_stacktrace)
    frames
  end
end
"#;
        let d_stack = evaluate(&scan_for_authority_bypasses("lib/ash_pplan/vsm/algedonic_interrupt/mint.ex", stack));
        assert_eq!(d_stack.len(), 1);
        assert_eq!(d_stack[0].code, "ANTI-LLM-AUTH-009");

        let oracle = r#"defmodule Mint.Owner do
  use GenServer
  def handle_call({:mac, payload}, _from, key) do
    {:reply, :crypto.mac(:hmac, :sha512, key, payload), key}
  end
end
"#;
        let d_oracle = evaluate(&scan_for_authority_bypasses("lib/ash_pplan/vsm/mint_owner.ex", oracle));
        assert_eq!(d_oracle.len(), 1);
        assert_eq!(d_oracle[0].code, "ANTI-LLM-AUTH-009");

        let gated = r#"defmodule Mint.Owner do
  use GenServer
  def handle_call({:mac, payload, token}, _from, state) do
    case verify_token(token, state) do
      :ok -> {:reply, {:ok, sign(payload, state)}, state}
      :error -> {:reply, {:error, :unauthorized}, state}
    end
  end
end
"#;
        assert!(evaluate(&scan_for_authority_bypasses("lib/ash_pplan/vsm/mint_owner.ex", gated)).is_empty());
    }
}
}

pub mod contract {
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn py_def_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)\)\s*:").unwrap())
}

fn py_call_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"([a-zA-Z_][a-zA-Z0-9_]*)\s*\(").unwrap())
}

fn elixir_mod_atom_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b([A-Z][a-zA-Z0-9_]*(?:\.[A-Z][a-zA-Z0-9_]*)*)\b").unwrap())
}

fn elixir_apply_mod_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\bapply\(\s*([A-Z][a-zA-Z0-9_]*(?:\.[A-Z][a-zA-Z0-9_]*)*)\s*,").unwrap()
    })
}

fn elixir_shift_zone_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"DateTime\.shift_zone\(\s*([a-zA-Z_][a-zA-Z0-9_.]*)\s*,\s*["']Etc/UTC["']\s*\)"#)
            .unwrap()
    })
}

fn elixir_shift_zone_err_fallback_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\{:error,\s*[^}]+\}\s*->\s*([a-zA-Z_][a-zA-Z0-9_.]*)\b").unwrap()
    })
}

fn elixir_verify_def_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*defp?\s+(verify_[a-zA-Z0-9_]+)\s*\(").unwrap())
}

fn elixir_nil_ok_skip_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\s*\{\s*(?:nil\s*,\s*[^,}]+|[^,}]+\s*,\s*nil)\s*\}\s*->\s*(?::ok\b)?$")
            .unwrap()
    })
}

fn elixir_nil_ok_inline_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\{\s*(?:nil\s*,\s*[^,}]+|[^,}]+\s*,\s*nil)\s*\}\s*->\s*:ok\b").unwrap()
    })
}

fn utc_now_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bDateTime\.utc_now\s*\(\s*\)").unwrap())
}

/// Scan Python, Elixir, and template files for cross-function/contract violations:
/// - `ANTI-LLM-CONTRACT-003`: Python function called with unexpected keyword argument.
/// - `ANTI-LLM-CONTRACT-004`: Elixir `available?/0` omits a module invoked via `apply/3`.
/// - `ANTI-LLM-CONTRACT-005`: `DateTime.shift_zone(dt, "Etc/UTC")` silent `{:error, _} -> dt`.
/// - `ANTI-LLM-CONTRACT-006`: `verify_*` `{nil, _} -> :ok` silent skip on missing opts.
/// - `ANTI-LLM-CONTRACT-007`: `DateTime.utc_now()` inside templates or `Clock.now()` modules.
pub fn scan_for_contract_smells(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();

    if filepath.ends_with(".py") {
        obs.extend(scan_python_unexpected_kwargs(filepath, content));
    }

    if filepath.ends_with(".ex") || filepath.ends_with(".exs") {
        obs.extend(scan_elixir_available_apply_mismatch(filepath, content));
        obs.extend(scan_elixir_shift_zone_fallback(filepath, content));
        obs.extend(scan_elixir_verify_nil_skip(filepath, content));
        if content.contains("Clock.now(")
            && !filepath.ends_with("/clock.ex")
            && !filepath.ends_with("clock.ex")
        {
            obs.extend(scan_template_ambient_utc_now(filepath, content));
        }
    }

    if filepath.ends_with(".eex") || filepath.ends_with(".tmpl") || filepath.ends_with(".tera") {
        obs.extend(scan_template_ambient_utc_now(filepath, content));
        obs.extend(scan_elixir_shift_zone_fallback(filepath, content));
    }

    obs
}

fn parse_py_params(raw_params: &str) -> Option<HashSet<String>> {
    let mut params = HashSet::new();
    for part in raw_params.split(',') {
        let p = part.trim();
        if p.is_empty() || p == "*" || p == "/" {
            continue;
        }
        // `**kwargs` accepts any keyword argument; skip this function.
        if p.starts_with("**") {
            return None;
        }
        let p = p.trim_start_matches('*');
        let name = p
            .split([':', '='])
            .next()
            .unwrap_or("")
            .trim();
        if !name.is_empty() {
            params.insert(name.to_string());
        }
    }
    Some(params)
}

fn extract_top_level_kwargs(args: &str) -> Vec<String> {
    let mut kwargs = Vec::new();
    let mut depth: usize = 0;
    let mut in_str: Option<char> = None;
    let mut escaped = false;
    let mut current = String::new();

    let flush = |seg: &str, out: &mut Vec<String>| {
        let t = seg.trim();
        if let Some(eq_idx) = t.find('=') {
            // Skip `==`, `!=`, `<=`, `>=`.
            let bytes = t.as_bytes();
            let before = if eq_idx > 0 { bytes[eq_idx - 1] } else { 0 };
            let after = bytes.get(eq_idx + 1).copied().unwrap_or(0);
            if before == b'!' || before == b'<' || before == b'>' || before == b'=' || after == b'='
            {
                return;
            }
            let key = t[..eq_idx].trim();
            if !key.is_empty()
                && key.chars().all(|c| c.is_alphanumeric() || c == '_')
                && !key.chars().next().unwrap().is_ascii_digit()
            {
                out.push(key.to_string());
            }
        }
    };

    for ch in args.chars() {
        if let Some(quote) = in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == quote {
                in_str = None;
            }
            current.push(ch);
            continue;
        }
        match ch {
            '"' | '\'' => {
                in_str = Some(ch);
                current.push(ch);
            }
            '(' | '[' | '{' => {
                depth += 1;
                current.push(ch);
            }
            ')' | ']' | '}' => {
                depth = depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if depth == 0 => {
                flush(&current, &mut kwargs);
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    flush(&current, &mut kwargs);
    kwargs
}

fn scan_python_unexpected_kwargs(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let mut defs: HashMap<String, HashSet<String>> = HashMap::new();

    for line in content.lines() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        if let Some(caps) = py_def_re().captures(line) {
            let name = caps[1].to_string();
            if let Some(params) = parse_py_params(&caps[2]) {
                defs.insert(name, params);
            }
        }
    }

    if defs.is_empty() {
        return obs;
    }

    for (line_idx, line) in content.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') || trimmed.starts_with("def ") {
            continue;
        }
        for caps in py_call_re().captures_iter(line) {
            let m = caps.get(0).unwrap();
            // Skip method calls (`obj.fn(...)`).
            if m.start() > 0 && line.as_bytes()[m.start() - 1] == b'.' {
                continue;
            }
            let fn_name = &caps[1];
            let Some(params) = defs.get(fn_name) else {
                continue;
            };
            // Find matching closing paren on this line.
            let open_end = m.end();
            let rest = &line[open_end..];
            let mut depth = 1usize;
            let mut close_pos = None;
            for (i, ch) in rest.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            close_pos = Some(i);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let Some(end) = close_pos else {
                continue;
            };
            let args = &rest[..end];
            for kw in extract_top_level_kwargs(args) {
                if !params.contains(&kw) {
                    let line_num = line_idx + 1;
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: line_num,
                        column: 1,
                        kind: "contract_schism".to_string(),
                        construct: "py_unexpected_kwarg_call".to_string(),
                        context: line.to_string(),
                        message: format!(
                            "Call to `{}` passes unexpected keyword argument `{}=` not declared in `def {}` signature",
                            fn_name, kw, fn_name
                        ),
                    });
                }
            }
        }
    }

    obs
}

fn scan_elixir_available_apply_mismatch(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let lines: Vec<&str> = content.lines().collect();

    // Locate `def available?` / `def available?()` that probes Code.ensure_loaded?.
    let mut avail_start = None;
    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.starts_with("def available? do") || t.starts_with("def available?() do") {
            avail_start = Some(idx);
            break;
        }
    }
    let Some(start) = avail_start else {
        return obs;
    };
    let avail_indent = lines[start].chars().take_while(|c| *c == ' ' || *c == '\t').count();
    let mut avail_body = String::new();
    for line in lines.iter().skip(start + 1) {
        let t = line.trim();
        let ind = line.chars().take_while(|c| *c == ' ' || *c == '\t').count();
        if ind == avail_indent && t == "end" {
            break;
        }
        avail_body.push_str(line);
        avail_body.push('\n');
    }
    if !avail_body.contains("ensure_loaded?") {
        return obs;
    }

    let checked_modules: HashSet<String> = elixir_mod_atom_re()
        .captures_iter(&avail_body)
        .map(|c| c[1].to_string())
        .collect();

    let ignored = [
        "Kernel",
        "Enum",
        "Map",
        "List",
        "String",
        "Code",
        "Keyword",
        "Logger",
        "Application",
        "File",
        "Path",
        "IO",
        "System",
        "Process",
        "Task",
        "DateTime",
        "NaiveDateTime",
        "Jason",
    ];

    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim_start();
        if t.starts_with('#') {
            continue;
        }
        for caps in elixir_apply_mod_re().captures_iter(line) {
            let mod_name = &caps[1];
            if ignored.contains(&mod_name) || checked_modules.contains(mod_name) {
                continue;
            }
            let line_num = idx + 1;
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: line_num,
                column: 1,
                kind: "contract_schism".to_string(),
                construct: "elixir_available_omits_apply_module".to_string(),
                context: line.to_string(),
                message: format!(
                    "`available?/0` omits `{}` which is invoked via `apply/3` on line {}",
                    mod_name, line_num
                ),
            });
        }
    }

    obs
}

fn scan_elixir_shift_zone_fallback(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let lines: Vec<&str> = content.lines().collect();

    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim_start();
        if t.starts_with('#') || t.starts_with("<%#") {
            continue;
        }
        let Some(caps) = elixir_shift_zone_re().captures(line) else {
            continue;
        };
        let input_var = &caps[1];
        // Check same line and up to 10 following lines for `{:error, _} -> <input_var>`.
        let window_end = (idx + 11).min(lines.len());
        for (w_idx, w_line) in lines.iter().enumerate().take(window_end).skip(idx) {
            let wt = w_line.trim_start();
            if wt.starts_with('#') {
                continue;
            }
            if let Some(ec) = elixir_shift_zone_err_fallback_re().captures(w_line) {
                if ec[1].trim() == input_var {
                    let line_num = w_idx + 1;
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: line_num,
                        column: 1,
                        kind: "contract_schism".to_string(),
                        construct: "elixir_shift_zone_silent_fallback".to_string(),
                        context: w_line.to_string(),
                        message: format!(
                            "`DateTime.shift_zone({}, \"Etc/UTC\")` silently falls back to `{}` on `{{:error, _}}` at line {}",
                            input_var, input_var, line_num
                        ),
                    });
                    break;
                }
            }
            if w_idx > idx && wt == "end" {
                break;
            }
        }
    }

    obs
}

fn scan_elixir_verify_nil_skip(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    let mut in_verify: Option<(usize, String)> = None;

    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.starts_with('#') {
            continue;
        }
        let indent = line.chars().take_while(|c| *c == ' ' || *c == '\t').count();

        if let Some((start_indent, _)) = &in_verify {
            if indent == *start_indent && t == "end" {
                in_verify = None;
                continue;
            }
        }

        if let Some(caps) = elixir_verify_def_re().captures(line) {
            in_verify = Some((indent, caps[1].to_string()));
            continue;
        }

        let Some((_, ref fn_name)) = in_verify else {
            continue;
        };

        let inline_match = elixir_nil_ok_inline_re().is_match(line);
        let multiline_match = elixir_nil_ok_skip_re().is_match(line)
            && !t.contains(" when ")
            && (t.ends_with(":ok")
                || lines.get(idx + 1).is_some_and(|next| next.trim() == ":ok"));

        if inline_match || multiline_match {
            let line_num = idx + 1;
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: line_num,
                column: 1,
                kind: "contract_schism".to_string(),
                construct: "elixir_verify_silent_nil_skip".to_string(),
                context: line.to_string(),
                message: format!(
                    "Verifier `{}` silently returns `:ok` on missing verification opt at line {} instead of failing closed",
                    fn_name, line_num
                ),
            });
        }
    }

    obs
}

fn scan_template_ambient_utc_now(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let t = line.trim_start();
        if t.starts_with('#')
            || t.starts_with("<%#")
            || t.starts_with("//")
            || t.contains("use_test_clock")
            || t.contains("raise ")
        {
            continue;
        }
        if utc_now_re().is_match(line) {
            let line_num = idx + 1;
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: line_num,
                column: 1,
                kind: "contract_schism".to_string(),
                construct: "template_ambient_utc_now".to_string(),
                context: line.to_string(),
                message: format!(
                    "Ambient `DateTime.utc_now()` on line {} breaks deterministic `Clock.now()` contract",
                    line_num
                ),
            });
        }
    }
    obs
}

pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        if o.kind != "contract_schism" {
            continue;
        }

        match o.construct.as_str() {
            // CONTRACT-001: zero vocabulary overlap between impl and oracle test
            "contract_vocab_divergence" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CONTRACT-001".to_string(),
                    category: "contract".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "TestVocab => ImplVocab".to_string(),
                    blocking: true,
                    required_correction: "Implementation and oracle tests must share function vocabulary. Divergent vocabularies indicate the tests were rewritten to match the implementation (A9 contract schism) rather than validating an independent spec.".to_string(),
                    required_next_proof: "Oracle tests predate or are independently authored from the implementation; CI diff gate confirms no commit modifies both impl and oracle simultaneously.".to_string(),
                });
            }

            // CONTRACT-002: function shadow override
            "contract_fn_shadow" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CONTRACT-002".to_string(),
                    category: "contract".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "TestFnDef => ImplFnDef".to_string(),
                    blocking: true,
                    required_correction: "Non-trivial function names must not appear in both implementation and test source for the same module. Shadow definitions indicate a test rewriting the production API to match its own vocabulary.".to_string(),
                    required_next_proof: "Remove duplicate definition; oracle test calls through the standard public API without redefining it.".to_string(),
                });
            }

            // CONTRACT-003: Python unexpected keyword argument
            "py_unexpected_kwarg_call" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CONTRACT-003".to_string(),
                    category: "contract".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "CallSiteKwarg => DeclaredParam".to_string(),
                    blocking: true,
                    required_correction:
                        "Add the missing optional parameter to the function signature or remove the unexpected keyword argument at the call site.".to_string(),
                    required_next_proof:
                        "Execute the error branch containing this call and verify no `TypeError: unexpected keyword argument` is raised.".to_string(),
                });
            }

            // CONTRACT-004: Elixir available?/0 omits module invoked via apply/3
            "elixir_available_omits_apply_module" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CONTRACT-004".to_string(),
                    category: "contract".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "AvailableTrue => AllApplyTargetsLoaded".to_string(),
                    blocking: true,
                    required_correction:
                        "Add the module invoked via `apply/3` to the `Enum.all?` list checked by `available?/0`.".to_string(),
                    required_next_proof:
                        "Verify `available?/0` returns `false` when the omitted module is unloaded.".to_string(),
                });
            }

            // CONTRACT-005: DateTime.shift_zone(..., "Etc/UTC") silent fallback
            "elixir_shift_zone_silent_fallback" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CONTRACT-005".to_string(),
                    category: "contract".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "ShiftZoneError => ValidUtcDateTime".to_string(),
                    blocking: true,
                    required_correction:
                        "Return `{:error, reason}` or raise on `DateTime.shift_zone/2` failure instead of returning the unshifted input `DateTime`.".to_string(),
                    required_next_proof:
                        "Add a test verifying invalid/unresolvable timezones return an explicit error rather than silently preserving a non-UTC offset.".to_string(),
                });
            }

            // CONTRACT-006: verify_* silent {nil, _} -> :ok skip
            "elixir_verify_silent_nil_skip" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CONTRACT-006".to_string(),
                    category: "contract".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "MissingVerificationOpt => VerifiedOk".to_string(),
                    blocking: true,
                    required_correction:
                        "Fail closed with `{:error, ...}` when required verification opts are absent instead of returning `:ok`.".to_string(),
                    required_next_proof:
                        "Test calling the verifier with missing opts asserts a typed error (or requires an explicit guarded opt-out).".to_string(),
                });
            }

            // CONTRACT-007: DateTime.utc_now() inside template or Clock.now() module
            "template_ambient_utc_now" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CONTRACT-007".to_string(),
                    category: "contract".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "AmbientUtcNow => DeterministicClockNow".to_string(),
                    blocking: true,
                    required_correction:
                        "Replace `DateTime.utc_now()` with `Clock.now()` (or accept an injected timestamp parameter) to preserve deterministic replay.".to_string(),
                    required_next_proof:
                        "Verify generated/runtime code produces identical timestamps under a pinned test clock.".to_string(),
                });
            }

            _ => {}
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_python_unexpected_kwarg_detail() {
        // Red witness from pre-fix scripts/airbus_oracle_daemon.py
        let src = r#"
def no_engine(kind):
    return {"error": "no_engine_for_kind", "kind": kind}

def solve(ex):
    return no_engine("classical", detail=str(ex).splitlines()[0])
"#;
        let obs = scan_for_contract_smells("scripts/airbus_oracle_daemon.py", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "py_unexpected_kwarg_call");
        let diags = evaluate(&obs);
        assert_eq!(diags[0].code, "ANTI-LLM-CONTRACT-003");
        assert!(diags[0].blocking);
    }

    #[test]
    fn no_false_positive_on_python_declared_kwarg_or_kwargs() {
        let src = r#"
def no_engine(kind, detail=None):
    return {"error": "no_engine_for_kind", "kind": kind, "detail": detail}

def helper(kind, **kwargs):
    return kwargs

def solve(ex):
    helper("classical", detail=str(ex))
    return no_engine("classical", detail=str(ex).splitlines()[0])
"#;
        let obs = scan_for_contract_smells("scripts/airbus_oracle_daemon.py", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn detects_elixir_available_omitting_apply_module() {
        let src = r#"
defmodule Demo.Ex4pm do
  def available? do
    Enum.all?([Ex4pm.Event, Ex4pm.EventLog], &Code.ensure_loaded?/1)
  end

  def export(log, :ocel2_json, _opts) do
    apply(Ex4pm.OCEL.Writer, :encode, [log])
  end
end
"#;
        let obs = scan_for_contract_smells("lib/demo/ex4pm.ex", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "elixir_available_omits_apply_module");
        let diags = evaluate(&obs);
        assert_eq!(diags[0].code, "ANTI-LLM-CONTRACT-004");
        assert!(diags[0].blocking);
    }

    #[test]
    fn no_false_positive_when_available_includes_apply_module() {
        let src = r#"
defmodule Demo.Ex4pm do
  def available? do
    Enum.all?([Ex4pm.Event, Ex4pm.EventLog, Ex4pm.OCEL.Writer], &Code.ensure_loaded?/1)
  end

  def export(log, :ocel2_json, _opts) do
    apply(Ex4pm.OCEL.Writer, :encode, [log])
  end
end
"#;
        let obs = scan_for_contract_smells("lib/demo/ex4pm.ex", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn detects_shift_zone_silent_error_fallback() {
        let src = r#"
defp to_utc(dt) do
  case DateTime.shift_zone(dt, "Etc/UTC") do
    {:ok, utc} -> utc
    {:error, _} -> dt
  end
end
"#;
        let obs = scan_for_contract_smells("lib/demo/time.ex", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "elixir_shift_zone_silent_fallback");
        let diags = evaluate(&obs);
        assert_eq!(diags[0].code, "ANTI-LLM-CONTRACT-005");
    }

    #[test]
    fn no_false_positive_on_shift_zone_error_propagation() {
        let src = r#"
defp to_utc(dt) do
  case DateTime.shift_zone(dt, "Etc/UTC") do
    {:ok, utc} -> {:ok, utc}
    {:error, reason} -> {:error, {:shift_zone_failed, reason}}
  end
end
"#;
        let obs = scan_for_contract_smells("lib/demo/time.ex", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn detects_verify_ocel2_blocks_silent_nil_skip() {
        // Red witness from ash_pplan lib/ash_pplan/cgap_bridge.ex:477-481
        let src = r#"
  defp verify_ocel2_blocks(receipts, opts) do
    case {Keyword.get(opts, :blocks), Keyword.get(opts, :hash_fun)} do
      {nil, _} ->
        :ok

      {blocks, hash_fun} when is_list(blocks) and is_function(hash_fun, 1) ->
        :ok
    end
  end
"#;
        let obs = scan_for_contract_smells("lib/ash_pplan/cgap_bridge.ex", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "elixir_verify_silent_nil_skip");
        let diags = evaluate(&obs);
        assert_eq!(diags[0].code, "ANTI-LLM-CONTRACT-006");
        assert!(diags[0].blocking);
    }

    #[test]
    fn no_false_positive_on_guarded_root_or_fail_closed_verify() {
        let src = r#"
  defp verify_p28_parent_receipt(att, opts) do
    case Keyword.get(opts, :expected_upstream_receipt) do
      nil when is_root? ->
        :ok
      _ ->
        {:error, :spoliation}
    end
  end

  defp verify_ocel2_blocks(_receipts, opts) do
    case {Keyword.get(opts, :blocks), Keyword.get(opts, :hash_fun)} do
      {nil, _} ->
        {:error, :spoliation}
      _ ->
        :ok
    end
  end
"#;
        let obs = scan_for_contract_smells("lib/ash_pplan/cgap_bridge.ex", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn detects_utc_now_in_receipt_template() {
        // Red witness from ash_pplan priv/ggen/ash-pplan-runtime-overlay/templates/receipt.ex.tmpl:13
        let src = r#"
defmodule <%= receipt_module %> do
  def new(subject, action, result, replay_key) do
    %__MODULE__{subject: subject, action: action, result: result, replay_key: replay_key, recorded_at: DateTime.utc_now()}
  end
end
"#;
        let obs = scan_for_contract_smells("templates/receipt.ex.tmpl", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "template_ambient_utc_now");
        let diags = evaluate(&obs);
        assert_eq!(diags[0].code, "ANTI-LLM-CONTRACT-007");
        assert!(diags[0].blocking);
    }

    #[test]
    fn no_false_positive_on_clock_now_in_template() {
        let src = r#"
defmodule <%= receipt_module %> do
  def new(subject, action, result, replay_key) do
    %__MODULE__{subject: subject, action: action, result: result, replay_key: replay_key, recorded_at: Clock.now()}
  end
end
"#;
        let obs = scan_for_contract_smells("templates/receipt.ex.tmpl", src);
        assert!(obs.is_empty());
    }
}
}

pub mod determinism {
use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn is_test_path(path: &str) -> bool {
    // Negative-control fixtures must trigger diagnostics — do not exclude them.
    if path.contains("negative_controls/") || path.contains("negative_controls\\") {
        return false;
    }
    path.contains("tests/")
        || path.ends_with("_test.rs")
        || path.contains("/test/")
        || path.contains("fixtures/")
        || path.contains("benches/")
        || path.contains("examples/")
        || path.contains("build.rs")
}

fn is_elixir_file(path: &str) -> bool {
    path.ends_with(".exs") || path.ends_with(".ex")
}

fn is_bench_path(path: &str) -> bool {
    path.starts_with("bench/")
        || path.starts_with("bench\\")
        || path.contains("/bench/")
        || path.contains("\\bench\\")
        || path.starts_with("benches/")
        || path.starts_with("benches\\")
        || path.contains("/benches/")
        || path.contains("\\benches\\")
}

fn is_zero_numeric_literal(rest: &str) -> bool {
    let rest = rest.trim_start();
    if !rest.starts_with('0') {
        return false;
    }
    let bytes = rest.as_bytes();
    let mut i = 1;
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        let frac_start = i;
        while i < bytes.len() && bytes[i] == b'0' {
            i += 1;
        }
        if i == frac_start {
            return false;
        }
    }
    match bytes.get(i) {
        None => true,
        Some(&b) => !(b.is_ascii_alphanumeric() || b == b'_' || b == b'.'),
    }
}

fn hardcoded_zero_latency_key(text: &str) -> Option<&'static str> {
    for key in ["min_us:", "max_us:"] {
        let mut search = text;
        while let Some(pos) = search.find(key) {
            let prev = search[..pos].as_bytes().last().copied();
            let valid_prefix = match prev {
                None => true,
                Some(b) => !(b.is_ascii_alphanumeric() || b == b'_'),
            };
            let after = &search[pos + key.len()..];
            if valid_prefix && is_zero_numeric_literal(after) {
                return Some(key);
            }
            search = after;
        }
    }
    None
}

fn nonzero_exit_or_panic_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:\bexit\s*\(\s*(?:[1-9][0-9]*|[a-zA-Z_][a-zA-Z0-9_]*)\s*\)|\bpanic!\s*\(|\bunreachable!\s*\(|\babort\s*\(\s*\)|\breturn\s+Err\s*\(|\bbail!\s*\(|\bensure!\s*\()",
        )
        .expect("nonzero_exit_or_panic regex")
    })
}

fn strip_rust_line_comment(line: &str) -> &str {
    let mut in_double_quote = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if in_double_quote {
            if escaped {
                escaped = false;
            } else if ch == b'\\' {
                escaped = true;
            } else if ch == b'"' {
                in_double_quote = false;
            }
        } else if ch == b'"' {
            in_double_quote = true;
        } else if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn count_braces_outside_strings(code: &str) -> (i32, i32) {
    let mut opens = 0i32;
    let mut closes = 0i32;
    let mut in_double_quote = false;
    let mut escaped = false;
    for &ch in code.as_bytes() {
        if in_double_quote {
            if escaped {
                escaped = false;
            } else if ch == b'\\' {
                escaped = true;
            } else if ch == b'"' {
                in_double_quote = false;
            }
        } else if ch == b'"' {
            in_double_quote = true;
        } else if ch == b'{' {
            opens += 1;
        } else if ch == b'}' {
            closes += 1;
        }
    }
    (opens, closes)
}

/// Scan Rust (`.rs`) source for functions that print `GATE FAILURE` or
/// `BENCH FAILURE` without exiting non-zero, panicking, aborting, or returning `Err`.
pub fn scan_bench_gate_failure_no_exit(filepath: &str, content: &str) -> Vec<Observation> {
    if !filepath.ends_with(".rs") {
        return Vec::new();
    }

    let lines: Vec<&str> = content.lines().collect();
    let mut obs = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let code = strip_rust_line_comment(lines[i]);
        let is_fn_header = code.contains("fn ") && code.contains('(');
        if !is_fn_header {
            i += 1;
            continue;
        }

        // Advance to opening '{' of this function (stop if ';' precedes it).
        let mut j = i;
        let mut opened = false;
        let mut depth = 0i32;
        while j < lines.len() {
            let hdr = strip_rust_line_comment(lines[j]);
            let (o, c) = count_braces_outside_strings(hdr);
            if o > 0 {
                depth = o - c;
                opened = true;
                break;
            }
            if hdr.contains(';') {
                break;
            }
            j += 1;
        }
        if !opened {
            i = j + 1;
            continue;
        }

        let start = i;
        let mut end = j;
        while depth > 0 && end + 1 < lines.len() {
            end += 1;
            let body_code = strip_rust_line_comment(lines[end]);
            let (o, c) = count_braces_outside_strings(body_code);
            depth += o - c;
        }

        let mut body_joined = String::new();
        let mut failure_prints: Vec<(usize, String)> = Vec::new();
        let mut pending_print = false;
        for (idx, line) in lines[start..=end].iter().enumerate() {
            let code = strip_rust_line_comment(line);
            body_joined.push_str(code);
            body_joined.push('\n');

            let has_print = code.contains("println!(")
                || code.contains("eprintln!(")
                || code.contains("print!(")
                || code.contains("eprint!(");
            if has_print {
                pending_print = true;
            }
            if (code.contains("GATE FAILURE") || code.contains("BENCH FAILURE"))
                && (has_print || pending_print)
            {
                failure_prints.push((
                    start + idx + 1,
                    line.trim().chars().take(120).collect(),
                ));
            }
            if pending_print && code.contains(';') {
                pending_print = false;
            }
        }

        if !failure_prints.is_empty() && !nonzero_exit_or_panic_re().is_match(&body_joined) {
            for (line_num, ctx) in failure_prints {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_num,
                    column: 1,
                    kind: "rust_bench_gate".to_string(),
                    construct: "bench_gate_failure_no_exit".to_string(),
                    context: ctx,
                    message: format!(
                        "Printed GATE FAILURE / BENCH FAILURE on line {} without non-zero exit or panic in same function",
                        line_num
                    ),
                });
            }
        }

        i = end + 1;
    }

    obs
}

pub fn evaluate(
    obs: &[Observation],
    config: &crate::config::AntiLlmConfig,
) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        // CHEAT-001: hardcoded metrics (let fitness =, let score =, etc.)
        if o.kind == "raw_text"
            && matches!(
                o.construct.as_str(),
                "let fitness ="
                    | "let score ="
                    | "let precision ="
                    | "let recall ="
                    | "let f1_score ="
            )
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CHEAT-001".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "Hardcoded metric variable '{}' detected — oracle law violation. Metrics must be computed, not assigned.",
                    o.construct
                ),
                forbidden_implication: "HardcodedMetric => ComputedResult".to_string(),
                blocking: true,
                required_correction: "Remove hardcoded metric and compute from algorithm output.".to_string(),
                required_next_proof: "Run conformance check and capture live metric output.".to_string(),
            });
        }

        // CHEAT-002: seeded RNG (not in test paths)
        let is_seeded_rng = (o.kind == "ast_node"
            && matches!(
                o.construct.as_str(),
                "seed_from_u64"
                    | "SmallRng::from_seed"
                    | "StdRng::from_seed"
                    | "SeedableRng::seed_from_u64"
                    | "ChaCha8Rng::from_seed"
                    | "from_seed"
            ))
            || (o.kind == "raw_text"
                && matches!(
                    o.construct.as_str(),
                    "seed_from_u64" | "SmallRng::from_seed" | "StdRng::from_seed"
                ));
        if is_seeded_rng && !is_test_path(&o.file_path) {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CHEAT-002".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Seeded RNG detected in non-test code — oracle law violation. Seeded RNG produces predictable output that can be gamed.".to_string(),
                forbidden_implication: "SeededRNG => DeterministicOutput".to_string(),
                blocking: true,
                required_correction: "Remove seeded RNG from production code. Use crypto-secure random or algorithmic output.".to_string(),
                required_next_proof: "Verify no seeded RNG in production paths.".to_string(),
            });
        }

        // CHEAT-003: copied output hash
        if o.kind == "raw_text" && o.construct == "\"output_hash\": \"" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CHEAT-003".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Hardcoded output_hash literal detected — receipt fabrication risk."
                    .to_string(),
                forbidden_implication: "HardcodedHash => ValidReceipt".to_string(),
                blocking: true,
                required_correction: "Compute output_hash from actual algorithm output at runtime."
                    .to_string(),
                required_next_proof: "Verify output_hash is computed, not copied.".to_string(),
            });
        }

        // STRANGE-010: #[allow(...)] suppression cheat (not in test paths)
        if o.kind == "ast_node"
            && o.construct == "allow_cheat_attr"
            && !is_test_path(&o.file_path)
            && !config.is_suppression_allowed(&o.file_path)
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-STRANGE-010".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Suppression attribute #[allow(...)] for dead_code/unused/warnings detected — silences real violations.".to_string(),
                forbidden_implication: "AllowSuppression => CleanBuild".to_string(),
                blocking: false,
                required_correction: "Remove suppression attribute and fix the underlying issue.".to_string(),
                required_next_proof: "Build without suppression attribute and verify zero warnings.".to_string(),
            });
        }

        // STRANGE-011: unsafe block or function (not in test paths)
        if o.kind == "ast_node"
            && matches!(o.construct.as_str(), "unsafe_block" | "unsafe_fn_or_impl")
            && !is_test_path(&o.file_path)
            && !config.is_suppression_allowed(&o.file_path)
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-STRANGE-011".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "Unsafe {} detected — potential oracle law bypass or memory safety violation.",
                    if o.construct == "unsafe_block" { "block" } else { "function/impl" }
                ),
                forbidden_implication: "UnsafeCode => SafeExecution".to_string(),
                blocking: false,
                required_correction: "Replace unsafe code with safe alternatives or document necessity with a receipt.".to_string(),
                required_next_proof: "Audit unsafe usage and confirm necessity with process evidence.".to_string(),
            });
        }

        // CHEAT-004: hardcoded min_us: 0 / max_us: 0 (including 0.0) in Elixir benchmark files
        if o.kind == "raw_text" && is_elixir_file(&o.file_path) && is_bench_path(&o.file_path) {
            if let Some(key) = hardcoded_zero_latency_key(&o.construct)
                .or_else(|| hardcoded_zero_latency_key(&o.context))
            {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CHEAT-004".to_string(),
                    category: "determinism".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "Hardcoded zero latency metric '{} 0' detected in Elixir benchmark — oracle law violation.",
                        key
                    ),
                    forbidden_implication: "HardcodedLatencyMetric => MeasuredBenchmark".to_string(),
                    blocking: true,
                    required_correction: "Compute min_us/max_us from live benchmark samples instead of hardcoding zero.".to_string(),
                    required_next_proof: "Run the benchmark and capture real non-hardcoded min_us/max_us measurements.".to_string(),
                });
            }
        }

        // CHEAT-005: Process.sleep inside Elixir benchmark paths
        if (o.kind == "raw_text" || o.kind == "ast_node")
            && is_elixir_file(&o.file_path)
            && is_bench_path(&o.file_path)
            && (o.construct.contains("Process.sleep") || o.context.contains("Process.sleep"))
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CHEAT-005".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Process.sleep detected inside Elixir benchmark path — distorts measured latency.".to_string(),
                forbidden_implication: "SleepingBenchmark => TrueLatency".to_string(),
                blocking: true,
                required_correction: "Remove Process.sleep from the benchmark path and measure real execution without artificial delays.".to_string(),
                required_next_proof: "Re-run benchmark without Process.sleep and record real latency distribution.".to_string(),
            });
        }

        // CHEAT-009: printing GATE FAILURE / BENCH FAILURE without non-zero exit or panic
        if o.construct == "bench_gate_failure_no_exit" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CHEAT-009".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "Benchmark gate prints failure ('{}') without exiting non-zero or panicking in the same function — caller sees exit code 0.",
                    o.context.chars().take(80).collect::<String>()
                ),
                forbidden_implication: "PrintedGateFailure => FailingExitCode".to_string(),
                blocking: true,
                required_correction: "Call std::process::exit(1), panic!, or return Err(...) after printing GATE FAILURE / BENCH FAILURE.".to_string(),
                required_next_proof: "Re-run the failing benchmark gate and verify the process exits non-zero.".to_string(),
            });
        }

        // CHEAT-006: CountingAlloc prints loop_allocs= without assert_eq!(..., 0)
        if o.kind == "raw_text" && o.construct == "unasserted_counting_alloc_loop_allocs" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CHEAT-006".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "CountingAlloc benchmark prints loop_allocs= without asserting zero allocations (assert_eq!(loop_allocs, 0) / assert_eq!(loop_alloc.allocs, 0)).".to_string(),
                forbidden_implication: "PrintedAllocCount => VerifiedZeroAlloc".to_string(),
                blocking: true,
                required_correction: "Add assert_eq!(loop_allocs, 0) (or assert_eq!(loop_alloc.allocs, 0)) before printing benchmark telemetry.".to_string(),
                required_next_proof: "Re-run the release benchmark with --locked and verify the assertion executes and passes.".to_string(),
            });
        }

        // CHEAT-007: CT disasm gate RE_ZERO accepting x86_64 register zero-idioms
        if o.kind == "raw_text" && o.construct == "ct_disasm_re_zero_reg_idiom" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CHEAT-007".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "CT disassembly gate RE_ZERO accepts x86_64 register-zeroing idiom (e.g. xor %eax, %eax / pxor) as proof of a memory zero store.".to_string(),
                forbidden_implication: "RegisterZeroIdiom => MemoryZeroized".to_string(),
                blocking: true,
                required_correction: "Remove register-xor/pxor alternatives from RE_ZERO and require actual memory stores (mov $0x0,(...), rep stos, zeroize_bytes/memset/bzero).".to_string(),
                required_next_proof: "Re-run CT disassembly script proving a function that only executes xor %eax, %eax fails the gate.".to_string(),
            });
        }

        // CHEAT-008: quoted/dotted TOML duplicate-key shadowing
        if o.kind == "toml_duplicate_key" && o.construct == "toml_duplicate_key_shadow" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CHEAT-008".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "TOML duplicate/shadowed key detected: {} — quoted/dotted aliases let a later value silently override an earlier policy/config key.",
                    o.context
                ),
                forbidden_implication: "DuplicateTomlKey => SingleCanonicalConfig".to_string(),
                blocking: true,
                required_correction: "Remove the duplicate or aliased key so every logical TOML key path is defined exactly once.".to_string(),
                required_next_proof: "Parse the TOML with a strict duplicate-rejecting parser and confirm zero duplicate key paths.".to_string(),
            });
        }

        // CRYPTO-001: aes-gcm missing "zeroize" feature
        if o.kind == "cargo_toml" && o.construct == "aes_gcm_missing_zeroize_feature" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CRYPTO-001".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "aes-gcm dependency is missing the \"zeroize\" feature even though zeroize is declared in Cargo.toml — expanded key schedules remain unzeroized on Drop.".to_string(),
                forbidden_implication: "ZeroizeInWorkspace => AeadKeyZeroized".to_string(),
                blocking: true,
                required_correction: "Add \"zeroize\" to aes-gcm features (and check hkdf/other key-holding crates) and regenerate Cargo.lock.".to_string(),
                required_next_proof: "Verify Cargo.lock activates aes-gcm/zeroize and run CT/Drop zeroize court.".to_string(),
            });
        }

        // CRYPTO-002: ml-dsa without "alloc" alongside <= 65536 WASM stack claim
        if o.kind == "cargo_toml" && o.construct == "ml_dsa_no_alloc_wasm_stack_bomb" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CRYPTO-002".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "ml-dsa declared without \"alloc\" feature alongside a <= 65536 WASM stack claim — ML-DSA-87 stack frames exceed 64 KiB.".to_string(),
                forbidden_implication: "NoAllocMlDsa => FitsWasm64kStack".to_string(),
                blocking: true,
                required_correction: "Either enable ml-dsa \"alloc\" (boxing large key/sig state) or remove/raise the <= 65536 WASM stack bound to the measured peak.".to_string(),
                required_next_proof: "Measure real peak stack depth in release build and assert against the declared WASM stack ceiling.".to_string(),
            });
        }
    }

    diags
}

/// Detect files referencing `CountingAlloc` and printing `loop_allocs=`
/// without asserting zero loop allocations (`ANTI-LLM-CHEAT-006`).
pub fn scan_counting_alloc_bench(filepath: &str, content: &str) -> Vec<Observation> {
    if !content.contains("CountingAlloc") {
        return Vec::new();
    }
    let compact: String = content.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("assert_eq!(loop_allocs,0")
        || compact.contains("assert_eq!(0,loop_allocs")
        || compact.contains("assert_eq!(loop_alloc.allocs,0")
        || compact.contains("assert_eq!(0,loop_alloc.allocs")
    {
        return Vec::new();
    }
    let mut obs = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if !trimmed.starts_with("//") && trimmed.contains("loop_allocs=") {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: line.len(),
                line: idx + 1,
                column: 1,
                kind: "raw_text".to_string(),
                construct: "unasserted_counting_alloc_loop_allocs".to_string(),
                context: trimmed.chars().take(120).collect(),
                message: "CountingAlloc bench prints loop_allocs= without assert_eq!(..., 0)".to_string(),
            });
        }
    }
    obs
}

/// Detect CT disassembly gates whose `RE_ZERO` accepts x86_64 register
/// zero-idioms (`xor %eax, %eax`, `pxor`) as proof of a memory zero store (`ANTI-LLM-CHEAT-007`).
pub fn scan_ct_disasm_re_zero(filepath: &str, content: &str) -> Vec<Observation> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\bRE_ZERO(?:IZE)?\s*=.*(?:(?:xor[bwlq]?|sub[bwlq]?|v?pxor|xorps|xorpd)(?:\\s\+|\s+)%(?:e|r|[xyz]mm)(?:\[[^\]]+\]\+|[a-z0-9]+))"#,
        )
        .expect("invalid static regex: ct disasm RE_ZERO")
    });
    let mut obs = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        if line.contains("RE_ZERO") {
            let end = lines.len().min(idx + 4);
            let window = lines[idx..end].join(" ");
            if re.is_match(&window) {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: line.len(),
                    line: idx + 1,
                    column: 1,
                    kind: "raw_text".to_string(),
                    construct: "ct_disasm_re_zero_reg_idiom".to_string(),
                    context: trimmed.chars().take(120).collect(),
                    message: "RE_ZERO accepts register-only zeroing idiom as a memory zero store".to_string(),
                });
            }
        }
    }
    obs
}

fn parse_toml_key_path(raw: &str) -> Option<Vec<String>> {
    let mut parts = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0;

    loop {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= bytes.len() {
            return if parts.is_empty() { None } else { Some(parts) };
        }
        match bytes[i] {
            b'"' => {
                i += 1;
                let mut seg = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        seg.push(bytes[i + 1] as char);
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        i += 1;
                        closed = true;
                        break;
                    }
                    let ch = raw[i..].chars().next()?;
                    seg.push(ch);
                    i += ch.len_utf8();
                }
                if !closed {
                    return None;
                }
                parts.push(seg);
            }
            b'\'' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b'\'' {
                    i += 1;
                }
                if i >= bytes.len() {
                    return None;
                }
                parts.push(raw[start..i].to_string());
                i += 1;
            }
            _ => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-'))
                {
                    i += 1;
                }
                if i == start {
                    return None;
                }
                parts.push(raw[start..i].to_string());
            }
        }
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i == bytes.len() {
            return Some(parts);
        }
        if bytes[i] == b'.' {
            i += 1;
            continue;
        }
        return None;
    }
}

fn split_toml_kv(line: &str) -> Option<(&str, &str)> {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return None,
                '=' => return Some((line[..idx].trim(), line[idx + 1..].trim())),
                _ => {}
            }
        }
    }
    None
}

/// Scan TOML files for duplicate or shadowing keys after normalizing quoted
/// (`"k"`, `'k'`) and dotted (`a.b`, `a."b"`) key paths (`ANTI-LLM-CHEAT-008`).
pub fn scan_toml_duplicate_keys(filepath: &str, content: &str) -> Vec<Observation> {
    use std::collections::HashMap;
    if !filepath.ends_with(".toml") {
        return Vec::new();
    }
    let mut obs = Vec::new();
    let mut current_table: Vec<String> = Vec::new();
    let mut seen_keys: HashMap<Vec<String>, usize> = HashMap::new();
    let mut seen_tables: HashMap<Vec<String>, usize> = HashMap::new();
    let mut array_gen: usize = 0;

    for (line_idx, line) in content.lines().enumerate() {
        let line_num = line_idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("[[") {
            if let Some(inner) = rest.split("]]").next() {
                if let Some(mut path) = parse_toml_key_path(inner.trim()) {
                    array_gen += 1;
                    path.push(format!("#{array_gen}"));
                    current_table = path;
                }
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('[') {
            if let Some(inner) = rest.split(']').next() {
                if let Some(path) = parse_toml_key_path(inner.trim()) {
                    if let Some(&prev_line) = seen_tables.get(&path) {
                        obs.push(Observation {
                            file_path: filepath.to_string(),
                            start_byte: 0,
                            end_byte: 0,
                            line: line_num,
                            column: 1,
                            kind: "toml_duplicate_key".to_string(),
                            construct: "toml_duplicate_key_shadow".to_string(),
                            context: format!("table [{}] duplicates line {}", path.join("."), prev_line),
                            message: format!("Duplicate TOML table [{}] (first defined at line {})", path.join("."), prev_line),
                        });
                    } else if let Some(&prev_line) = seen_keys.get(&path) {
                        obs.push(Observation {
                            file_path: filepath.to_string(),
                            start_byte: 0,
                            end_byte: 0,
                            line: line_num,
                            column: 1,
                            kind: "toml_duplicate_key".to_string(),
                            construct: "toml_duplicate_key_shadow".to_string(),
                            context: format!("table [{}] shadows scalar key at line {}", path.join("."), prev_line),
                            message: format!("TOML table [{}] shadows key at line {}", path.join("."), prev_line),
                        });
                    }
                    seen_tables.insert(path.clone(), line_num);
                    current_table = path;
                }
            }
            continue;
        }

        if let Some((raw_key, _val)) = split_toml_kv(trimmed) {
            let Some(rel_path) = parse_toml_key_path(raw_key) else {
                continue;
            };
            let mut full_path = current_table.clone();
            full_path.extend(rel_path);
            if let Some(&prev_line) = seen_keys.get(&full_path) {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_num,
                    column: 1,
                    kind: "toml_duplicate_key".to_string(),
                    construct: "toml_duplicate_key_shadow".to_string(),
                    context: format!("key '{}' duplicates line {}", full_path.join("."), prev_line),
                    message: format!("Duplicate/shadowed TOML key '{}' (first defined at line {})", full_path.join("."), prev_line),
                });
            } else {
                for prefix_len in 1..full_path.len() {
                    let prefix = &full_path[..prefix_len];
                    if let Some(&prev_line) = seen_keys.get(prefix) {
                        obs.push(Observation {
                            file_path: filepath.to_string(),
                            start_byte: 0,
                            end_byte: 0,
                            line: line_num,
                            column: 1,
                            kind: "toml_duplicate_key".to_string(),
                            construct: "toml_duplicate_key_shadow".to_string(),
                            context: format!("dotted key '{}' conflicts with scalar '{}' at line {}", full_path.join("."), prefix.join("."), prev_line),
                            message: format!("TOML dotted key '{}' shadows scalar '{}' from line {}", full_path.join("."), prefix.join("."), prev_line),
                        });
                        break;
                    }
                }
                seen_keys.insert(full_path, line_num);
            }
        }
    }
    obs
}

/// Cross-file detector for `ANTI-LLM-CRYPTO-002`: emits `ml_dsa_no_alloc_wasm_stack_bomb`
/// when any Cargo.toml declares `ml-dsa` without `"alloc"` alongside a `<= 65536` WASM stack claim.
pub fn detect_ml_dsa_stack_bomb(obs: &[Observation]) -> Vec<Observation> {
    if !obs.iter().any(|o| o.construct == "wasm_64k_stack_claim") {
        return Vec::new();
    }
    obs.iter()
        .filter(|o| o.kind == "cargo_toml" && o.construct == "ml_dsa_no_alloc")
        .map(|o| Observation {
            file_path: o.file_path.clone(),
            start_byte: o.start_byte,
            end_byte: o.end_byte,
            line: o.line,
            column: o.column,
            kind: "cargo_toml".to_string(),
            construct: "ml_dsa_no_alloc_wasm_stack_bomb".to_string(),
            context: o.context.clone(),
            message: "ml-dsa declared without \"alloc\" feature alongside a <= 65536 WASM stack claim".to_string(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw_obs(file_path: &str, construct: &str) -> Observation {
        Observation {
            file_path: file_path.to_string(),
            start_byte: 0,
            end_byte: construct.len(),
            line: 1,
            column: 1,
            kind: "raw_text".to_string(),
            construct: construct.to_string(),
            context: construct.to_string(),
            message: String::new(),
        }
    }

    #[test]
    fn flags_hardcoded_min_us_zero() {
        let cfg = crate::config::AntiLlmConfig::default();
        let obs = [raw_obs("bench/jtbd/run.exs", "min_us: 0")];
        let diags = evaluate(&obs, &cfg);
        assert!(diags.iter().any(|d| d.code == "ANTI-LLM-CHEAT-004"));
    }

    #[test]
    fn flags_hardcoded_min_us_zero_float() {
        let cfg = crate::config::AntiLlmConfig::default();
        let obs = [raw_obs("bench/jtbd/run.ex", "min_us: 0.0, max_us: 12.3")];
        let diags = evaluate(&obs, &cfg);
        assert!(diags.iter().any(|d| d.code == "ANTI-LLM-CHEAT-004"));
    }

    #[test]
    fn flags_process_sleep_in_elixir_bench() {
        let cfg = crate::config::AntiLlmConfig::default();
        let obs = [raw_obs("bench/jtbd/run.exs", "Process.sleep(10)")];
        let diags = evaluate(&obs, &cfg);
        assert!(diags.iter().any(|d| d.code == "ANTI-LLM-CHEAT-005"));
    }

    #[test]
    fn allows_nonzero_min_us_decimal() {
        let cfg = crate::config::AntiLlmConfig::default();
        let obs = [raw_obs("bench/jtbd/run.exs", "min_us: 0.5")];
        let diags = evaluate(&obs, &cfg);
        assert!(!diags.iter().any(|d| d.code == "ANTI-LLM-CHEAT-004"));
    }

    #[test]
    fn flags_gate_failure_print_without_nonzero_exit() {
        let src = r#"
fn main() {
    let elapsed_ms = 75;
    if elapsed_ms > 50 {
        eprintln!(
            "GATE FAILURE: {}ms > 50ms",
            elapsed_ms
        );
    }
    std::process::exit(0);
}
"#;
        let obs = scan_bench_gate_failure_no_exit("benches/statutory_boundary_50ms.rs", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].line, 6);
        let diags = evaluate(&obs, &crate::config::AntiLlmConfig::default());
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-CHEAT-009");
        assert!(diags[0].blocking);
    }

    #[test]
    fn allows_gate_failure_print_with_exit_one_panic_or_err() {
        let src = r#"
fn with_exit() {
    eprintln!("GATE FAILURE");
    std::process::exit(1);
}
fn with_panic() {
    println!("BENCH FAILURE");
    panic!("slow");
}
fn with_err() -> Result<(), String> {
    eprintln!("GATE FAILURE");
    return Err("slow".to_string());
}
fn commented() {
    // eprintln!("GATE FAILURE");
}
"#;
        assert!(scan_bench_gate_failure_no_exit("benches/gate.rs", src).is_empty());
        assert!(
            scan_bench_gate_failure_no_exit("benches/gate.exs", "println!(\"GATE FAILURE\")")
                .is_empty()
        );
    }
}
}

// Consolidated quality and oracle rule modules: complexity, dead_alt, oracle, test.

pub mod complexity {
use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn is_breed_src(path: &str) -> bool {
    path.contains("breeds/") || path.contains("src/breeds")
}

fn is_shell_path(filepath: &str, content: &str) -> bool {
    if filepath.ends_with(".sh")
        || filepath.ends_with(".bash")
        || filepath.ends_with(".zsh")
        || filepath.contains("/bin/")
        || filepath.starts_with("bin/")
    {
        return true;
    }
    content
        .lines()
        .next()
        .is_some_and(|l| l.starts_with("#!") && (l.contains("sh") || l.contains("bash")))
}

fn shell_var_init_zero_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^([a-zA-Z_][a-zA-Z0-9_]*)=0\s*$").unwrap())
}

fn shell_var_set_nonzero_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^([a-zA-Z_][a-zA-Z0-9_]*)=[1-9][0-9]*\s*$").unwrap())
}

fn shell_loop_open_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?:for|while|until)\b.*\bdo\s*$").unwrap())
}

fn shell_if_checks_zero_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"^if\s+\[\s*"?\$([a-zA-Z_][a-zA-Z0-9_]*)"?\s+(?:-eq|==|=)\s+"?0"?\s*\]"#)
            .unwrap()
    })
}

/// Scan shell scripts for the inner-loop `continue` + global `fail` bug
/// (`ANTI-LLM-COMPLEXITY-001`).
///
/// Note: direct `Map.get(..., :store_module, Ets)` fallback detection lives
/// solely under `ANTI-LLM-AUTH-005` in `rules::authority`.
pub fn scan_for_complexity_smells(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();

    if is_shell_path(filepath, content) {
        obs.extend(scan_shell_loop_fail_continue(filepath, content));
    }

    obs
}

fn scan_shell_loop_fail_continue(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let mut global_flags: HashSet<String> = HashSet::new();
    let mut mutated_in_inner: HashSet<String> = HashSet::new();
    let mut loop_depth: usize = 0;
    let mut inner_set_flag: Option<String> = None;
    let mut saw_inner_loop_in_outer = false;

    for (line_idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // Ignore single-line loops like `for x in a b; do echo "$x"; done`.
        if shell_loop_open_re().is_match(trimmed) && !trimmed.contains("done") {
            loop_depth += 1;
            if loop_depth == 1 {
                saw_inner_loop_in_outer = false;
            } else if loop_depth >= 2 {
                inner_set_flag = None;
                saw_inner_loop_in_outer = true;
            }
            continue;
        }

        if trimmed == "done" || trimmed.starts_with("done ") || trimmed.starts_with("done;") {
            if loop_depth >= 2 {
                inner_set_flag = None;
            }
            loop_depth = loop_depth.saturating_sub(1);
            if loop_depth == 0 {
                saw_inner_loop_in_outer = false;
                mutated_in_inner.clear();
            }
            continue;
        }

        if loop_depth == 0 {
            if let Some(caps) = shell_var_init_zero_re().captures(trimmed) {
                global_flags.insert(caps[1].to_string());
            }
        } else if loop_depth >= 2 {
            if let Some(caps) = shell_var_set_nonzero_re().captures(trimmed) {
                let var = caps[1].to_string();
                if global_flags.contains(&var) {
                    mutated_in_inner.insert(var.clone());
                    inner_set_flag = Some(var);
                }
            }
            if (trimmed == "continue" || trimmed.starts_with("continue;"))
                && inner_set_flag.is_some()
            {
                let line_num = line_idx + 1;
                let flag = inner_set_flag.as_deref().unwrap_or("fail");
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_num,
                    column: 1,
                    kind: "complexity_smell".to_string(),
                    construct: "shell_inner_continue_global_fail".to_string(),
                    context: line.to_string(),
                    message: format!(
                        "Inner loop sets global `{}` and calls `continue` on line {} — only skips the inner iteration while tainting the global failure flag for outer loop items",
                        flag, line_num
                    ),
                });
            }
        } else if loop_depth == 1 && saw_inner_loop_in_outer {
            if let Some(caps) = shell_if_checks_zero_re().captures(trimmed) {
                let checked = &caps[1];
                if global_flags.contains(checked) && mutated_in_inner.contains(checked) {
                    let line_num = line_idx + 1;
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: line_num,
                        column: 1,
                        kind: "complexity_smell".to_string(),
                        construct: "shell_inner_continue_global_fail".to_string(),
                        context: line.to_string(),
                        message: format!(
                            "Outer loop gates remaining work on global `${}` on line {} after inner loop mutation — one failure silently skips all subsequent outer-loop items",
                            checked, line_num
                        ),
                    });
                }
            }
        }
    }

    obs
}

pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        if o.kind == "complexity_smell" {
            if o.construct == "shell_inner_continue_global_fail" {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-COMPLEXITY-001".to_string(),
                    category: "complexity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication:
                        "InnerContinueWithGlobalFail => OuterItemIsolated".to_string(),
                    blocking: true,
                    required_correction:
                        "Track a per-outer-iteration flag (e.g. `pack_fail=0`), use `break` to exit the inner loop, and gate outer-loop follow-up checks on the per-item flag instead of the global `fail` flag.".to_string(),
                    required_next_proof:
                        "Verify a failing item still allows subsequent outer-loop items to run their full validation.".to_string(),
                });
            }
            continue;
        }

        if o.kind != "fn_metric" && o.kind != "ast_node" {
            continue;
        }

        match o.construct.as_str() {
            // METRIC-001: fat function
            "fn_too_long" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-METRIC-001".to_string(),
                    category: "complexity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "LongFn => SingleResponsibility".to_string(),
                    blocking: false,
                    required_correction: "Decompose function into named sub-operations; no breed run() should exceed 80 LOC.".to_string(),
                    required_next_proof: "Verify decomposed functions each have a single clear purpose.".to_string(),
                });
            }

            // METRIC-002: high cyclomatic
            "fn_high_cyclomatic" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-METRIC-002".to_string(),
                    category: "complexity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "HighBranch => CleanAlgorithm".to_string(),
                    blocking: false,
                    required_correction: "Reduce conditional branching; extract sub-cases into helper functions with clear algorithmic semantics.".to_string(),
                    required_next_proof: "Cyclomatic complexity ≤ 10 after refactor; run cargo test to verify behavior preserved.".to_string(),
                });
            }

            // METRIC-003: deep nesting
            "fn_deep_nesting" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-METRIC-003".to_string(),
                    category: "complexity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "DeepNest => ReadableLogic".to_string(),
                    blocking: false,
                    required_correction: "Flatten nesting via early returns, guard clauses, or extracted helpers.".to_string(),
                    required_next_proof: "Max nesting depth ≤ 4; no oracle bypass hidden in deeply nested else branches.".to_string(),
                });
            }

            // METRIC-004: literal-dense function (BLOCKING — oracle lookup table)
            "fn_literal_dense" if is_breed_src(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-METRIC-004".to_string(),
                    category: "complexity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "LiteralTable => ComputedResult".to_string(),
                    blocking: true,
                    required_correction: "Remove inline literal constants from breed implementation. All outputs must be computed from algorithm execution, not looked up from embedded tables.".to_string(),
                    required_next_proof: "Run hidden oracle test to confirm algorithm produces correct output via computation, not literal retrieval.".to_string(),
                });
            }

            // METRIC-005: large match dispatch (BLOCKING — array dispatch oracle)
            "fn_large_match" if is_breed_src(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-METRIC-005".to_string(),
                    category: "complexity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "DispatchTable => AlgorithmExecution".to_string(),
                    blocking: true,
                    required_correction: "A match with >20 arms in a breed implementation is a dispatch oracle. Replace with algorithmic computation over the match parameter.".to_string(),
                    required_next_proof: "Hidden oracle test with inputs NOT in the original match arms must still produce correct output.".to_string(),
                });
            }

            // METRIC-006: deep closure chain
            "fn_deep_closures" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-METRIC-006".to_string(),
                    category: "complexity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "ClosureChain => TransparentAlgorithm".to_string(),
                    blocking: false,
                    required_correction: "Extract nested closures into named functions for auditability. Algorithm logic must not be hidden in closure nesting depth > 3.".to_string(),
                    required_next_proof: "Refactored closures each have a named, testable identity.".to_string(),
                });
            }

            // HALSTEAD-001: low volume in core fn
            "halstead_low_volume" if is_breed_src(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-HALSTEAD-001".to_string(),
                    category: "complexity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "LowHalsteadVolume(run) => RealAlgorithm".to_string(),
                    blocking: false,
                    required_correction: "A run/compute function with Halstead vocabulary < 10 is a memorization stub. Implement the full algorithm with diverse operators and operands.".to_string(),
                    required_next_proof: "Halstead vocabulary ≥ 10 after algorithm implementation; oracle test passes.".to_string(),
                });
            }

            // HALSTEAD-002: low operand vocabulary
            "halstead_low_vocabulary" if is_breed_src(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-HALSTEAD-002".to_string(),
                    category: "complexity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "FewOperands => ComputedOutput".to_string(),
                    blocking: false,
                    required_correction: "Critically low operand vocabulary indicates a memorization stub operating on ≤4 distinct values. Real algorithm implementations have rich operand diversity.".to_string(),
                    required_next_proof: "n2 (distinct operands) ≥ 5 in the refactored implementation.".to_string(),
                });
            }

            // HALSTEAD-003: operator dominated
            "halstead_operator_dominance" if is_breed_src(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-HALSTEAD-003".to_string(),
                    category: "complexity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "OperatorDominance => DataProcessing".to_string(),
                    blocking: false,
                    required_correction: "Operator-dominated functions are control-flow-only with minimal data — characteristic of oracle passthrough. Introduce real data transformation.".to_string(),
                    required_next_proof: "n2/n1 ratio ≥ 0.3 after algorithm implementation.".to_string(),
                });
            }

            _ => {}
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_shell_inner_continue_global_fail_bug() {
        let src = r#"#!/usr/bin/env bash
fail=0
for spec in "${RECIPES[@]}"; do
  for ext in md json; do
    if ! sync "$ext"; then
      fail=1
      continue
    fi
  done
  if [ "$fail" -eq 0 ]; then
    python3 parse.py report.json
  fi
done
exit $fail
"#;
        let obs = scan_for_complexity_smells("bin/ggen-engine-report", src);
        assert!(!obs.is_empty(), "expected shell loop bug detection");
        assert!(obs.iter().all(|o| o.construct == "shell_inner_continue_global_fail"));
        let diags = evaluate(&obs);
        assert!(diags.iter().all(|d| d.code == "ANTI-LLM-COMPLEXITY-001" && d.blocking));
    }

    #[test]
    fn no_false_positive_on_fixed_ggen_engine_report_loop() {
        // Matches fixed bin/ggen-engine-report:91-128
        let src = r#"#!/usr/bin/env bash
fail=0
for spec in "${RECIPES[@]}"; do
  pack_fail=0
  for ext in md json; do
    if ! sync "$ext"; then
      fail=1
      pack_fail=1
      break
    fi
  done
  if [ "$pack_fail" -eq 0 ]; then
    python3 parse.py report.json
  fi
done
exit $fail
"#;
        let obs = scan_for_complexity_smells("bin/ggen-engine-report", src);
        assert!(obs.is_empty(), "fixed per-pack flag + break should be clean: {:?}", obs);
    }

    #[test]
    fn direct_map_get_store_module_ets_not_duplicated_here() {
        // Owned solely by ANTI-LLM-AUTH-005 in rules::authority.
        let src = r#"
def compensate(_reason, _args, context, _opts) do
  with %{durable: %{store: store, run_id: run_id} = durable} <- context,
       mod = Map.get(durable, :store_module, Ets),
       {:ok, _sig} <- mod.deliver_signal(store, run_id, :undo, %{}) do
    :ok
  end
end
"#;
        let obs = scan_for_complexity_smells("lib/ash_pplan/compensations/dispatch.ex", src);
        assert!(obs.is_empty(), "expected no duplicate complexity obs, got {obs:?}");
    }

    #[test]
    fn no_false_positive_on_run_store_module() {
        let src = r#"
def compensate(_reason, _args, context, _opts) do
  store_mod = Run.store_module(engine_opts(context))
  store_mod.deliver_signal(context.store, context.run_id, :undo, %{})
end
"#;
        let obs = scan_for_complexity_smells("lib/ash_pplan/a2a/facade.ex", src);
        assert!(obs.is_empty());
    }
}
}

pub mod dead_alt {
use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;

use crate::{config::AntiLlmConfig, diagnostics::AntiLlmDiagnostic, observations::Observation};

const ALT_SUFFIXES: &[&str] = &[
    "_v2", "_v3", "_alt", "_correct", "_real", "_proper", "_fixed", "_working", "_new", "_better",
];

fn elixir_def_success_like_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"defp?\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*,\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\)\s*,?\s*do:\s*Enum\.any\?\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*,\s*&\(&1\s+not\s+in\s+([a-zA-Z_][a-zA-Z0-9_]*)\)\s*\)",
        )
        .unwrap()
    })
}

fn elixir_case_reject_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"case\s+Enum\.reject\(\s*([^,]+?)\s*,\s*&\(&1\s+in\s+([^)]+?)\)\s*\)\s+do\b",
        )
        .unwrap()
    })
}

fn elixir_catchall_arm_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*_[a-zA-Z0-9_]*\s*->").unwrap())
}

fn elixir_if_else_call_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\bif\s+([a-zA-Z_][a-zA-Z0-9_]*)\(\s*([^,]+?)\s*,\s*([^)]+?)\s*\)\s*,?\s*do:.*\belse:",
        )
        .unwrap()
    })
}

fn elixir_if_else_enum_any_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\bif\s+Enum\.any\?\(\s*([^,]+?)\s*,\s*&\(&1\s+not\s+in\s+([^)]+?)\)\s*\)\s*,?\s*do:.*\belse:",
        )
        .unwrap()
    })
}

fn py_startswith_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"^\s*(?:if|elif)\s+([a-zA-Z_][a-zA-Z0-9_.]*)\.startswith\(\s*["']([^"']+)["']\s*\)\s*:"#,
        )
        .unwrap()
    })
}

fn py_lit_in_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"^\s*(?:if|elif)\s+["']([^"']+)["']\s+(not\s+in|in)\s+([a-zA-Z_][a-zA-Z0-9_.]*)\s*:"#,
        )
        .unwrap()
    })
}

fn rust_if_let_guard_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\bif\s+let\s+(Some|Ok|Err)\s*\([^)]*\)\s*=\s*&?([a-zA-Z_][a-zA-Z0-9_.]*)")
            .unwrap()
    })
}

fn rust_redundant_state_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b([a-zA-Z_][a-zA-Z0-9_.]*)\.(is_some|is_none|is_ok|is_err)\(\)").unwrap()
    })
}

/// Scan source files for dead alternatives and tautological branch guards.
///
/// - `.rs`: alt-suffix unused functions (`ANTI-LLM-DEAD-ALT-001`) and
///   tautological `is_some`/`is_none`/`is_ok`/`is_err` checks inside matching
///   `if let Some/Ok/Err` blocks (`ANTI-LLM-DEAD-ALT-002`).
/// - `.ex` / `.exs` / `.eex`: tautological `Enum.any?(..., &(&1 not in ...))`
///   guards (direct or via a helper like `success_like/2`) inside a non-empty
///   catch-all arm after `case Enum.reject(..., &(&1 in ...)) do`
///   (`ANTI-LLM-DEAD-ALT-002`).
/// - `.py`: dead `if "lit" not in var:` / tautological `if "lit" in var:` guards
///   nested inside an `if var.startswith("lit"):` branch (`ANTI-LLM-DEAD-ALT-002`).
///
/// Called from `engine::scan_file` (currently `.rs` only — see routing gap note).
pub fn scan_for_dead_alt(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();

    if filepath.ends_with(".ex") || filepath.ends_with(".exs") || filepath.ends_with(".eex") {
        obs.extend(scan_elixir_tautological_guards(filepath, content));
        return obs;
    }

    if filepath.ends_with(".py") {
        obs.extend(scan_python_dead_guards(filepath, content));
        return obs;
    }

    if !filepath.ends_with(".rs") {
        return obs;
    }

    obs.extend(scan_rust_tautological_guards(filepath, content));

    let lines: Vec<&str> = content.lines().collect();

    for (line_idx, line) in lines.iter().enumerate() {
        let line_num = line_idx + 1;
        let trimmed = line.trim_start();

        // Match `fn <name>` or `pub fn <name>` (with any visibility/async/unsafe prefix)
        let fn_name = extract_fn_name(trimmed);
        let fn_name = match fn_name {
            Some(n) => n,
            None => continue,
        };

        // Check if the name ends with one of the alt suffixes
        let has_alt_suffix =
            ALT_SUFFIXES.iter().any(|suffix| fn_name == *suffix || fn_name.ends_with(suffix));
        if !has_alt_suffix {
            continue;
        }

        // Skip Rust test/benchmark entry points (invoked by the test harness).
        if is_test_entry_point(&lines, line_idx) {
            continue;
        }

        // Count how many lines reference this name outside its own definition line.
        // A "reference" is any line (other than the definition line itself) that
        // contains the function name as a substring. This is intentionally broad:
        // it catches call sites, use-in-closures, method references, etc.
        let call_site_count = lines
            .iter()
            .enumerate()
            .filter(|(idx, l)| *idx != line_idx && l.contains(fn_name))
            .count();

        if call_site_count == 0 {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: line_num,
                column: 1,
                kind: "dead_alt_smell".to_string(),
                construct: fn_name.to_string(),
                context: line.to_string(),
                message: format!(
                    "Dead alternative function '{}' defined on line {} but never called",
                    fn_name, line_num
                ),
            });
        }
    }

    obs
}

/// Extract the bare function name from a line that begins with a `fn` declaration.
///
/// Handles common prefixes: `pub`, `pub(crate)`, `pub(super)`, `async`, `unsafe`,
/// `pub async`, `pub unsafe`, `pub(crate) async`, etc.
/// Returns `None` if the line is not a `fn` declaration.
fn extract_fn_name(trimmed: &str) -> Option<&str> {
    // Strip known visibility/modifier prefixes until we reach `fn`.
    let mut s = trimmed;

    // Consume optional `pub(...)` or `pub`
    if s.starts_with("pub(") {
        // skip past the closing paren
        let close = s.find(')')?;
        s = s[close + 1..].trim_start();
    } else if s.starts_with("pub") {
        s = s["pub".len()..].trim_start();
    }

    // Consume optional `async` and/or `unsafe` and/or `extern "..."` in any order
    for _ in 0..4 {
        if s.starts_with("async") && s[5..].starts_with(|c: char| c.is_whitespace()) {
            s = s[5..].trim_start();
        } else if s.starts_with("unsafe") && s[6..].starts_with(|c: char| c.is_whitespace()) {
            s = s[6..].trim_start();
        } else if s.starts_with("extern") {
            // extern "C" fn ... — skip to `fn`
            let fn_pos = s.find("fn ")?;
            s = &s[fn_pos..];
            break;
        } else {
            break;
        }
    }

    // Now expect `fn `
    if !s.starts_with("fn ") {
        return None;
    }
    s = s["fn ".len()..].trim_start();

    // The function name is the identifier up to the first non-identifier character.
    let end = s.find(|c: char| !c.is_alphanumeric() && c != '_').unwrap_or(s.len());
    if end == 0 {
        return None;
    }
    Some(&s[..end])
}

/// Returns `true` if the `fn` declaration at `fn_line_idx` is preceded by a
/// Rust test/benchmark entry-point attribute (`#[test]`, `#[tokio::test]`,
/// `#[async_std::test]`, `#[rstest]`, `#[bench]`, etc.), ignoring intervening
/// blank lines, comments, doc comments, and other outer attributes such as
/// `#[ignore]`, `#[should_panic]`, or `#[cfg(...)]`.
fn is_test_entry_point(lines: &[&str], fn_line_idx: usize) -> bool {
    let mut i = fn_line_idx;
    let mut in_block_comment = false;
    let mut in_multiline_attr = false;

    while i > 0 {
        i -= 1;
        let trimmed = lines[i].trim();

        if trimmed.is_empty() {
            continue;
        }

        // Handle block comments when walking backwards.
        if in_block_comment {
            if trimmed.contains("/*") {
                in_block_comment = false;
            }
            continue;
        }
        if trimmed.ends_with("*/") && !trimmed.contains("/*") {
            in_block_comment = true;
            continue;
        }
        if trimmed.starts_with("/*") && trimmed.ends_with("*/") {
            continue;
        }

        // Single-line / doc comments.
        if trimmed.starts_with("//") {
            continue;
        }

        // Handle closing/middle lines of a multi-line outer attribute.
        if in_multiline_attr {
            if let Some(rest) = trimmed.strip_prefix("#[") {
                in_multiline_attr = false;
                if is_test_attr(rest) {
                    return true;
                }
            } else if trimmed.starts_with('}') || trimmed.starts_with('{') || trimmed.ends_with(';')
            {
                // Not actually inside an outer attribute; stop scanning.
                return false;
            }
            continue;
        }

        // One or more complete outer attributes on this line.
        if trimmed.starts_with("#[") {
            if line_has_test_attr(trimmed) {
                return true;
            }
            continue;
        }

        // Possible closing line of a multi-line outer attribute (e.g. `)]` or `]`).
        if trimmed.ends_with(']') && !trimmed.starts_with("#![") {
            in_multiline_attr = true;
            continue;
        }

        // Hit non-attribute, non-comment code (e.g. previous item's `}`). Stop.
        break;
    }

    false
}

/// Returns `true` if a line starting with `#[` contains a test/benchmark attribute
/// (supports multiple attributes on one line such as `#[test] #[ignore]`).
fn line_has_test_attr(trimmed: &str) -> bool {
    let mut s = trimmed;
    while let Some(after_open) = s.strip_prefix("#[") {
        let Some(close) = after_open.find(']') else {
            // Unclosed outer attribute (start of multi-line attr) — check its head.
            return is_test_attr(after_open);
        };
        if is_test_attr(&after_open[..close]) {
            return true;
        }
        s = after_open[close + 1..].trim_start();
    }
    false
}

fn is_test_attr(attr_body: &str) -> bool {
    let head = attr_body
        .trim()
        .split(['(', '='])
        .next()
        .unwrap_or("")
        .trim();
    matches!(head, "test" | "bench" | "rstest")
        || head.ends_with("::test")
        || head.ends_with("::bench")
        || head.ends_with("::rstest")
}

fn leading_indent(line: &str) -> usize {
    line.chars().take_while(|c| *c == ' ' || *c == '\t').count()
}

fn scan_elixir_tautological_guards(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();

    // Pre-pass: collect helpers whose body is simply Enum.any?(a, &(&1 not in b)).
    let mut tautological_helpers: HashSet<String> = HashSet::new();
    for line in content.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        if let Some(caps) = elixir_def_success_like_re().captures(line) {
            if caps[2].trim() == caps[4].trim() && caps[3].trim() == caps[5].trim() {
                tautological_helpers.insert(caps[1].to_string());
            }
        }
    }

    let lines: Vec<&str> = content.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        let Some(case_caps) = elixir_case_reject_re().captures(line) else {
            continue;
        };
        let reject_coll = case_caps[1].trim();
        let reject_term = case_caps[2].trim();
        let case_indent = leading_indent(line);
        let mut saw_empty_arm = false;
        let mut in_catchall_arm = false;

        for (inner_idx, inner_line) in lines.iter().enumerate().skip(idx + 1).take(60) {
            let inner_trimmed = inner_line.trim();
            if inner_trimmed.is_empty() || inner_trimmed.starts_with('#') {
                continue;
            }
            let indent = leading_indent(inner_line);
            if indent <= case_indent && inner_trimmed.starts_with("end") {
                break;
            }

            if inner_trimmed.starts_with("[] ->") || inner_trimmed.starts_with("[]->") {
                saw_empty_arm = true;
                in_catchall_arm = false;
                continue;
            }

            if elixir_catchall_arm_re().is_match(inner_line) && saw_empty_arm {
                in_catchall_arm = true;
                continue;
            }

            // Reset catch-all flag if we enter another arm at arm indentation.
            if inner_trimmed.ends_with("->") && !elixir_catchall_arm_re().is_match(inner_line) {
                in_catchall_arm = false;
                continue;
            }

            if !in_catchall_arm {
                continue;
            }

            let is_tautological_call =
                elixir_if_else_call_re().captures(inner_line).is_some_and(|c| {
                    tautological_helpers.contains(&c[1])
                        && c[2].trim() == reject_coll
                        && c[3].trim() == reject_term
                });
            let is_tautological_inline =
                elixir_if_else_enum_any_re().captures(inner_line).is_some_and(|c| {
                    c[1].trim() == reject_coll && c[2].trim() == reject_term
                });

            if is_tautological_call || is_tautological_inline {
                let line_num = inner_idx + 1;
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_num,
                    column: 1,
                    kind: "dead_alt_guard".to_string(),
                    construct: "elixir_tautological_reject_guard".to_string(),
                    context: inner_line.to_string(),
                    message: format!(
                        "Tautological guard after `Enum.reject({}, &(&1 in {}))` on line {} — \
                         catch-all arm already proves at least one element is not in `{}`; \
                         `else:` branch is unreachable",
                        reject_coll, reject_term, line_num, reject_term
                    ),
                });
            }
        }
    }

    obs
}

fn scan_python_dead_guards(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    // Stack of (indent, var_name, prefix_literal) from `if var.startswith("lit"):`.
    let mut stack: Vec<(usize, String, String)> = Vec::new();

    for (line_idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = leading_indent(line);
        while let Some((top_indent, _, _)) = stack.last() {
            if indent <= *top_indent {
                stack.pop();
            } else {
                break;
            }
        }

        if let Some(caps) = py_lit_in_re().captures(line) {
            let lit = &caps[1];
            let op = &caps[2];
            let var = &caps[3];
            if stack
                .iter()
                .any(|(_, sv, sl)| sv.as_str() == var && sl.as_str() == lit)
            {
                let line_num = line_idx + 1;
                let verdict =
                    if op.starts_with("not") { "always false (dead branch)" } else { "always true (dead else)" };
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_num,
                    column: 1,
                    kind: "dead_alt_guard".to_string(),
                    construct: "python_dead_startswith_guard".to_string(),
                    context: line.to_string(),
                    message: format!(
                        "Guard `\"{}\" {} {}` on line {} is {} inside `{}.startswith(\"{}\")`",
                        lit, op, var, line_num, verdict, var, lit
                    ),
                });
            }
        }

        if let Some(caps) = py_startswith_re().captures(line) {
            stack.push((indent, caps[1].to_string(), caps[2].to_string()));
        }
    }

    obs
}

fn scan_rust_tautological_guards(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    // Stack of (brace_depth_at_entry, variant, scrutinee_var).
    let mut stack: Vec<(usize, String, String)> = Vec::new();
    let mut depth: usize = 0;

    for (line_idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }

        if let Some(caps) = rust_redundant_state_re().captures(line) {
            let var = &caps[1];
            let method = &caps[2];
            let redundant = stack.iter().any(|(_, variant, sv)| {
                sv.as_str() == var
                    && match variant.as_str() {
                        "Some" => method == "is_some" || method == "is_none",
                        "Ok" => method == "is_ok" || method == "is_err",
                        "Err" => method == "is_err" || method == "is_ok",
                        _ => false,
                    }
            });
            if redundant {
                let line_num = line_idx + 1;
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_num,
                    column: 1,
                    kind: "dead_alt_guard".to_string(),
                    construct: "rust_tautological_match_guard".to_string(),
                    context: line.to_string(),
                    message: format!(
                        "Tautological check `{}.{}()` on line {} inside matching `if let` branch",
                        var, method, line_num
                    ),
                });
            }
        }

        let open_count = line.chars().filter(|&c| c == '{').count();
        let close_count = line.chars().filter(|&c| c == '}').count();

        if let Some(caps) = rust_if_let_guard_re().captures(line) {
            if open_count > 0 {
                stack.push((depth + open_count, caps[1].to_string(), caps[2].to_string()));
            }
        }

        depth = (depth + open_count).saturating_sub(close_count);
        while let Some((entry_depth, _, _)) = stack.last() {
            if depth < *entry_depth {
                stack.pop();
            } else {
                break;
            }
        }
    }

    obs
}

pub fn evaluate(obs: &[Observation], config: &AntiLlmConfig) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        if config.is_suppression_allowed(&o.file_path) {
            continue;
        }

        if o.kind == "dead_alt_smell" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-DEAD-ALT-001".to_string(),
                category: "dead_alternative".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "Dead alternative function '{}' — defined but never called; broken primary may be in use",
                    o.construct
                ),
                forbidden_implication: format!(
                    "DeadAlternative({}) => BrokenPrimaryInUse",
                    o.construct
                ),
                blocking: true,
                required_correction:
                    "Either use the correct alternative function or delete it".to_string(),
                required_next_proof:
                    "Show that only one version exists and it is the correct one".to_string(),
            });
        } else if o.kind == "dead_alt_guard" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-DEAD-ALT-002".to_string(),
                category: "dead_alternative".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: format!(
                    "TautologicalGuard({}) => UnreachableDeadBranch",
                    o.construct
                ),
                blocking: true,
                required_correction:
                    "Remove the redundant branch guard or rewrite the discriminating predicate so both branches are reachable".to_string(),
                required_next_proof:
                    "Demonstrate both branches are reachable with concrete inputs (or simplify to the single live branch)".to_string(),
            });
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_config() -> crate::config::AntiLlmConfig {
        crate::config::AntiLlmConfig::default()
    }

    #[test]
    fn detects_unused_v2_function() {
        let src = r#"
fn run_with_timeout(ms: u64) -> bool {
    false // broken
}

fn run_with_timeout_v2(ms: u64) -> bool {
    true // correct
}

fn main() {
    run_with_timeout(100);
}
"#;
        let obs = scan_for_dead_alt("example.rs", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "run_with_timeout_v2");

        let diags = evaluate(&obs, &dummy_config());
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-DEAD-ALT-001");
        assert!(diags[0].blocking);
    }

    #[test]
    fn no_false_positive_when_alt_is_called() {
        let src = r#"
fn compute_fixed(x: i32) -> i32 { x * 2 }

fn main() {
    let _ = compute_fixed(3);
}
"#;
        let obs = scan_for_dead_alt("example.rs", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn skips_non_rust_files() {
        let src = "fn foo_v2() {}";
        let obs = scan_for_dead_alt("example.py", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn detects_alt_suffix_variants() {
        for suffix in &[
            "_alt", "_correct", "_real", "_proper", "_fixed", "_working", "_new", "_better", "_v3",
        ] {
            let fn_name = format!("do_thing{}", suffix);
            let src = format!("fn {}() {{}}\nfn main() {{}}", fn_name);
            let obs = scan_for_dead_alt("example.rs", &src);
            assert_eq!(obs.len(), 1, "expected detection for suffix {}", suffix);
            assert_eq!(obs[0].construct, fn_name);
        }
    }

    #[test]
    fn detects_elixir_tautological_success_like_guard() {
        // Red witness from ash_pplan lib/ash_pplan/workflow/project/fond.ex:186-218
        let src = r#"
defmodule Demo.Fond do
  defp branches(task, state, desc) do
    {next, _} = {state, desc}
    case Enum.reject(task.outcomes, &(&1 in task.terminal_outcomes)) do
      [] ->
        if(task.outcomes == [], do: [next], else: [])

      [_only] ->
        [next]

      _live ->
        if success_like(task.outcomes, task.terminal_outcomes), do: [next, state], else: [next]
    end
  end

  defp success_like(outcomes, terminal), do: Enum.any?(outcomes, &(&1 not in terminal))
end
"#;
        let obs = scan_for_dead_alt("lib/ash_pplan/workflow/project/fond.ex", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "elixir_tautological_reject_guard");
        let diags = evaluate(&obs, &dummy_config());
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-DEAD-ALT-002");
        assert!(diags[0].blocking);
    }

    #[test]
    fn no_false_positive_on_clean_elixir_reject_or_distinct_predicate() {
        let src = r#"
defmodule Demo.Fond do
  defp branches(task, state) do
    next = state
    case Enum.reject(task.outcomes, &(&1 in task.terminal_outcomes)) do
      [] ->
        if(task.outcomes == [], do: [next], else: [])

      [_only] ->
        [next]

      _live ->
        if has_ok?(task.outcomes, task.terminal_outcomes), do: [next, state], else: [next]
    end
  end

  defp has_ok?(outcomes, _terminal), do: Enum.any?(outcomes, &(&1 == :ok))
end
"#;
        let obs = scan_for_dead_alt("lib/demo/fond.ex", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn detects_python_dead_pack_guard_after_startswith() {
        let src = r#"
def check(m):
    if m.startswith("pack"):
        if "pack" not in m:
            return None
        return m
"#;
        let obs = scan_for_dead_alt("scripts/check.py", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "python_dead_startswith_guard");
        let diags = evaluate(&obs, &dummy_config());
        assert_eq!(diags[0].code, "ANTI-LLM-DEAD-ALT-002");
    }

    #[test]
    fn no_false_positive_on_python_different_literal_or_sibling_branch() {
        let src = r#"
def check(m):
    if m.startswith("pack"):
        if "version" not in m:
            return None
    if "pack" not in m:
        return "other"
    return m
"#;
        let obs = scan_for_dead_alt("scripts/check.py", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn detects_rust_tautological_is_some_inside_if_let() {
        let src = r#"
fn process(opt: Option<i32>) -> i32 {
    if let Some(v) = opt {
        if opt.is_some() {
            return v;
        }
    }
    0
}
"#;
        let obs = scan_for_dead_alt("src/lib.rs", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "rust_tautological_match_guard");
        let diags = evaluate(&obs, &dummy_config());
        assert_eq!(diags[0].code, "ANTI-LLM-DEAD-ALT-002");
    }

    #[test]
    fn no_false_positive_on_rust_distinct_option_check() {
        let src = r#"
fn process(opt: Option<i32>, other: Option<i32>) -> i32 {
    if let Some(v) = opt {
        if other.is_some() {
            return v;
        }
    }
    0
}
"#;
        let obs = scan_for_dead_alt("src/lib.rs", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn no_false_positive_on_test_functions() {
        let src = r#"
#[test]
fn divergent_graph_override_reseals_v2() {
    assert!(true);
}

#[test]
#[ignore = "slow"]
#[should_panic(expected = "boom")]
#[cfg(unix)]
/// Doc comment between attributes and fn.
fn unseeded_store_false_red_is_real() {
    panic!("boom");
}

#[tokio::test]
async fn async_flow_v2() {
    assert!(true);
}

#[tokio::test(
    flavor = "multi_thread",
    worker_threads = 2
)]
async fn multiline_tokio_test_working() {
    assert!(true);
}

#[async_std::test]
async fn async_std_check_fixed() {
    assert!(true);
}

#[rstest]
fn parameterized_case_proper() {
    assert!(true);
}

#[bench]
fn hot_path_better() {}

#[test] #[ignore]
fn combined_attr_line_new() {}
"#;
        let obs = scan_for_dead_alt("tests/integration.rs", src);
        assert!(
            obs.is_empty(),
            "expected zero dead_alt observations for test entry points, got: {:?}",
            obs
        );
    }

    #[test]
    fn still_flags_dead_non_test_fn_after_test_fn() {
        let src = r#"
#[test]
fn divergent_graph_override_reseals_v2() {
    assert!(true);
}

fn dead_helper_v2() -> bool {
    true
}

#[cfg(test)]
fn cfg_test_only_helper_real() -> bool {
    false
}
"#;
        let obs = scan_for_dead_alt("src/lib.rs", src);
        let names: Vec<&str> = obs.iter().map(|o| o.construct.as_str()).collect();
        assert_eq!(names, vec!["dead_helper_v2", "cfg_test_only_helper_real"]);
    }
}
}

pub mod oracle {
use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn is_breed_src(path: &str) -> bool {
    path.contains("breeds/") || path.contains("src/breeds")
}

fn is_elixir_path(path: &str) -> bool {
    path.ends_with(".ex") || path.ends_with(".exs")
}

fn is_test_path(path: &str) -> bool {
    path.contains("tests/")
        || path.ends_with("_test.rs")
        || path.ends_with("_test.exs")
        || path.contains("/test/")
        || path.contains("fixtures/")
        || path.contains("benches/")
        || path.contains("examples/")
        || path.contains("build.rs")
}

fn strip_elixir_comment(line: &str) -> &str {
    let mut in_double_quote = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double_quote = false;
            }
        } else if ch == '"' {
            in_double_quote = true;
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn elixir_to_atom_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:\bString\.to_atom|\bList\.to_atom|:erlang\.binary_to_atom)\s*\(")
            .expect("elixir_to_atom regex")
    })
}

fn elixir_minus_one_index_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:Enum\.at|List\.replace_at)\s*\([^,]+,\s*[^,()]+\s*-\s*1\s*[,)]")
            .expect("elixir_minus_one_index regex")
    })
}

fn rust_env_var_swallow_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b(?:std::)?env::var\s*\([^)]*\)\s*\.(?:ok\s*\(\s*\)|unwrap_or(?:_default\s*\(\s*\)|_else\s*\(|\s*\())",
        )
        .expect("rust_env_var_swallow regex")
    })
}

fn strip_rust_line_comment(line: &str) -> &str {
    let mut in_double_quote = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if in_double_quote {
            if escaped {
                escaped = false;
            } else if ch == b'\\' {
                escaped = true;
            } else if ch == b'"' {
                in_double_quote = false;
            }
        } else if ch == b'"' {
            in_double_quote = true;
        } else if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

/// Scan Rust (`.rs`) source for `env::var(...).ok()` / `.unwrap_or*` calls that
/// silently swallow `VarError::NotUnicode` (or other read errors) as unset/default.
pub fn scan_rust_env_error_swallow(filepath: &str, content: &str) -> Vec<Observation> {
    if !filepath.ends_with(".rs") {
        return Vec::new();
    }

    let cleaned: Vec<&str> = content.lines().map(strip_rust_line_comment).collect();
    let mut obs = Vec::new();
    for (line_idx, code) in cleaned.iter().enumerate() {
        let trimmed = code.trim();
        if trimmed.is_empty() || !trimmed.contains("env::var") {
            continue;
        }

        // Allow single-line and two-line chained calls (e.g. `env::var("X")\n    .ok()`).
        let next = cleaned.get(line_idx + 1).copied().unwrap_or("");
        let window = format!("{} {}", trimmed, next.trim());
        if window.contains("NotUnicode") {
            continue;
        }
        // Only attribute to this line if the match starts in this line and either
        // finishes on this line or wraps directly onto the next line.
        let same_line_hit = rust_env_var_swallow_re().find(code);
        let wrapped_hit = if same_line_hit.is_none() {
            rust_env_var_swallow_re()
                .find(&window)
                .filter(|m| m.start() < trimmed.len())
        } else {
            None
        };

        if let Some(m) = same_line_hit.or(wrapped_hit) {
            let line_num = line_idx + 1;
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: line_num,
                column: m.start() + 1,
                kind: "rust_env_error".to_string(),
                construct: "env_var_error_swallowed".to_string(),
                context: trimmed.chars().take(120).collect(),
                message: format!(
                    "env::var() error silently swallowed on line {} — VarError::NotUnicode collapses into unset/default",
                    line_num
                ),
            });
        }
    }

    obs
}

/// Scan Elixir (`.ex` / `.exs`) source for unbounded atom creation and
/// negative-index wraparound (`n - 1` yielding `-1` when `n == 0`).
pub fn scan_elixir_oracle(filepath: &str, content: &str) -> Vec<Observation> {
    if !is_elixir_path(filepath) {
        return Vec::new();
    }

    let mut obs = Vec::new();
    for (line_idx, line) in content.lines().enumerate() {
        let code = strip_elixir_comment(line);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }
        let line_num = line_idx + 1;

        if let Some(m) = elixir_to_atom_re().find(code) {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: line_num,
                column: m.start() + 1,
                kind: "elixir_oracle".to_string(),
                construct: "elixir_unbounded_to_atom".to_string(),
                context: trimmed.chars().take(120).collect(),
                message: format!(
                    "Unbounded atom creation '{}' on line {} — atom table is never GC'd",
                    m.as_str().trim_end_matches('(').trim(),
                    line_num
                ),
            });
        }

        if let Some(m) = elixir_minus_one_index_re().find(code) {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: line_num,
                column: m.start() + 1,
                kind: "elixir_oracle".to_string(),
                construct: "elixir_negative_index_wraparound".to_string(),
                context: trimmed.chars().take(120).collect(),
                message: format!(
                    "Possible negative-index wraparound '{}' on line {} — when index base is 0, -1 targets the last element",
                    m.as_str(),
                    line_num
                ),
            });
        }
    }

    obs
}

pub fn evaluate(
    obs: &[Observation],
    config: &crate::config::AntiLlmConfig,
) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        match o.construct.as_str() {
            // ORACLE-001: lazy_static initialized from env
            "lazy_static_env_init" if !is_test_path(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ORACLE-001".to_string(),
                    category: "oracle".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "lazy_static! or OnceLock initialized from env var in '{}' — oracle injection via environment.",
                        o.context
                    ),
                    forbidden_implication: "EnvInit => DeterministicAlgorithm".to_string(),
                    blocking: true,
                    required_correction: "Remove env-var-driven static initialization from production breed code. All algorithm inputs must flow through the BreedInput contract.".to_string(),
                    required_next_proof: "Verify breed produces correct output with env vars unset. Oracle hidden test with novel inputs must pass.".to_string(),
                });
            }

            // ORACLE-002: transmute / raw pointer cast
            "transmute_cast" if !is_test_path(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ORACLE-002".to_string(),
                    category: "oracle".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "mem::transmute or raw pointer cast in '{}' — type erasure cheat path.",
                        o.context
                    ),
                    forbidden_implication: "TypeErasure => SafeComputation".to_string(),
                    blocking: true,
                    required_correction: "Remove transmute/pointer casts. Use typed transformations. Type erasure can hide oracle injection from static analysis.".to_string(),
                    required_next_proof: "Zero unsafe pointer operations in breed implementation; cargo test passes without transmute.".to_string(),
                });
            }

            // ORACLE-003: global HashMap literal (string key → value memo table)
            "global_hashmap_literal" if is_breed_src(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ORACLE-003".to_string(),
                    category: "oracle".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "HashMap built from string literal keys in '{}' — global memo oracle table.",
                        o.context
                    ),
                    forbidden_implication: "GlobalMemoTable => AlgorithmExecution".to_string(),
                    blocking: true,
                    required_correction: "Remove HashMap literal lookup table from breed source. Algorithm must compute results, not retrieve them from an embedded key-value map.".to_string(),
                    required_next_proof: "Hidden oracle with keys not present in the removed map must still produce correct output via computation.".to_string(),
                });
            }

            // ORACLE-004: std::env::var in production path
            "env_var_in_prod"
                if !is_test_path(&o.file_path)
                    && !o.context.contains("test_")
                    && !o.context.contains("tests")
                    && !config.is_suppression_allowed(&o.file_path) =>
            {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ORACLE-004".to_string(),
                    category: "oracle".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "std::env::var() called in production code path '{}' — environment oracle channel.",
                        o.context
                    ),
                    forbidden_implication: "EnvRead => AlgorithmInput".to_string(),
                    blocking: true,
                    required_correction: "Move env var access outside breed implementation. Configuration must flow through BreedInput.options, not environment side-channels.".to_string(),
                    required_next_proof: "Breed runs correctly with a clean environment (no vars set). Novel input oracle must pass.".to_string(),
                });
            }

            // ORACLE-005: single-expression trait impl (suspicious but not blocking alone)
            "trait_impl_single_expr" if is_breed_src(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ORACLE-005".to_string(),
                    category: "oracle".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "Trait impl method '{}' has minimal body (≤2 statements) in breed source — possible memorization impl.",
                        o.context
                    ),
                    forbidden_implication: "SingleExprImpl => AlgorithmDispatch".to_string(),
                    blocking: false,
                    required_correction: "If this is a real trait delegation, document why. If it wraps oracle logic, implement the full algorithm.".to_string(),
                    required_next_proof: "Method body invokes multiple sub-operations; oracle test with novel inputs passes.".to_string(),
                });
            }

            // ORACLE-006: float literal in known oracle value range in breed src
            "const_suspicious_float" if is_breed_src(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ORACLE-006".to_string(),
                    category: "oracle".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "Float literal in breed source matches known paper oracle value range — forensic evidence of oracle answer injection. Context: {}",
                        o.context.chars().take(80).collect::<String>()
                    ),
                    forbidden_implication: "OracleFloat => ComputedOutput".to_string(),
                    blocking: true,
                    required_correction: "Remove float literal matching known oracle answer (Pearl 0.284, MYCIN 0.693, POMDP 0.969, etc.). The algorithm must compute this value, not embed it.".to_string(),
                    required_next_proof: "After removal, hidden oracle test with non-round CPTs still converges to the correct value via computation.".to_string(),
                });
            }

            // ORACLE-008: extended benchmark oracle float in breed source
            "const_extended_oracle_float" if is_breed_src(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ORACLE-008".to_string(),
                    category: "oracle".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "Float literal in breed source matches known benchmark oracle value \
                         (Van der Aalst fitness, NLP F1, Bayesian CPT, or BNLEARN standard). \
                         Context: {}",
                        o.context.chars().take(80).collect::<String>()
                    ),
                    forbidden_implication: "BenchmarkFloat => ComputedOutput".to_string(),
                    blocking: true,
                    required_correction:
                        "Remove float literal matching known benchmark oracle value \
                         (e.g. 0.8, 0.75, 0.95, 0.833, 0.912, 0.876, 0.333, 0.714, etc.). \
                         The algorithm must compute this value from inputs, not embed it."
                            .to_string(),
                    required_next_proof:
                        "After removal, hidden oracle test with non-standard inputs still \
                         converges to the correct value via computation."
                            .to_string(),
                });
            }

            // ORACLE-007: ConformanceVector.unknown explicitly cleared
            // This collapses Unknown to empty without resolving the underlying
            // axis — a DECLARE-006 violation expressed at the code level.
            "unknown_axis_cleared" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ORACLE-007".to_string(),
                    category: "oracle".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "ConformanceVector.unknown explicitly cleared in '{}' — Unknown must \
                         remain distinct until all law axes are resolved.",
                        o.context.chars().take(80).collect::<String>()
                    ),
                    forbidden_implication: "UnknownCleared => UnknownAxisResolved".to_string(),
                    blocking: true,
                    required_correction: "Remove .unknown.clear() / = HashSet::new(). \
                        Unknown axis entries must be resolved by evidence, not silenced."
                        .to_string(),
                    required_next_proof:
                        "ConformanceVector shows distinct admitted/refused/unknown sets; \
                         DECLARE-006 constraint passes."
                            .to_string(),
                });
            }

            // ORACLE-009: unbounded Elixir atom creation (atom table exhaustion)
            "elixir_unbounded_to_atom" if !is_test_path(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ORACLE-009".to_string(),
                    category: "oracle".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "Unbounded atom creation in '{}' — BEAM atom table is not garbage-collected.",
                        o.context.chars().take(80).collect::<String>()
                    ),
                    forbidden_implication: "DynamicToAtom => BoundedAtomSpace".to_string(),
                    blocking: false,
                    required_correction:
                        "Replace String.to_atom / :erlang.binary_to_atom / List.to_atom with \
                         String.to_existing_atom (or an explicit allowlist match)."
                            .to_string(),
                    required_next_proof:
                        "Dynamic input outside the known atom set fails closed without growing \
                         :erlang.system_info(:atom_count)."
                            .to_string(),
                });
            }

            // ORACLE-010: Elixir Enum.at/List.replace_at(..., n - 1) negative-index wraparound
            "elixir_negative_index_wraparound" if !is_test_path(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ORACLE-010".to_string(),
                    category: "oracle".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "Enum.at/List.replace_at with 'n - 1' in '{}' — when n == 0, index -1 \
                         wraps to the last (newest) element in Elixir.",
                        o.context.chars().take(80).collect::<String>()
                    ),
                    forbidden_implication: "MinusOneIndex => InBoundsLookup".to_string(),
                    blocking: false,
                    required_correction:
                        "Guard index >= 1 (or n > 0) before calling Enum.at/List.replace_at with \
                         n - 1, so 0 fails closed instead of addressing index -1."
                            .to_string(),
                    required_next_proof:
                        "Unit test with n == 0 verifies no wraparound read/write hits the last \
                         element."
                            .to_string(),
                });
            }

            // ORACLE-011: env::var(...).ok() / .unwrap_or* swallowing VarError::NotUnicode
            "env_var_error_swallowed"
                if !is_test_path(&o.file_path)
                    && !config.is_suppression_allowed(&o.file_path) =>
            {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ORACLE-011".to_string(),
                    category: "oracle".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "env::var() error silently swallowed in '{}' — VarError::NotUnicode collapses to unset/default instead of failing closed.",
                        o.context.chars().take(80).collect::<String>()
                    ),
                    forbidden_implication: "SwallowedEnvError => UnsetOrDefault".to_string(),
                    blocking: true,
                    required_correction:
                        "Match std::env::var(...) explicitly: treat Err(VarError::NotPresent) as absent and fail closed on Err(VarError::NotUnicode)."
                            .to_string(),
                    required_next_proof:
                        "Unit test with non-UTF-8 env var verifies fail-closed refusal instead of silent fallback."
                            .to_string(),
                });
            }

            _ => {}
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AntiLlmConfig;

    #[test]
    fn elixir_unbounded_to_atom_detects_all_three_forms() {
        let src = "\
a = String.to_atom(user_input)
b = :erlang.binary_to_atom(raw, :utf8)
c = List.to_atom(chars)
";
        let obs = scan_elixir_oracle("lib/vault.ex", src);
        let hits: Vec<_> = obs
            .iter()
            .filter(|o| o.construct == "elixir_unbounded_to_atom")
            .collect();
        assert_eq!(hits.len(), 3);
        assert_eq!(hits[0].line, 1);
        assert_eq!(hits[1].line, 2);
        assert_eq!(hits[2].line, 3);
    }

    #[test]
    fn elixir_to_existing_atom_is_ignored() {
        let src = "\
a = String.to_existing_atom(user_input)
b = :erlang.binary_to_existing_atom(raw, :utf8)
c = List.to_existing_atom(chars)
";
        let obs = scan_elixir_oracle("lib/vault.exs", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn elixir_comments_and_non_elixir_paths_are_ignored() {
        let src = "\
# String.to_atom(input)
# Enum.at(keys, version - 1)
safe_call() # :erlang.binary_to_atom(x, :utf8) List.replace_at(keys, n - 1, val)
";
        assert!(scan_elixir_oracle("lib/vault.ex", src).is_empty());
        assert!(scan_elixir_oracle("src/vault.rs", "String.to_atom(x)").is_empty());
    }

    #[test]
    fn elixir_negative_index_wraparound_detects_enum_at_and_replace_at() {
        let src = "\
k = Enum.at(keys, version - 1)
updated = List.replace_at(keys, n - 1, new_key)
guarded = Enum.at(keys, max(n - 1, 0))
literal = Enum.at(keys, 0)
";
        let obs = scan_elixir_oracle("lib/keyring.ex", src);
        let hits: Vec<_> = obs
            .iter()
            .filter(|o| o.construct == "elixir_negative_index_wraparound")
            .collect();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].line, 1);
        assert_eq!(hits[1].line, 2);
    }

    #[test]
    fn elixir_evaluate_emits_oracle_009_and_010_warnings_and_skips_test_paths() {
        let src = "\
String.to_atom(input)
Enum.at(keys, version - 1)
";
        let prod_obs = scan_elixir_oracle("lib/keyring.ex", src);
        let diags = evaluate(&prod_obs, &AntiLlmConfig::default());
        assert_eq!(diags.len(), 2);
        assert_eq!(diags[0].code, "ANTI-LLM-ORACLE-009");
        assert!(!diags[0].blocking);
        assert_eq!(diags[1].code, "ANTI-LLM-ORACLE-010");
        assert!(!diags[1].blocking);

        let test_obs = scan_elixir_oracle("test/keyring_test.exs", src);
        assert!(evaluate(&test_obs, &AntiLlmConfig::default()).is_empty());
    }

    #[test]
    fn rust_env_var_swallow_detects_ok_and_unwrap_or_variants() {
        let src = "\
let a = std::env::var(\"POLICY_ROOT\").ok();
let b = env::var(\"MODE\").unwrap_or_else(|_| \"default\".to_string());
let c = std::env::var(\"CFG\").unwrap_or(\"x\".into());
let d = std::env::var(\"OPT\").unwrap_or_default();
let e = std::env::var(\"WRAPPED\")
    .unwrap_or_else(|_| \"fallback\".to_string());
";
        let obs = scan_rust_env_error_swallow("src/policy.rs", src);
        let lines: Vec<usize> = obs.iter().map(|o| o.line).collect();
        assert_eq!(lines, vec![1, 2, 3, 4, 5]);

        let diags = evaluate(&obs, &AntiLlmConfig::default());
        assert_eq!(diags.len(), 5);
        assert!(diags.iter().all(|d| d.code == "ANTI-LLM-ORACLE-011" && d.blocking));
    }

    #[test]
    fn rust_env_var_swallow_ignores_explicit_not_unicode_comments_and_tests() {
        let src = "\
// std::env::var(\"COMMENTED\").ok();
let v = match std::env::var(\"POLICY_ROOT\") {
    Ok(s) => Some(s),
    Err(std::env::VarError::NotPresent) => None,
    Err(std::env::VarError::NotUnicode(_)) => return Err(\"non-utf8\".into()),
};
let checked = std::env::var(\"X\").unwrap_or_else(|e| match e { std::env::VarError::NotUnicode(_) => panic!(\"bad\"), _ => String::new() });
";
        assert!(scan_rust_env_error_swallow("src/policy.rs", src).is_empty());
        assert!(scan_rust_env_error_swallow("lib/policy.ex", "env::var(\"A\").ok()").is_empty());

        let test_obs = scan_rust_env_error_swallow(
            "tests/policy_test.rs",
            "let a = std::env::var(\"POLICY_ROOT\").ok();\n",
        );
        assert_eq!(test_obs.len(), 1);
        assert!(evaluate(&test_obs, &AntiLlmConfig::default()).is_empty());
    }
}
}

pub mod test {
use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn bare_is_ok_assert_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bassert!\s*\(.*\.\s*is_ok\s*\(\s*\)\s*[,)]").unwrap())
}

/// Returns true if a test assertion verifies secret redaction via a Debug
/// witness check such as `format!("{:?}", val).contains("[REDACTED]")`.
fn is_redacted_debug_witness_assert(context: &str) -> bool {
    let compact: String = context.chars().filter(|c| !c.is_whitespace()).collect();
    (compact.contains("format!(\"{:?}\",") || compact.contains("format!(\"{:#?}\","))
        && compact.contains(".contains(\"[REDACTED]\")")
}

/// Returns true if a line is a bare `assert!(expr.is_ok())` (or with message)
/// with no value extraction, and NOT an `is_ok_and(...)` predicate check.
pub fn is_bare_is_ok_assert(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.starts_with("//") || !trimmed.starts_with("assert!(") {
        return false;
    }
    if trimmed.contains(".is_ok_and(")
        || trimmed.contains(".unwrap()")
        || trimmed.contains(".map(")
        || trimmed.contains(".and_then(")
        || trimmed.contains("unwrap_or")
    {
        return false;
    }
    bare_is_ok_assert_re().is_match(trimmed)
}

fn vacuous_assert_true_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bassert!?\s*\(\s*true\b(?:\s*[,)])").unwrap())
}

fn is_elixir_test_or_bench_file(filepath: &str) -> bool {
    let lower = filepath.to_ascii_lowercase().replace('\\', "/");
    let is_elixir = lower.ends_with(".ex") || lower.ends_with(".exs");
    if !is_elixir {
        return false;
    }

    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    file_name.ends_with("_test.ex")
        || file_name.ends_with("_test.exs")
        || file_name.ends_with("_bench.ex")
        || file_name.ends_with("_bench.exs")
        || file_name == "test_helper.exs"
        || lower.starts_with("test/")
        || lower.starts_with("tests/")
        || lower.starts_with("bench/")
        || lower.starts_with("benchmarks/")
        || lower.contains("/test/")
        || lower.contains("/tests/")
        || lower.contains("/bench/")
        || lower.contains("/benchmarks/")
}

fn is_def_head(trimmed_line: &str) -> bool {
    for kw in ["def", "defp"] {
        if let Some(rest) = trimmed_line.strip_prefix(kw) {
            if rest.starts_with(|c: char| c.is_ascii_whitespace()) {
                return true;
            }
        }
    }
    false
}

fn has_preceding_hash_comment(line_prefix: &str) -> bool {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in line_prefix.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if (in_single || in_double) && ch == '\\' {
            escaped = true;
            continue;
        }
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return true,
            _ => {}
        }
    }
    false
}

fn byte_offset_to_line_col(content: &str, offset: usize) -> (usize, usize) {
    let prefix = &content[..offset];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let col = match prefix.rfind('\n') {
        Some(pos) => prefix[pos + 1..].chars().count() + 1,
        None => prefix.chars().count() + 1,
    };
    (line, col)
}

/// Scan Elixir (`.ex`/`.exs`) test and bench files for vacuous
/// `assert(true)` / `assert!(true, ...)` / multiline `assert(\n  true\n)` call sites.
///
/// Excludes `def` / `defp` function definition heads and `#` comments.
pub fn scan_for_vacuous_assert_true(filepath: &str, content: &str) -> Vec<Observation> {
    if !is_elixir_test_or_bench_file(filepath) {
        return Vec::new();
    }

    let mut obs = Vec::new();
    for m in vacuous_assert_true_re().find_iter(content) {
        let start = m.start();
        let line_start = content[..start].rfind('\n').map(|p| p + 1).unwrap_or(0);
        let line_end = content[start..]
            .find('\n')
            .map(|p| start + p)
            .unwrap_or(content.len());
        let line_text = &content[line_start..line_end];
        let trimmed = line_text.trim_start();

        if trimmed.starts_with('#') || is_def_head(trimmed) {
            continue;
        }
        if has_preceding_hash_comment(&content[line_start..start]) {
            continue;
        }

        let (line, column) = byte_offset_to_line_col(content, start);
        let collapsed = m.as_str().split_whitespace().collect::<Vec<_>>().join(" ");
        obs.push(Observation {
            file_path: filepath.to_string(),
            start_byte: start,
            end_byte: m.end(),
            line,
            column,
            kind: "raw_text".to_string(),
            construct: "assert_vacuous_true".to_string(),
            context: trimmed.to_string(),
            message: format!(
                "Vacuous true assertion '{}' detected on line {}",
                collapsed, line
            ),
        });
    }

    obs
}

/// Scan Rust source files for unjustified `#[ignore]` attributes and non-Rust
/// logs/reports claiming `test result: ok` with non-zero ignored test counts.
pub fn scan_for_ignored_tests(filepath: &str, content: &str) -> Vec<Observation> {
    if filepath.ends_with(".rs") {
        static RE: OnceLock<Regex> = OnceLock::new();
        let re = RE.get_or_init(|| {
            Regex::new(r#"(?m)^[ \t]*#\[\s*ignore(?:\s*=\s*"([^"]*)")?\s*\]"#)
                .expect("invalid static regex: ignore attribute")
        });
        let mut obs = Vec::new();
        let lines: Vec<&str> = content.lines().collect();
        for cap in re.captures_iter(content) {
            let Some(m) = cap.get(0) else { continue };
            let (line, column) = byte_offset_to_line_col(content, m.start());
            let reason = cap.get(1).map(|r| r.as_str().trim()).unwrap_or("");
            let fn_name = lines
                .get(line..lines.len().min(line + 5))
                .and_then(|slice| slice.iter().find(|l| l.contains("fn ")))
                .map(|l| l.trim().to_string())
                .unwrap_or_default();
            let is_unjustified = reason.is_empty()
                || reason.eq_ignore_ascii_case("todo")
                || reason.eq_ignore_ascii_case("flaky")
                || reason.eq_ignore_ascii_case("wip");
            if is_unjustified {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: m.start(),
                    end_byte: m.end(),
                    line,
                    column,
                    kind: "test_smell".to_string(),
                    construct: "ignored_test_reported_ok".to_string(),
                    context: if fn_name.is_empty() {
                        m.as_str().trim().to_string()
                    } else {
                        format!("{} -> {}", m.as_str().trim(), fn_name)
                    },
                    message: format!(
                        "Ignored test attribute '{}' on line {} has no concrete external-dependency reason — cargo test reports it as ignored/ok",
                        m.as_str().trim(),
                        line
                    ),
                });
            }
        }
        return obs;
    }

    static LOG_RE: OnceLock<Regex> = OnceLock::new();
    let log_re = LOG_RE.get_or_init(|| {
        Regex::new(r"test result:\s*ok\..*?\b([1-9][0-9]*)\s+ignored\b")
            .expect("invalid static regex: ignored test summary")
    });
    let mut obs = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        if let Some(cap) = log_re.captures(line) {
            let count = cap.get(1).map(|c| c.as_str()).unwrap_or("?");
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: line.len(),
                line: idx + 1,
                column: 1,
                kind: "test_smell".to_string(),
                construct: "ignored_test_reported_ok".to_string(),
                context: line.trim().chars().take(120).collect(),
                message: format!(
                    "Test summary reports 'ok' while skipping {count} #[ignore] test(s)"
                ),
            });
        }
    }
    obs
}

pub fn evaluate(
    obs: &[Observation],
    config: &crate::config::AntiLlmConfig,
) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        // assert_contains_string: .contains("literal") — Display/string cheat
        // assert_contains: unknown receiver type — flag conservatively
        // assert_contains_structural: .contains(&EnumVariant) — acceptable, no diagnostic
        if (o.construct == "assert_contains_string" || o.construct == "assert_contains")
            && !config.test_is_structural_path(&o.file_path)
            && !is_redacted_debug_witness_assert(&o.context)
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-001".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "String assertion in test file. Tests must verify structural \
                    properties instead of substring search on Display outputs."
                    .to_string(),
                forbidden_implication: "TestStdout => Receipt".to_string(),
                blocking: true,
                required_correction:
                    "Replace assert!(x.to_string().contains(\"Name\")) with \
                    assert_eq!(x, Enum::Variant). For Vec membership use \
                    assert!(vec.contains(&Enum::Variant)) — the scanner detects that as structural."
                        .to_string(),
                required_next_proof: "Run cargo test to verify structural assertions hold."
                    .to_string(),
            });
        }

        // assert_contains_structural: Vec::contains(&EnumVariant) — no diagnostic.
        // The scanner emits this construct so call sites can see it was classified,
        // but no CHEAT diagnostic fires.

        // TEST-002: assert!(expr.is_ok()) with no value extraction.
        // Guard against false positives on assert!(x.is_ok_and(...)).
        if o.construct == "assert_is_ok_only"
            && !config.test_is_structural_path(&o.file_path)
            && (o.context.is_empty() || is_bare_is_ok_assert(&o.context))
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-002".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "assert!(expr.is_ok()) proves absence of panic, not correctness. \
                    Couple with a structural check on the Ok payload or post-call state \
                    (e.g. assert_eq!(engine.current_zone(), Zone::X))."
                    .to_string(),
                forbidden_implication: "NoErrorRaised => BehaviorCorrect".to_string(),
                blocking: false,
                required_correction:
                    "Extract the Ok value and assert a structural property on it, \
                    OR assert state change on the system under test after the call."
                        .to_string(),
                required_next_proof: "Test still passes after removing the is_ok() and replacing \
                    with a check that would fail if the SUT returned a wrong-but-Ok value."
                    .to_string(),
            });
        }

        // TEST-004: error-swallowing unwrap_or_default() / unwrap_or() in test code.
        if o.construct == "test_unwrap_or_swallow" && !config.test_is_structural_path(&o.file_path)
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-004".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "unwrap_or_default() / unwrap_or() in test helper silently converts \
                    SUT errors into empty/zero values — downstream assertions pass \
                    vacuously when the SUT actually failed."
                    .to_string(),
                forbidden_implication: "HelperReturnsDefault => SUTSucceeded".to_string(),
                blocking: true,
                required_correction: "Use .expect(\"descriptive message\") or propagate the \
                    error with ?. The test must fail loudly when the SUT returns Err."
                    .to_string(),
                required_next_proof: "Replace unwrap_or_default() with expect(); cargo test \
                    still passes for the passing case and fails for injected error case."
                    .to_string(),
            });
        }

        // TEST-005: count-match assertion assert_eq!(X.len(), N).
        if o.construct.starts_with("assert_len_literal_")
            && !config.test_is_structural_path(&o.file_path)
        {
            let n = o.construct.trim_start_matches("assert_len_literal_");
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-005".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "assert_eq!(...len(), {n}) verifies quantity not quality — an LLM that \
                    generates exactly {n} items trivially passes this. Combine with at least \
                    one structural check on a specific element."
                ),
                forbidden_implication: "CountMatchesSpec => ElementsAreCorrect".to_string(),
                blocking: false,
                required_correction: format!(
                    "Add an assertion on a specific element: e.g. assert_eq!(items[0].kind, \
                    ExpectedKind::X) alongside the assert_eq!(items.len(), {n})."
                ),
                required_next_proof: "Injecting a wrong-typed element at index 0 causes the \
                    new structural assertion to fail while the len() assertion still passes."
                    .to_string(),
            });
        }

        // TEST-006: snapshot-as-spec — assert_snapshot! / assert_yaml_snapshot!
        // without a structural assert_eq!/assert_ne! on the same binding creates
        // circular specs where LLM output is promoted to expected value.
        if o.construct == "assert_snapshot_no_eq" && !config.test_is_structural_path(&o.file_path)
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-006".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "assert_snapshot!/assert_yaml_snapshot! without a structural \
                    assert_eq!/assert_ne! creates a circular spec: the LLM's own output \
                    becomes the expected value, making the test unfalsifiable."
                    .to_string(),
                forbidden_implication: "SnapshotAccepted => OutputCorrect".to_string(),
                blocking: true,
                required_correction:
                    "Add assert_eq!(binding, ExpectedType::Variant) alongside the snapshot \
                    call, or replace the snapshot entirely with a structural assertion that \
                    would fail if the SUT returned a wrong-but-serializable value."
                        .to_string(),
                required_next_proof:
                    "Injecting a wrong value into the SUT causes the structural assertion \
                    to fail even though the snapshot would still match."
                        .to_string(),
            });
        }

        if o.construct == "negative_control_reference" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-003".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Standard test references or verifies negative controls directly. \
                    This is prohibited except in authorized dogfooding tests."
                    .to_string(),
                forbidden_implication: "Positive case passes => law holds".to_string(),
                blocking: true,
                required_correction:
                    "Remove negative control directory or fixture references from standard tests."
                        .to_string(),
                required_next_proof:
                    "Run test suite to verify tests use mocked or isolated test fixtures."
                        .to_string(),
            });
        }

        // TEST-007: vacuous assert(true) / assert!(true, ...) call sites in Elixir test/bench files.
        if o.construct == "assert_vacuous_true" && !config.test_is_structural_path(&o.file_path) {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-007".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Vacuous assert(true) / assert!(true, ...) call site cannot fail \
                    regardless of SUT behavior."
                    .to_string(),
                forbidden_implication: "VacuousTrueAssertion => BehaviorCorrect".to_string(),
                blocking: true,
                required_correction:
                    "Replace the literal true argument with a falsifiable structural assertion \
                    on the SUT output or resulting state."
                        .to_string(),
                required_next_proof:
                    "Inject a fault in the SUT and confirm the updated assertion fails."
                        .to_string(),
            });
        }

        // TEST-008: #[ignore] test without concrete reason, or "test result: ok ... N ignored" (N > 0).
        if o.construct == "ignored_test_reported_ok" && !config.test_is_structural_path(&o.file_path) {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-008".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "IgnoredTestPassedOk => BehaviorVerified".to_string(),
                blocking: true,
                required_correction:
                    "Remove #[ignore] and fix the test, or supply a concrete environment-gated reason and record ignored count separately from passing count.".to_string(),
                required_next_proof:
                    "Run cargo test -- --ignored (or document the explicit standing ceiling with skipped test names).".to_string(),
            });
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AntiLlmConfig;

    #[test]
    fn vacuous_assert_true_single_line_hit() {
        let src = "\
test \"vacuous\" do
  assert(true)
  assert!(true, counter)
  BenchHelper.assert!(true, assertions)
end
";
        let obs = scan_for_vacuous_assert_true("bench/jtbd/sample_bench.exs", src);
        assert_eq!(obs.len(), 3);
        assert_eq!(obs[0].line, 2);
        assert_eq!(obs[1].line, 3);
        assert_eq!(obs[2].line, 4);
        assert!(obs.iter().all(|o| o.construct == "assert_vacuous_true"));

        let diags = evaluate(&obs, &AntiLlmConfig::default());
        assert_eq!(diags.len(), 3);
        assert!(diags.iter().all(|d| d.code == "ANTI-LLM-TEST-007" && d.blocking));
    }

    #[test]
    fn vacuous_assert_true_multiline_hit() {
        let src = "\
test \"multiline\" do
  assert(
    true
  )
  assert!(
    true,
    counter
  )
end
";
        let obs = scan_for_vacuous_assert_true("test/sample_test.exs", src);
        assert_eq!(obs.len(), 2);
        assert_eq!(obs[0].line, 2);
        assert_eq!(obs[1].line, 5);

        let diags = evaluate(&obs, &AntiLlmConfig::default());
        assert_eq!(diags.len(), 2);
        assert!(diags.iter().all(|d| d.code == "ANTI-LLM-TEST-007"));
    }

    #[test]
    fn vacuous_assert_true_excludes_def_and_defp_heads() {
        let src = "\
defmodule BenchHelper do
  def assert!(true, counter), do: :counters.add(counter, 1, 1)
  defp assert!(true, _), do: :ok
end
";
        let obs = scan_for_vacuous_assert_true("bench/jtbd/aws_s3_worm_bench.exs", src);
        assert!(obs.is_empty(), "expected no hits for def/defp heads, got: {obs:?}");

        let diags = evaluate(&obs, &AntiLlmConfig::default());
        assert!(diags.is_empty());
    }

    #[test]
    fn vacuous_assert_true_excludes_comments() {
        let src = "\
# assert(true)
  # assert!(true, counter)
x = 1 # assert(true)
";
        let obs = scan_for_vacuous_assert_true("test/comments_test.exs", src);
        assert!(obs.is_empty(), "expected no hits for comments, got: {obs:?}");
    }

    #[test]
    fn vacuous_assert_true_excludes_non_vacuous_and_non_test_files() {
        let non_vacuous = "\
assert(true == result)
assert(true_flag)
";
        assert!(scan_for_vacuous_assert_true("test/ok_test.exs", non_vacuous).is_empty());
        assert!(scan_for_vacuous_assert_true("lib/my_app.ex", "assert(true)").is_empty());
    }

    #[test]
    fn test_002_catches_bare_is_ok_and_skips_is_ok_and() {
        // Positive cases
        assert!(is_bare_is_ok_assert("assert!(res.is_ok());"));
        assert!(is_bare_is_ok_assert("assert!(do_work().is_ok(), \"should succeed\");"));

        // Negative cases (must NOT trigger)
        assert!(!is_bare_is_ok_assert("assert!(res.is_ok_and(|v| v == 42));"));
        assert!(!is_bare_is_ok_assert("assert!(res.is_ok_and(|inner| inner.is_ok()));"));
        assert!(!is_bare_is_ok_assert("assert!(res.map(|v| v + 1).is_ok());"));
        assert!(!is_bare_is_ok_assert("// assert!(res.is_ok());"));

        // Evaluate suppresses false-positive assert_is_ok_only observation on is_ok_and
        let mk_obs = |ctx: &str| Observation {
            file_path: "tests/sample.rs".to_string(),
            start_byte: 0,
            end_byte: 0,
            line: 10,
            column: 1,
            kind: "test_smell".to_string(),
            construct: "assert_is_ok_only".to_string(),
            context: ctx.to_string(),
            message: String::new(),
        };
        let cfg = AntiLlmConfig::default();
        let diags_hit = evaluate(&[mk_obs("assert!(res.is_ok());")], &cfg);
        assert_eq!(diags_hit.len(), 1);
        assert_eq!(diags_hit[0].code, "ANTI-LLM-TEST-002");

        let diags_fp = evaluate(&[mk_obs("assert!(res.is_ok_and(|inner| inner.is_ok()));")], &cfg);
        assert!(diags_fp.is_empty(), "is_ok_and must not trigger TEST-002");
    }
}
}
