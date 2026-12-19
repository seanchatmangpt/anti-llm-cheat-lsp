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
