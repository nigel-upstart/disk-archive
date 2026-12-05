# 007 — Native Kingfisher detection with bounded streaming admission

**Status:** Implementation under validation (not an issue #6 completion claim)
**Owners:** Maintainers · **Last updated:** 2026-11-25

## Decision

Use Kingfisher v2.20.0's git embedding crates at
`98b67a0211b9818169cb0c3923619c00dd95c98b`, with default features disabled and
no credential validation features. The catalog stays in that dependency, not a
copied rules directory. Native prerequisites follow [005](005-scanner.md) and
[dependencies](../dependencies.md). No fallback detector or reduced catalog is
selected.

Native block callbacks select a bounded rule bitset; Kingfisher's compiled byte
regexes and capture selector confirm findings. The SDK's whole-input finding
vector is never called. Callback events are capped at 1,048,576 per window;
termination is an error, not a clean result. No raw matches are collected by FFI.

The synchronous reader/callback API borrows UTF-8 values from one fixed zeroizing
window. Matched invalid UTF-8 blocks rather than being lossily converted. Findings
have no Debug, Clone or serialization implementation. Errors contain static codes,
never underlying I/O messages or input. Only rule IDs and counts may be persisted.
`redaction_label()` maps slash IDs to hyphens; IDs over 64 bytes use a rule
fingerprint label. Collisions reject startup. Consumers bound their copied plans.
`Scanner` is compile-time asserted `Send + Sync`: construct one catalog and share
it across bounded workers (for example `Arc<Scanner>`). Native scratch, guard
cache, windows and counters belong to each scan call; no compile-per-file path is
needed. The catalog integration test shares one compiled instance across threads.

## Budgets and boundary contract

Defaults: reads 64 KiB, maximum **full expression** span 1 MiB, physical lines
1 MiB minus one byte excluding LF (aligned with core's 1 MiB including LF),
findings 65,536 per input. The native input allocation is 1,114,115 bytes per call;
encoded preflight additionally retains a fixed 1 MiB carrier plus bounded decoded
buffers described below. Configured read/match limits cannot exceed 1 MiB; rules
cannot exceed 1,024. Any error blocks the entire input. Partial
callbacks never authorize upload or deletion. The reader may enforce cancellation
between bounded reads; consumers may reject findings. Interrupted I/O means retry.

Finite expressions must declare a maximum within the match budget. Unbounded
line-local expressions use Kingfisher's line-restart certificate and the line
budget. All other unbounded expressions require a bounded, exact-language prefix
monitor provided by `regex-automata` (already transitive through Rust regex).
It is solely a resource-admission guard: it never selects rules, emits findings,
uses a copied catalog, or replaces native Kingfisher detection/confirmation.

The guard uses the original confirmation expressions, Unicode-disabled byte
syntax and UTF-8-disabled NFA semantics, matching Kingfisher's rule builder flags.
Each pattern has its own anchored leftmost-first start; a completed nongreedy
record cannot keep an all-matches suffix alive forever or suppress another rule.
Library-extracted first-byte prefixes only reduce start creation conservatively;
infinite/empty prefixes start on every byte. Every live start advances through
library DFA states. Equal states have
identical futures, so retain the oldest start. A live prefix older than overlap
blocks even if it never forms a complete match. This conservative refusal avoids
silently forgetting a potential giant match or changing greedy-match selection.

NFA construction has a 16 MiB budget, lazy DFA cache 64 MiB, active states 4,096.
These are library heap-accounting budgets, not an exact process-RSS bound;
fixed allocator/native/library overhead remains. **Cache clearing is forbidden**
and every transition checks the clear count before any retained ID is reused.
Cache exhaustion blocks; there is no reset or unbounded growth. Thus memory does
not accumulate with file length. Lookbehind's single input byte is zeroized.

Overlap includes the full expression bound, delayed DFA acceptance and assertion
lookahead. One preceding byte prevents fabricating `^`, `\A` or word boundaries.
Full-match start frontiers and per-rule nonoverlapping endpoints deduplicate
windows. Offsets are absolute bytes; lines are one-based. EOF transitions are
checked before success. Repeated scans never deduplicate prior content away.

## Evidence for the guard choice

The initial eager dense guard exceeded a 64 MiB limit for the combined 45
multiline/unbounded expressions. Individual `betterleaks.azure-tenant-id` and
`betterleaks.canva-client-id` also return `DFAExceededSizeLimit`.

Native streaming was then tested with a narrow safe wrapper-constructor patch
selecting `STREAM | SOM_LARGE` and `SOM_LEFTMOST` patterns. Exact compilation
returns `HyperscanCompile("Pattern is too large.", 1)` for
`betterleaks.aws-session-token`. A repetition-relaxed sentinel advances further
but returns the same native error at index 11, `betterleaks.curl-auth-user`.
Upstream's block database also starts with default byte flags, not UTF8/UCP;
adding those flags would not establish equivalent matching semantics.

Do not broaden away curl line/context constraints, omit these detectors, or
switch native detection off. The temporary wrapper/relaxed-sentinel experiment
was removed rather than vendored indefinitely. A lazy exact guard avoids eager
determinization, leaves all detection expressions intact, and has explicit
exhaustion behavior. Unsupported future rules still fail admission visibly.

## Privacy boundary and outstanding release evidence

The wrapper does not copy finding values. Its input allocation never reallocates
after receiving data; discarded tails are wiped at compaction and Zeroizing wipes
on every exit. This is not an allocator-wide claim about opaque native scratch,
registers, upstream internals or caller buffers. Tests inspect live allocations,
never freed memory. No user callback executes inside native FFI.

Matching conservatively reports syntax: online validation, high-level path/context/
dependency suppression and lossy capture-map/filter construction are not enabled.
Known recoverable encoded secrets must not pass merely because direct scanning
misses them. Preflight probes JSON Unicode/ordinary escapes, percent escapes,
standard/URL-safe base64 candidates (at least eight canonical alphabet bytes,
with or without padding), and BOM/NUL-indicated UTF16LE/BE at both byte alignments.
Consecutive Base64 physical fragments are inspected as a bounded joined run,
trimming surrounding spaces/tabs and CR/LF. A non-Base64 prefix line seeds the
run from its trailing Base64 token. The same normalization applies recursively,
including JSON-unescaped newline-plus-indentation. These tested layouts cannot
hide a secret across a wrap boundary; arbitrary formatting is not covered by a
universal completeness claim. Each physical line is independently checked too.
Four fixed alphabet-alignment probes preserve payloads absorbed by identifier
prefixes; one impossible trailing sextet may be omitted, never complete payload
bytes. Normalization maps URL-safe characters to their standard-alphabet values. Standard-library
checked UTF16 conversion uses replacement separators for invalid units; it does
not delete them. Base64-of-UTF16 and bounded combinations use the same probes.
Every decoded candidate is searched by the **same native selector and original
confirmation expressions**. A confirmed decoded secret either supplies an exact
source spelling for redaction or returns static `UnsupportedEncoding`: G must
retain the original and perform no upload on errors. A visible literal elsewhere
never exempts a hidden encoded copy. Every decoded match is checked.

JSON/percent unescaping carries bounded, value-free source intervals for literal
runs and indivisible escape atoms. Projection composes across nested escapes only
when all decoded bytes have contiguous, monotone source coverage. A capture must
include whole nonlinear atoms: a byte-level capture inside a Unicode scalar or
surrogate pair cannot widen to a larger source region. Gaps from metadata
exhaustion cannot certify a secret. For transformed captures, the mapped source
must be interior to the original carrier, at least six ASCII graphic bytes without literal double quotes, and
the decoded capture must be valid UTF-8. These constraints let the existing
bounded literal kernel replace the exact encoded spelling without exposing the
decoded value or splitting physical records. The rule still needs the native
newline-restart certificate and cannot evaluate assertions after consuming LF.

Literal redaction rewrites every occurrence of a spelling and of its JSON-escaped
needle form (for these spellings, the same bytes with backslashes doubled). Each
such occurrence in the carrier must therefore start and end on an escape-atom
boundary of the original carrier under both grammars: JSON, with backslash runs
paired left to right, and percent. Endpoints inside `\uXXXX`, `\X` or `%XX`,
including atoms the decoding branch left untouched, block instead of producing
an invalid escape that a secret-only verification scan would accept. The check
is charged to the carrier decode budget.

Other records can contain the same spelling where no rule fires, so the scanner
check alone cannot protect the whole file. Core redaction checks every actual
literal-kernel needle on the original line, including JSON/control escapes and
line pieces. Each pass after a substitution also checks its needle against the
current line because the previous marker can create a new occurrence. Any
occurrence that starts or ends inside a valid JSON escape or `%XX` atom fails,
including overlapping occurrences and atoms exposed by nested decoding.
Original JSONL atom cuts return `JsonBoundary`. The additional alignment
checks return `EscapeBoundary`. The guard builds projected cuts only after
a match and skips comparison when no valid escape exists.
Actual compared bytes and projection work share a per-line budget independent
of the literal copy budget. Exhaustion fails with `RedactError::Budget`. The
archiver maps either error, like every redaction error, to a blocked file.

A decoded full match touching a carrier edge blocks, as for raw matches: the
edge may supply a `^`, `\A` or word boundary that the full input lacks. Each
(rule, source span) is reported once per root carrier, even when several
decode branches reach it; every decoded match is still checked.

Unchanged captures retain the stricter existing proof: their exact source range
must be an actual nonoverlapping raw match's secret capture under the same rule.
Every raw full match examined must be interior to the carrier. Changed context
alone does not excuse a raw match that the streaming scanner would not select.
Synthesized wrapped-carrier seeds, Base64 and UTF16 have no source provenance;
confirmed secrets in them still block. Short spellings, carrier-edge captures,
non-graphic source bytes, literal double quotes (which could cross JSON fields), partial atoms, atom-splitting occurrences, ambiguous mappings and exhausted decode
budgets remain conservative retention cases. There is no general decoded-offset
redaction or completeness claim.

The shared pipeline seam is unchanged for #38 (PEM bounds) and #41 (encryption),
except for the additive `RedactError::EscapeBoundary` variant:
scanner callbacks borrow **source bytes to remove**, never decoded values;
`byte_range()` addresses the original input and `line()` is its physical line.
Partial callback output has no authority after any scan error. Whole rewritten
output must pass a fresh native scan before source replacement, upload or unlink.
This work neither changes PEM handling nor introduces encryption or key storage.

Carrier, canonical encoded buffer and decoded-buffer sizes are at most 1 MiB
each. These are allocation ceilings, **not guaranteed accepted input sizes**.
Plain records are checked at LF/EOF; after the first NUL the entire remainder
through EOF stays one sticky UTF16 carrier, even across bare LF. Resetting at LF
would lose multiline UTF16 secrets. Both alignments and byte orders are probed;
wrong-endian/misaligned UTF16 can expand by 3/2 into a 1 MiB decoded buffer, so
relevant NUL-bearing inputs reach an effective limit near **699,050 bytes
(~683 KiB)**. Synthetic controls accept 699,048 bytes and reject 699,054 bytes;
other content can exhaust budgets earlier. Exceeding that effective limit retains
the source with `Budget`, not clean success. Consecutive Base64 fragments also
retain their bounded carrier together. Exceeding the carrier cap blocks,
never truncates and certifies a prefix. A long run of single base64-alphabet words
can be an ambiguous wrapped carrier even if intended as plaintext; beyond 1 MiB it
is retained with `Budget`. Ordinary multi-record prose does not accumulate lifetime
work limits. This availability tradeoff avoids silently uploading recoverable
wrapped secrets; opaque-carrier source mapping remains unsupported.

Each bounded carrier allows 1,048,576 decode attempts, 64 MiB of examined candidate
bytes and eight decoding levels. Eight admits the benign five-stage
JSON/JSON/percent/Base64/UTF16 control while preserving a strict nesting bound.
Physical-line and joined-run probes share that budget; inert escape probes and
layout joining consume work, not a decoding level. Repeated raw provenance
confirmation also charges the examined source bytes. Each unescape/projection
retains at most 4,096 value-free runs (at most two lists per live level). Excess
runs are omitted, not guessed: secret-free decoding can continue, but a match
requiring missing provenance blocks. Carrier/expansion/work ceilings remain unchanged. Exceeding any limit returns `Budget`, never clean success. Clean
base64/UTF16 within these caps is not blanket rejected. These bounded probes are
not an arbitrary/universal decoder-completeness claim.

All byte buffers and UTF16-unit vectors are zeroizing, sized before sensitive
writes, and never reallocate. Base64 decodes into a fully initialized full-length
buffer so partial writes on failure are wiped; unused initialized tails are
explicitly wiped before truncation. JSON/UTF16 character conversion uses zeroizing
UTF8 scratch without temporary decoded Strings or serde allocations. Opaque
library scratch/registers remain outside the allocator-wide erasure claim.

The full 502-rule planted/benign test checks cloud, GitHub, GitLab, Slack, JWT,
private-key and database spans independently. Actual core integration additionally
checks an env-assignment plant, removes every planted value and rescans clean.
Curated prose, code, URLs, configuration, curl and Unicode have zero findings.
Full-catalog 100 KiB and near-1 MiB tool-result JSONL records also scan without
findings using bounded memory. These are resource/usability tests, not throughput
evidence or a claim that production records never exceed the configurable cap.
Streaming tests cover all read splits, sliding frontiers, anchors, EOF exact/over
budgets, UTF-8 splits, nongreedy repeated records, per-rule guard priority and
cache exhaustion. Tests inspect zeroization and forbid Debug findings.

Resolved feature checks and actual syscall/no-network and full-catalog/core fuzz
CI gates are mandatory, not implied by successful unit tests. The opt-in pinned
TruffleHog report contains only names/counts; synthetic placeholders need not be
accepted by its detector filters, so misses do not weaken the independent manifest
gate. Its defaults skip the synthetic cloud/JWT/invalid-key plants; native scanner
and core detect/remove them independently. No production state DB is accessed.
The local-only detector-name/count coverage report is deferred until requested by
the owner with a safe metadata-only snapshot (never the running archiver files).

Issue #6 stays open for scan throughput/instruction evidence from issue #7.
Implementation merge does not claim that future performance acceptance is met.
