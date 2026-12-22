------------------------- MODULE DiagnosticEnclave -------------------------
EXTENDS Naturals, FiniteSets, Sequences

CONSTANTS
  Actors,                \* e.g. {"alice", "bob", "carol"}
  Tenants,               \* e.g. {"t1", "t2"}
  CellRegion,            \* e.g. "cell"
  MaxQueries,            \* e.g. 3 (models privacy budget cap)
  RequireSeparateSigner  \* TRUE in prd, FALSE in dev synthetic

Regions == {CellRegion, "remote"}
States == {
  "NONE",
  "REQUESTED",
  "DENIED",
  "APPROVED",
  "ACTIVE",
  "BRIEF_DRAFTED",
  "DLP_REJECTED",
  "PENDING_SIGNOFF",
  "SIGNED_OFF",
  "EXPORTED",
  "REVOKED",
  "EXPIRED"
}
TerminalStates == {"DENIED", "DLP_REJECTED", "EXPORTED", "REVOKED", "EXPIRED"}
ExecutedAllowedStates == {
  "ACTIVE", "BRIEF_DRAFTED", "PENDING_SIGNOFF",
  "SIGNED_OFF", "EXPORTED", "EXPIRED", "REVOKED", "DLP_REJECTED"
}
MaxCutoff == 2

VARIABLES
  state,
  requester,
  approver,
  signer,
  sessionRegion,
  sessionTenant,
  snapshotCutoff,
  executedCount,
  queryHistory,
  dlpPassed,
  nerPassed,
  attestationKeyID,
  revoked

vars == <<state, requester, approver, signer, sessionRegion, sessionTenant,
          snapshotCutoff, executedCount, queryHistory, dlpPassed, nerPassed,
          attestationKeyID, revoked>>

TypeOK ==
  /\ state \in States
  /\ requester \in Actors \cup {"NONE"}
  /\ approver \in Actors \cup {"NONE"}
  /\ signer \in Actors \cup {"NONE"}
  /\ sessionRegion \in Regions \cup {"NONE"}
  /\ sessionTenant \in Tenants \cup {"NONE"}
  /\ snapshotCutoff \in 0..MaxCutoff
  /\ executedCount \in 0..MaxQueries
  /\ dlpPassed \in BOOLEAN
  /\ nerPassed \in BOOLEAN
  /\ attestationKeyID \in {"NONE", "key-cell-v1"}
  /\ revoked \in BOOLEAN

Init ==
  /\ state = "NONE"
  /\ requester = "NONE"
  /\ approver = "NONE"
  /\ signer = "NONE"
  /\ sessionRegion = "NONE"
  /\ sessionTenant = "NONE"
  /\ snapshotCutoff = 0
  /\ executedCount = 0
  /\ queryHistory = <<>>
  /\ dlpPassed = FALSE
  /\ nerPassed = FALSE
  /\ attestationKeyID = "NONE"
  /\ revoked = FALSE

RequestSession(actor, tenant) ==
  /\ state = "NONE"
  /\ state' = "REQUESTED"
  /\ requester' = actor
  /\ sessionRegion' = CellRegion
  /\ sessionTenant' = tenant
  /\ UNCHANGED <<approver, signer, snapshotCutoff, executedCount, queryHistory,
                 dlpPassed, nerPassed, attestationKeyID, revoked>>

ApproveSession(actor) ==
  /\ state = "REQUESTED"
  /\ actor # requester
  /\ state' = "APPROVED"
  /\ approver' = actor
  /\ UNCHANGED <<requester, signer, sessionRegion, sessionTenant, snapshotCutoff,
                 executedCount, queryHistory, dlpPassed, nerPassed, attestationKeyID, revoked>>

DenySession(actor) ==
  /\ state = "REQUESTED"
  /\ actor # requester
  /\ state' = "DENIED"
  /\ approver' = actor
  /\ UNCHANGED <<requester, signer, sessionRegion, sessionTenant, snapshotCutoff,
                 executedCount, queryHistory, dlpPassed, nerPassed, attestationKeyID, revoked>>

OpenSession(cutoff) ==
  /\ state = "APPROVED"
  /\ cutoff \in 1..MaxCutoff
  /\ state' = "ACTIVE"
  /\ snapshotCutoff' = cutoff
  /\ UNCHANGED <<requester, approver, signer, sessionRegion, sessionTenant,
                 executedCount, queryHistory, dlpPassed, nerPassed, attestationKeyID, revoked>>

RunTemplate(windowEnd) ==
  /\ state = "ACTIVE"
  /\ executedCount < MaxQueries
  /\ windowEnd \in 0..snapshotCutoff
  /\ executedCount' = executedCount + 1
  /\ queryHistory' = Append(queryHistory, [region |-> sessionRegion,
                                           tenant |-> sessionTenant,
                                           windowEnd |-> windowEnd])
  /\ UNCHANGED <<state, requester, approver, signer, sessionRegion, sessionTenant,
                 snapshotCutoff, dlpPassed, nerPassed, attestationKeyID, revoked>>

DraftBrief ==
  /\ state = "ACTIVE"
  /\ executedCount > 0
  /\ state' = "BRIEF_DRAFTED"
  /\ UNCHANGED <<requester, approver, signer, sessionRegion, sessionTenant,
                 snapshotCutoff, executedCount, queryHistory, dlpPassed, nerPassed,
                 attestationKeyID, revoked>>

EvaluateDualDLP(dlpOk, nerOk) ==
  /\ state = "BRIEF_DRAFTED"
  /\ dlpOk \in BOOLEAN
  /\ nerOk \in BOOLEAN
  /\ dlpPassed' = dlpOk
  /\ nerPassed' = nerOk
  /\ state' = IF dlpOk /\ nerOk THEN "PENDING_SIGNOFF" ELSE "DLP_REJECTED"
  /\ UNCHANGED <<requester, approver, signer, sessionRegion, sessionTenant,
                 snapshotCutoff, executedCount, queryHistory, attestationKeyID, revoked>>

SignOffBrief(actor) ==
  /\ state = "PENDING_SIGNOFF"
  /\ dlpPassed /\ nerPassed
  /\ (~RequireSeparateSigner \/ actor # requester)
  /\ state' = "SIGNED_OFF"
  /\ signer' = actor
  /\ attestationKeyID' = "key-cell-v1"
  /\ UNCHANGED <<requester, approver, sessionRegion, sessionTenant, snapshotCutoff,
                 executedCount, queryHistory, dlpPassed, nerPassed, revoked>>

ExportBrief ==
  /\ state = "SIGNED_OFF"
  /\ ~revoked
  /\ dlpPassed /\ nerPassed
  /\ signer # "NONE"
  /\ attestationKeyID # "NONE"
  /\ state' = "EXPORTED"
  /\ UNCHANGED <<requester, approver, signer, sessionRegion, sessionTenant,
                 snapshotCutoff, executedCount, queryHistory, dlpPassed, nerPassed,
                 attestationKeyID, revoked>>

RevokeSession ==
  /\ state \in {"REQUESTED", "APPROVED", "ACTIVE", "BRIEF_DRAFTED", "PENDING_SIGNOFF", "SIGNED_OFF"}
  /\ state' = "REVOKED"
  /\ revoked' = TRUE
  /\ UNCHANGED <<requester, approver, signer, sessionRegion, sessionTenant,
                 snapshotCutoff, executedCount, queryHistory, dlpPassed, nerPassed,
                 attestationKeyID>>

ExpireSession ==
  /\ state \in {"REQUESTED", "APPROVED", "ACTIVE", "BRIEF_DRAFTED", "PENDING_SIGNOFF", "SIGNED_OFF"}
  /\ state' = "EXPIRED"
  /\ UNCHANGED <<requester, approver, signer, sessionRegion, sessionTenant,
                 snapshotCutoff, executedCount, queryHistory, dlpPassed, nerPassed,
                 attestationKeyID, revoked>>

TerminalStutter ==
  /\ state \in TerminalStates
  /\ UNCHANGED vars

Next ==
  \/ \E a \in Actors, t \in Tenants : RequestSession(a, t)
  \/ \E a \in Actors : ApproveSession(a)
  \/ \E a \in Actors : DenySession(a)
  \/ \E c \in 1..MaxCutoff : OpenSession(c)
  \/ \E w \in 0..MaxCutoff : RunTemplate(w)
  \/ DraftBrief
  \/ \E d \in BOOLEAN, n \in BOOLEAN : EvaluateDualDLP(d, n)
  \/ \E a \in Actors : SignOffBrief(a)
  \/ ExportBrief
  \/ RevokeSession
  \/ ExpireSession
  \/ TerminalStutter

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

NoExecutionWithoutTwoPersonApproval ==
  executedCount > 0 =>
    (approver # "NONE" /\ approver # requester /\ state \in ExecutedAllowedStates)

NoSelfApproval ==
  /\ (approver # "NONE" => approver # requester)
  /\ ((RequireSeparateSigner /\ signer # "NONE") => signer # requester)

NoExecutionAfterExpiryOrRevoke ==
  (state \in {"EXPIRED", "REVOKED", "DLP_REJECTED", "DENIED"} =>
    (state # "EXPORTED" /\ (state = "REVOKED" => revoked)))

\* Transition invariant checking that executedCount never increases outside ACTIVE.
NoQueryIncrementOutsideActive ==
  [][(executedCount' > executedCount => (state = "ACTIVE" /\ ~revoked))]_vars

NoReopenFromTerminal ==
  [][(state \in TerminalStates => state' = state)]_vars

QueryBudgetBounded ==
  executedCount <= MaxQueries

SingleTenantRegionPinned ==
  \A i \in 1..Len(queryHistory) :
    /\ queryHistory[i].region = sessionRegion
    /\ queryHistory[i].region = CellRegion
    /\ queryHistory[i].tenant = sessionTenant

NoExportWithoutDLPAndHumanSignOff ==
  state = "EXPORTED" => (dlpPassed /\ nerPassed /\ signer # "NONE")

NoExportWithoutCryptographicAttestation ==
  state = "EXPORTED" => (attestationKeyID # "NONE" /\ ~revoked)

MonotonicPrivacyWindow ==
  \A i \in 1..Len(queryHistory) :
    queryHistory[i].windowEnd <= snapshotCutoff

=============================================================================
