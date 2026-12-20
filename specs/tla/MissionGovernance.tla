------------------------- MODULE MissionGovernance -------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS
  Actors,       \* e.g. {"alice", "bob"}
  Tenants,      \* e.g. {"t1", "t2"}
  CellRegion    \* e.g. "cell"

Regions == {"cell", "remote"}
Lanes == {"FAST", "SPEC", "HIGH_ASSURANCE"}
Tiers == {0, 1, 2, 3}
Channels == {"WEB_INTERACTIVE", "MOBILE_INTERACTIVE", "CLI_JWT", "AGENT_OBO", "SERVICE"}
InteractiveChannels == {"WEB_INTERACTIVE", "MOBILE_INTERACTIVE"}
Kinds == {"HUMAN", "SERVICE"}
States == {
  "DRAFT", "CLARIFYING", "READY_FOR_BUILD", "PLAN_REVIEW",
  "EXECUTING", "PAUSED", "REVIEWING", "CONVERGED", "ABORTED"
}
TerminalStates == {"CONVERGED", "ABORTED"}
MaxSpecRev == 2
MaxPauses == 2

VARIABLES
  missionState,
  missionLane,
  missionTier,
  missionRegion,
  cellRegion,
  missionTenant,
  callerTenants,
  specFrozen,
  specSha,
  proposerActor,
  planApproverActor,
  mergeApproverActor,
  callerKind,
  callerChannel,
  childOutcome,
  lastActor,
  pauseCount

vars == <<missionState, missionLane, missionTier, missionRegion, cellRegion,
          missionTenant, callerTenants, specFrozen, specSha, proposerActor,
          planApproverActor, mergeApproverActor, callerKind, callerChannel,
          childOutcome, lastActor, pauseCount>>

TenantHasAccess(actor) ==
  missionTenant = "NONE" \/ missionTenant \in callerTenants[actor]

Terminal == missionState \in TerminalStates

Init ==
  /\ missionState = "DRAFT"
  /\ missionLane \in Lanes
  /\ missionTier \in Tiers
  /\ missionRegion = CellRegion
  /\ cellRegion = CellRegion
  /\ missionTenant \in Tenants \cup {"NONE"}
  /\ callerTenants = [a \in Actors |-> IF a = "alice" THEN {"t1"} ELSE {"t1", "t2"}]
  /\ specFrozen = FALSE
  /\ specSha = 0
  /\ proposerActor = "NONE"
  /\ planApproverActor = "NONE"
  /\ mergeApproverActor = "NONE"
  /\ callerKind \in Kinds
  /\ callerChannel \in Channels
  /\ childOutcome = "NONE"
  /\ lastActor = "NONE"
  /\ pauseCount = 0

DraftToClarifying(actor) ==
  /\ missionState = "DRAFT"
  /\ missionRegion = cellRegion
  /\ TenantHasAccess(actor)
  /\ missionState' = "CLARIFYING"
  /\ proposerActor' = actor
  /\ lastActor' = actor
  /\ UNCHANGED <<missionLane, missionTier, missionRegion, cellRegion, missionTenant,
               callerTenants, specFrozen, specSha, planApproverActor,
               mergeApproverActor, callerKind, callerChannel, childOutcome, pauseCount>>

ClarifyToReady(actor) ==
  /\ missionState \in {"DRAFT", "CLARIFYING"}
  /\ missionRegion = cellRegion
  /\ TenantHasAccess(actor)
  /\ missionState' = "READY_FOR_BUILD"
  /\ specFrozen' = TRUE
  /\ specSha' = IF specSha = 0 THEN 1 ELSE specSha
  /\ proposerActor' = IF proposerActor = "NONE" THEN actor ELSE proposerActor
  /\ lastActor' = actor
  /\ UNCHANGED <<missionLane, missionTier, missionRegion, cellRegion, missionTenant,
               callerTenants, planApproverActor, mergeApproverActor, callerKind,
               callerChannel, childOutcome, pauseCount>>

ReadyToPlanReview(actor) ==
  /\ missionState = "READY_FOR_BUILD"
  /\ missionRegion = cellRegion
  /\ specFrozen = TRUE
  /\ specSha # 0
  /\ TenantHasAccess(actor)
  /\ missionState' = "PLAN_REVIEW"
  /\ lastActor' = actor
  /\ UNCHANGED <<missionLane, missionTier, missionRegion, cellRegion, missionTenant,
               callerTenants, specFrozen, specSha, proposerActor,
               planApproverActor, mergeApproverActor, callerKind, callerChannel,
               childOutcome, pauseCount>>

ReviseToClarifying(actor) ==
  /\ missionState \in {"READY_FOR_BUILD", "PLAN_REVIEW"}
  /\ specSha < MaxSpecRev
  /\ TenantHasAccess(actor)
  /\ missionState' = "CLARIFYING"
  /\ specFrozen' = FALSE
  /\ specSha' = specSha + 1
  /\ planApproverActor' = "NONE"
  /\ lastActor' = actor
  /\ UNCHANGED <<missionLane, missionTier, missionRegion, cellRegion, missionTenant,
               callerTenants, proposerActor, mergeApproverActor, callerKind,
               callerChannel, childOutcome, pauseCount>>

ApprovePlanAndExecute(actor, kind, ch) ==
  /\ missionState = "PLAN_REVIEW"
  /\ missionRegion = cellRegion
  /\ specFrozen = TRUE
  /\ specSha # 0
  /\ TenantHasAccess(actor)
  /\ kind = "HUMAN"
  /\ ch \in InteractiveChannels
  /\ (missionLane = "HIGH_ASSURANCE" => actor # proposerActor)
  /\ missionState' = "EXECUTING"
  /\ planApproverActor' = actor
  /\ callerKind' = kind
  /\ callerChannel' = ch
  /\ lastActor' = actor
  /\ UNCHANGED <<missionLane, missionTier, missionRegion, cellRegion, missionTenant,
               callerTenants, specFrozen, specSha, proposerActor,
               mergeApproverActor, childOutcome, pauseCount>>

PauseMission(actor, kind, ch) ==
  /\ missionState = "EXECUTING"
  /\ missionRegion = cellRegion
  /\ TenantHasAccess(actor)
  /\ kind = "HUMAN"
  /\ ch \in InteractiveChannels
  /\ pauseCount < MaxPauses
  /\ pauseCount' = pauseCount + 1
  /\ missionState' = "PAUSED"
  /\ callerKind' = kind
  /\ callerChannel' = ch
  /\ lastActor' = actor
  /\ UNCHANGED <<missionLane, missionTier, missionRegion, cellRegion, missionTenant,
               callerTenants, specFrozen, specSha, proposerActor,
               planApproverActor, mergeApproverActor, childOutcome>>

ResumeMission(actor, kind, ch) ==
  /\ missionState = "PAUSED"
  /\ missionRegion = cellRegion
  /\ TenantHasAccess(actor)
  /\ kind = "HUMAN"
  /\ ch \in InteractiveChannels
  /\ missionState' = "EXECUTING"
  /\ callerKind' = kind
  /\ callerChannel' = ch
  /\ lastActor' = actor
  /\ UNCHANGED <<missionLane, missionTier, missionRegion, cellRegion, missionTenant,
               callerTenants, specFrozen, specSha, proposerActor,
               planApproverActor, mergeApproverActor, childOutcome, pauseCount>>

ChildFinish(outcome) ==
  /\ missionState = "EXECUTING"
  /\ outcome \in {"MERGED", "ESCALATED", "FAILED"}
  /\ missionState' = "REVIEWING"
  /\ childOutcome' = outcome
  /\ UNCHANGED <<missionLane, missionTier, missionRegion, cellRegion, missionTenant,
               callerTenants, specFrozen, specSha, proposerActor,
               planApproverActor, mergeApproverActor, callerKind, callerChannel,
               lastActor, pauseCount>>

HumanApproveMerge(actor, kind, ch) ==
  /\ missionState = "REVIEWING"
  /\ missionRegion = cellRegion
  /\ TenantHasAccess(actor)
  /\ kind = "HUMAN"
  /\ ch \in InteractiveChannels
  /\ actor # proposerActor
  /\ missionState' = "CONVERGED"
  /\ mergeApproverActor' = actor
  /\ callerKind' = kind
  /\ callerChannel' = ch
  /\ lastActor' = actor
  /\ UNCHANGED <<missionLane, missionTier, missionRegion, cellRegion, missionTenant,
               callerTenants, specFrozen, specSha, proposerActor,
               planApproverActor, childOutcome, pauseCount>>

AbortMission(actor, kind, ch) ==
  /\ ~Terminal
  /\ missionRegion = cellRegion
  /\ TenantHasAccess(actor)
  /\ kind = "HUMAN"
  /\ ch \in InteractiveChannels
  /\ missionState' = "ABORTED"
  /\ callerKind' = kind
  /\ callerChannel' = ch
  /\ lastActor' = actor
  /\ UNCHANGED <<missionLane, missionTier, missionRegion, cellRegion, missionTenant,
               callerTenants, specFrozen, specSha, proposerActor,
               planApproverActor, mergeApproverActor, childOutcome, pauseCount>>

Done == Terminal /\ UNCHANGED vars

Next ==
  \/ \E a \in Actors : DraftToClarifying(a)
  \/ \E a \in Actors : ClarifyToReady(a)
  \/ \E a \in Actors : ReadyToPlanReview(a)
  \/ \E a \in Actors : ReviseToClarifying(a)
  \/ \E a \in Actors, k \in Kinds, c \in Channels : ApprovePlanAndExecute(a, k, c)
  \/ \E a \in Actors, k \in Kinds, c \in Channels : PauseMission(a, k, c)
  \/ \E a \in Actors, k \in Kinds, c \in Channels : ResumeMission(a, k, c)
  \/ \E o \in {"MERGED", "ESCALATED", "FAILED"} : ChildFinish(o)
  \/ \E a \in Actors, k \in Kinds, c \in Channels : HumanApproveMerge(a, k, c)
  \/ \E a \in Actors, k \in Kinds, c \in Channels : AbortMission(a, k, c)
  \/ Done

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

TypeOK ==
  /\ missionState \in States
  /\ missionLane \in Lanes
  /\ missionTier \in Tiers
  /\ missionRegion \in Regions
  /\ cellRegion \in Regions
  /\ missionTenant \in Tenants \cup {"NONE"}
  /\ specFrozen \in BOOLEAN
  /\ specSha \in 0..MaxSpecRev
  /\ proposerActor \in Actors \cup {"NONE"}
  /\ planApproverActor \in Actors \cup {"NONE"}
  /\ mergeApproverActor \in Actors \cup {"NONE"}
  /\ callerKind \in Kinds
  /\ callerChannel \in Channels
  /\ pauseCount \in 0..MaxPauses

RegionPinned ==
  missionState # "DRAFT" => missionRegion = cellRegion

TenantScopedAccess ==
  lastActor # "NONE" => (missionTenant = "NONE" \/ missionTenant \in callerTenants[lastActor])

SpecFrozenBeforeExecute ==
  missionState \in {"EXECUTING", "PAUSED", "REVIEWING", "CONVERGED"} => (specFrozen = TRUE /\ specSha # 0)

InteractiveWebSessionForGates ==
  ((missionState = "EXECUTING" /\ planApproverActor # "NONE") \/
   (missionState = "CONVERGED" /\ mergeApproverActor # "NONE")) =>
    (callerKind = "HUMAN" /\ callerChannel \in InteractiveChannels)

NoSelfPlanAckOnHighAssurance ==
  (missionLane = "HIGH_ASSURANCE" /\ planApproverActor # "NONE") =>
    planApproverActor # proposerActor

EventuallyTerminates == <> Terminal

=============================================================================
