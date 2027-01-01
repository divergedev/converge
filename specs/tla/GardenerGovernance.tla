------------------------- MODULE GardenerGovernance -------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS
  Teams,
  TeamWIPCap,
  MaxGardenerMRs,
  MaxPendingFlakes,
  MinAcceptPct,
  MinSamplesForPause,
  MaxHistory

VARIABLES
  openFeatureMRs,
  openGardenerMRs,
  inFlightGardener,
  pendingFlakes,
  accepted,
  rejected,
  paused

vars == <<openFeatureMRs, openGardenerMRs, inFlightGardener,
          pendingFlakes, accepted, rejected, paused>>

BelowAcceptanceFloor(a, rej) ==
  /\ a + rej >= MinSamplesForPause
  /\ a * 100 < MinAcceptPct * (a + rej)

TotalTeamWIP(t) ==
  openFeatureMRs[t] + openGardenerMRs[t] + (IF inFlightGardener[t] THEN 1 ELSE 0)

TypeOK ==
  /\ openFeatureMRs \in [Teams -> 0..TeamWIPCap]
  /\ openGardenerMRs \in [Teams -> 0..MaxGardenerMRs]
  /\ inFlightGardener \in [Teams -> BOOLEAN]
  /\ pendingFlakes \in [Teams -> 0..MaxPendingFlakes]
  /\ accepted \in [Teams -> 0..MaxHistory]
  /\ rejected \in [Teams -> 0..MaxHistory]
  /\ paused \in [Teams -> BOOLEAN]

Init ==
  /\ openFeatureMRs = [t \in Teams |-> 0]
  /\ openGardenerMRs = [t \in Teams |-> 0]
  /\ inFlightGardener = [t \in Teams |-> FALSE]
  /\ pendingFlakes = [t \in Teams |-> 0]
  /\ accepted = [t \in Teams |-> 0]
  /\ rejected = [t \in Teams |-> 0]
  /\ paused = [t \in Teams |-> FALSE]

FlakeDetected(t) ==
  /\ pendingFlakes[t] < MaxPendingFlakes
  /\ pendingFlakes' = [pendingFlakes EXCEPT ![t] = @ + 1]
  /\ UNCHANGED <<openFeatureMRs, openGardenerMRs, inFlightGardener, accepted, rejected, paused>>

FeatureMROpened(t) ==
  /\ TotalTeamWIP(t) < TeamWIPCap
  /\ openFeatureMRs' = [openFeatureMRs EXCEPT ![t] = @ + 1]
  /\ UNCHANGED <<openGardenerMRs, inFlightGardener, pendingFlakes, accepted, rejected, paused>>

FeatureMRClosed(t) ==
  /\ openFeatureMRs[t] > 0
  /\ openFeatureMRs' = [openFeatureMRs EXCEPT ![t] = @ - 1]
  /\ UNCHANGED <<openGardenerMRs, inFlightGardener, pendingFlakes, accepted, rejected, paused>>

StartGardener(t) ==
  /\ ~paused[t]
  /\ ~inFlightGardener[t]
  /\ ~BelowAcceptanceFloor(accepted[t], rejected[t])
  /\ pendingFlakes[t] > 0
  /\ openGardenerMRs[t] < MaxGardenerMRs
  /\ TotalTeamWIP(t) < TeamWIPCap
  /\ inFlightGardener' = [inFlightGardener EXCEPT ![t] = TRUE]
  /\ pendingFlakes' = [pendingFlakes EXCEPT ![t] = @ - 1]
  /\ UNCHANGED <<openFeatureMRs, openGardenerMRs, accepted, rejected, paused>>

CompleteGardenerOpenMR(t) ==
  /\ inFlightGardener[t]
  /\ inFlightGardener' = [inFlightGardener EXCEPT ![t] = FALSE]
  /\ openGardenerMRs' = [openGardenerMRs EXCEPT ![t] = @ + 1]
  /\ UNCHANGED <<openFeatureMRs, pendingFlakes, accepted, rejected, paused>>

CompleteGardenerEscalate(t) ==
  /\ inFlightGardener[t]
  /\ inFlightGardener' = [inFlightGardener EXCEPT ![t] = FALSE]
  /\ UNCHANGED <<openFeatureMRs, openGardenerMRs, pendingFlakes, accepted, rejected, paused>>

GardenerMRAccepted(t) ==
  /\ openGardenerMRs[t] > 0
  /\ accepted[t] < MaxHistory
  /\ openGardenerMRs' = [openGardenerMRs EXCEPT ![t] = @ - 1]
  /\ accepted' = [accepted EXCEPT ![t] = @ + 1]
  /\ paused' = [paused EXCEPT ![t] =
       IF BelowAcceptanceFloor(accepted[t] + 1, rejected[t]) THEN TRUE ELSE @]
  /\ UNCHANGED <<openFeatureMRs, inFlightGardener, pendingFlakes, rejected>>

GardenerMRRejected(t) ==
  /\ openGardenerMRs[t] > 0
  /\ rejected[t] < MaxHistory
  /\ openGardenerMRs' = [openGardenerMRs EXCEPT ![t] = @ - 1]
  /\ rejected' = [rejected EXCEPT ![t] = @ + 1]
  /\ paused' = [paused EXCEPT ![t] =
       IF BelowAcceptanceFloor(accepted[t], rejected[t] + 1) THEN TRUE ELSE @]
  /\ UNCHANGED <<openFeatureMRs, inFlightGardener, pendingFlakes, accepted>>

PauseGardener(t) ==
  /\ ~paused[t]
  /\ BelowAcceptanceFloor(accepted[t], rejected[t])
  /\ paused' = [paused EXCEPT ![t] = TRUE]
  /\ UNCHANGED <<openFeatureMRs, openGardenerMRs, inFlightGardener, pendingFlakes, accepted, rejected>>

Next ==
  \E t \in Teams :
    \/ FlakeDetected(t)
    \/ FeatureMROpened(t)
    \/ FeatureMRClosed(t)
    \/ StartGardener(t)
    \/ CompleteGardenerOpenMR(t)
    \/ CompleteGardenerEscalate(t)
    \/ GardenerMRAccepted(t)
    \/ GardenerMRRejected(t)
    \/ PauseGardener(t)

Fairness ==
  \A t \in Teams :
    /\ WF_vars(CompleteGardenerOpenMR(t))
    /\ WF_vars(CompleteGardenerEscalate(t))

Spec == Init /\ [][Next]_vars /\ Fairness

\* --- Safety Invariants ---
GardenerMRBound ==
  \A t \in Teams : openGardenerMRs[t] <= MaxGardenerMRs

GardenerWIPBound ==
  \A t \in Teams : TotalTeamWIP(t) <= TeamWIPCap

AutoPauseConsistent ==
  \A t \in Teams :
    (~paused[t]) => ~BelowAcceptanceFloor(accepted[t], rejected[t])

\* --- Temporal Liveness Properties ---
InFlightAlwaysResolves ==
  \A t \in Teams : [](inFlightGardener[t] => <> ~inFlightGardener[t])
=============================================================================
