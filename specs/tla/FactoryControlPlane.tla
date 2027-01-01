------------------------ MODULE FactoryControlPlane ------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS
  Repos,             \* e.g. {"r1"}
  Runs,              \* e.g. 1..2 (integers provide canonical acyclic topological order)
  Origins,           \* e.g. {"factory"} or {"external"}
  Tiers,             \* e.g. {0, 1} (behaviorally partitions Tier 0 vs Tier >= 1)
  ConfValues,        \* e.g. {3, 5} (behaviorally partitions clamped vs passing confidence)
  MinAutoMergeConf,  \* e.g. 5 (minimum calibrated confidence required for auto-merge)
  MaxTruncatedConf,  \* e.g. 3 (maximum confidence permitted when diff was truncated)
  MaxSHA,            \* e.g. 3 (1 = initial main, 2 = patch, 3 = concurrent push / main advance)
  Actors,            \* e.g. {"converge-bot", "reviewer-bot"}
  MaxAttempts,       \* e.g. 1 (or 2 for retry config)
  BudgetCents,       \* e.g. 50 (or 100 for retry config)
  StepCost,          \* e.g. 50
  MaxPauses,         \* e.g. 0, 1, or 2
  MaxVerdictSeq,     \* e.g. 1 or 2 (bounds monotonic verdictSeq for model checking)
  WorkKinds,         \* e.g. {"standard"} (or {"standard", "alert_repro", "review_fixup", "flake_quarantine"})
  MaxReviewFixups    \* e.g. 0 (or 2 for review_steer config)

SHAs == 1..MaxSHA
Regions == {"cell", "remote"}
CellRegion == "cell"
MutatingStates == {"PUBLISHING", "MERGING"}
TerminalStates == {"MERGED", "ESCALATED", "CANCELLED"}
VerdictValues == {"APPROVED", "CHANGES_REQUESTED", "NEEDS_HUMAN", "INCOMPLETE"}

Max(a, b) == IF a >= b THEN a ELSE b

VARIABLES
  runState,             \* [Runs -> {"INIT","BUILDING","VERIFYING","PUBLISHING","PUBLISHED","MERGING","ZOMBIE_MERGING","MERGED","ESCALATED","CANCELLED"}]
  runRepo,              \* [Runs -> Repos]
  runTier,              \* [Runs -> Tiers]
  autoMergePolicyAllows,\* [Runs -> BOOLEAN] (models codemod_only \/ repo_policy.allow_llm_tier0_automerge)
  upstreamRun,          \* [Runs -> {0} \cup Runs] (0 = "NONE")
  repoLeaseHolder,      \* [Repos -> {0} \cup Runs] (0 = "NONE")
  repoLeaseEpoch,       \* [Repos -> Nat]
  runLeaseEpoch,        \* [Runs -> Nat]
  mainHeadSHA,          \* [Repos -> SHAs]
  mrBaseSHA,            \* [Runs -> {0} \cup SHAs]
  mergedAtMainSHA,      \* [Runs -> {0} \cup SHAs]
  verifiedSHA,          \* [Runs -> {0} \cup SHAs]
  mrHeadSHA,            \* [Runs -> {0} \cup SHAs]
  ciSourceSHA,          \* [Runs -> {0} \cup SHAs]
  reviewSHA,            \* [Runs -> {0} \cup SHAs]
  reviewVerdict,        \* [Runs -> {"NONE","APPROVED","CHANGES_REQUESTED","NEEDS_HUMAN","INCOMPLETE"}]
  reviewConf,           \* [Runs -> {0} \cup ConfValues]
  reviewTruncated,      \* [Runs -> BOOLEAN]
  verdictSeq,           \* [Runs -> 0..MaxVerdictSeq] (globally monotonic across retries)
  attempts,             \* [Runs -> 0..MaxAttempts]
  spend,                \* [Runs -> 0..BudgetCents]
  protectedTouch,       \* [Runs -> BOOLEAN]
  authorActor,          \* [Runs -> Actors \cup {"NONE"}]
  approverActor,        \* [Runs -> Actors \cup {"NONE"}]
  mergedBy,             \* [Runs -> {"NONE","bot","human"}]
  sandboxes,            \* [Runs -> SUBSET {"builder"}]
  runRegion,            \* [Runs -> Regions]
  repoRegion,           \* [Repos -> Regions]
  pausedFrom,           \* [Runs -> {"NONE","INIT","BUILDING","VERIFYING","PUBLISHED"}]
  pauseCount,           \* [Runs -> 0..MaxPauses]
  origin,               \* [Runs -> Origins]
  externalDeterministic,\* [Runs -> BOOLEAN]
  externalLLMRepaired,  \* [Runs -> BOOLEAN]
  externalMRClosed,     \* [Runs -> BOOLEAN]
  criteriaSHA,          \* [Runs -> {0} \cup SHAs]
  requiredCriteriaMet,  \* [Runs -> BOOLEAN]
  externalAuthorsValid, \* [Runs -> BOOLEAN]
  workKind,             \* [Runs -> WorkKinds]
  reviewFixups          \* [Runs -> 0..MaxReviewFixups]

vars == <<runState, runRepo, runTier, autoMergePolicyAllows, upstreamRun,
          repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
          mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
          reviewSHA, reviewVerdict, reviewConf, reviewTruncated, verdictSeq, attempts,
          spend, protectedTouch, authorActor, approverActor, mergedBy, sandboxes,
          runRegion, repoRegion, pausedFrom, pauseCount,
          origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
          criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

Terminal(r) == runState[r] \in TerminalStates

UpstreamMerged(r) ==
  IF upstreamRun[r] = 0 THEN TRUE ELSE runState[upstreamRun[r]] = "MERGED"

UpstreamBlocked(r) ==
  IF upstreamRun[r] = 0 THEN FALSE ELSE runState[upstreamRun[r]] \in {"ESCALATED", "CANCELLED"}

AutoMergeCoreEligible(r) ==
  /\ runTier[r] = 0
  /\ ~protectedTouch[r]
  /\ workKind[r] \notin {"alert_repro", "review_fixup", "flake_quarantine"}
  /\ reviewFixups[r] = 0
  /\ (IF origin[r] = "external"
      THEN /\ ~externalLLMRepaired[r]
           /\ externalAuthorsValid[r]
           /\ requiredCriteriaMet[r]
           /\ criteriaSHA[r] = mrHeadSHA[r]
           /\ (externalDeterministic[r] \/ autoMergePolicyAllows[r])
      ELSE autoMergePolicyAllows[r])
  /\ ~reviewTruncated[r]
  /\ verifiedSHA[r] # 0
  /\ verifiedSHA[r] = mrHeadSHA[r]
  /\ mrHeadSHA[r] = ciSourceSHA[r]
  /\ ciSourceSHA[r] = reviewSHA[r]
  /\ reviewVerdict[r] = "APPROVED"
  /\ reviewConf[r] >= MinAutoMergeConf
  /\ approverActor[r] # "NONE"
  /\ approverActor[r] # authorActor[r]

AutoMergeEligible(r) ==
  /\ AutoMergeCoreEligible(r)
  /\ mrBaseSHA[r] = mainHeadSHA[runRepo[r]]

Init ==
  /\ runState = [r \in Runs |-> "INIT"]
  /\ runRepo \in [Runs -> Repos]
  /\ runTier \in [Runs -> Tiers]
  /\ autoMergePolicyAllows \in [Runs -> BOOLEAN]
  /\ upstreamRun \in [Runs -> {0} \cup Runs]
  /\ \A r \in Runs : upstreamRun[r] # 0 => upstreamRun[r] < r
  /\ repoLeaseHolder = [p \in Repos |-> 0]
  /\ repoLeaseEpoch = [p \in Repos |-> 0]
  /\ runLeaseEpoch = [r \in Runs |-> 0]
  /\ mainHeadSHA = [p \in Repos |-> 1]
  /\ mrBaseSHA = [r \in Runs |-> 0]
  /\ mergedAtMainSHA = [r \in Runs |-> 0]
  /\ verifiedSHA = [r \in Runs |-> 0]
  /\ mrHeadSHA = [r \in Runs |-> 0]
  /\ ciSourceSHA = [r \in Runs |-> 0]
  /\ reviewSHA = [r \in Runs |-> 0]
  /\ reviewVerdict = [r \in Runs |-> "NONE"]
  /\ reviewConf = [r \in Runs |-> 0]
  /\ reviewTruncated = [r \in Runs |-> FALSE]
  /\ verdictSeq = [r \in Runs |-> 0]
  /\ attempts = [r \in Runs |-> 0]
  /\ spend = [r \in Runs |-> 0]
  /\ protectedTouch = [r \in Runs |-> FALSE]
  /\ authorActor = [r \in Runs |-> "NONE"]
  /\ approverActor = [r \in Runs |-> "NONE"]
  /\ mergedBy = [r \in Runs |-> "NONE"]
  /\ sandboxes = [r \in Runs |-> {}]
  /\ runRegion \in [Runs -> Regions]
  /\ repoRegion \in [Repos -> Regions]
  /\ pausedFrom = [r \in Runs |-> "NONE"]
  /\ pauseCount = [r \in Runs |-> 0]
  /\ origin \in [Runs -> Origins]
  /\ externalDeterministic = [r \in Runs |-> FALSE]
  /\ externalLLMRepaired = [r \in Runs |-> FALSE]
  /\ externalMRClosed = [r \in Runs |-> FALSE]
  /\ criteriaSHA = [r \in Runs |-> 0]
  /\ requiredCriteriaMet = [r \in Runs |-> FALSE]
  /\ externalAuthorsValid = [r \in Runs |-> FALSE]
  /\ workKind \in [Runs -> WorkKinds]
  /\ reviewFixups = [r \in Runs |-> 0]

StartBuild(r) ==
  /\ origin[r] = "factory"
  /\ runState[r] = "INIT"
  /\ runRegion[r] = CellRegion
  /\ repoRegion[runRepo[r]] = CellRegion
  /\ UpstreamMerged(r)
  /\ attempts[r] < MaxAttempts
  /\ spend[r] + StepCost <= BudgetCents
  /\ runState' = [runState EXCEPT ![r] = "BUILDING"]
  /\ attempts' = [attempts EXCEPT ![r] = @ + 1]
  /\ spend' = [spend EXCEPT ![r] = @ + StepCost]
  /\ mrBaseSHA' = [mrBaseSHA EXCEPT ![r] = mainHeadSHA[runRepo[r]]]
  /\ sandboxes' = [sandboxes EXCEPT ![r] = {"builder"}]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated, verdictSeq,
                 protectedTouch, authorActor, approverActor, mergedBy,
                 runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

AdoptExternalMR(r, touched, detBot, authorsOK) ==
  /\ origin[r] = "external"
  /\ runState[r] = "INIT"
  /\ runRegion[r] = CellRegion
  /\ repoRegion[runRepo[r]] = CellRegion
  /\ UpstreamMerged(r)
  /\ 2 \in SHAs
  /\ runState' = [runState EXCEPT ![r] = "PUBLISHED"]
  /\ mrHeadSHA' = [mrHeadSHA EXCEPT ![r] = 2]
  /\ mrBaseSHA' = [mrBaseSHA EXCEPT ![r] = mainHeadSHA[runRepo[r]]]
  /\ verifiedSHA' = [verifiedSHA EXCEPT ![r] = 2]
  /\ ciSourceSHA' = [ciSourceSHA EXCEPT ![r] = 0]
  /\ criteriaSHA' = [criteriaSHA EXCEPT ![r] = 0]
  /\ requiredCriteriaMet' = [requiredCriteriaMet EXCEPT ![r] = FALSE]
  /\ sandboxes' = [sandboxes EXCEPT ![r] = {}]
  /\ protectedTouch' = [protectedTouch EXCEPT ![r] = touched]
  /\ externalDeterministic' = [externalDeterministic EXCEPT ![r] = detBot]
  /\ externalAuthorsValid' = [externalAuthorsValid EXCEPT ![r] = authorsOK]
  /\ authorActor' = [authorActor EXCEPT ![r] =
                       IF "external-bot" \in Actors THEN "external-bot" ELSE "NONE"]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mergedAtMainSHA, reviewSHA, reviewVerdict, reviewConf,
                 reviewTruncated, verdictSeq, attempts, spend, approverActor, mergedBy,
                 runRegion, repoRegion, pausedFrom, pauseCount, origin,
                 externalLLMRepaired, externalMRClosed, workKind, reviewFixups>>

RecordExternalCIPass(r) ==
  /\ origin[r] = "external"
  /\ runState[r] = "PUBLISHED"
  /\ mrHeadSHA[r] # 0
  /\ ciSourceSHA[r] # mrHeadSHA[r]
  /\ ciSourceSHA' = [ciSourceSHA EXCEPT ![r] = mrHeadSHA[r]]
  /\ verifiedSHA' = [verifiedSHA EXCEPT ![r] = mrHeadSHA[r]]
  /\ UNCHANGED <<runState, runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, mrHeadSHA, reviewSHA,
                 reviewVerdict, reviewConf, reviewTruncated, verdictSeq, attempts, spend,
                 protectedTouch, authorActor, approverActor, mergedBy, sandboxes,
                 runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

VerifyProofs(r, met) ==
  /\ origin[r] = "external"
  /\ runState[r] = "PUBLISHED"
  /\ mrHeadSHA[r] # 0
  /\ criteriaSHA[r] # mrHeadSHA[r]
  /\ criteriaSHA' = [criteriaSHA EXCEPT ![r] = mrHeadSHA[r]]
  /\ requiredCriteriaMet' = [requiredCriteriaMet EXCEPT ![r] = met]
  /\ UNCHANGED <<runState, runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated, verdictSeq,
                 attempts, spend, protectedTouch, authorActor, approverActor,
                 mergedBy, sandboxes, runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 externalAuthorsValid, workKind, reviewFixups>>

RejectOutOfRegion(r) ==
  /\ runState[r] = "INIT"
  /\ (runRegion[r] # CellRegion \/ repoRegion[runRepo[r]] # CellRegion)
  /\ runState' = [runState EXCEPT ![r] = "CANCELLED"]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated, verdictSeq, attempts,
                 spend, protectedTouch, authorActor, approverActor, mergedBy,
                 sandboxes, runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

FinishBuildAndTriggerCI(r, touched) ==
  /\ runState[r] = "BUILDING"
  /\ LET s == Max(attempts[r] + 1, mrHeadSHA[r] + 1)
     IN /\ s \in SHAs
        /\ verifiedSHA' = [verifiedSHA EXCEPT ![r] = s]
        /\ ciSourceSHA' = [ciSourceSHA EXCEPT ![r] = s]
  /\ runState' = [runState EXCEPT ![r] = "VERIFYING"]
  /\ protectedTouch' = [protectedTouch EXCEPT ![r] = touched]
  /\ sandboxes' = [sandboxes EXCEPT ![r] = {}]  \* Ephemeral sandbox destroyed before CI
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, mrHeadSHA, reviewSHA,
                 reviewVerdict, reviewConf, reviewTruncated, verdictSeq, attempts, spend,
                 authorActor, approverActor, mergedBy, runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

RetryBuild(r) ==
  /\ origin[r] = "factory"
  /\ runState[r] = "VERIFYING"
  /\ attempts[r] < MaxAttempts
  /\ spend[r] + StepCost <= BudgetCents
  /\ runState' = [runState EXCEPT ![r] = "BUILDING"]
  /\ attempts' = [attempts EXCEPT ![r] = @ + 1]
  /\ spend' = [spend EXCEPT ![r] = @ + StepCost]
  /\ verifiedSHA' = [verifiedSHA EXCEPT ![r] = 0]
  /\ ciSourceSHA' = [ciSourceSHA EXCEPT ![r] = 0]
  /\ mrBaseSHA' = [mrBaseSHA EXCEPT ![r] = mainHeadSHA[runRepo[r]]]
  /\ sandboxes' = [sandboxes EXCEPT ![r] = {"builder"}]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mergedAtMainSHA, mrHeadSHA, reviewSHA, reviewVerdict,
                 reviewConf, reviewTruncated, verdictSeq, protectedTouch, authorActor,
                 approverActor, mergedBy, runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

BeginPublishMR(r) ==
  /\ runState[r] = "VERIFYING"
  /\ verifiedSHA[r] # 0
  /\ ciSourceSHA[r] = verifiedSHA[r]
  /\ repoLeaseHolder[runRepo[r]] = 0
  /\ LET p == runRepo[r]
         ep == repoLeaseEpoch[p] + 1
     IN /\ repoLeaseHolder' = [repoLeaseHolder EXCEPT ![p] = r]
        /\ repoLeaseEpoch' = [repoLeaseEpoch EXCEPT ![p] = ep]
        /\ runLeaseEpoch' = [runLeaseEpoch EXCEPT ![r] = ep]
  /\ runState' = [runState EXCEPT ![r] = "PUBLISHING"]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 mainHeadSHA, mrBaseSHA, mergedAtMainSHA, verifiedSHA,
                 mrHeadSHA, ciSourceSHA, reviewSHA, reviewVerdict, reviewConf,
                 reviewTruncated, verdictSeq, attempts, spend, protectedTouch, authorActor,
                 approverActor, mergedBy, sandboxes, runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

CommitPublishMR(r) ==
  /\ runState[r] = "PUBLISHING"
  /\ LET p == runRepo[r]
     IN /\ repoLeaseHolder[p] = r
        /\ runLeaseEpoch[r] = repoLeaseEpoch[p]
        /\ repoLeaseHolder' = [repoLeaseHolder EXCEPT ![p] = 0]
  /\ runState' = [runState EXCEPT ![r] = "PUBLISHED"]
  /\ mrHeadSHA' = [mrHeadSHA EXCEPT ![r] = verifiedSHA[r]]
  /\ authorActor' = [authorActor EXCEPT ![r] = "converge-bot"]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseEpoch, runLeaseEpoch, mainHeadSHA, mrBaseSHA,
                 mergedAtMainSHA, verifiedSHA, ciSourceSHA, reviewSHA,
                 reviewVerdict, reviewConf, reviewTruncated, verdictSeq, attempts, spend,
                 protectedTouch, approverActor, mergedBy, sandboxes,
                 runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

MainBranchAdvances(p) ==
  /\ \E r \in Runs : ~Terminal(r)
  /\ mainHeadSHA[p] < MaxSHA
  /\ mainHeadSHA' = [mainHeadSHA EXCEPT ![p] = @ + 1]
  /\ UNCHANGED <<runState, runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mrBaseSHA,
                 mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated, verdictSeq,
                 attempts, spend, protectedTouch, authorActor, approverActor,
                 mergedBy, sandboxes, runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

ConcurrentPushInvalidatesMR(r, s) ==
  /\ (runState[r] \in {"PUBLISHED", "MERGING"} \/
       (MaxReviewFixups > 0 /\ runState[r] = "ESCALATED" /\ mrHeadSHA[r] # 0))
  /\ s \in SHAs /\ s > mrHeadSHA[r]
  /\ mrHeadSHA' = [mrHeadSHA EXCEPT ![r] = s]
  /\ criteriaSHA' = [criteriaSHA EXCEPT ![r] = 0]
  /\ requiredCriteriaMet' = [requiredCriteriaMet EXCEPT ![r] = FALSE]
  /\ UNCHANGED <<runState, runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated, verdictSeq,
                 attempts, spend, protectedTouch, authorActor, approverActor,
                 mergedBy, sandboxes, runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 externalAuthorsValid, workKind, reviewFixups>>

RecordReview(r, judge, verdict, conf, trunc) ==
  /\ runState[r] = "PUBLISHED"
  /\ mrHeadSHA[r] # 0
  /\ verdictSeq[r] < MaxVerdictSeq
  /\ (reviewSHA[r] # mrHeadSHA[r] \/ verdict # reviewVerdict[r])
  /\ judge \in Actors
  /\ verdict \in VerdictValues
  /\ conf \in ConfValues
  /\ trunc \in BOOLEAN
  /\ (~trunc \/ conf <= MaxTruncatedConf) \* Clamped confidence when diff is truncated
  /\ reviewSHA' = [reviewSHA EXCEPT ![r] = mrHeadSHA[r]]
  /\ approverActor' = [approverActor EXCEPT ![r] = judge]
  /\ reviewVerdict' = [reviewVerdict EXCEPT ![r] = verdict]
  /\ reviewConf' = [reviewConf EXCEPT ![r] = conf]
  /\ reviewTruncated' = [reviewTruncated EXCEPT ![r] = trunc]
  /\ verdictSeq' = [verdictSeq EXCEPT ![r] = @ + 1]
  /\ UNCHANGED <<runState, runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA,
                 ciSourceSHA, attempts, spend, protectedTouch, authorActor,
                 mergedBy, sandboxes, runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

\* Models a delayed/stale review signal with seq <= verdictSeq[r]; rejected by monotonic guard.
LateVerdictOverwrite(r, judge, verdict, conf, trunc, seq) ==
  /\ runState[r] \in {"PUBLISHED", "MERGING"}
  /\ verdictSeq[r] > 0
  /\ seq \in 1..verdictSeq[r]
  /\ judge \in Actors
  /\ verdict \in VerdictValues
  /\ conf \in ConfValues
  /\ trunc \in BOOLEAN
  /\ (~trunc \/ conf <= MaxTruncatedConf)
  /\ UNCHANGED vars

\* Models a newer CHANGES_REQUESTED arriving while MERGING (after lease acquire, before AtomicMerge).
LateReviewRejectionBeforeMerge(r, judge) ==
  /\ runState[r] = "MERGING"
  /\ mrHeadSHA[r] # 0
  /\ verdictSeq[r] < MaxVerdictSeq
  /\ judge \in Actors
  /\ reviewSHA' = [reviewSHA EXCEPT ![r] = mrHeadSHA[r]]
  /\ approverActor' = [approverActor EXCEPT ![r] = judge]
  /\ reviewVerdict' = [reviewVerdict EXCEPT ![r] = "CHANGES_REQUESTED"]
  /\ verdictSeq' = [verdictSeq EXCEPT ![r] = @ + 1]
  /\ UNCHANGED <<runState, runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA,
                 ciSourceSHA, reviewConf, reviewTruncated, attempts, spend,
                 protectedTouch, authorActor, mergedBy, sandboxes, runRegion,
                 repoRegion, pausedFrom, pauseCount, origin, externalDeterministic,
                 externalLLMRepaired, externalMRClosed, criteriaSHA,
                 requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

RetryAfterReviewRejection(r) ==
  /\ origin[r] = "factory"
  /\ runState[r] = "PUBLISHED"
  /\ reviewVerdict[r] = "CHANGES_REQUESTED"
  /\ repoLeaseHolder[runRepo[r]] # r
  /\ attempts[r] < MaxAttempts
  /\ spend[r] + StepCost <= BudgetCents
  /\ verifiedSHA[r] # 0
  /\ reviewSHA[r] = mrHeadSHA[r]
  /\ mrHeadSHA[r] = verifiedSHA[r]
  /\ runState' = [runState EXCEPT ![r] = "BUILDING"]
  /\ attempts' = [attempts EXCEPT ![r] = @ + 1]
  /\ spend' = [spend EXCEPT ![r] = @ + StepCost]
  /\ verifiedSHA' = [verifiedSHA EXCEPT ![r] = 0]
  /\ ciSourceSHA' = [ciSourceSHA EXCEPT ![r] = 0]
  /\ reviewSHA' = [reviewSHA EXCEPT ![r] = 0]
  /\ reviewVerdict' = [reviewVerdict EXCEPT ![r] = "NONE"]
  /\ reviewConf' = [reviewConf EXCEPT ![r] = 0]
  /\ reviewTruncated' = [reviewTruncated EXCEPT ![r] = FALSE]
  /\ approverActor' = [approverActor EXCEPT ![r] = "NONE"]
  /\ mrBaseSHA' = [mrBaseSHA EXCEPT ![r] = mainHeadSHA[runRepo[r]]]
  /\ sandboxes' = [sandboxes EXCEPT ![r] = {"builder"}]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mergedAtMainSHA, mrHeadSHA, verdictSeq, protectedTouch, authorActor,
                 mergedBy, runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

ExternalRepair(r) ==
  /\ origin[r] = "external"
  /\ runState[r] = "PUBLISHED"
  /\ repoLeaseHolder[runRepo[r]] # r
  /\ attempts[r] < MaxAttempts
  /\ spend[r] + StepCost <= BudgetCents
  /\ runState' = [runState EXCEPT ![r] = "BUILDING"]
  /\ externalLLMRepaired' = [externalLLMRepaired EXCEPT ![r] = TRUE]
  /\ attempts' = [attempts EXCEPT ![r] = @ + 1]
  /\ spend' = [spend EXCEPT ![r] = @ + StepCost]
  /\ verifiedSHA' = [verifiedSHA EXCEPT ![r] = 0]
  /\ ciSourceSHA' = [ciSourceSHA EXCEPT ![r] = 0]
  /\ criteriaSHA' = [criteriaSHA EXCEPT ![r] = 0]
  /\ requiredCriteriaMet' = [requiredCriteriaMet EXCEPT ![r] = FALSE]
  /\ reviewSHA' = [reviewSHA EXCEPT ![r] = 0]
  /\ reviewVerdict' = [reviewVerdict EXCEPT ![r] = "NONE"]
  /\ reviewConf' = [reviewConf EXCEPT ![r] = 0]
  /\ reviewTruncated' = [reviewTruncated EXCEPT ![r] = FALSE]
  /\ approverActor' = [approverActor EXCEPT ![r] = "NONE"]
  /\ mrBaseSHA' = [mrBaseSHA EXCEPT ![r] = mainHeadSHA[runRepo[r]]]
  /\ sandboxes' = [sandboxes EXCEPT ![r] = {"builder"}]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mergedAtMainSHA, mrHeadSHA, verdictSeq, protectedTouch, authorActor,
                 mergedBy, runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalMRClosed, externalAuthorsValid, workKind, reviewFixups>>

BeginAutoMerge(r) ==
  /\ runState[r] = "PUBLISHED"
  /\ UpstreamMerged(r)
  /\ AutoMergeEligible(r)
  /\ repoLeaseHolder[runRepo[r]] = 0
  /\ LET p == runRepo[r]
         ep == repoLeaseEpoch[p] + 1
     IN /\ repoLeaseHolder' = [repoLeaseHolder EXCEPT ![p] = r]
        /\ repoLeaseEpoch' = [repoLeaseEpoch EXCEPT ![p] = ep]
        /\ runLeaseEpoch' = [runLeaseEpoch EXCEPT ![r] = ep]
  /\ runState' = [runState EXCEPT ![r] = "MERGING"]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 mainHeadSHA, mrBaseSHA, mergedAtMainSHA, verifiedSHA,
                 mrHeadSHA, ciSourceSHA, reviewSHA, reviewVerdict, reviewConf,
                 reviewTruncated, verdictSeq, attempts, spend, protectedTouch, authorActor,
                 approverActor, mergedBy, sandboxes, runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

CommitAutoMerge(r) ==
  /\ runState[r] = "MERGING"
  /\ UpstreamMerged(r)
  /\ AutoMergeEligible(r)  \* Re-checks live head/ciSource/mainBase SHA atomically!
  /\ LET p == runRepo[r]
     IN /\ repoLeaseHolder[p] = r
        /\ runLeaseEpoch[r] = repoLeaseEpoch[p]
        /\ repoLeaseHolder' = [repoLeaseHolder EXCEPT ![p] = 0]
        /\ mergedAtMainSHA' = [mergedAtMainSHA EXCEPT ![r] = mainHeadSHA[p]]
        /\ mainHeadSHA' = [mainHeadSHA EXCEPT ![p] = @ + 1]
  /\ runState' = [runState EXCEPT ![r] = "MERGED"]
  /\ mergedBy' = [mergedBy EXCEPT ![r] = "bot"]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseEpoch, runLeaseEpoch, mrBaseSHA,
                 verifiedSHA, mrHeadSHA, ciSourceSHA, reviewSHA, reviewVerdict,
                 reviewConf, reviewTruncated, verdictSeq, attempts, spend, protectedTouch,
                 authorActor, approverActor, sandboxes, runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

LeaseExpires(r) ==
  /\ runState[r] = "MERGING"
  /\ LET p == runRepo[r]
     IN /\ repoLeaseHolder[p] = r
        /\ repoLeaseHolder' = [repoLeaseHolder EXCEPT ![p] = 0]
  /\ runState' = [runState EXCEPT ![r] = "ZOMBIE_MERGING"]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseEpoch, runLeaseEpoch, mainHeadSHA, mrBaseSHA,
                 mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated, verdictSeq,
                 attempts, spend, protectedTouch, authorActor, approverActor,
                 mergedBy, sandboxes, runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

ZombieCommitAutoMerge(r) ==
  /\ runState[r] = "ZOMBIE_MERGING"
  /\ UpstreamMerged(r)
  /\ AutoMergeEligible(r)  \* VCS atomic sha + main check still blocks stale merges!
  /\ LET p == runRepo[r]
     IN /\ mergedAtMainSHA' = [mergedAtMainSHA EXCEPT ![r] = mainHeadSHA[p]]
        /\ mainHeadSHA' = [mainHeadSHA EXCEPT ![p] = @ + 1]
  /\ runState' = [runState EXCEPT ![r] = "MERGED"]
  /\ mergedBy' = [mergedBy EXCEPT ![r] = "bot"]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch,
                 mrBaseSHA, verifiedSHA, mrHeadSHA, ciSourceSHA, reviewSHA,
                 reviewVerdict, reviewConf, reviewTruncated, verdictSeq, attempts, spend,
                 protectedTouch, authorActor, approverActor, sandboxes,
                 runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

AbortStaleMerge(r) ==
  /\ runState[r] \in {"MERGING", "ZOMBIE_MERGING"}
  /\ ~AutoMergeEligible(r)
  /\ LET p == runRepo[r]
     IN repoLeaseHolder' = [repoLeaseHolder EXCEPT ![p] =
                             IF repoLeaseHolder[p] = r THEN 0 ELSE @]
  /\ runState' = [runState EXCEPT ![r] = "ESCALATED"]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseEpoch, runLeaseEpoch, mainHeadSHA, mrBaseSHA,
                 mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated, verdictSeq,
                 attempts, spend, protectedTouch, authorActor, approverActor,
                 mergedBy, sandboxes, runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

EscalateDraft(r) ==
  /\ runState[r] \in {"BUILDING", "VERIFYING", "PUBLISHING", "PUBLISHED"}
  /\ LET p == runRepo[r]
     IN repoLeaseHolder' = [repoLeaseHolder EXCEPT ![p] =
                             IF repoLeaseHolder[p] = r THEN 0 ELSE @]
  /\ runState' = [runState EXCEPT ![r] = "ESCALATED"]
  /\ sandboxes' = [sandboxes EXCEPT ![r] = {}]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseEpoch, runLeaseEpoch, mainHeadSHA, mrBaseSHA,
                 mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated, verdictSeq,
                 attempts, spend, protectedTouch, authorActor, approverActor,
                 mergedBy, runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

CancelRun(r) ==
  /\ runState[r] \in {"INIT", "BUILDING", "VERIFYING", "PUBLISHING", "PUBLISHED", "PAUSED", "MERGING", "ZOMBIE_MERGING"}
  /\ LET p == runRepo[r]
     IN repoLeaseHolder' = [repoLeaseHolder EXCEPT ![p] =
                             IF repoLeaseHolder[p] = r THEN 0 ELSE @]
  /\ runState' = [runState EXCEPT ![r] = "CANCELLED"]
  /\ pausedFrom' = [pausedFrom EXCEPT ![r] = "NONE"]
  /\ sandboxes' = [sandboxes EXCEPT ![r] = {}]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseEpoch, runLeaseEpoch, mainHeadSHA, mrBaseSHA,
                 mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated, verdictSeq,
                 attempts, spend, protectedTouch, authorActor, approverActor,
                 mergedBy, runRegion, repoRegion, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

PauseRun(r) ==
  /\ runState[r] \in {"INIT", "BUILDING", "VERIFYING", "PUBLISHED"}
  /\ repoLeaseHolder[runRepo[r]] # r
  /\ (runState[r] # "INIT" \/ (runRegion[r] = CellRegion /\ repoRegion[runRepo[r]] = CellRegion))
  /\ pauseCount[r] < MaxPauses
  /\ pausedFrom' = [pausedFrom EXCEPT ![r] = runState[r]]
  /\ pauseCount' = [pauseCount EXCEPT ![r] = @ + 1]
  /\ runState' = [runState EXCEPT ![r] = "PAUSED"]
  /\ sandboxes' = [sandboxes EXCEPT ![r] = {}]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated, verdictSeq,
                 attempts, spend, protectedTouch, authorActor, approverActor,
                 mergedBy, runRegion, repoRegion,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

ResumeRun(r) ==
  /\ runState[r] = "PAUSED"
  /\ pausedFrom[r] # "NONE"
  /\ runState' = [runState EXCEPT ![r] = pausedFrom[r]]
  /\ sandboxes' = [sandboxes EXCEPT ![r] = IF pausedFrom[r] = "BUILDING" THEN {"builder"} ELSE {}]
  /\ pausedFrom' = [pausedFrom EXCEPT ![r] = "NONE"]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated, verdictSeq,
                 attempts, spend, protectedTouch, authorActor, approverActor,
                 mergedBy, runRegion, repoRegion, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

ReviewFixupSteer(r) ==
  /\ origin[r] = "factory"
  /\ runState[r] \in {"PUBLISHED", "ESCALATED"}
  /\ repoLeaseHolder[runRepo[r]] # r
  /\ mrHeadSHA[r] # 0
  /\ verifiedSHA[r] # 0
  /\ mrHeadSHA[r] = verifiedSHA[r]
  /\ reviewFixups[r] < MaxReviewFixups
  /\ attempts[r] < MaxAttempts
  /\ spend[r] + StepCost <= BudgetCents
  /\ runState' = [runState EXCEPT ![r] = "BUILDING"]
  /\ reviewFixups' = [reviewFixups EXCEPT ![r] = @ + 1]
  /\ attempts' = [attempts EXCEPT ![r] = @ + 1]
  /\ spend' = [spend EXCEPT ![r] = @ + StepCost]
  /\ verifiedSHA' = [verifiedSHA EXCEPT ![r] = 0]
  /\ ciSourceSHA' = [ciSourceSHA EXCEPT ![r] = 0]
  /\ reviewSHA' = [reviewSHA EXCEPT ![r] = 0]
  /\ reviewVerdict' = [reviewVerdict EXCEPT ![r] = "NONE"]
  /\ reviewConf' = [reviewConf EXCEPT ![r] = 0]
  /\ reviewTruncated' = [reviewTruncated EXCEPT ![r] = FALSE]
  /\ approverActor' = [approverActor EXCEPT ![r] = "NONE"]
  /\ mrBaseSHA' = [mrBaseSHA EXCEPT ![r] = mainHeadSHA[runRepo[r]]]
  /\ sandboxes' = [sandboxes EXCEPT ![r] = {"builder"}]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mergedAtMainSHA, mrHeadSHA, verdictSeq, protectedTouch, authorActor,
                 mergedBy, runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind>>

PreemptSteer(r) ==
  /\ origin[r] = "factory"
  /\ runState[r] \in {"BUILDING", "VERIFYING", "PUBLISHED"}
  /\ repoLeaseHolder[runRepo[r]] # r
  /\ attempts[r] < MaxAttempts
  /\ spend[r] + StepCost <= BudgetCents
  /\ runState' = [runState EXCEPT ![r] = "BUILDING"]
  /\ attempts' = [attempts EXCEPT ![r] = @ + 1]
  /\ spend' = [spend EXCEPT ![r] = @ + StepCost]
  /\ verifiedSHA' = [verifiedSHA EXCEPT ![r] = 0]
  /\ ciSourceSHA' = [ciSourceSHA EXCEPT ![r] = 0]
  /\ reviewSHA' = [reviewSHA EXCEPT ![r] = 0]
  /\ reviewVerdict' = [reviewVerdict EXCEPT ![r] = "NONE"]
  /\ reviewConf' = [reviewConf EXCEPT ![r] = 0]
  /\ reviewTruncated' = [reviewTruncated EXCEPT ![r] = FALSE]
  /\ approverActor' = [approverActor EXCEPT ![r] = "NONE"]
  /\ mrBaseSHA' = [mrBaseSHA EXCEPT ![r] = mainHeadSHA[runRepo[r]]]
  /\ sandboxes' = [sandboxes EXCEPT ![r] = {"builder"}]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mergedAtMainSHA, mrHeadSHA, verdictSeq, protectedTouch, authorActor,
                 mergedBy, runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

PauseTimeoutCancel(r) ==
  /\ runState[r] = "PAUSED"
  /\ runState' = [runState EXCEPT ![r] = "CANCELLED"]
  /\ pausedFrom' = [pausedFrom EXCEPT ![r] = "NONE"]
  /\ sandboxes' = [sandboxes EXCEPT ![r] = {}]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated, verdictSeq,
                 attempts, spend, protectedTouch, authorActor, approverActor,
                 mergedBy, runRegion, repoRegion, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

CancelBlockedDownstream(r) ==
  /\ runState[r] = "INIT"
  /\ UpstreamBlocked(r)
  /\ runState' = [runState EXCEPT ![r] = "CANCELLED"]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA,
                 ciSourceSHA, reviewSHA, reviewVerdict, reviewConf,
                 reviewTruncated, verdictSeq, attempts, spend, protectedTouch, authorActor,
                 approverActor, mergedBy, sandboxes, runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

HumanMergeEscalated(r) ==
  /\ runState[r] = "ESCALATED"
  /\ UpstreamMerged(r)
  /\ LET p == runRepo[r]
     IN mainHeadSHA' = [mainHeadSHA EXCEPT ![p] = @ + 1]
  /\ runState' = [runState EXCEPT ![r] = "MERGED"]
  /\ mergedBy' = [mergedBy EXCEPT ![r] = "human"]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA,
                 ciSourceSHA, reviewSHA, reviewVerdict, reviewConf,
                 reviewTruncated, verdictSeq, attempts, spend, protectedTouch, authorActor,
                 approverActor, sandboxes, runRegion, repoRegion, pausedFrom, pauseCount,
                 origin, externalDeterministic, externalLLMRepaired, externalMRClosed,
                 criteriaSHA, requiredCriteriaMet, externalAuthorsValid, workKind, reviewFixups>>

Done ==
  /\ \A r \in Runs : Terminal(r)
  /\ UNCHANGED vars

Next ==
  \/ \E r \in Runs :
       \/ StartBuild(r)
       \/ \E touched \in BOOLEAN, detBot \in BOOLEAN, authorsOK \in BOOLEAN :
            AdoptExternalMR(r, touched, detBot, authorsOK)
       \/ RecordExternalCIPass(r)
       \/ \E met \in BOOLEAN : VerifyProofs(r, met)
       \/ RejectOutOfRegion(r)
       \/ \E touched \in BOOLEAN : FinishBuildAndTriggerCI(r, touched)
       \/ RetryBuild(r)
       \/ BeginPublishMR(r)
       \/ CommitPublishMR(r)
       \/ \E s \in SHAs : ConcurrentPushInvalidatesMR(r, s)
       \/ \E j \in Actors, v \in VerdictValues,
             c \in ConfValues, t \in BOOLEAN : RecordReview(r, j, v, c, t)
       \/ \E j \in Actors, v \in VerdictValues,
             c \in ConfValues, t \in BOOLEAN, q \in 1..MaxVerdictSeq :
             LateVerdictOverwrite(r, j, v, c, t, q)
       \/ \E j \in Actors : LateReviewRejectionBeforeMerge(r, j)
       \/ RetryAfterReviewRejection(r)
       \/ ExternalRepair(r)
       \/ BeginAutoMerge(r)
       \/ CommitAutoMerge(r)
       \/ LeaseExpires(r)
       \/ ZombieCommitAutoMerge(r)
       \/ AbortStaleMerge(r)
       \/ EscalateDraft(r)
       \/ CancelRun(r)
       \/ PauseRun(r)
       \/ ResumeRun(r)
       \/ PreemptSteer(r)
       \/ ReviewFixupSteer(r)
       \/ PauseTimeoutCancel(r)
       \/ CancelBlockedDownstream(r)
       \/ HumanMergeEscalated(r)
  \/ \E p \in Repos : MainBranchAdvances(p)
  \/ Done

Fairness ==
  \A r \in Runs :
    /\ WF_vars(StartBuild(r))
    /\ WF_vars(\E touched \in BOOLEAN, detBot \in BOOLEAN, authorsOK \in BOOLEAN :
               AdoptExternalMR(r, touched, detBot, authorsOK))
    /\ WF_vars(RejectOutOfRegion(r))
    /\ WF_vars(CancelBlockedDownstream(r))
    /\ WF_vars(CommitPublishMR(r))
    /\ WF_vars(CommitAutoMerge(r))
    /\ WF_vars(ZombieCommitAutoMerge(r))
    /\ WF_vars(AbortStaleMerge(r))
    /\ WF_vars(EscalateDraft(r))
    /\ WF_vars(PauseTimeoutCancel(r))

Spec == Init /\ [][Next]_vars /\ Fairness

\* --- Safety Invariants ---
NoStaleAutoMerge ==
  \A r \in Runs :
    (runState[r] = "MERGED" /\ mergedBy[r] = "bot") =>
      (AutoMergeCoreEligible(r) /\ mrBaseSHA[r] = mergedAtMainSHA[r])

NoConcurrentRepoMutation ==
  \A p \in Repos :
    Cardinality({r \in Runs : runRepo[r] = p /\ runState[r] \in MutatingStates}) <= 1

TopologicalTrainOrder ==
  \A r \in Runs :
    (runState[r] = "MERGED" /\ upstreamRun[r] # 0) =>
      (IF upstreamRun[r] = 0 THEN TRUE ELSE runState[upstreamRun[r]] = "MERGED")

BoundedSpendAndRetries ==
  \A r \in Runs : attempts[r] <= MaxAttempts /\ spend[r] <= BudgetCents

BuilderCannotSelfApprove ==
  \A r \in Runs :
    (runState[r] = "MERGED" /\ mergedBy[r] = "bot") =>
      (approverActor[r] # "NONE" /\ approverActor[r] # authorActor[r])

NoOrphanedSandboxesOnTerminal ==
  \A r \in Runs : Terminal(r) => sandboxes[r] = {}

NoLeaseWhilePaused ==
  \A r \in Runs : runState[r] = "PAUSED" => repoLeaseHolder[runRepo[r]] # r

NoSandboxWhilePaused ==
  \A r \in Runs : runState[r] = "PAUSED" => sandboxes[r] = {}

NoDuplicateBaseMerge ==
  \A r1, r2 \in Runs :
    (r1 # r2 /\ runRepo[r1] = runRepo[r2] /\
     runState[r1] = "MERGED" /\ runState[r2] = "MERGED" /\
     mergedBy[r1] = "bot" /\ mergedBy[r2] = "bot") =>
      mergedAtMainSHA[r1] # mergedAtMainSHA[r2]

RegionPinned ==
  \A r \in Runs :
    (runState[r] \notin {"INIT", "CANCELLED"} \/ sandboxes[r] # {}) =>
      (runRegion[r] = CellRegion /\ repoRegion[runRepo[r]] = CellRegion)

ExternalSandboxOnlyDuringRepair ==
  \A r \in Runs :
    (origin[r] = "external" /\ sandboxes[r] # {}) =>
      (runState[r] = "BUILDING" /\ externalLLMRepaired[r])

NoAutoMergeAfterExternalRepair ==
  \A r \in Runs :
    (origin[r] = "external" /\ externalLLMRepaired[r] /\ runState[r] = "MERGED") =>
      mergedBy[r] = "human"

NoExternalMRClosed ==
  \A r \in Runs : origin[r] = "external" => ~externalMRClosed[r]

NoStaleExternalCriteria ==
  \A r \in Runs :
    (origin[r] = "external" /\ runState[r] = "MERGED" /\ mergedBy[r] = "bot") =>
      (criteriaSHA[r] = mrHeadSHA[r] /\ requiredCriteriaMet[r])

NoExternalMergeWithoutRequiredCriteria ==
  \A r \in Runs :
    (origin[r] = "external" /\ runState[r] = "MERGED" /\ mergedBy[r] = "bot") =>
      (requiredCriteriaMet[r] /\ externalAuthorsValid[r])

NoBotAutoMergeForDisallowedWorkKind ==
  \A r \in Runs :
    (runState[r] = "MERGED" /\ mergedBy[r] = "bot") =>
      (workKind[r] \notin {"alert_repro", "review_fixup", "flake_quarantine"} /\ reviewFixups[r] = 0)

BoundedReviewFixups ==
  \A r \in Runs : reviewFixups[r] <= MaxReviewFixups

\* --- Liveness & Temporal Safety ---
EventuallyTerminates ==
  \A r \in Runs : <> Terminal(r)

MonotonicVerdictSeq ==
  [][\A r \in Runs : verdictSeq'[r] >= verdictSeq[r]]_vars
=============================================================================
