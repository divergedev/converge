------------------------ MODULE FactoryControlPlane ------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS
  Repos,             \* e.g. {"r1"}
  Runs,              \* e.g. 1..2 (integers provide canonical acyclic topological order)
  Tiers,             \* e.g. {0, 1} (behaviorally partitions Tier 0 vs Tier >= 1)
  ConfValues,        \* e.g. {3, 5} (behaviorally partitions clamped vs passing confidence)
  MinAutoMergeConf,  \* e.g. 5 (minimum calibrated confidence required for auto-merge)
  MaxTruncatedConf,  \* e.g. 3 (maximum confidence permitted when diff was truncated)
  MaxSHA,            \* e.g. 3 (1 = initial main, 2 = patch, 3 = concurrent push / main advance)
  Actors,            \* e.g. {"converge-bot", "reviewer-bot"}
  MaxAttempts,       \* e.g. 1 (or 2 for retry config)
  BudgetCents,       \* e.g. 50 (or 100 for retry config)
  StepCost,          \* e.g. 50
  MaxPauses          \* e.g. 0, 1, or 2

SHAs == 1..MaxSHA
Regions == {"cell", "remote"}
CellRegion == "cell"
MutatingStates == {"PUBLISHING", "MERGING"}
TerminalStates == {"MERGED", "ESCALATED", "CANCELLED"}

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
  reviewVerdict,        \* [Runs -> {"NONE","APPROVED","CHANGES_REQUESTED"}]
  reviewConf,           \* [Runs -> {0} \cup ConfValues]
  reviewTruncated,      \* [Runs -> BOOLEAN]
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
  pauseCount            \* [Runs -> 0..MaxPauses]

vars == <<runState, runRepo, runTier, autoMergePolicyAllows, upstreamRun,
          repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
          mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
          reviewSHA, reviewVerdict, reviewConf, reviewTruncated, attempts,
          spend, protectedTouch, authorActor, approverActor, mergedBy, sandboxes,
          runRegion, repoRegion, pausedFrom, pauseCount>>

Terminal(r) == runState[r] \in TerminalStates

UpstreamMerged(r) ==
  IF upstreamRun[r] = 0 THEN TRUE ELSE runState[upstreamRun[r]] = "MERGED"

UpstreamBlocked(r) ==
  IF upstreamRun[r] = 0 THEN FALSE ELSE runState[upstreamRun[r]] \in {"ESCALATED", "CANCELLED"}

AutoMergeCoreEligible(r) ==
  /\ runTier[r] = 0
  /\ ~protectedTouch[r]
  /\ autoMergePolicyAllows[r]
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

StartBuild(r) ==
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
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 protectedTouch, authorActor, approverActor, mergedBy,
                 runRegion, repoRegion, pausedFrom, pauseCount>>

RejectOutOfRegion(r) ==
  /\ runState[r] = "INIT"
  /\ (runRegion[r] # CellRegion \/ repoRegion[runRepo[r]] # CellRegion)
  /\ runState' = [runState EXCEPT ![r] = "CANCELLED"]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated, attempts,
                 spend, protectedTouch, authorActor, approverActor, mergedBy,
                 sandboxes, runRegion, repoRegion, pausedFrom, pauseCount>>

FinishBuildAndTriggerCI(r, touched) ==
  /\ runState[r] = "BUILDING"
  /\ LET s == attempts[r] + 1
     IN /\ s \in SHAs
        /\ verifiedSHA' = [verifiedSHA EXCEPT ![r] = s]
        /\ ciSourceSHA' = [ciSourceSHA EXCEPT ![r] = s]
  /\ runState' = [runState EXCEPT ![r] = "VERIFYING"]
  /\ protectedTouch' = [protectedTouch EXCEPT ![r] = touched]
  /\ sandboxes' = [sandboxes EXCEPT ![r] = {}]  \* Ephemeral sandbox destroyed before CI
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, mrHeadSHA, reviewSHA,
                 reviewVerdict, reviewConf, reviewTruncated, attempts, spend,
                 authorActor, approverActor, mergedBy, runRegion, repoRegion, pausedFrom, pauseCount>>

RetryBuild(r) ==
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
                 reviewConf, reviewTruncated, protectedTouch, authorActor,
                 approverActor, mergedBy, runRegion, repoRegion, pausedFrom, pauseCount>>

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
                 reviewTruncated, attempts, spend, protectedTouch, authorActor,
                 approverActor, mergedBy, sandboxes, runRegion, repoRegion, pausedFrom, pauseCount>>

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
                 reviewVerdict, reviewConf, reviewTruncated, attempts, spend,
                 protectedTouch, approverActor, mergedBy, sandboxes,
                 runRegion, repoRegion, pausedFrom, pauseCount>>

MainBranchAdvances(p) ==
  /\ \E r \in Runs : ~Terminal(r)
  /\ mainHeadSHA[p] < MaxSHA
  /\ mainHeadSHA' = [mainHeadSHA EXCEPT ![p] = @ + 1]
  /\ UNCHANGED <<runState, runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mrBaseSHA,
                 mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 attempts, spend, protectedTouch, authorActor, approverActor,
                 mergedBy, sandboxes, runRegion, repoRegion, pausedFrom, pauseCount>>

ConcurrentPushInvalidatesMR(r, s) ==
  /\ runState[r] \in {"PUBLISHED", "MERGING"}
  /\ s \in SHAs /\ s > mrHeadSHA[r]
  /\ mrHeadSHA' = [mrHeadSHA EXCEPT ![r] = s]
  /\ UNCHANGED <<runState, runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 attempts, spend, protectedTouch, authorActor, approverActor,
                 mergedBy, sandboxes, runRegion, repoRegion, pausedFrom, pauseCount>>

RecordReview(r, judge, verdict, conf, trunc) ==
  /\ runState[r] = "PUBLISHED"
  /\ reviewSHA[r] # mrHeadSHA[r]
  /\ judge \in Actors
  /\ verdict \in {"APPROVED", "CHANGES_REQUESTED"}
  /\ conf \in ConfValues
  /\ trunc \in BOOLEAN
  /\ (~trunc \/ conf <= MaxTruncatedConf) \* Clamped confidence when diff is truncated
  /\ reviewSHA' = [reviewSHA EXCEPT ![r] = mrHeadSHA[r]]
  /\ approverActor' = [approverActor EXCEPT ![r] = judge]
  /\ reviewVerdict' = [reviewVerdict EXCEPT ![r] = verdict]
  /\ reviewConf' = [reviewConf EXCEPT ![r] = conf]
  /\ reviewTruncated' = [reviewTruncated EXCEPT ![r] = trunc]
  /\ UNCHANGED <<runState, runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA,
                 ciSourceSHA, attempts, spend, protectedTouch, authorActor,
                 mergedBy, sandboxes, runRegion, repoRegion, pausedFrom, pauseCount>>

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
                 reviewTruncated, attempts, spend, protectedTouch, authorActor,
                 approverActor, mergedBy, sandboxes, runRegion, repoRegion, pausedFrom, pauseCount>>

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
                 reviewConf, reviewTruncated, attempts, spend, protectedTouch,
                 authorActor, approverActor, sandboxes, runRegion, repoRegion, pausedFrom, pauseCount>>

LeaseExpires(r) ==
  /\ runState[r] = "MERGING"
  /\ LET p == runRepo[r]
     IN /\ repoLeaseHolder[p] = r
        /\ repoLeaseHolder' = [repoLeaseHolder EXCEPT ![p] = 0]
  /\ runState' = [runState EXCEPT ![r] = "ZOMBIE_MERGING"]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseEpoch, runLeaseEpoch, mainHeadSHA, mrBaseSHA,
                 mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 attempts, spend, protectedTouch, authorActor, approverActor,
                 mergedBy, sandboxes, runRegion, repoRegion, pausedFrom, pauseCount>>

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
                 reviewVerdict, reviewConf, reviewTruncated, attempts, spend,
                 protectedTouch, authorActor, approverActor, sandboxes,
                 runRegion, repoRegion, pausedFrom, pauseCount>>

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
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 attempts, spend, protectedTouch, authorActor, approverActor,
                 mergedBy, sandboxes, runRegion, repoRegion, pausedFrom, pauseCount>>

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
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 attempts, spend, protectedTouch, authorActor, approverActor,
                 mergedBy, runRegion, repoRegion, pausedFrom, pauseCount>>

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
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 attempts, spend, protectedTouch, authorActor, approverActor,
                 mergedBy, runRegion, repoRegion, pauseCount>>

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
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 attempts, spend, protectedTouch, authorActor, approverActor,
                 mergedBy, runRegion, repoRegion>>

ResumeRun(r) ==
  /\ runState[r] = "PAUSED"
  /\ pausedFrom[r] # "NONE"
  /\ runState' = [runState EXCEPT ![r] = pausedFrom[r]]
  /\ sandboxes' = [sandboxes EXCEPT ![r] = IF pausedFrom[r] = "BUILDING" THEN {"builder"} ELSE {}]
  /\ pausedFrom' = [pausedFrom EXCEPT ![r] = "NONE"]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 attempts, spend, protectedTouch, authorActor, approverActor,
                 mergedBy, runRegion, repoRegion, pauseCount>>

PreemptSteer(r) ==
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
                 mergedAtMainSHA, mrHeadSHA, protectedTouch, authorActor,
                 mergedBy, runRegion, repoRegion, pausedFrom, pauseCount>>

PauseTimeoutCancel(r) ==
  /\ runState[r] = "PAUSED"
  /\ runState' = [runState EXCEPT ![r] = "CANCELLED"]
  /\ pausedFrom' = [pausedFrom EXCEPT ![r] = "NONE"]
  /\ sandboxes' = [sandboxes EXCEPT ![r] = {}]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 attempts, spend, protectedTouch, authorActor, approverActor,
                 mergedBy, runRegion, repoRegion, pauseCount>>

CancelBlockedDownstream(r) ==
  /\ runState[r] = "INIT"
  /\ UpstreamBlocked(r)
  /\ runState' = [runState EXCEPT ![r] = "CANCELLED"]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, upstreamRun,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA,
                 ciSourceSHA, reviewSHA, reviewVerdict, reviewConf,
                 reviewTruncated, attempts, spend, protectedTouch, authorActor,
                 approverActor, mergedBy, sandboxes, runRegion, repoRegion, pausedFrom, pauseCount>>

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
                 reviewTruncated, attempts, spend, protectedTouch, authorActor,
                 approverActor, sandboxes, runRegion, repoRegion, pausedFrom, pauseCount>>

Done ==
  /\ \A r \in Runs : Terminal(r)
  /\ UNCHANGED vars

Next ==
  \/ \E r \in Runs :
       \/ StartBuild(r)
       \/ RejectOutOfRegion(r)
       \/ \E touched \in BOOLEAN : FinishBuildAndTriggerCI(r, touched)
       \/ RetryBuild(r)
       \/ BeginPublishMR(r)
       \/ CommitPublishMR(r)
       \/ \E s \in SHAs : ConcurrentPushInvalidatesMR(r, s)
       \/ \E j \in Actors, v \in {"APPROVED","CHANGES_REQUESTED"},
             c \in ConfValues, t \in BOOLEAN : RecordReview(r, j, v, c, t)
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
       \/ PauseTimeoutCancel(r)
       \/ CancelBlockedDownstream(r)
       \/ HumanMergeEscalated(r)
  \/ \E p \in Repos : MainBranchAdvances(p)
  \/ Done

Fairness ==
  \A r \in Runs :
    /\ WF_vars(StartBuild(r))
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

\* --- Liveness ---
EventuallyTerminates ==
  \A r \in Runs : <> Terminal(r)
=============================================================================
