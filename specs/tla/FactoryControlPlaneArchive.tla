--------------------- MODULE FactoryControlPlaneArchive ---------------------
EXTENDS Naturals, FiniteSets

CONSTANTS
  Repos,
  Runs,
  Tiers,
  ConfValues,
  MinAutoMergeConf,
  MaxTruncatedConf,
  MaxSHA,
  Actors,
  MaxCells,
  MaxParallelBuilders,
  MaxInfraRetries,
  BudgetCents,
  StepCost,
  MaxPauses

SHAs == 1..MaxSHA
Regions == {"cell", "remote"}
CellRegion == "cell"
MutatingStates == {"PUBLISHING", "MERGING"}
TerminalStates == {"MERGED", "ESCALATED", "CANCELLED"}
CellStatuses == {"NONE", "RUNNING", "CANDIDATE", "DEAD_END", "INFRA_FAILED", "PUBLISHED"}

VARIABLES
  runState,
  runRepo,
  runTier,
  autoMergePolicyAllows,
  repoLeaseHolder,
  repoLeaseEpoch,
  runLeaseEpoch,
  mainHeadSHA,
  mrBaseSHA,
  mergedAtMainSHA,
  verifiedSHA,
  mrHeadSHA,
  ciSourceSHA,
  reviewSHA,
  reviewVerdict,
  reviewConf,
  reviewTruncated,
  spend,
  protectedTouch,
  authorActor,
  approverActor,
  mergedBy,
  runRegion,
  repoRegion,
  pausedFrom,
  pauseCount,
  cellsPopulated,
  activeBuilders,
  cellStatus,
  infraRetries,
  promotedCell

vars == <<runState, runRepo, runTier, autoMergePolicyAllows,
          repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
          mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
          reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
          spend, protectedTouch, authorActor, approverActor, mergedBy,
          runRegion, repoRegion, pausedFrom, pauseCount,
          cellsPopulated, activeBuilders, cellStatus, infraRetries, promotedCell>>

Terminal(r) == runState[r] \in TerminalStates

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
  /\ spend = [r \in Runs |-> 0]
  /\ protectedTouch = [r \in Runs |-> FALSE]
  /\ authorActor = [r \in Runs |-> "NONE"]
  /\ approverActor = [r \in Runs |-> "NONE"]
  /\ mergedBy = [r \in Runs |-> "NONE"]
  /\ runRegion = [r \in Runs |-> CellRegion]
  /\ repoRegion = [p \in Repos |-> CellRegion]
  /\ pausedFrom = [r \in Runs |-> "NONE"]
  /\ pauseCount = [r \in Runs |-> 0]
  /\ cellsPopulated = [r \in Runs |-> 0]
  /\ activeBuilders = [r \in Runs |-> {}]
  /\ cellStatus = [r \in Runs |-> [c \in 1..MaxCells |-> "NONE"]]
  /\ infraRetries = [r \in Runs |-> 0]
  /\ promotedCell = [r \in Runs |-> 0]

StartArchiveBuild(r) ==
  /\ runState[r] = "INIT"
  /\ runRegion[r] = CellRegion
  /\ repoRegion[runRepo[r]] = CellRegion
  /\ runState' = [runState EXCEPT ![r] = "BUILDING"]
  /\ mrBaseSHA' = [mrBaseSHA EXCEPT ![r] = mainHeadSHA[runRepo[r]]]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 spend, protectedTouch, authorActor, approverActor, mergedBy,
                 runRegion, repoRegion, pausedFrom, pauseCount,
                 cellsPopulated, activeBuilders, cellStatus, infraRetries, promotedCell>>

DispatchCandidateCell(r, c) ==
  /\ runState[r] = "BUILDING"
  /\ repoLeaseHolder[runRepo[r]] # r
  /\ c = cellsPopulated[r] + 1
  /\ c <= MaxCells
  /\ Cardinality(activeBuilders[r]) < MaxParallelBuilders
  /\ spend[r] + StepCost <= BudgetCents
  /\ cellsPopulated' = [cellsPopulated EXCEPT ![r] = c]
  /\ activeBuilders' = [activeBuilders EXCEPT ![r] = @ \cup {c}]
  /\ cellStatus' = [cellStatus EXCEPT ![r][c] = "RUNNING"]
  /\ spend' = [spend EXCEPT ![r] = @ + StepCost]
  /\ UNCHANGED <<runState, runRepo, runTier, autoMergePolicyAllows,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 protectedTouch, authorActor, approverActor, mergedBy,
                 runRegion, repoRegion, pausedFrom, pauseCount,
                 infraRetries, promotedCell>>

FinishCandidateCell(r, c, outcome) ==
  /\ runState[r] = "BUILDING"
  /\ c \in activeBuilders[r]
  /\ outcome \in {"CANDIDATE", "DEAD_END"}
  /\ activeBuilders' = [activeBuilders EXCEPT ![r] = @ \ {c}]
  /\ cellStatus' = [cellStatus EXCEPT ![r][c] = outcome]
  /\ UNCHANGED <<runState, runRepo, runTier, autoMergePolicyAllows,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 spend, protectedTouch, authorActor, approverActor, mergedBy,
                 runRegion, repoRegion, pausedFrom, pauseCount,
                 cellsPopulated, infraRetries, promotedCell>>

RecordInfraFailure(r, c) ==
  /\ runState[r] = "BUILDING"
  /\ c \in activeBuilders[r]
  /\ infraRetries[r] < MaxInfraRetries
  /\ activeBuilders' = [activeBuilders EXCEPT ![r] = @ \ {c}]
  /\ cellStatus' = [cellStatus EXCEPT ![r][c] = "INFRA_FAILED"]
  /\ infraRetries' = [infraRetries EXCEPT ![r] = @ + 1]
  /\ UNCHANGED <<runState, runRepo, runTier, autoMergePolicyAllows,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 spend, protectedTouch, authorActor, approverActor, mergedBy,
                 runRegion, repoRegion, pausedFrom, pauseCount,
                 cellsPopulated, promotedCell>>

PauseRunArchive(r) ==
  /\ runState[r] = "BUILDING"
  /\ repoLeaseHolder[runRepo[r]] # r
  /\ pauseCount[r] < MaxPauses
  /\ pausedFrom' = [pausedFrom EXCEPT ![r] = "BUILDING"]
  /\ runState' = [runState EXCEPT ![r] = "PAUSED"]
  /\ cellStatus' = [cellStatus EXCEPT ![r] =
       [c \in 1..MaxCells |->
         IF c \in activeBuilders[r] THEN "INFRA_FAILED" ELSE @[c]]]
  /\ activeBuilders' = [activeBuilders EXCEPT ![r] = {}]
  /\ pauseCount' = [pauseCount EXCEPT ![r] = @ + 1]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 spend, protectedTouch, authorActor, approverActor, mergedBy,
                 runRegion, repoRegion,
                 cellsPopulated, infraRetries, promotedCell>>

ResumeRunArchive(r) ==
  /\ runState[r] = "PAUSED"
  /\ pausedFrom[r] # "NONE"
  /\ runState' = [runState EXCEPT ![r] = pausedFrom[r]]
  /\ pausedFrom' = [pausedFrom EXCEPT ![r] = "NONE"]
  /\ activeBuilders' = [activeBuilders EXCEPT ![r] = {}]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 spend, protectedTouch, authorActor, approverActor, mergedBy,
                 runRegion, repoRegion, pauseCount,
                 cellsPopulated, cellStatus, infraRetries, promotedCell>>

PromoteWinningCell(r, c, s, touched) ==
  /\ runState[r] = "BUILDING"
  /\ activeBuilders[r] = {}
  /\ c \in 1..cellsPopulated[r]
  /\ cellStatus[r][c] = "CANDIDATE"
  /\ s \in SHAs /\ s > mrHeadSHA[r]
  /\ touched \in BOOLEAN
  /\ promotedCell' = [promotedCell EXCEPT ![r] = c]
  /\ verifiedSHA' = [verifiedSHA EXCEPT ![r] = s]
  /\ ciSourceSHA' = [ciSourceSHA EXCEPT ![r] = s]
  /\ protectedTouch' = [protectedTouch EXCEPT ![r] = touched]
  /\ runState' = [runState EXCEPT ![r] = "VERIFYING"]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, mrHeadSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 spend, authorActor, approverActor, mergedBy,
                 runRegion, repoRegion, pausedFrom, pauseCount,
                 cellsPopulated, activeBuilders, cellStatus, infraRetries>>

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
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 spend, protectedTouch, authorActor, approverActor, mergedBy,
                 runRegion, repoRegion, pausedFrom, pauseCount,
                 cellsPopulated, activeBuilders, cellStatus, infraRetries, promotedCell>>

BeginPromoteCellReplace(r, c, s, touched) ==
  /\ runState[r] = "PUBLISHED"
  /\ repoLeaseHolder[runRepo[r]] = 0
  /\ c \in 1..cellsPopulated[r]
  /\ cellStatus[r][c] = "CANDIDATE"
  /\ s \in SHAs /\ s > mrHeadSHA[r]
  /\ touched \in BOOLEAN
  /\ runState' = [runState EXCEPT ![r] = "PUBLISHING"]
  /\ LET p == runRepo[r]
         ep == repoLeaseEpoch[p] + 1
     IN /\ repoLeaseHolder' = [repoLeaseHolder EXCEPT ![p] = r]
        /\ repoLeaseEpoch' = [repoLeaseEpoch EXCEPT ![p] = ep]
        /\ runLeaseEpoch' = [runLeaseEpoch EXCEPT ![r] = ep]
  /\ verifiedSHA' = [verifiedSHA EXCEPT ![r] = s]
  /\ ciSourceSHA' = [ciSourceSHA EXCEPT ![r] = 0]
  /\ protectedTouch' = [protectedTouch EXCEPT ![r] = touched]
  /\ promotedCell' = [promotedCell EXCEPT ![r] = c]
  /\ reviewSHA' = [reviewSHA EXCEPT ![r] = 0]
  /\ reviewVerdict' = [reviewVerdict EXCEPT ![r] = "NONE"]
  /\ reviewConf' = [reviewConf EXCEPT ![r] = 0]
  /\ reviewTruncated' = [reviewTruncated EXCEPT ![r] = FALSE]
  /\ approverActor' = [approverActor EXCEPT ![r] = "NONE"]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, mrHeadSHA,
                 spend, authorActor, mergedBy,
                 runRegion, repoRegion, pausedFrom, pauseCount,
                 cellsPopulated, activeBuilders, cellStatus, infraRetries>>

CommitPublishMRArchive(r) ==
  /\ runState[r] = "PUBLISHING"
  /\ LET p == runRepo[r]
     IN /\ repoLeaseHolder[p] = r
        /\ runLeaseEpoch[r] = repoLeaseEpoch[p]
        /\ repoLeaseHolder' = [repoLeaseHolder EXCEPT ![p] = 0]
  /\ runState' = [runState EXCEPT ![r] = "PUBLISHED"]
  /\ mrHeadSHA' = [mrHeadSHA EXCEPT ![r] = verifiedSHA[r]]
  /\ authorActor' = [authorActor EXCEPT ![r] = "converge-bot"]
  /\ cellStatus' = [cellStatus EXCEPT ![r] =
       [c \in 1..MaxCells |->
         IF c = promotedCell[r] THEN "PUBLISHED"
         ELSE IF @[c] = "PUBLISHED" THEN "CANDIDATE"
         ELSE @[c]]]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows,
                 repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 spend, protectedTouch, approverActor, mergedBy,
                 runRegion, repoRegion, pausedFrom, pauseCount,
                 cellsPopulated, activeBuilders, infraRetries, promotedCell>>

RecordPostCI(r) ==
  /\ runState[r] = "PUBLISHED"
  /\ ciSourceSHA[r] # mrHeadSHA[r]
  /\ ciSourceSHA' = [ciSourceSHA EXCEPT ![r] = mrHeadSHA[r]]
  /\ UNCHANGED <<runState, runRepo, runTier, autoMergePolicyAllows,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 spend, protectedTouch, authorActor, approverActor, mergedBy,
                 runRegion, repoRegion, pausedFrom, pauseCount,
                 cellsPopulated, activeBuilders, cellStatus, infraRetries, promotedCell>>

RecordReview(r, judge, verdict, conf, trunc) ==
  /\ runState[r] = "PUBLISHED"
  /\ reviewSHA[r] # mrHeadSHA[r]
  /\ judge \in Actors
  /\ verdict \in {"APPROVED", "CHANGES_REQUESTED"}
  /\ conf \in ConfValues
  /\ trunc \in BOOLEAN
  /\ (~trunc \/ conf <= MaxTruncatedConf)
  /\ reviewSHA' = [reviewSHA EXCEPT ![r] = mrHeadSHA[r]]
  /\ approverActor' = [approverActor EXCEPT ![r] = judge]
  /\ reviewVerdict' = [reviewVerdict EXCEPT ![r] = verdict]
  /\ reviewConf' = [reviewConf EXCEPT ![r] = conf]
  /\ reviewTruncated' = [reviewTruncated EXCEPT ![r] = trunc]
  /\ UNCHANGED <<runState, runRepo, runTier, autoMergePolicyAllows,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 spend, protectedTouch, authorActor, mergedBy,
                 runRegion, repoRegion, pausedFrom, pauseCount,
                 cellsPopulated, activeBuilders, cellStatus, infraRetries, promotedCell>>

BeginAutoMerge(r) ==
  /\ runState[r] = "PUBLISHED"
  /\ AutoMergeEligible(r)
  /\ repoLeaseHolder[runRepo[r]] = 0
  /\ LET p == runRepo[r]
         ep == repoLeaseEpoch[p] + 1
     IN /\ repoLeaseHolder' = [repoLeaseHolder EXCEPT ![p] = r]
        /\ repoLeaseEpoch' = [repoLeaseEpoch EXCEPT ![p] = ep]
        /\ runLeaseEpoch' = [runLeaseEpoch EXCEPT ![r] = ep]
  /\ runState' = [runState EXCEPT ![r] = "MERGING"]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 spend, protectedTouch, authorActor, approverActor, mergedBy,
                 runRegion, repoRegion, pausedFrom, pauseCount,
                 cellsPopulated, activeBuilders, cellStatus, infraRetries, promotedCell>>

CommitAutoMerge(r) ==
  /\ runState[r] = "MERGING"
  /\ AutoMergeEligible(r)
  /\ LET p == runRepo[r]
     IN /\ repoLeaseHolder[p] = r
        /\ runLeaseEpoch[r] = repoLeaseEpoch[p]
        /\ repoLeaseHolder' = [repoLeaseHolder EXCEPT ![p] = 0]
        /\ mergedAtMainSHA' = [mergedAtMainSHA EXCEPT ![r] = mainHeadSHA[p]]
        /\ mainHeadSHA' = [mainHeadSHA EXCEPT ![p] = @ + 1]
  /\ runState' = [runState EXCEPT ![r] = "MERGED"]
  /\ mergedBy' = [mergedBy EXCEPT ![r] = "bot"]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows,
                 repoLeaseEpoch, runLeaseEpoch, mrBaseSHA,
                 verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 spend, protectedTouch, authorActor, approverActor,
                 runRegion, repoRegion, pausedFrom, pauseCount,
                 cellsPopulated, activeBuilders, cellStatus, infraRetries, promotedCell>>

EscalateDraftArchive(r) ==
  /\ runState[r] \in {"BUILDING", "VERIFYING", "PUBLISHING", "PUBLISHED", "MERGING"}
  /\ LET p == runRepo[r]
     IN repoLeaseHolder' = [repoLeaseHolder EXCEPT ![p] =
                             IF repoLeaseHolder[p] = r THEN 0 ELSE @]
  /\ runState' = [runState EXCEPT ![r] = "ESCALATED"]
  /\ cellStatus' = [cellStatus EXCEPT ![r] =
       [c \in 1..MaxCells |->
         IF c \in activeBuilders[r] THEN "INFRA_FAILED" ELSE @[c]]]
  /\ activeBuilders' = [activeBuilders EXCEPT ![r] = {}]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows,
                 repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 spend, protectedTouch, authorActor, approverActor, mergedBy,
                 runRegion, repoRegion, pausedFrom, pauseCount,
                 cellsPopulated, infraRetries, promotedCell>>

CancelRunArchive(r) ==
  /\ runState[r] \in {"INIT", "BUILDING", "VERIFYING", "PUBLISHING", "PUBLISHED", "PAUSED", "MERGING"}
  /\ LET p == runRepo[r]
     IN repoLeaseHolder' = [repoLeaseHolder EXCEPT ![p] =
                             IF repoLeaseHolder[p] = r THEN 0 ELSE @]
  /\ runState' = [runState EXCEPT ![r] = "CANCELLED"]
  /\ pausedFrom' = [pausedFrom EXCEPT ![r] = "NONE"]
  /\ cellStatus' = [cellStatus EXCEPT ![r] =
       [c \in 1..MaxCells |->
         IF c \in activeBuilders[r] THEN "INFRA_FAILED" ELSE @[c]]]
  /\ activeBuilders' = [activeBuilders EXCEPT ![r] = {}]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows,
                 repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 spend, protectedTouch, authorActor, approverActor, mergedBy,
                 runRegion, repoRegion, pauseCount,
                 cellsPopulated, infraRetries, promotedCell>>

PauseTimeoutCancel(r) ==
  /\ runState[r] = "PAUSED"
  /\ runState' = [runState EXCEPT ![r] = "CANCELLED"]
  /\ pausedFrom' = [pausedFrom EXCEPT ![r] = "NONE"]
  /\ activeBuilders' = [activeBuilders EXCEPT ![r] = {}]
  /\ UNCHANGED <<runRepo, runTier, autoMergePolicyAllows,
                 repoLeaseHolder, repoLeaseEpoch, runLeaseEpoch, mainHeadSHA,
                 mrBaseSHA, mergedAtMainSHA, verifiedSHA, mrHeadSHA, ciSourceSHA,
                 reviewSHA, reviewVerdict, reviewConf, reviewTruncated,
                 spend, protectedTouch, authorActor, approverActor, mergedBy,
                 runRegion, repoRegion, pauseCount,
                 cellsPopulated, cellStatus, infraRetries, promotedCell>>

Done ==
  /\ \A r \in Runs : Terminal(r)
  /\ UNCHANGED vars

Next ==
  \/ \E r \in Runs :
       \/ StartArchiveBuild(r)
       \/ \E c \in 1..MaxCells : DispatchCandidateCell(r, c)
       \/ \E c \in 1..MaxCells, o \in {"CANDIDATE", "DEAD_END"} : FinishCandidateCell(r, c, o)
       \/ \E c \in 1..MaxCells : RecordInfraFailure(r, c)
       \/ PauseRunArchive(r)
       \/ ResumeRunArchive(r)
       \/ \E c \in 1..MaxCells, s \in SHAs, t \in BOOLEAN : PromoteWinningCell(r, c, s, t)
       \/ BeginPublishMR(r)
       \/ \E c \in 1..MaxCells, s \in SHAs, t \in BOOLEAN : BeginPromoteCellReplace(r, c, s, t)
       \/ CommitPublishMRArchive(r)
       \/ RecordPostCI(r)
       \/ \E j \in Actors, v \in {"APPROVED", "CHANGES_REQUESTED"},
             cf \in ConfValues, tr \in BOOLEAN : RecordReview(r, j, v, cf, tr)
       \/ BeginAutoMerge(r)
       \/ CommitAutoMerge(r)
       \/ EscalateDraftArchive(r)
       \/ CancelRunArchive(r)
       \/ PauseTimeoutCancel(r)
  \/ Done

Fairness ==
  \A r \in Runs :
    /\ WF_vars(StartArchiveBuild(r))
    /\ WF_vars(CommitPublishMRArchive(r))
    /\ WF_vars(CommitAutoMerge(r))
    /\ WF_vars(EscalateDraftArchive(r))
    /\ WF_vars(PauseTimeoutCancel(r))

Spec == Init /\ [][Next]_vars /\ Fairness

\* --- Safety Invariants ---
RunningCellsMatchActiveBuilders ==
  \A r \in Runs, c \in 1..MaxCells :
    (cellStatus[r][c] = "RUNNING") <=> (c \in activeBuilders[r])

AtMostOnePublishedCell ==
  \A r \in Runs :
    Cardinality({c \in 1..MaxCells : cellStatus[r][c] = "PUBLISHED"}) <= 1

NoConcurrentRepoMutation ==
  \A p \in Repos :
    Cardinality({r \in Runs : runRepo[r] = p /\ runState[r] \in MutatingStates}) <= 1

NoSandboxWhilePaused ==
  \A r \in Runs : runState[r] = "PAUSED" => activeBuilders[r] = {}

NoLeaseWhilePaused ==
  \A r \in Runs : runState[r] = "PAUSED" => repoLeaseHolder[runRepo[r]] # r

NoOrphanedSandboxesOnTerminal ==
  \A r \in Runs : Terminal(r) => activeBuilders[r] = {}

BoundedSpendAndRetries ==
  \A r \in Runs :
    /\ cellsPopulated[r] <= MaxCells
    /\ infraRetries[r] <= MaxInfraRetries
    /\ spend[r] <= BudgetCents

NoStaleAutoMerge ==
  \A r \in Runs :
    (runState[r] = "MERGED" /\ mergedBy[r] = "bot") =>
      (AutoMergeCoreEligible(r) /\ mrBaseSHA[r] = mergedAtMainSHA[r])

BuilderCannotSelfApprove ==
  \A r \in Runs :
    (runState[r] = "MERGED" /\ mergedBy[r] = "bot") =>
      (approverActor[r] # "NONE" /\ approverActor[r] # authorActor[r])

NoDuplicateBaseMerge ==
  \A r1, r2 \in Runs :
    (r1 # r2 /\ runRepo[r1] = runRepo[r2] /\
     runState[r1] = "MERGED" /\ runState[r2] = "MERGED" /\
     mergedBy[r1] = "bot" /\ mergedBy[r2] = "bot") =>
      mergedAtMainSHA[r1] # mergedAtMainSHA[r2]

RegionPinned ==
  \A r \in Runs :
    (runState[r] \notin {"INIT", "CANCELLED"} \/ activeBuilders[r] # {}) =>
      (runRegion[r] = CellRegion /\ repoRegion[runRepo[r]] = CellRegion)

\* --- Liveness ---
EventuallyTerminates ==
  \A r \in Runs : <> Terminal(r)
=============================================================================
