package workflows

import (
	"fmt"
	"sort"
	"time"

	"go.temporal.io/sdk/workflow"

	"github.com/divergedev/converge/pkg/converge"
)

const (
	defaultLeaseTTL           = 5 * time.Minute
	defaultMaxEventsBeforeCAN = 500
)

// LeaseWaiter represents one queued workflow waiting for the per-repo write lease.
type LeaseWaiter struct {
	RequesterWorkflowID string            `json:"requesterWorkflowId"`
	Priority            converge.Priority `json:"priority"`
	Purpose             string            `json:"purpose"`
	Seq                 uint64            `json:"seq"`
	AcquireID           string            `json:"acquireId,omitempty"`
	WaiterSeq           uint64            `json:"waiterSeq,omitempty"`
}

// LeaseHolder records the active short-lived lease owner.
type LeaseHolder struct {
	RequesterWorkflowID string `json:"requesterWorkflowId"`
	Epoch               uint64 `json:"epoch"`
	Purpose             string `json:"purpose"`
	AcquireID           string `json:"acquireId,omitempty"`
	WaiterSeq           uint64 `json:"waiterSeq,omitempty"`
}

// RepoWriteLeaseInput initializes or continues-as-new a RepoWriteLeaseWorkflow.
type RepoWriteLeaseInput struct {
	RepoPath           string        `json:"repoPath"`
	LeaseTTL           time.Duration `json:"leaseTtl,omitempty"`
	MaxEventsBeforeCAN int           `json:"maxEventsBeforeCan,omitempty"`
	Epoch              uint64        `json:"epoch,omitempty"`
	NextSeq            uint64        `json:"nextSeq,omitempty"`
	Holder             *LeaseHolder  `json:"holder,omitempty"`
	Waiters            []LeaseWaiter `json:"waiters,omitempty"`
}

// LeaseWorkflowID returns the canonical deterministic workflow ID for a repo's write lease.
func LeaseWorkflowID(repoPath string) string {
	return fmt.Sprintf("converge-lease:%s", repoPath)
}

// RepoWriteLeaseWorkflow serializes short-lived default-branch mutations for a single
// repository with monotonic fencing epochs, strict priority queuing (P0 > P1 > P2 > P3),
// automatic TTL expiration (LeaseExpires), and loss-free Continue-as-New.
func RepoWriteLeaseWorkflow(ctx workflow.Context, in RepoWriteLeaseInput) error {
	leaseTTL := in.LeaseTTL
	if leaseTTL <= 0 {
		leaseTTL = defaultLeaseTTL
	}
	maxEvents := in.MaxEventsBeforeCAN
	if maxEvents <= 0 {
		maxEvents = defaultMaxEventsBeforeCAN
	}

	state := in
	if state.Waiters == nil {
		state.Waiters = []LeaseWaiter{}
	}
	eventsProcessed := 0

	if err := workflow.SetQueryHandler(ctx, QueryLeaseState, func() (LeaseStateSnapshot, error) {
		holderID := ""
		if state.Holder != nil {
			holderID = state.Holder.RequesterWorkflowID
		}
		return LeaseStateSnapshot{
			RepoPath:        state.RepoPath,
			Holder:          holderID,
			Epoch:           state.Epoch,
			QueueDepth:      len(state.Waiters),
			EventsProcessed: eventsProcessed,
		}, nil
	}); err != nil {
		return err
	}

	acquireCh := workflow.GetSignalChannel(ctx, SignalAcquireLease)
	releaseCh := workflow.GetSignalChannel(ctx, SignalReleaseLease)

	var (
		ttlFuture workflow.Future
		cancelTTL workflow.CancelFunc
	)

	armTTL := func() {
		if cancelTTL != nil {
			cancelTTL()
		}
		var ttlCtx workflow.Context
		ttlCtx, cancelTTL = workflow.WithCancel(ctx)
		ttlFuture = workflow.NewTimer(ttlCtx, leaseTTL)
	}

	clearTTL := func() {
		if cancelTTL != nil {
			cancelTTL()
			cancelTTL = nil
		}
		ttlFuture = nil
	}

	grantNext := func() {
		if state.Holder != nil || len(state.Waiters) == 0 {
			return
		}
		sortWaiters(state.Waiters)
		next := state.Waiters[0]
		state.Waiters = state.Waiters[1:]
		state.Epoch++
		state.Holder = &LeaseHolder{
			RequesterWorkflowID: next.RequesterWorkflowID,
			Epoch:               state.Epoch,
			Purpose:             next.Purpose,
			AcquireID:           next.AcquireID,
			WaiterSeq:           next.WaiterSeq,
		}
		_ = workflow.SignalExternalWorkflow(ctx, next.RequesterWorkflowID, "", SignalLeaseGranted, LeaseGrant{
			RepoPath:  state.RepoPath,
			Epoch:     state.Epoch,
			Purpose:   next.Purpose,
			AcquireID: next.AcquireID,
			WaiterSeq: next.WaiterSeq,
		}).Get(ctx, nil)
		armTTL()
	}

	handleAcquire := func(sig LeaseAcquireSignal) {
		eventsProcessed++
		if sig.RequesterWorkflowID == "" {
			return
		}
		if state.Holder != nil && state.Holder.RequesterWorkflowID == sig.RequesterWorkflowID {
			return
		}
		for _, w := range state.Waiters {
			if w.RequesterWorkflowID == sig.RequesterWorkflowID {
				return
			}
		}
		state.NextSeq++
		state.Waiters = append(state.Waiters, LeaseWaiter{
			RequesterWorkflowID: sig.RequesterWorkflowID,
			Priority:            normalizePriority(sig.Priority),
			Purpose:             sig.Purpose,
			Seq:                 state.NextSeq,
			AcquireID:           sig.AcquireID,
			WaiterSeq:           sig.WaiterSeq,
		})
		grantNext()
	}

	handleRelease := func(sig LeaseReleaseSignal) {
		eventsProcessed++
		if state.Holder != nil &&
			state.Holder.RequesterWorkflowID == sig.RequesterWorkflowID &&
			(sig.Epoch == 0 || sig.Epoch == state.Holder.Epoch) &&
			(sig.AcquireID == "" || state.Holder.AcquireID == "" || sig.AcquireID == state.Holder.AcquireID) &&
			(sig.WaiterSeq == 0 || state.Holder.WaiterSeq == 0 || sig.WaiterSeq == state.Holder.WaiterSeq) {
			state.Holder = nil
			clearTTL()
			grantNext()
			return
		}
		filtered := state.Waiters[:0]
		for _, w := range state.Waiters {
			matchRequester := w.RequesterWorkflowID == sig.RequesterWorkflowID
			matchAcquire := sig.AcquireID == "" || w.AcquireID == "" || sig.AcquireID == w.AcquireID
			matchSeq := sig.WaiterSeq == 0 || w.WaiterSeq == 0 || sig.WaiterSeq == w.WaiterSeq
			if !matchRequester || !matchAcquire || !matchSeq {
				filtered = append(filtered, w)
			}
		}
		state.Waiters = filtered
	}

	// Resume TTL timer if we continued-as-new with an active holder.
	if state.Holder != nil {
		armTTL()
	} else {
		grantNext()
	}

	for {
		if workflow.GetInfo(ctx).GetContinueAsNewSuggested() || eventsProcessed >= maxEvents {
			clearTTL()
			// Drain both signal channels synchronously before Continue-as-New to prevent signal loss.
			for {
				var sig LeaseAcquireSignal
				if !acquireCh.ReceiveAsync(&sig) {
					break
				}
				handleAcquire(sig)
			}
			for {
				var sig LeaseReleaseSignal
				if !releaseCh.ReceiveAsync(&sig) {
					break
				}
				handleRelease(sig)
			}
			return workflow.NewContinueAsNewError(ctx, RepoWriteLeaseWorkflow, RepoWriteLeaseInput{
				RepoPath:           state.RepoPath,
				LeaseTTL:           leaseTTL,
				MaxEventsBeforeCAN: maxEvents,
				Epoch:              state.Epoch,
				NextSeq:            state.NextSeq,
				Holder:             state.Holder,
				Waiters:            state.Waiters,
			})
		}

		selector := workflow.NewSelector(ctx)
		selector.AddReceive(acquireCh, func(c workflow.ReceiveChannel, _ bool) {
			var sig LeaseAcquireSignal
			c.Receive(ctx, &sig)
			handleAcquire(sig)
		})
		selector.AddReceive(releaseCh, func(c workflow.ReceiveChannel, _ bool) {
			var sig LeaseReleaseSignal
			c.Receive(ctx, &sig)
			handleRelease(sig)
		})
		if ttlFuture != nil {
			currentFuture := ttlFuture
			selector.AddFuture(currentFuture, func(f workflow.Future) {
				if err := f.Get(ctx, nil); err == nil {
					// LeaseExpired -> revoke current holder cleanly so P0/queued waiters are never wedged.
					state.Holder = nil
					ttlFuture = nil
					cancelTTL = nil
					grantNext()
				}
			})
		}
		selector.AddReceive(ctx.Done(), func(c workflow.ReceiveChannel, _ bool) {
			c.Receive(ctx, nil)
		})

		selector.Select(ctx)
		if ctx.Err() != nil {
			clearTTL()
			return ctx.Err()
		}
	}
}

func normalizePriority(p converge.Priority) converge.Priority {
	if p < converge.PriorityP0Security || p > converge.PriorityP3Backlog {
		return converge.PriorityP2Product
	}
	return p
}

func sortWaiters(waiters []LeaseWaiter) {
	sort.SliceStable(waiters, func(i, j int) bool {
		pi := normalizePriority(waiters[i].Priority)
		pj := normalizePriority(waiters[j].Priority)
		if pi != pj {
			return pi < pj // Lower enum value = higher priority (P0=1 < P1=2 < P2=3)
		}
		return waiters[i].Seq < waiters[j].Seq
	})
}
