package api

import (
	"context"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"
	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/dlp"
	"github.com/divergedev/converge/pkg/index"
)

func TestServerPluggableDLPInspector(t *testing.T) {
	ctx := t.Context()
	missionStore := index.NewMemoryStore()

	customDLP := dlp.InspectorFunc(func(_ context.Context, text string) ([]string, error) {
		if strings.Contains(text, "NER_SENTINEL") {
			return []string{"custom_ner_hit"}, nil
		}
		if strings.Contains(text, "NER_ERROR") {
			return nil, errors.New("ner backend down")
		}
		return nil, nil
	})

	srv := NewServer(Config{
		AuthToken:    "test-token",
		Controller:   &spyController{},
		MissionIndex: missionStore,
		DLPInspector: customDLP,
	})

	authHeader := func(req connect.AnyRequest) {
		req.Header().Set("Authorization", "Bearer test-token")
	}

	t.Run("CreateMission rejects custom NER hit", func(t *testing.T) {
		req := connect.NewRequest(&convergev1.CreateMissionRequest{
			Title:         "clean title",
			InitialPrompt: "contains NER_SENTINEL marker",
			TargetRepos:   []string{"acme/platform/svc"},
		})
		authHeader(req)
		_, err := srv.CreateMission(ctx, req)
		if connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("expected CodeInvalidArgument, got %v", err)
		}
		if strings.Contains(err.Error(), "NER_SENTINEL") {
			t.Fatalf("error leaked raw prompt text: %v", err)
		}
	})

	t.Run("CreateMission fails closed on inspector error", func(t *testing.T) {
		req := connect.NewRequest(&convergev1.CreateMissionRequest{
			Title:       "title NER_ERROR",
			TargetRepos: []string{"acme/platform/svc"},
		})
		authHeader(req)
		_, err := srv.CreateMission(ctx, req)
		if connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("expected CodeInvalidArgument on inspector error, got %v", err)
		}
		if strings.Contains(err.Error(), "NER_ERROR") {
			t.Fatalf("error leaked raw title text: %v", err)
		}
	})

	t.Run("SubmitWorkOrder rejects custom NER hit", func(t *testing.T) {
		req := connect.NewRequest(&convergev1.SubmitWorkOrderRequest{
			Spec: &convergev1.SubmitWorkOrderRequest_Task{
				Task: &convergev1.RepoTaskSpec{
					RepoPath: "acme/platform/svc",
					Order: &convergev1.WorkOrder{
						RunId:         "run-dlp-1",
						Team:          "platform",
						SourceRef:     "TICKET-1",
						IntentSummary: "investigate NER_SENTINEL issue",
						TargetRepos:   []string{"acme/platform/svc"},
					},
				},
			},
		})
		authHeader(req)
		_, err := srv.SubmitWorkOrder(ctx, req)
		if connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("expected CodeInvalidArgument for SubmitWorkOrder, got %v", err)
		}
		if strings.Contains(err.Error(), "NER_SENTINEL") {
			t.Fatalf("error leaked raw intent summary: %v", err)
		}
	})

	t.Run("SendMissionChat rejects custom NER hit", func(t *testing.T) {
		if err := missionStore.UpsertMission(ctx, index.MissionRecord{
			MissionID:  "m-dlp-chat",
			Team:       "platform",
			DataRegion: "us-central1",
			Title:      "Clean mission",
			CreatedBy:  "user-1",
			Visibility: auth.VisibilityTeamScoped,
		}); err != nil {
			t.Fatalf("seed mission: %v", err)
		}
		req := connect.NewRequest(&convergev1.SendMissionChatRequest{
			MissionId:    "m-dlp-chat",
			BodyMarkdown: "please inspect NER_SENTINEL",
		})
		authHeader(req)
		_, err := srv.SendMissionChat(ctx, req)
		if connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("expected CodeInvalidArgument for SendMissionChat, got %v", err)
		}
		if strings.Contains(err.Error(), "NER_SENTINEL") {
			t.Fatalf("error leaked raw chat text: %v", err)
		}
	})

	t.Run("AbortChange remains available during external DLPInspector outage", func(t *testing.T) {
		abortSrv := NewServer(Config{
			AuthToken:    "test-token",
			Controller:   &spyAborterController{},
			DLPInspector: customDLP,
		})
		req := connect.NewRequest(&convergev1.AbortChangeRequest{
			Spec: &convergev1.AbortChangeSpec{
				RepoPath: "acme/platform/svc",
				ChangeId: "42",
				Reason:   "cleanup NER_ERROR",
			},
		})
		authHeader(req)
		resp, err := abortSrv.AbortChange(ctx, req)
		if err != nil {
			t.Fatalf("expected AbortChange to succeed during external inspector outage, got %v", err)
		}
		if resp == nil || resp.Msg.GetWorkflowId() == "" {
			t.Fatalf("expected workflow id from AbortChange, got %+v", resp)
		}
	})
}
