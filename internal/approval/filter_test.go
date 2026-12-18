package approval

import (
	"slices"
	"strings"
	"testing"
)

func TestBuildApprovalQueryPartsCreatorFilters(t *testing.T) {
	t.Run("others excludes user by ID and name fallback", func(t *testing.T) {
		where, _, args, nextIdx := buildApprovalQueryParts(ApprovalListFilter{
			Status:             "pending",
			Creator:            "others",
			CurrentUserID:      "usr_alice",
			CurrentUsername:    "alice",
			CurrentDisplayName: "Alice Pratama",
		})
		if !strings.Contains(where, "NOT ((COALESCE(created_by_user_id,'') <> '' AND LOWER(created_by_user_id) = LOWER($2)) OR (COALESCE(created_by_user_id,'') = '' AND LOWER(COALESCE(created_by_name,'')) IN ($3, $4)))") {
			t.Fatalf("unexpected NOT self where clause:\n%s", where)
		}
		wantArgs := []any{"pending", "usr_alice", "alice", "alice pratama"}
		if !slices.Equal(args, wantArgs) {
			t.Fatalf("unexpected args: got %#v want %#v", args, wantArgs)
		}
		if nextIdx != 5 {
			t.Fatalf("expected nextIdx=5, got %d", nextIdx)
		}
	})

	t.Run("me matches only current user", func(t *testing.T) {
		where, _, args, _ := buildApprovalQueryParts(ApprovalListFilter{
			Status:             "rejected",
			Creator:            "me",
			CurrentUserID:      "usr_alice",
			CurrentUsername:    "alice",
			CurrentDisplayName: "alice",
		})
		if !strings.Contains(where, "status IN ('rejected', 'denied')") {
			t.Fatalf("expected rejected/denied status filter in %q", where)
		}
		if strings.Contains(where, "NOT ") || !strings.Contains(where, "COALESCE(created_by_user_id,'') <> ''") {
			t.Fatalf("expected positive self clause, got %q", where)
		}
		wantArgs := []any{"usr_alice", "alice"}
		if !slices.Equal(args, wantArgs) {
			t.Fatalf("expected deduplicated self args %#v, got %#v", wantArgs, args)
		}
	})

	t.Run("others without current user identity is safe no-op", func(t *testing.T) {
		where, _, args, nextIdx := buildApprovalQueryParts(ApprovalListFilter{
			Status:  "pending",
			Creator: "others",
		})
		if strings.Contains(where, "created_by") {
			t.Fatalf("did not expect creator filter without user identity, got %q", where)
		}
		if len(args) != 1 || args[0] != "pending" || nextIdx != 2 {
			t.Fatalf("unexpected args=%#v nextIdx=%d", args, nextIdx)
		}
	})

	t.Run("unknown and explicit creator name remain intact", func(t *testing.T) {
		whereUnk, _, argsUnk, _ := buildApprovalQueryParts(ApprovalListFilter{Creator: "unknown"})
		if !strings.Contains(whereUnk, "COALESCE(created_by_name,'') = ''") || len(argsUnk) != 0 {
			t.Fatalf("unexpected unknown filter: where=%q args=%#v", whereUnk, argsUnk)
		}

		whereBudi, _, argsBudi, _ := buildApprovalQueryParts(ApprovalListFilter{Creator: "Budi"})
		if !strings.Contains(whereBudi, "LIKE LOWER($2)") || !slices.Equal(argsBudi, []any{"Budi", "%Budi%"}) {
			t.Fatalf("unexpected explicit creator filter: where=%q args=%#v", whereBudi, argsBudi)
		}
	})
}
