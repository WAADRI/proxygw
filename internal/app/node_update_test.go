package app

import (
	"testing"

	"proxygw/internal/model"
	"proxygw/internal/protocol"
)

func TestIsNoopUpdateSuccess(t *testing.T) {
	cases := []struct {
		name       string
		oldVersion string
		update     *model.NodeUpdate
		want       bool
	}{
		{
			name:       "legacy no-op success",
			oldVersion: "1.0.27",
			update: &model.NodeUpdate{
				State:          protocol.UpdateSuccess,
				CurrentVersion: "1.0.27",
				TargetVersion:  "1.0.27",
			},
			want: true,
		},
		{
			name:       "real upgrade",
			oldVersion: "1.0.27",
			update: &model.NodeUpdate{
				State:          protocol.UpdateSuccess,
				CurrentVersion: "1.0.28",
				TargetVersion:  "1.0.28",
			},
			want: false,
		},
		{
			name:       "up to date state is handled separately",
			oldVersion: "1.0.27",
			update: &model.NodeUpdate{
				State:          protocol.UpdateUpToDate,
				CurrentVersion: "1.0.27",
				TargetVersion:  "1.0.27",
			},
			want: false,
		},
		{
			name:       "missing version cannot be classified",
			oldVersion: "1.0.27",
			update: &model.NodeUpdate{
				State:         protocol.UpdateSuccess,
				TargetVersion: "1.0.27",
			},
			want: false,
		},
		{
			name:       "nil update",
			oldVersion: "1.0.27",
			update:     nil,
			want:       false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isNoopUpdateSuccess(tc.oldVersion, tc.update); got != tc.want {
				t.Fatalf("isNoopUpdateSuccess() = %v, want %v", got, tc.want)
			}
		})
	}
}
