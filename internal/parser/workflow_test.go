package parser

import (
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name         string
		workflowFile string
		yaml         string
		want         []ActionRef
		wantErr      bool
	}{
		{
			name:         "sha with version comment",
			workflowFile: "ci.yml",
			yaml: `
jobs:
  build:
    steps:
      - uses: actions/checkout@a81bbbf8298c0fa03ea29cdc473d45769f953675 # v3
`,
			want: []ActionRef{
				{
					Owner:          "actions",
					Repo:           "checkout",
					Ref:            "a81bbbf8298c0fa03ea29cdc473d45769f953675",
					RefType:        RefTypeSHA,
					VersionComment: "v3",
					Line:           5,
					WorkflowFile:   "ci.yml",
				},
			},
		},
		{
			name:         "tag only",
			workflowFile: "ci.yml",
			yaml: `
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
`,
			want: []ActionRef{
				{
					Owner:        "actions",
					Repo:         "checkout",
					Ref:          "v4",
					RefType:      RefTypeTag,
					Line:         5,
					WorkflowFile: "ci.yml",
				},
			},
		},
		{
			name:         "branch ref",
			workflowFile: "ci.yml",
			yaml: `
jobs:
  build:
    steps:
      - uses: actions/checkout@main
`,
			want: []ActionRef{
				{
					Owner:        "actions",
					Repo:         "checkout",
					Ref:          "main",
					RefType:      RefTypeBranch,
					Line:         5,
					WorkflowFile: "ci.yml",
				},
			},
		},
		{
			name:         "local action skipped",
			workflowFile: "ci.yml",
			yaml: `
jobs:
  build:
    steps:
      - uses: ./my-local-action
`,
			want: nil,
		},
		{
			name:         "multiple steps",
			workflowFile: "test.yml",
			yaml: `
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
`,
			want: []ActionRef{
				{
					Owner:        "actions",
					Repo:         "checkout",
					Ref:          "v4",
					RefType:      RefTypeTag,
					Line:         5,
					WorkflowFile: "test.yml",
				},
				{
					Owner:        "actions",
					Repo:         "setup-go",
					Ref:          "v5",
					RefType:      RefTypeTag,
					Line:         6,
					WorkflowFile: "test.yml",
				},
			},
		},
		{
			name:         "no jobs key",
			workflowFile: "on-push.yml",
			yaml: `
on:
  push:
    branches: [main]
`,
			want: nil,
		},
		{
			name:         "empty document",
			workflowFile: "empty.yml",
			yaml:         ``,
			want:         nil,
		},
		{
			name:         "invalid yaml",
			workflowFile: "bad.yml",
			yaml:         `{not valid yaml: [`,
			wantErr:      true,
		},
		{
			name:         "no @ in uses skipped",
			workflowFile: "ci.yml",
			yaml: `
jobs:
  build:
    steps:
      - uses: actions/checkout
`,
			want: nil,
		},
		{
			name:         "sha with no comment",
			workflowFile: "ci.yml",
			yaml: `
jobs:
  build:
    steps:
      - uses: actions/checkout@a81bbbf8298c0fa03ea29cdc473d45769f953675
`,
			want: []ActionRef{
				{
					Owner:        "actions",
					Repo:         "checkout",
					Ref:          "a81bbbf8298c0fa03ea29cdc473d45769f953675",
					RefType:      RefTypeSHA,
					Line:         5,
					WorkflowFile: "ci.yml",
				},
			},
		},
		{
			name:         "multiple jobs",
			workflowFile: "multi.yml",
			yaml: `
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
  test:
    steps:
      - uses: actions/setup-go@v5
`,
			want: []ActionRef{
				{
					Owner:        "actions",
					Repo:         "checkout",
					Ref:          "v4",
					RefType:      RefTypeTag,
					Line:         5,
					WorkflowFile: "multi.yml",
				},
				{
					Owner:        "actions",
					Repo:         "setup-go",
					Ref:          "v5",
					RefType:      RefTypeTag,
					Line:         8,
					WorkflowFile: "multi.yml",
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Parse(tc.workflowFile, []byte(tc.yaml))
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if len(got) != len(tc.want) {
				t.Fatalf("got %d refs, want %d\ngot:  %+v\nwant: %+v", len(got), len(tc.want), got, tc.want)
			}
			for i, ref := range got {
				w := tc.want[i]
				if ref.Owner != w.Owner {
					t.Errorf("[%d] Owner: got %q, want %q", i, ref.Owner, w.Owner)
				}
				if ref.Repo != w.Repo {
					t.Errorf("[%d] Repo: got %q, want %q", i, ref.Repo, w.Repo)
				}
				if ref.Ref != w.Ref {
					t.Errorf("[%d] Ref: got %q, want %q", i, ref.Ref, w.Ref)
				}
				if ref.RefType != w.RefType {
					t.Errorf("[%d] RefType: got %v, want %v", i, ref.RefType, w.RefType)
				}
				if ref.VersionComment != w.VersionComment {
					t.Errorf("[%d] VersionComment: got %q, want %q", i, ref.VersionComment, w.VersionComment)
				}
				if ref.Line != w.Line {
					t.Errorf("[%d] Line: got %d, want %d", i, ref.Line, w.Line)
				}
				if ref.WorkflowFile != w.WorkflowFile {
					t.Errorf("[%d] WorkflowFile: got %q, want %q", i, ref.WorkflowFile, w.WorkflowFile)
				}
			}
		})
	}
}

func TestClassifyRef(t *testing.T) {
	tests := []struct {
		ref  string
		want RefType
	}{
		{"a81bbbf8298c0fa03ea29cdc473d45769f953675", RefTypeSHA},
		{"0000000000000000000000000000000000000000", RefTypeSHA},
		{"v4", RefTypeTag},
		{"v1.2.3", RefTypeTag},
		{"v1.0.0-beta", RefTypeTag},
		{"main", RefTypeBranch},
		{"master", RefTypeBranch},
		{"feature/foo", RefTypeBranch},
		{"", RefTypeBranch},
	}
	for _, tc := range tests {
		got := classifyRef(tc.ref)
		if got != tc.want {
			t.Errorf("classifyRef(%q) = %v, want %v", tc.ref, got, tc.want)
		}
	}
}
