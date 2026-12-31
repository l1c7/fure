package tracker

import (
	"testing"

	"github.com/l1c7/fure/internal/manifest"
	"github.com/l1c7/fure/internal/parser"
)

// TestClassifyPreExistingEmptyAppendIsModified guards the data-loss
// regression: appending to an existing empty file used to be classified
// CREATED because the empty pre-image hash was special-cased, so uninstall
// deleted the user's file instead of restoring it.
func TestClassifyPreExistingEmptyAppendIsModified(t *testing.T) {
	const emptySHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	tt := &touched{
		preExists: true,
		preSHA:    emptySHA,
		firstOp:   parser.OpCreateAppend,
	}
	op, keep := classify(tt, true)
	if !keep || op != manifest.Modified {
		t.Fatalf("classify(pre-existing empty + append) = (%q, %v), want (%q, true)", op, keep, manifest.Modified)
	}
}

// TestClassifyPreExistingLinkAppendIsModified guards the symlink case:
// symlinks have no content hash, so the old preSHA != "" gate classified
// a write through a symlink as CREATED and uninstall deleted the link.
func TestClassifyPreExistingLinkAppendIsModified(t *testing.T) {
	tt := &touched{
		preExists: true,
		preSHA:    "",
		firstOp:   parser.OpCreateAppend,
	}
	op, keep := classify(tt, true)
	if !keep || op != manifest.Modified {
		t.Fatalf("classify(pre-existing link + append) = (%q, %v), want (%q, true)", op, keep, manifest.Modified)
	}
	op, keep = classify(&touched{preExists: true, firstOp: parser.OpCreateTrunc}, true)
	if !keep || op != manifest.Modified {
		t.Fatalf("classify(pre-existing link + truncate) = (%q, %v), want (%q, true)", op, keep, manifest.Modified)
	}
}

func TestClassifyNewFileIsCreated(t *testing.T) {
	tt := &touched{preExists: false, firstOp: parser.OpCreateAppend}
	op, keep := classify(tt, true)
	if !keep || op != manifest.Created {
		t.Fatalf("classify(new + append) = (%q, %v), want (%q, true)", op, keep, manifest.Created)
	}
}
