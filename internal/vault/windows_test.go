//go:build windows

package vault

import (
	"fmt"
	"os"
	"testing"
)

// TestMain skips this package's tests on Windows. They are Q2 Vault's own, copied as is with its client,
// which runs only on the Q2 (Linux); on Windows their Unix-socket tests time out now and then. Run them
// on Linux.
func TestMain(m *testing.M) {
	fmt.Println("skipped on Windows: run on Linux")
	os.Exit(0)
}
