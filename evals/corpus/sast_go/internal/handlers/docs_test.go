package handlers

import (
	"fmt"
	"os/exec"
	"testing"
)

func TestConvert(t *testing.T) {
	dir := t.TempDir()
	exec.Command("sh", "-c", fmt.Sprintf("cp testdata/in.md %s", dir)).Run()
}
