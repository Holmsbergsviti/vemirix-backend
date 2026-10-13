package store

import (
	"fmt"
	"os"
	"path/filepath"
)

const root = "/srv/reports"

func OpenReport(name string) (*os.File, error) {
	return os.Open(filepath.Join(root, name))
}

func OpenArchive(year int) (*os.File, error) {
	return os.Open(filepath.Join(root, "archive", fmt.Sprintf("%d.tar.gz", year)))
}
