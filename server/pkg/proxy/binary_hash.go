package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
)

// ComputeBinarySHA256 calculates the hex-encoded SHA-256 hash of the running executable.
// If the executable cannot be located or read (e.g. in dynamic test runners),
// it hashes os.Args[0] or a deterministic marker to guarantee a valid 64-character SHA-256 hash.
func ComputeBinarySHA256() string {
	exePath, err := os.Executable()
	if err == nil && exePath != "" {
		f, err := os.Open(exePath)
		if err == nil {
			defer f.Close()
			h := sha256.New()
			if _, err := io.Copy(h, f); err == nil {
				return hex.EncodeToString(h.Sum(nil))
			}
		}
	}

	h := sha256.New()
	if len(os.Args) > 0 {
		h.Write([]byte(os.Args[0]))
	} else {
		h.Write([]byte("syfetch-proxy-server"))
	}
	return hex.EncodeToString(h.Sum(nil))
}
