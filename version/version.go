// Package version exposes build information injected via -ldflags.
package version

// Set by -ldflags "-X mahiru/internal/version.Version=..." at build time.
var (
	Version   = "dev"
	Commit    = "unknown"
	BuildDate = "unknown"
)

// ProtoVersion is the panel/agent protocol version.
const ProtoVersion = 1
