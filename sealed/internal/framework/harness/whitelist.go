package harness

// supportedVersions is the closed set of 0g-harness versions (the version in
// its package.json) sealed has been validated against. Every harness package —
// the image's base and each one built for the artifacts release — comes from
// the harness-package stage of images/harness/Dockerfile, which fails unless
// the package's version is the LAST entry here; bump it before building a
// package of a newer version. sealed picks packages by their hash on the trust
// registry's harness list (internal/layers) and does not read their version.
// The DSH packages the harness runs on are locked by its own
// npm-shrinkwrap.json, so a harness version names one exact dependency tree.
//
// The LAST entry is whitelistMax, the version of the package built beside this
// sealed, which Version reports.
var supportedVersions = []string{
	"0.1.0",
	"0.2.0", // DSH 0.2.2-rc.1, native MCP and handle-based persistence
	"0.2.1", // per-turn model choice, steps and command output (same DSH)
	"0.2.2", // subagent_wait, helpers that read the web and images, stream-cut retry, the sandbox's environment file (same DSH)
}

// whitelistMax returns the version sealed targets: always the last element.
func whitelistMax() string {
	if len(supportedVersions) == 0 {
		return ""
	}
	return supportedVersions[len(supportedVersions)-1]
}
