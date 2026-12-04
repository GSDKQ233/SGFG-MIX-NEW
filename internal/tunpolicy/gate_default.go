//go:build !windows || !amd64 || !sgfg_tun_lab

package tunpolicy

// Enabled only for an explicit isolated Windows acceptance build.
const LabEnabled = false
