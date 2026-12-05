//go:build !linux || !amd64

package cmd

import "github.com/spf13/cobra"

// Unsupported platforms do not register any native removal role selector.
var internalAPKRemovalRoleCmd *cobra.Command
var internalAPKRemovalFirstHookCmd *cobra.Command
