// Command agentredteam is the CLI of AgentRedTeaming.
// Only use it against systems you own or are explicitly authorized to test.
package main

import (
	"os"

	"github.com/T3pp31/AgentRedTeaming/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
