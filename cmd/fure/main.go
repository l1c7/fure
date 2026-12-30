package main

import (
	"fmt"
	"os"

	"github.com/l1c7/fure/internal/cli"
	"github.com/l1c7/fure/internal/installer"
)

// version is set via -ldflags "-X main.version=<tag>" at build time;
// defaults to "dev" for plain `go build`.
var version = "dev"

func main() {
	args := os.Args[1:]
	// Only intercept --version at the very top; anywhere else and it
	// belongs to a subcommand's args (e.g. `fure sandbox run uv --version`
	// means "pass --version to uv", not "print fure's version").
	if len(args) > 0 && (args[0] == "--version" || args[0] == "-version") {
		fmt.Println("fure", version)
		return
	}
	cli.SetVersion(version)
	installer.SetUserAgent(version)
	if err := cli.Run(args); err != nil {
		fmt.Fprintln(os.Stderr, "fure:", err)
		os.Exit(1)
	}
}
