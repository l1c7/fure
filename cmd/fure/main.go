package main

import (
	"fmt"
	"os"

	"github.com/l1c7/fure/internal/cli"
)

func main() {
	if err := cli.Run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "fure:", err)
		os.Exit(1)
	}
}
