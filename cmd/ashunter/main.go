// Command ashunter maps and monitors the Internet-facing infrastructure of
// an Autonomous System.
//
//	ashunter                 interactive console (msfconsole style)
//	ashunter <command ...>   run one console command and exit
//	ashunter daemon          run the service (systemd does this for you)
package main

import (
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/giograyhatter-tech/ASHunter/internal/config"
	"github.com/giograyhatter-tech/ASHunter/internal/daemon"
	"github.com/giograyhatter-tech/ASHunter/internal/shell"
)

const usage = `ASHunter %s - AS infrastructure hunter

Usage:
  ashunter                    open the interactive console
  ashunter <command> [args]   run one command (e.g. ashunter status, ashunter scan AS64500)
  ashunter daemon             run the service in the foreground (used by systemd)
  ashunter version

Global flags (or environment variables):
  --data <dir>   results tree      (ASHUNTER_DATA, default /usr/share/ASHunter)
  --db <file>    SQLite database   (ASHUNTER_DB,   default /var/lib/ashunter/ashunter.db)
  --sock <path>  service socket    (ASHUNTER_SOCK, default /run/ashunter/ashunter.sock)

Inside the console type 'help'.
`

func main() {
	paths := config.DefaultPaths()
	args := os.Args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "--") {
		flag, val := args[0], ""
		if i := strings.Index(flag, "="); i > 0 {
			flag, val = flag[:i], flag[i+1:]
			args = args[1:]
		} else if len(args) > 1 {
			val = args[1]
			args = args[2:]
		} else {
			args = args[1:]
		}
		switch flag {
		case "--data":
			paths.Data = val
		case "--db":
			paths.DB = val
		case "--sock":
			paths.Sock = val
		case "--help":
			fmt.Printf(usage, config.Version)
			return
		case "--version":
			fmt.Println("ashunter", config.Version)
			return
		default:
			fmt.Fprintf(os.Stderr, "unknown flag %s\n", flag)
			os.Exit(2)
		}
	}
	if len(args) == 0 {
		os.Exit(shell.Console(paths))
	}
	switch args[0] {
	case "daemon", "service":
		lg := log.New(os.Stderr, "", log.LstdFlags)
		if err := daemon.Run(paths, lg); err != nil {
			lg.Fatalf("ashunter: %v", err)
		}
	case "-h", "help-cli":
		fmt.Printf(usage, config.Version)
	case "-v", "version":
		fmt.Println("ashunter", config.Version)
	default:
		os.Exit(shell.Once(paths, args))
	}
}
