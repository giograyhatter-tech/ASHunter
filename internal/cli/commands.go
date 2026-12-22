// Package cli defines the console commands. It is shared by the client (Tab
// completion) and by the service (dispatch and help).
package cli

import (
	"strings"
	"unicode"
)

type Cmd struct {
	Name  string
	Subs  []string
	Usage string
	Help  string
	Group string
}

var Commands = []Cmd{
	{"help", nil, "help [command]", "Show help", "Core"},
	{"status", nil, "status", "Service state, network egress, running scan and last result", "Core"},
	{"use", nil, "use <ASN>", "Select an AS as the working context (like 'use' in msfconsole)", "Core"},
	{"back", nil, "back", "Leave the AS context", "Core"},
	{"egress", nil, "egress", "Detect the egress mode (DIRECT / TOR_TRANSPARENT / SOCKS5_EXPLICIT / OFFLINE / UNKNOWN) and show what scans will use", "Core"},
	{"version", nil, "version", "Show version", "Core"},
	{"exit", nil, "exit", "Leave the console (the service keeps running)", "Core"},

	{"as", []string{"list", "add", "del", "info"}, "as list | as add <ASN> [name] | as del <ASN> [-y] | as info [ASN]",
		"Manage AS cases. 'add' imports prefixes but does NOT scan; 'del' wipes EVERYTHING (DB, folders, history)", "Cases"},
	{"prefix", []string{"list", "add", "del", "import", "sync"},
		"prefix list | add <cidr..> | del <cidr..> | import <file> | sync",
		"AS prefixes: manual, from a file, or re-synced with the public sources", "Cases"},
	{"targets", nil, "targets [cidr] [-o file]", "Generate the list of possible IPs (defaults to the AS folder)", "Cases"},

	{"scan", []string{"start", "stop", "resume"}, "scan [ASN] [-b] | scan #id [-b] | scan stop [ASN|#id] | scan resume <#id> [-f]",
		"Start a manual scan and follow it (Ctrl+C sends it to the background; -b does not wait). scan #id scans again with the options of scan #id", "Scanning"},
	{"jobs", nil, "jobs [ASN]", "Recent scans and their state", "Scanning"},
	{"watch", nil, "watch", "Follow the running scan", "Scanning"},
	{"stats", nil, "stats [ASN] [#id]", "Statistics of the last (or given) scan", "Scanning"},
	{"results", nil, "results [ASN] [cidr]", "Alive IPs of the last scan and why they count as alive", "Scanning"},
	{"alives", nil, "alives #id", "Rewrite the AS folders (alives.txt, metadata.json) with the results of scan #id", "Scanning"},
	{"diff", nil, "diff [ASN] [#idA #idB]", "Changes between two scans (defaults to the last two)", "Scanning"},
	{"nmap", []string{"resume", "list", "watch", "stop"}, "nmap [ASN] [prefix] | nmap resume [-f] | nmap list | nmap watch | nmap stop",
		"nmap on the alive IPs, run by the service: input and output set, suggested command typed in to edit. If nmap dies, what it finished is kept and resume does the rest", "Scanning"},

	{"schedule", []string{"list", "add", "del", "on", "off", "edit"},
		"schedule list | add <min hour dom mon dow> [ASN] | add @daily [ASN] | del <id> | on|off <id> | edit",
		"Crontab-style scheduling. 'edit' opens your editor like 'crontab -e'", "Automation"},
	{"auto", []string{"on", "off"}, "auto [on|off]", "Global switch for automatic (scheduled) scanning", "Automation"},

	{"show", []string{"options"}, "show options [ASN]", "Effective options (AS > global > default)", "Options"},
	{"set", nil, "set <option> <value>", "Set an option (in the AS if one is selected, otherwise global)", "Options"},
	{"setg", nil, "setg <option> <value>", "Set a global option", "Options"},
	{"unset", nil, "unset <option>", "Go back to the inherited value", "Options"},
	{"unsetg", nil, "unsetg <option>", "Remove a global option", "Options"},
}

func Find(name string) (Cmd, bool) {
	for _, c := range Commands {
		if c.Name == name {
			return c, true
		}
	}
	return Cmd{}, false
}

// Split tokenizes a line honouring single and double quotes.
func Split(line string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	has := false
	for _, r := range line {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote = r
			has = true
		case unicode.IsSpace(r):
			if cur.Len() > 0 || has {
				out = append(out, cur.String())
				cur.Reset()
				has = false
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 || has {
		out = append(out, cur.String())
	}
	return out
}
