package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
)

// The seeded browser MCP and the one-time rewrite of a stock row are kept here
// so seedBuiltins stays readable. The command is the image's global binary, not
// `npx @playwright/mcp`: npx asks the npm registry on every start even when the
// package is installed, so an offline container failed to start it and the
// version that ran was whatever the registry served.
const (
	browserMCPName        = "browser"
	browserMCPCommand     = "playwright-mcp"
	browserMCPSeedSetting = "browser_mcp_direct_bin_v1"
)

// browserMCPSeedArgs is the JSON args array for a fresh browser MCP row.
// --headless: the image has no display.
// --browser chromium: Playwright MCP defaults to the "chrome" channel
// (/opt/google/chrome), which the image does not ship; it ships Playwright's
// own Chromium.
const browserMCPSeedArgs = `["--headless","--browser","chromium"]`

// npxMetaFlags are npx switches that take no value and still leave the package
// spec as the next argument (the UI's example used `-y`). Flags that take a
// value (-p, --package) make the invocation custom, so the row is left alone.
var npxMetaFlags = map[string]bool{
	"-y":      true,
	"--yes":   true,
	"--":      true,
	"-q":      true,
	"--quiet": true,
}

// playwrightMCPPackageIndex finds the @playwright/mcp package spec among the npx
// arguments. It reports false when the first non-npx-flag argument is anything
// else, which is the operator's own invocation.
func playwrightMCPPackageIndex(args []string) (int, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if npxMetaFlags[a] {
			continue
		}
		if a == "@playwright/mcp" || strings.HasPrefix(a, "@playwright/mcp@") {
			return i, true
		}
		return 0, false
	}
	return 0, false
}

func hasCLIFlag(args []string, flag string) bool {
	eq := flag + "="
	for _, a := range args {
		if a == flag || strings.HasPrefix(a, eq) {
			return true
		}
	}
	return false
}

// rewriteStockNpxBrowserMCP converts `npx [meta flags] @playwright/mcp [...]` to
// the image's global playwright-mcp binary and makes sure it runs headless
// against the bundled Chromium. ok is false when the row is not that stock
// invocation, so an operator's command survives.
func rewriteStockNpxBrowserMCP(command string, args []string) (string, []string, bool) {
	if command != "npx" {
		return command, args, false
	}
	idx, ok := playwrightMCPPackageIndex(args)
	if !ok {
		return command, args, false
	}
	rest := append([]string{}, args[idx+1:]...)
	if !hasCLIFlag(rest, "--headless") {
		rest = append(rest, "--headless")
	}
	if !hasCLIFlag(rest, "--browser") {
		rest = append(rest, "--browser", "chromium")
	}
	return browserMCPCommand, rest, true
}

// rewriteBrowserMCPRow is the one-time row rewrite: a stock
// `npx @playwright/mcp` becomes playwright-mcp, and a playwright-mcp row that
// still has no --browser gets `--browser chromium` (the MCP would otherwise look
// for a Chrome install the image does not have). Any other command or package
// is left alone.
func rewriteBrowserMCPRow(command string, args []string) (string, []string, bool) {
	cmd, out, ok := rewriteStockNpxBrowserMCP(command, args)
	if !ok {
		cmd, out = command, append([]string{}, args...)
	}
	if cmd == browserMCPCommand && !hasCLIFlag(out, "--browser") {
		out = append(out, "--browser", "chromium")
		ok = true
	}
	return cmd, out, ok
}

// migrateStockBrowserMCP rewrites a leftover stock browser MCP row once and
// records a settings flag, so an operator who later restores npx is not
// rewritten on the next start. A missing row still records the flag: there is
// nothing to migrate and the seed already wrote the current command.
func (d *DB) migrateStockBrowserMCP() error {
	v, _, err := seedSetting(d, browserMCPSeedSetting)
	if err != nil {
		// An unreadable flag is not evidence that the rewrite never ran;
		// re-running it would overwrite a row the operator may have restored.
		log.Printf("[seed] browser mcp rewrite skipped: %v", err)
		return nil
	}
	if v == "done" {
		return nil
	}
	var command string
	var argsRaw []byte
	err = d.QueryRow(`SELECT COALESCE(command,''), args FROM mcp_servers WHERE name=$1`, browserMCPName).Scan(&command, &argsRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return d.SetSetting(browserMCPSeedSetting, "done")
	}
	if err != nil {
		return fmt.Errorf("read browser mcp: %w", err)
	}
	var args []string
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return d.SetSetting(browserMCPSeedSetting, "done")
		}
	}
	newCommand, newArgs, ok := rewriteBrowserMCPRow(command, args)
	if ok {
		raw, err := json.Marshal(newArgs)
		if err != nil {
			return fmt.Errorf("encode browser mcp args: %w", err)
		}
		if _, err := d.Exec(`UPDATE mcp_servers SET command=$1, args=$2 WHERE name=$3`, newCommand, string(raw), browserMCPName); err != nil {
			return fmt.Errorf("update browser mcp: %w", err)
		}
	}
	return d.SetSetting(browserMCPSeedSetting, "done")
}
