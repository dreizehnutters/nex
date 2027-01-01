package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/dreizehnutters/nex/pkg/nmap"
	"github.com/spf13/cobra"
)

var diffCmd = &cobra.Command{
	Use:   "diff [baseline] [current]",
	Short: "Diff two Nmap scan sets and emit a NmapView-compatible XML",
	Long: `Compare a baseline scan set against a current scan set and output a valid Nmap XML
file representing the differences (ready to load into NmapView).

Each side may be a single XML file, a glob pattern, or a directory (searched recursively
for *.xml). Multiple inputs per side can be passed via --from and --to. Each side is merged
with maximum-information semantics before diffing.

Modes (--mode):
  all      All deltas in one XML: newly open ports ([ADDED]), remediated ports ([IMPROVED],
           marked closed), and service/script changes ([CHANGED]).
  added    Only newly discovered hosts and newly opened ports (regressions).
  removed  Only remediated hosts and previously open ports that are now closed/absent
           (kept open with reason="remediated" so NmapView renders them in Open Services).
  changed  Only open ports with changed state, service/version/CPE, or NSE scripts.

Examples:
  nex diff baseline.xml current.xml -o diff.xml
  nex diff ./scans-jan/ ./scans-feb/ --mode removed -o improvements.xml
  nex diff ./scans-jan/ ./scans-feb/ --out-dir ./deltas/
  nex diff --from old-tcp.xml,old-udp.xml --to new-tcp.xml,new-udp.xml -o diff.xml`,
	Args: func(cmd *cobra.Command, args []string) error {
		fromInputs, _ := cmd.Flags().GetStringSlice("from")
		toInputs, _ := cmd.Flags().GetStringSlice("to")
		outDir, _ := cmd.Flags().GetString("out-dir")

		if outDir != "" && (cmd.Flags().Changed("output") || cmd.Flags().Changed("mode")) {
			return fmt.Errorf("--out-dir cannot be combined with --output or --mode")
		}

		if len(fromInputs) == 0 && len(toInputs) == 0 {
			if len(args) != 2 {
				return fmt.Errorf("requires either <baseline> <current> positional arguments or --from and --to flags")
			}
			return nil
		}
		if len(fromInputs) == 0 || len(toInputs) == 0 {
			return fmt.Errorf("both --from and --to must be provided when using flag inputs")
		}
		if len(args) > 0 {
			return fmt.Errorf("cannot combine positional arguments with --from/--to flags")
		}
		return nil
	},
	Run: func(cmd *cobra.Command, args []string) {
		fromInputs, _ := cmd.Flags().GetStringSlice("from")
		toInputs, _ := cmd.Flags().GetStringSlice("to")
		modeRaw, _ := cmd.Flags().GetString("mode")
		output, _ := cmd.Flags().GetString("output")
		outDir, _ := cmd.Flags().GetString("out-dir")
		ignoreScriptsRaw, _ := cmd.Flags().GetStringSlice("ignore-scripts")
		noScriptDiff, _ := cmd.Flags().GetBool("no-script-diff")
		strictScripts, _ := cmd.Flags().GetBool("strict-scripts")
		portsOnly, _ := cmd.Flags().GetBool("ports-only")
		includeClosed, _ := cmd.Flags().GetBool("include-closed")
		tcpOnly, _ := cmd.Flags().GetBool("tcp")
		udpOnly, _ := cmd.Flags().GetBool("udp")
		sctpOnly, _ := cmd.Flags().GetBool("sctp")
		commonProtocols, _ := cmd.Flags().GetBool("common-protocols")
		allProtocols, _ := cmd.Flags().GetBool("all-protocols")
		exitCode, _ := cmd.Flags().GetBool("exit-code")
		quiet, _ := cmd.Flags().GetBool("quiet")

		if len(fromInputs) == 0 && len(toInputs) == 0 {
			fromInputs = []string{args[0]}
			toInputs = []string{args[1]}
		}

		baseFiles, err := nmap.ResolveInputFiles(fromInputs)
		check(err)
		currFiles, err := nmap.ResolveInputFiles(toInputs)
		check(err)

		baseRun, _, err := nmap.MergeFiles(baseFiles)
		check(err)
		currRun, _, err := nmap.MergeFiles(currFiles)
		check(err)

		var protoSet map[string]struct{}
		if tcpOnly || udpOnly || sctpOnly {
			protoSet = make(map[string]struct{})
			if tcpOnly {
				protoSet["tcp"] = struct{}{}
			}
			if udpOnly {
				protoSet["udp"] = struct{}{}
			}
			if sctpOnly {
				protoSet["sctp"] = struct{}{}
			}
		}

		if !quiet && len(protoSet) == 0 && !allProtocols {
			onlyBase, onlyCurr := nmap.DetectProtocolMismatch(baseRun, currRun)
			if len(onlyBase) > 0 || len(onlyCurr) > 0 {
				var skipped []string
				if len(onlyBase) > 0 {
					skipped = append(skipped, fmt.Sprintf("baseline-only: %s", strings.Join(onlyBase, ",")))
				}
				if len(onlyCurr) > 0 {
					skipped = append(skipped, fmt.Sprintf("current-only: %s", strings.Join(onlyCurr, ",")))
				}
				fmt.Fprintf(os.Stderr, "[*] Diffing common protocol(s) only (skipping %s; pass --all-protocols to include)\n", strings.Join(skipped, "; "))
			}
		}

		ignoreMap := make(map[string]struct{}, len(ignoreScriptsRaw))
		for _, id := range ignoreScriptsRaw {
			if t := strings.TrimSpace(id); t != "" {
				ignoreMap[t] = struct{}{}
			}
		}

		diffOpts := nmap.DiffOptions{
			IgnoreScripts:   ignoreMap,
			NoScriptDiff:    noScriptDiff,
			StrictScripts:   strictScripts,
			PortsOnly:       portsOnly,
			IncludeClosed:   includeClosed,
			Protocols:       protoSet,
			CommonProtocols: commonProtocols,
			AllProtocols:    allProtocols,
		}

		var stats nmap.DiffStats
		if outDir != "" {
			stats, err = nmap.WriteDiffDir(baseRun, currRun, outDir, diffOpts)
			check(err)
			if !quiet {
				fmt.Fprintln(os.Stderr, stats.String())
				fmt.Fprintf(os.Stderr, "Wrote all.xml, added.xml, removed.xml, changed.xml to %s\n", outDir)
			}
		} else {
			mode, err := nmap.ParseDiffMode(modeRaw)
			check(err)
			diffOpts.Mode = mode

			diffRun, s := nmap.DiffRuns(baseRun, currRun, diffOpts)
			stats = s

			err = diffRun.ToFile(output)
			check(err)

			if !quiet {
				fmt.Fprintln(os.Stderr, stats.String())
			}
		}

		if exitCode && stats.HasChanges() {
			os.Exit(2)
		}
	},
}

func init() {
	RootCmd.AddCommand(diffCmd)

	diffCmd.Flags().StringSlice("from", []string{}, "Baseline XML file(s), glob(s), or directory(ies)")
	diffCmd.Flags().StringSlice("to", []string{}, "Current XML file(s), glob(s), or directory(ies)")
	diffCmd.Flags().StringP("mode", "m", "all", "Diff mode: all, added, removed, changed")
	diffCmd.Flags().StringP("output", "o", "nmap-diff.xml", "Output path for diff XML (use '-' for stdout)")
	diffCmd.Flags().String("out-dir", "", "Write all.xml, added.xml, removed.xml, and changed.xml into this directory in one pass")
	diffCmd.Flags().StringSlice("ignore-scripts", []string{}, "Additional NSE script IDs to ignore when diffing (clock-skew, ssl-date, smb2-time are ignored by default)")
	diffCmd.Flags().Bool("no-script-diff", false, "Do not diff NSE script outputs (only hosts, ports, and services)")
	diffCmd.Flags().Bool("strict-scripts", false, "Also flag scripts present on only one side and include volatile scripts (clock-skew, ssl-date, smb2-time)")
	diffCmd.Flags().Bool("ports-only", false, "Diff only host and port state (ignore service/version and NSE script diffs)")
	diffCmd.Flags().Bool("tcp", false, "Diff only TCP ports")
	diffCmd.Flags().Bool("udp", false, "Diff only UDP ports")
	diffCmd.Flags().Bool("sctp", false, "Diff only SCTP ports")
	diffCmd.Flags().Bool("common-protocols", false, "Restrict diff to protocols present in both scans' <scaninfo> (default when both declare <scaninfo>)")
	diffCmd.Flags().Bool("all-protocols", false, "Diff all protocols even when one scan did not scan a protocol in <scaninfo>")
	diffCmd.Flags().Bool("include-closed", false, "Also include transitions between non-open port states")
	diffCmd.Flags().Bool("exit-code", false, "Exit with code 2 when differences are detected")
	diffCmd.Flags().BoolP("quiet", "q", false, "Suppress diff stats summary on stderr")
}
