package cmd

import (
	"fmt"
	"os"

	"github.com/dreizehnutters/nex/pkg/nmap"
	"github.com/spf13/cobra"
)

// mergeCmd represents the merge command
var mergeCmd = &cobra.Command{
	Use:   "merge <file|dir|glob> [file|dir|glob...]",
	Short: "Merge Nmap XML files into one (maximizing information)",
	Long: `Merge multiple Nmap XML scans into a single lossless, NmapView-compatible Nmap XML file.

Inputs may be XML files, glob patterns, or directories (searched recursively for *.xml).
When merging overlapping hosts/ports, nex maximizes information (combining scripts, service
details, CPEs, and richer states across scans) and prefers the newer scan on full parity.
IPv4 and IPv6 hosts are kept separate; TCP, UDP, SCTP, and IP protocols are keyed independently.`,
	Args: cobra.MinimumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		openOnly, _ := cmd.Flags().GetBool("open")
		upOnly, _ := cmd.Flags().GetBool("up")
		ipv4Only, _ := cmd.Flags().GetBool("ipv4")
		ipv6Only, _ := cmd.Flags().GetBool("ipv6")
		tcpOnly, _ := cmd.Flags().GetBool("tcp")
		udpOnly, _ := cmd.Flags().GetBool("udp")
		sctpOnly, _ := cmd.Flags().GetBool("sctp")
		noTCPWrapped, _ := cmd.Flags().GetBool("no-tcpwrapped")
		includeCIDRsRaw, _ := cmd.Flags().GetStringSlice("include-cidr")
		excludeCIDRsRaw, _ := cmd.Flags().GetStringSlice("exclude-cidr")
		includeHosts, _ := cmd.Flags().GetStringSlice("include-host")
		excludeHosts, _ := cmd.Flags().GetStringSlice("exclude-host")
		includePorts, _ := cmd.Flags().GetIntSlice("include-ports")
		excludePorts, _ := cmd.Flags().GetIntSlice("exclude-ports")
		services, _ := cmd.Flags().GetStringSlice("service")
		scripts, _ := cmd.Flags().GetStringSlice("script")
		output, _ := cmd.Flags().GetString("output")
		quiet, _ := cmd.Flags().GetBool("quiet")

		files, err := nmap.ResolveInputFiles(args)
		check(err)

		includeCIDRs, err := nmap.ParseCIDRList(includeCIDRsRaw)
		check(err)
		excludeCIDRs, err := nmap.ParseCIDRList(excludeCIDRsRaw)
		check(err)

		var opts []nmap.Option
		if upOnly {
			opts = append(opts, nmap.WithUpOnly())
		}
		if openOnly {
			opts = append(opts, nmap.WithOpenOnly())
		}
		if ipv4Only {
			opts = append(opts, nmap.WithIPv4Only())
		}
		if ipv6Only {
			opts = append(opts, nmap.WithIPv6Only())
		}
		var protos []string
		if tcpOnly {
			protos = append(protos, "tcp")
		}
		if udpOnly {
			protos = append(protos, "udp")
		}
		if sctpOnly {
			protos = append(protos, "sctp")
		}
		if len(protos) > 0 {
			opts = append(opts, nmap.WithProtocols(protos...))
		}
		if len(includeCIDRs) > 0 {
			opts = append(opts, nmap.WithIncludeCIDRs(includeCIDRs))
		}
		if len(excludeCIDRs) > 0 {
			opts = append(opts, nmap.WithExcludeCIDRs(excludeCIDRs))
		}
		if len(includeHosts) > 0 {
			opts = append(opts, nmap.WithIncludeHosts(includeHosts))
		}
		if len(excludeHosts) > 0 {
			opts = append(opts, nmap.WithExcludeHosts(excludeHosts))
		}
		if len(includePorts) > 0 {
			opts = append(opts, nmap.WithIncludePorts(includePorts))
		}
		if len(excludePorts) > 0 {
			opts = append(opts, nmap.WithExcludePorts(excludePorts))
		}
		if len(services) > 0 {
			opts = append(opts, nmap.WithServices(services))
		}
		if len(scripts) > 0 {
			opts = append(opts, nmap.WithScripts(scripts))
		}
		if noTCPWrapped {
			opts = append(opts, nmap.WithNoTCPWrapped())
		}

		run, stats, err := nmap.MergeFiles(files, opts...)
		check(err)

		err = run.ToFile(output)
		check(err)

		if !quiet {
			fmt.Fprintln(os.Stderr, stats.String())
		}
	},
}

func check(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		os.Exit(1)
	}
}

func init() {
	RootCmd.AddCommand(mergeCmd)

	mergeCmd.Flags().StringP("output", "o", "nmap-merge.xml", "Output path for the merged XML (use '-' for stdout)")
	mergeCmd.Flags().Bool("open", false, "Keep only open / open|filtered ports and hosts that have them")
	mergeCmd.Flags().Bool("up", false, "Keep only hosts that are up")
	mergeCmd.Flags().Bool("ipv4", false, "Keep only IPv4 hosts")
	mergeCmd.Flags().Bool("ipv6", false, "Keep only IPv6 hosts")
	mergeCmd.Flags().Bool("tcp", false, "Keep only TCP ports")
	mergeCmd.Flags().Bool("udp", false, "Keep only UDP ports")
	mergeCmd.Flags().Bool("sctp", false, "Keep only SCTP ports")
	mergeCmd.Flags().Bool("no-tcpwrapped", false, "Exclude tcpwrapped ports")
	mergeCmd.Flags().StringSlice("include-cidr", []string{}, "Keep only hosts within these CIDRs or IPs")
	mergeCmd.Flags().StringSlice("exclude-cidr", []string{}, "Exclude hosts within these CIDRs or IPs")
	mergeCmd.Flags().StringSlice("include-host", []string{}, "Keep only hosts whose hostname matches these glob patterns (e.g. '*.corp.local')")
	mergeCmd.Flags().StringSlice("exclude-host", []string{}, "Exclude hosts whose hostname matches these glob patterns (e.g. '*.cloudfront.net')")
	mergeCmd.Flags().IntSlice("include-ports", []int{}, "Keep only these port numbers")
	mergeCmd.Flags().IntSlice("exclude-ports", []int{}, "Exclude these port numbers")
	mergeCmd.Flags().StringSlice("service", []string{}, "Keep only ports matching these service names or globs (e.g. 'http*,smb')")
	mergeCmd.Flags().StringSlice("script", []string{}, "Keep only ports/hosts with matching NSE script IDs or globs (e.g. 'smb-*,ssl-cert')")
	mergeCmd.Flags().BoolP("quiet", "q", false, "Suppress merge stats summary on stderr")
}
