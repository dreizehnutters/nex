package cmd

import (
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/dreizehnutters/nex/pkg/nmap"
	"github.com/spf13/cobra"
)

func normalizeTargets(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		t := strings.TrimSpace(v)
		if t == "" {
			continue
		}
		if ip, err := netip.ParseAddr(t); err == nil {
			out = append(out, ip.Unmap().String())
		} else {
			out = append(out, t)
		}
	}
	return out
}

// viewCmd represents the view command
var viewCmd = &cobra.Command{
	Use:   "view <file|dir|glob> [file|dir|glob...]",
	Short: "View Nmap XML scans in various forms",
	Args:  cobra.MinimumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		excludeThings, _ := cmd.Flags().GetStringSlice("exclude")
		includeThings, _ := cmd.Flags().GetStringSlice("include")
		includePublic, _ := cmd.Flags().GetBool("public")
		includePrivate, _ := cmd.Flags().GetBool("private")
		listIPs, _ := cmd.Flags().GetBool("ips")
		listHostnames, _ := cmd.Flags().GetBool("hostnames")
		socketsPatterns, _ := cmd.Flags().GetStringSlice("sockets")
		outputPath, _ := cmd.Flags().GetString("output")
		portsOnly, _ := cmd.Flags().GetBool("ports-only")
		byPort, _ := cmd.Flags().GetBool("by-port")
		jsonOutput, _ := cmd.Flags().GetBool("json")
		openOnly, _ := cmd.Flags().GetBool("open")
		upOnly, _ := cmd.Flags().GetBool("up")
		tcpOnly, _ := cmd.Flags().GetBool("tcp")
		udpOnly, _ := cmd.Flags().GetBool("udp")
		sctpOnly, _ := cmd.Flags().GetBool("sctp")
		noTCPWrapped, _ := cmd.Flags().GetBool("no-tcpwrapped")
		includeFiltered, _ := cmd.Flags().GetBool("include-filtered")
		matchOutput, _ := cmd.Flags().GetBool("match-output")
		noPorts, _ := cmd.Flags().GetBool("no-ports")
		excludePorts, _ := cmd.Flags().GetIntSlice("exclude-ports")
		includePorts, _ := cmd.Flags().GetIntSlice("include-ports")
		shortPorts, _ := cmd.Flags().GetIntSlice("ports")
		if len(shortPorts) > 0 {
			includePorts = append(includePorts, shortPorts...)
		}

		files, err := nmap.ResolveInputFiles(args)
		check(err)

		run, err := nmap.XMLMerge(files)
		check(err)

		nmapView := nmap.NewNmapView(run)

		nmapView.SetExcludePorts(excludePorts)
		nmapView.SetIncludePorts(includePorts)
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
			nmapView.SetProtocols(protos)
		}

		if len(excludeThings) > 0 || len(includeThings) > 0 {
			normExclude := normalizeTargets(excludeThings)
			normInclude := normalizeTargets(includeThings)
			nmapView.SetFilter(func(hostnames []string, ips []string) bool {
				for _, exclude := range normExclude {
					if slices.Contains(hostnames, exclude) || slices.Contains(ips, exclude) {
						return false
					}
				}

				if len(normInclude) > 0 {
					for _, include := range normInclude {
						if slices.Contains(hostnames, include) || slices.Contains(ips, include) {
							return true
						}
					}
					return false
				}

				return true
			})
		}

		viewOptions := nmap.ViewOptions(0)
		if includePublic {
			viewOptions = viewOptions | nmap.ViewPublic
		}

		if includePrivate {
			viewOptions = viewOptions | nmap.ViewPrivate
		}

		if upOnly {
			viewOptions = viewOptions | nmap.ViewAliveHosts
		}

		if openOnly {
			viewOptions = viewOptions | nmap.ViewOpenPorts
		}

		if noTCPWrapped {
			viewOptions = viewOptions | nmap.IgnoreTCPWrapped
		}

		if includeFiltered {
			viewOptions = viewOptions | nmap.IncludeFiltered
		}

		if matchOutput {
			viewOptions = viewOptions | nmap.MatchScriptOutput
		}

		if jsonOutput {
			err = nmapView.PrintJSON(viewOptions)
			check(err)
			return
		}

		if len(socketsPatterns) > 0 {
			if listIPs {
				viewOptions = viewOptions | nmap.ListIPs
			}
			if listHostnames {
				viewOptions = viewOptions | nmap.ListHostnames
			}
			if noPorts {
				viewOptions = viewOptions | nmap.NoPorts
			}
			sockets := nmapView.GetSockets(socketsPatterns, listHostnames, viewOptions)
			var out string
			if len(sockets) > 0 {
				out = strings.Join(sockets, "\n") + "\n"
			}
			if outputPath != "" && outputPath != "-" {
				err = os.WriteFile(outputPath, []byte(out), 0644)
				check(err)
			} else if out != "" {
				fmt.Print(out)
			}
			return
		}

		if portsOnly {
			out := nmapView.GetOpenPortsString(viewOptions)
			if outputPath != "" && outputPath != "-" {
				if out != "" {
					out += "\n"
				}
				err = os.WriteFile(outputPath, []byte(out), 0644)
				check(err)
			} else if out != "" {
				fmt.Println(out)
			}
			return
		}

		if listHostnames || listIPs {
			if listHostnames {
				viewOptions = viewOptions | nmap.ListHostnames
			}
			if listIPs {
				viewOptions = viewOptions | nmap.ListIPs
			}

			nmapView.PrintList(viewOptions)
			return
		}

		sortBy, _ := cmd.Flags().GetString("sort-by")
		if byPort {
			if !cmd.Flags().Changed("sort-by") {
				sortBy = "Count;dsc"
			}
			nmapView.PrintByPortTable(sortBy, viewOptions)
			return
		}
		// no options specified
		nmapView.PrintTable(sortBy, viewOptions)

	},
}

func init() {
	RootCmd.AddCommand(viewCmd)
	viewCmd.Flags().String("sort-by", "Hostnames;asc", "Sort by column. Format: column[;(asc|dsc)] (host table: IP, Hostnames, TCP, UDP; --by-port: Port, Proto, Service, Count)")
	viewCmd.Flags().Bool("open", false, "Show only hosts with open ports")
	viewCmd.Flags().Bool("up", false, "Show only hosts that are up")
	viewCmd.Flags().Bool("tcp", false, "Show only TCP ports")
	viewCmd.Flags().Bool("udp", false, "Show only UDP ports")
	viewCmd.Flags().Bool("sctp", false, "Show only SCTP ports")
	viewCmd.Flags().Bool("by-port", false, "Group output by open port/service (PORT | PROTO | SERVICE | COUNT | HOSTS)")
	viewCmd.Flags().Bool("ports-only", false, "Just print comma-separated open ports (for nmap -p)")
	viewCmd.Flags().StringSlice("sockets", []string{}, "Print matching open sockets by service/script pattern (defaults to hostname:port with ip:port fallback; use --ips for IP:port only, --no-ports to omit :port)")
	viewCmd.Flags().Bool("no-ports", false, "When --sockets is used, omit :port (and IPv6 brackets) to emit bare hosts/IPs")
	viewCmd.Flags().Bool("match-output", false, "When --sockets is used, also search inside NSE script output text")
	viewCmd.Flags().StringP("output", "o", "", "Write --sockets or --ports-only output to a file instead of stdout")
	viewCmd.Flags().Bool("hostnames", false, "Just list hostnames (or force hostname-only output when combined with --sockets; combine with --ips for both)")
	viewCmd.Flags().Bool("private", false, "Only show hosts with private IPs")
	viewCmd.Flags().Bool("public", false, "Only show hosts with public IPs")
	viewCmd.Flags().Bool("ips", false, "Just list IP addresses (or force IP-only output when combined with --sockets)")
	viewCmd.Flags().Bool("json", false, "Print JSON")
	viewCmd.Flags().Bool("no-tcpwrapped", false, "Do not show TCPWrapped ports")
	viewCmd.Flags().Bool("include-filtered", false, "Also include open|filtered ports (e.g. rate-limited UDP) in tables and summaries")
	viewCmd.Flags().IntSliceP("ports", "p", []int{}, "Only show these ports (shorthand for --include-ports)")
	viewCmd.Flags().IntSlice("exclude-ports", []int{}, "Exclude these ports from the output")
	viewCmd.Flags().IntSlice("include-ports", []int{}, "Include these ports from the output")
	viewCmd.Flags().StringSlice("exclude", []string{}, "Exclude matching hostnames or IP addresses")
	viewCmd.Flags().StringSlice("include", []string{}, "Include only matching hostnames or IP addresses")

}
