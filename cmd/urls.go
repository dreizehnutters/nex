package cmd

import (
	"fmt"
	"slices"
	"strings"

	"github.com/analog-substance/nex/pkg/nmap"
	"github.com/spf13/cobra"
)

// urlsCmd represents the urls command
var urlsCmd = &cobra.Command{
	Use:   "urls <file|dir|glob> [file|dir|glob...]",
	Short: "Get URLs from nmap scan data",
	Args:  cobra.MinimumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		excludeThings, _ := cmd.Flags().GetStringSlice("exclude")
		protocolPrefix, _ := cmd.Flags().GetString("protocol")
		includePublic, _ := cmd.Flags().GetBool("public")
		includePrivate, _ := cmd.Flags().GetBool("private")
		excludePorts, _ := cmd.Flags().GetIntSlice("exclude-ports")
		includePorts, _ := cmd.Flags().GetIntSlice("include-ports")

		files, err := nmap.ResolveInputFiles(args)
		check(err)

		run, err := nmap.XMLMerge(files)
		check(err)

		nmapView := nmap.NewNmapView(run)

		if len(excludeThings) > 0 {
			normExclude := normalizeTargets(excludeThings)
			nmapView.SetFilter(func(hostnames []string, ips []string) bool {
				for _, exclude := range normExclude {
					if slices.Contains(hostnames, exclude) || slices.Contains(ips, exclude) {
						return false
					}
				}
				return true
			})
		}

		nmapView.SetExcludePorts(excludePorts)
		nmapView.SetIncludePorts(includePorts)

		viewOptions := nmap.ViewOptions(0)
		if includePublic {
			viewOptions = viewOptions | nmap.ViewPublic
		}

		if includePrivate {
			viewOptions = viewOptions | nmap.ViewPrivate
		}

		urls := nmapView.GetURLs(protocolPrefix, viewOptions)
		if len(urls) > 0 {
			fmt.Println(strings.Join(urls, "\n"))
		}

	},
}

func init() {
	RootCmd.AddCommand(urlsCmd)
	//urlsCmd.Flags().Bool("hostnames", false, "Just list hostnames")
	urlsCmd.Flags().Bool("private", false, "Only show hosts with private IPs")
	urlsCmd.Flags().Bool("public", false, "Only show hosts with public IPs")
	//urlsCmd.Flags().Bool("ips", false, "Just list IP addresses")
	urlsCmd.Flags().StringP("protocol", "p", "", "protocol prefix")
	urlsCmd.Flags().StringSlice("exclude", []string{}, "Exclude matching hostnames or IP addresses")
	urlsCmd.Flags().IntSlice("exclude-ports", []int{}, "Exclude these ports from the output")
	urlsCmd.Flags().IntSlice("include-ports", []int{}, "Include these ports from the output")

}
