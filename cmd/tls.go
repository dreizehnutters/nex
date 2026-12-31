package cmd

import (
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/dreizehnutters/nex/pkg/nmap"
	"github.com/spf13/cobra"
)

var tlsCmd = &cobra.Command{
	Use:   "tls <file|dir|glob|-> [file|dir|glob|->...]",
	Short: "Extract TLS and STARTTLS targets for testssl.sh (--file format)",
	Long: `Extract direct TLS (host:port) and STARTTLS (--starttls <proto> host:port) targets
from Nmap XML scans in the batch format consumed directly by testssl.sh --file.

Implicit TLS services (tunnel="ssl", https, ldaps, imaps, smtps, etc.) are emitted as
host:port (with IPv6 addresses bracketed as [addr]:port). STARTTLS-capable services
(smtp/submission, pop3, imap, ftp, ldap, postgres, mysql, xmpp, nntp, lmtp, sieve)
are emitted with their corresponding --starttls <proto> flag—even when Nmap's ssl-cert
or ssl-enum-ciphers scripts ran over STARTTLS.`,
	Example: `  nex tls ./scans/ -o tls-targets.txt
  testssl.sh --file tls-targets.txt --jsonfile-pretty tls.json
  nex tls ./scans/ --hostnames --private
  nex tls ./scans/ --starttls-only`,
	Args: func(cmd *cobra.Command, args []string) error {
		if len(args) < 1 {
			return fmt.Errorf("requires at least 1 input file, directory, glob, or '-'")
		}
		startTLSOnly, _ := cmd.Flags().GetBool("starttls-only")
		noStartTLS, _ := cmd.Flags().GetBool("no-starttls")
		if startTLSOnly && noStartTLS {
			return fmt.Errorf("--starttls-only and --no-starttls cannot be combined")
		}
		return nil
	},
	Run: func(cmd *cobra.Command, args []string) {
		outputPath, _ := cmd.Flags().GetString("output")
		includeHostnames, _ := cmd.Flags().GetBool("hostnames")
		startTLSOnly, _ := cmd.Flags().GetBool("starttls-only")
		noStartTLS, _ := cmd.Flags().GetBool("no-starttls")
		includePublic, _ := cmd.Flags().GetBool("public")
		includePrivate, _ := cmd.Flags().GetBool("private")
		excludeThings, _ := cmd.Flags().GetStringSlice("exclude")
		includeThings, _ := cmd.Flags().GetStringSlice("include")
		excludePorts, _ := cmd.Flags().GetIntSlice("exclude-ports")
		includePorts, _ := cmd.Flags().GetIntSlice("include-ports")

		files, err := nmap.ResolveInputFiles(args)
		check(err)

		run, err := nmap.XMLMerge(files)
		check(err)

		nmapView := nmap.NewNmapView(run)
		nmapView.SetExcludePorts(excludePorts)
		nmapView.SetIncludePorts(includePorts)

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
			viewOptions |= nmap.ViewPublic
		}
		if includePrivate {
			viewOptions |= nmap.ViewPrivate
		}

		lines := nmapView.GetTLSLines(nmap.TLSOptions{
			IncludeHostnames: includeHostnames,
			StartTLSOnly:     startTLSOnly,
			NoStartTLS:       noStartTLS,
			ViewOptions:      viewOptions,
		})

		var out string
		if len(lines) > 0 {
			out = strings.Join(lines, "\n") + "\n"
		}
		if outputPath != "" && outputPath != "-" {
			check(os.WriteFile(outputPath, []byte(out), 0644))
		} else if out != "" {
			fmt.Print(out)
		}
	},
}

func init() {
	RootCmd.AddCommand(tlsCmd)

	tlsCmd.Flags().StringP("output", "o", "", "Write targets to a file instead of stdout")
	tlsCmd.Flags().Bool("hostnames", false, "Also emit hostname:port targets (for SNI-sensitive TLS endpoints)")
	tlsCmd.Flags().Bool("starttls-only", false, "Only emit STARTTLS targets")
	tlsCmd.Flags().Bool("no-starttls", false, "Only emit direct/implicit TLS targets")
	tlsCmd.Flags().Bool("private", false, "Only include hosts with private IPs")
	tlsCmd.Flags().Bool("public", false, "Only include hosts with public IPs")
	tlsCmd.Flags().StringSlice("exclude", []string{}, "Exclude matching hostnames or IP addresses")
	tlsCmd.Flags().StringSlice("include", []string{}, "Include only matching hostnames or IP addresses")
	tlsCmd.Flags().IntSlice("exclude-ports", []int{}, "Exclude these port numbers")
	tlsCmd.Flags().IntSlice("include-ports", []int{}, "Include only these port numbers")
}
