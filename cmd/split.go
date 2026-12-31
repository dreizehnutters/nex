package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/dreizehnutters/nex/pkg/nmap"
	"github.com/spf13/cobra"
)

// splitCmd represents the split command
var splitCmd = &cobra.Command{
	Use:   "split [file|prefix]",
	Short: "Split nmap scans into separate files for each host scanned",
	Long: `Split multi-host Nmap scans (.xml, .nmap, .gnmap) into per-host files.

Accepts either a positional file/prefix argument (e.g. 'nex split scan.xml' or
'nex split ./scans/internal-tcp') or the legacy -p/--path flag.

When -o/--out-dir is provided, per-host files are written directly into that directory
as <ip>.xml (or <ip>-<name>.xml if -n/--name is explicitly set), avoiding nested
./hosts/<ip>/recon/ subdirectories.`,
	Example: `  nex split scan.xml -o ./per-host/
  nex split ./scans/internal-tcp -o ./per-host/ -n tcp
  nex split -p ./scans/internal-tcp -n nmap-tcp`,
	Args: func(cmd *cobra.Command, args []string) error {
		pathFlag, _ := cmd.Flags().GetString("path")
		if pathFlag == "" && len(args) == 0 {
			return fmt.Errorf("requires a <file|prefix> positional argument or -p/--path flag")
		}
		if pathFlag != "" && len(args) > 0 {
			return fmt.Errorf("cannot combine positional argument with -p/--path flag")
		}
		if len(args) > 1 {
			return fmt.Errorf("accepts at most 1 positional argument, received %d", len(args))
		}
		return nil
	},
	Run: func(cmd *cobra.Command, args []string) {
		rawPath, _ := cmd.Flags().GetString("path")
		if rawPath == "" {
			rawPath = args[0]
		}
		outDir, _ := cmd.Flags().GetString("out-dir")
		name, _ := cmd.Flags().GetString("name")
		if outDir != "" && !cmd.Flags().Changed("name") {
			name = ""
		}

		prefix := stripScanExt(rawPath)
		foundAny := false
		hadErr := false

		ignoreXML, _ := cmd.Flags().GetBool("ignore-xml")
		if !ignoreXML {
			err := nmap.XMLSplitToDir(prefix+".xml", outDir, name)
			if err == nil {
				foundAny = true
			} else if !os.IsNotExist(err) {
				fmt.Fprintf(os.Stderr, "[!] %v\n", err)
				hadErr = true
			}
		}

		ignoreNmap, _ := cmd.Flags().GetBool("ignore-nmap")
		if !ignoreNmap {
			err := nmap.NmapSplitToDir(prefix+".nmap", outDir, name)
			if err == nil {
				foundAny = true
			} else if !os.IsNotExist(err) {
				fmt.Fprintf(os.Stderr, "[!] %v\n", err)
				hadErr = true
			}
		}

		ignoreGnmap, _ := cmd.Flags().GetBool("ignore-gnmap")
		if !ignoreGnmap {
			err := nmap.GnmapSplitToDir(prefix+".gnmap", outDir, name)
			if err == nil {
				foundAny = true
			} else if !os.IsNotExist(err) {
				fmt.Fprintf(os.Stderr, "[!] %v\n", err)
				hadErr = true
			}
		}

		if hadErr {
			os.Exit(1)
		}
		if !foundAny {
			check(fmt.Errorf("no matching nmap files found for path %q", rawPath))
		}
	},
}

func stripScanExt(path string) string {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".xml", ".nmap", ".gnmap":
		return strings.TrimSuffix(path, filepath.Ext(path))
	default:
		return path
	}
}

func init() {
	RootCmd.AddCommand(splitCmd)

	splitCmd.Flags().StringP("path", "p", "", "Path of nmap file or prefix (alternative to positional argument)")
	splitCmd.Flags().StringP("out-dir", "o", "", "Write per-host files directly into this directory instead of ./hosts/<ip>/recon/")
	splitCmd.Flags().StringP("name", "n", "nmap-tcp", "Output filename (or suffix when using --out-dir), without extension")
	splitCmd.Flags().Bool("ignore-nmap", false, "Ignore .nmap files")
	splitCmd.Flags().Bool("ignore-gnmap", false, "Ignore .gnmap files")
	splitCmd.Flags().Bool("ignore-xml", false, "Ignore .xml files")
}
