package nmap

import (
	"fmt"
)

// XMLSplit splits an Nmap XML file into one XML file per host.
func XMLSplit(path string, name string) error {
	run, err := ParseRunFile(path)
	if err != nil {
		return err
	}

	for _, h := range run.Hosts {
		label := "unknown"
		if len(h.Addresses) > 0 {
			label = h.Addresses[0].Addr
		}
		fmt.Printf("[+] Processing host: %s\n", label)

		var rs *RunStats
		if run.RunStats != nil {
			cp := *run.RunStats
			if run.RunStats.Finished != nil {
				fin := *run.RunStats.Finished
				cp.Finished = &fin
			}
			rs = &cp
		}
		hostRun := &Run{
			Scanner:          run.Scanner,
			Args:             run.Args,
			Start:            run.Start,
			StartStr:         run.StartStr,
			Version:          run.Version,
			ProfileName:      run.ProfileName,
			XMLOutputVersion: run.XMLOutputVersion,
			ScanInfo:         run.ScanInfo,
			Verbose:          run.Verbose,
			Debugging:        run.Debugging,
			Targets:          run.Targets,
			PreScripts:       run.PreScripts,
			Hosts:            []Host{h},
			PostScripts:      run.PostScripts,
			RunStats:         rs,
		}
		hostRun.RecomputeRunStats()

		bytes, err := hostRun.MarshalXMLBytes()
		if err != nil {
			return err
		}

		var hostnames []string
		for _, hostname := range h.HostnameList() {
			hostnames = append(hostnames, hostname.Name)
		}

		var ips []string
		for _, ip := range h.IPAddresses() {
			ips = append(ips, ip.String())
		}

		currentHost, err := getHost(hostnames, ips)
		if err != nil {
			return err
		}

		if err := writeToFile(currentHost, fmt.Sprintf("%s.xml", name), bytes); err != nil {
			return err
		}
	}

	return nil
}

// XMLMerge merges the given Nmap XML files using maximum-information semantics.
func XMLMerge(paths []string, opts ...Option) (*Run, error) {
	run, _, err := MergeFiles(paths, opts...)
	return run, err
}
