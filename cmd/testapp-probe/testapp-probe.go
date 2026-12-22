// SPDX-FileCopyrightText: 2025 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	_ "embed"
	"encoding/hex"
	"flag"
	"fmt"
	"os"

	"github.com/tillitis/tkeyclient"
)

func usage() {
	_, _ = fmt.Fprintf(flag.CommandLine.Output(), "Probe test app\n\n")
	flag.PrintDefaults()
}

func main() {
	var err error

	cmd := flag.String("cmd", "", "Command. One of: reset, get-cdi, get-nameversion, reset-app-digest")
	port := flag.String("port", "", "TKey serial port")
	fwResType := flag.Int("fw-reset-type", 0, "Firmware reset type. Integer")
	verifierResetDst := flag.Int("verifier-reset-dst", 0, "Verifier reset dst. Integer")
	noExpectClose := flag.Bool("no-expect-close", false, "Do not expect serial port to disappear when TKey resets")
	appDigest := flag.String("app-digest", "", "App digest the app should write to resetinfo before a reset. Hex string")

	flag.Usage = usage

	flag.Parse()

	if *cmd == "" {
		flag.Usage()
		os.Exit(1)
	}

	devPath := *port
	if devPath == "" {
		devPath, err = tkeyclient.DetectSerialPort(true)
		if err != nil {
			fmt.Printf("couldn't find any TKeys\n")
			os.Exit(1)
		}
	}

	tkOpts := []func(*tkeyclient.TillitisKey){
		tkeyclient.WithSpeed(tkeyclient.SerialSpeed),
	}
	if *noExpectClose {
		tkOpts = append(tkOpts,
			tkeyclient.NotUSBDevice(),
			tkeyclient.NoRemoteClose())
	}

	tk := tkeyclient.New()

	if err = tk.Connect(devPath, tkOpts...); err != nil {
		fmt.Printf("Could not open %s: %v\n", devPath, err)
		os.Exit(1)
	}

	defer func() { _ = tk.Close() }()

	exit := func(code int) {
		_ = tk.Close()
		os.Exit(code)
	}

	switch *cmd {
	case "get-cdi":
		cdi, err := getCDI(tk)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v", err)
			os.Exit(1)
		}

		fmt.Printf("%s\n", cdi)

	case "get-nameversion":
		nameVer, err := tk.GetAppNameVersion()
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v", err)
			os.Exit(1)
		}

		fmt.Printf("%s%s %d\n", nameVer.Name0, nameVer.Name1, nameVer.Version)

	case "reset":
		rstType, err := resetTypeFromInt(*fwResType)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			exit(1)
		}

		dst, err := nextAppDataFromInt(*verifierResetDst)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			exit(1)
		}

		err = tk.Reset(rstType, dst)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			exit(1)
		}
		err = tk.WaitClosed()
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			exit(1)
		}

	case "reset-app-digest":
		digest, err := hex.DecodeString(*appDigest)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid app-digest: %v\n", err)
			exit(1)
		}

		if len(digest) != 32 {
			fmt.Fprintf(os.Stderr, "invalid digest length %d, want 32\n", len(digest))
			exit(1)
		}
		var dig [32]byte
		copy(dig[:], digest)

		rstType, err := resetTypeFromInt(*fwResType)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			exit(1)
		}

		err = resetAppDigest(tk, rstType, dig)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			exit(1)
		}
		err = tk.WaitClosed()
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			exit(1)
		}

	default:
		fmt.Fprintf(os.Stderr, "unknown command %s\n", *cmd)
		exit(1)
	}
}
