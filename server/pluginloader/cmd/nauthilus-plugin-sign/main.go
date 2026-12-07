// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

// Command nauthilus-plugin-sign creates and signs native plugin distribution keys.
package main

import (
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
)

const (
	commandKeygen           = "keygen"
	commandPublicKey        = "public-key"
	commandSign             = "sign"
	defaultKeyComment       = "nauthilus plugin build key"
	defaultTrustedCommentID = "nauthilus-plugin-build"
)

// command owns process I/O for testable subcommand execution.
type command struct {
	stdout io.Writer
	stderr io.Writer
}

// main runs the signing command and maps usage failures to a non-zero exit code.
func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "nauthilus-plugin-sign: %v\n", err)

		os.Exit(2)
	}
}

// run dispatches one signing subcommand.
func run(args []string, stdout io.Writer, stderr io.Writer) error {
	cmd := command{
		stdout: stdout,
		stderr: stderr,
	}

	if len(args) == 0 {
		cmd.printUsage()

		return fmt.Errorf("missing command")
	}

	switch args[0] {
	case commandKeygen:
		return cmd.runKeygen(args[1:])
	case commandPublicKey:
		return cmd.runPublicKey(args[1:])
	case commandSign:
		return cmd.runSign(args[1:])
	case "help", "-h", "--help":
		cmd.printUsage()

		return nil
	default:
		cmd.printUsage()

		return fmt.Errorf("unknown command %q", args[0])
	}
}

// runKeygen generates a signing key seed and matching public key text.
func (c command) runKeygen(args []string) error {
	fs := c.newFlagSet(commandKeygen)
	formatName := addFormatFlag(fs)
	comment := fs.String("comment", defaultKeyComment, "single-line public key comment")

	if err := fs.Parse(args); err != nil {
		return err
	}

	format, err := signingFormatByName(*formatName)
	if err != nil {
		return err
	}

	key, err := format.generate()
	if err != nil {
		return err
	}

	seed := key.seed()
	defer clear(seed)

	_, _ = fmt.Fprintf(c.stdout, "%s_B64=%s\n", format.envPrefix(), base64.StdEncoding.EncodeToString(seed))

	return c.printPublicKey(format, key, *comment, "Public key:\n")
}

// runPublicKey derives public key text from an existing base64 private key file.
func (c command) runPublicKey(args []string) error {
	fs := c.newFlagSet(commandPublicKey)
	formatName := addFormatFlag(fs)
	privateKeyFile := addPrivateKeyFileFlag(fs)
	comment := fs.String("comment", defaultKeyComment, "single-line public key comment")

	if err := fs.Parse(args); err != nil {
		return err
	}

	format, key, err := readSigningKey(*formatName, *privateKeyFile)
	if err != nil {
		return err
	}

	return c.printPublicKey(format, key, *comment, "")
}

// runSign writes a detached signature of the selected format for one plugin artifact.
func (c command) runSign(args []string) error {
	fs := c.newFlagSet(commandSign)
	formatName := addFormatFlag(fs)
	artifact := fs.String("artifact", "", "plugin artifact path")
	signature := fs.String("signature", "", "signature output path (default: artifact path plus .minisig or .mldsa)")
	privateKeyFile := addPrivateKeyFileFlag(fs)
	trustedComment := fs.String("trusted-comment", "", "single-line trusted comment")

	if err := fs.Parse(args); err != nil {
		return err
	}

	if *artifact == "" {
		return fmt.Errorf("--artifact is required")
	}

	format, key, err := readSigningKey(*formatName, *privateKeyFile)
	if err != nil {
		return err
	}

	signaturePath := *signature
	if signaturePath == "" {
		signaturePath = *artifact + format.signatureExtension()
	}

	comment := *trustedComment
	if comment == "" {
		comment = format.trustedComment(defaultTrustedComment(*artifact))
	}

	if err := key.sign(*artifact, signaturePath, comment); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(c.stdout, "signed %s -> %s\n", *artifact, signaturePath)

	return nil
}

// printPublicKey writes the key id variable and the trusted signer key file text.
func (c command) printPublicKey(format signingFormat, key signingKey, comment string, header string) error {
	keyID, err := key.keyID()
	if err != nil {
		return err
	}

	publicKeyText, err := key.publicKeyText(comment)
	if err != nil {
		return err
	}

	_, _ = fmt.Fprintf(c.stdout, "%s_ID=%s\n", format.envPrefix(), hex.EncodeToString(keyID))
	_, _ = fmt.Fprint(c.stdout, header)
	_, _ = c.stdout.Write(publicKeyText)

	return nil
}

// newFlagSet returns a subcommand flag set with shared error output.
func (c command) newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(c.stderr)

	return fs
}

// printUsage writes the top-level command usage.
func (c command) printUsage() {
	_, _ = fmt.Fprintln(c.stderr, "Usage: nauthilus-plugin-sign <keygen|public-key|sign> [--format minisign|mldsa] [options]")
}

// addFormatFlag registers the shared --format flag.
func addFormatFlag(fs *flag.FlagSet) *string {
	return fs.String("format", config.PluginSignatureFormatMinisign, "signature format: "+strings.Join(signingFormatNames(), " or "))
}

// addPrivateKeyFileFlag registers the shared --private-key-file flag.
func addPrivateKeyFileFlag(fs *flag.FlagSet) *string {
	return fs.String("private-key-file", "", "file containing a base64 Ed25519 seed or private key, or a base64 ML-DSA-87 seed")
}

// readSigningKey loads and parses build-time signing secret material of one format.
func readSigningKey(formatName string, path string) (signingFormat, signingKey, error) {
	format, err := signingFormatByName(formatName)
	if err != nil {
		return nil, nil, err
	}

	if path == "" {
		return nil, nil, fmt.Errorf("--private-key-file is required")
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read plugin signing private key %q: %w", path, err)
	}
	defer clear(raw)

	key, err := format.parse(raw)
	if err != nil {
		return nil, nil, err
	}

	return format, key, nil
}

// defaultTrustedComment returns the format-independent part of the default trusted comment for one artifact.
func defaultTrustedComment(artifact string) string {
	return fmt.Sprintf("timestamp:%d\tfile:%s\t%s", time.Now().Unix(), filepath.Base(artifact), defaultTrustedCommentID)
}
