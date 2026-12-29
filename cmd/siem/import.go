package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"sentrix/internal/config"
	"sentrix/internal/store/postgres"
)

const (
	maxImportRows   = 1_000_000
	maxDescription  = 1000
	maxAssetName    = 255
	minNetworkBits4 = 8 // a feed with 0.0.0.0/0 would mark every event
	minNetworkBits6 = 16
)

var feedName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// importAssets replaces the list of rated hosts.
func (c cli) importAssets(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin assets import")
	return importList(ctx, cmd, args, "assets", readAssets, (*postgres.Lists).ReplaceAssets)
}

// importThreats replaces the indicators of one feed.
func (c cli) importThreats(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin threats import")
	feed := cmd.flags.String("feed", "", "name of the feed (required); its earlier indicators are replaced")
	return importList(ctx, cmd, args, "indicators", func(r io.Reader) ([]postgres.Indicator, error) {
		if !feedName.MatchString(*feed) {
			return nil, errors.New("--feed must have 1 to 64 letters, digits, dots, dashes or underscores")
		}
		return readIndicators(r)
	}, func(lists *postgres.Lists, ctx context.Context, all []postgres.Indicator) (int64, error) {
		return lists.ReplaceIndicators(ctx, *feed, all)
	})
}

func importList[T any](ctx context.Context, cmd command, args []string, what string,
	read func(io.Reader) ([]T, error), store func(*postgres.Lists, context.Context, []T) (int64, error),
) int {
	allowEmpty := cmd.flags.Bool("allow-empty", false, "accept a file without entries, which removes the earlier ones")
	if err := cmd.flags.Parse(args); err != nil {
		return 2
	}
	if cmd.flags.NArg() != 1 {
		cmd.fail(errors.New("give one CSV file, after the flags"))
		return 2
	}
	f, err := os.Open(cmd.flags.Arg(0))
	if err != nil {
		return cmd.fail(err)
	}
	defer f.Close() //nolint:errcheck // read-only file
	all, err := read(f)
	if err != nil {
		return cmd.fail(err)
	}
	if len(all) == 0 && !*allowEmpty {
		return cmd.fail(errors.New("the file has no entries; use --allow-empty to remove the earlier ones"))
	}
	cfg, _, err := cmd.load(config.NeedsPostgres)
	if err != nil {
		return cmd.fail(err)
	}
	db, err := postgres.OpenDB(cfg.Postgres.DSN)
	if err != nil {
		return cmd.fail(err)
	}
	defer db.Close() //nolint:errcheck // nothing to flush
	removed, err := store(postgres.NewLists(db), ctx, all)
	if err != nil {
		return cmd.fail(err)
	}
	_, _ = fmt.Fprintf(cmd.cli.stdout, "imported %d %s in place of %d; the server uses them within a minute\n", len(all), what, removed)
	return 0
}

func readAssets(r io.Reader) ([]postgres.Asset, error) {
	seen := map[string]bool{}
	return readCSV(r, []string{"host_name", "criticality"}, func(value map[string]string) (postgres.Asset, error) {
		a := postgres.Asset{
			HostName: strings.ToLower(value["host_name"]), Criticality: strings.ToLower(value["criticality"]), Description: value["description"],
		}
		switch {
		case a.HostName == "" || len(a.HostName) > maxAssetName:
			return a, fmt.Errorf("host_name must have 1 to %d bytes", maxAssetName)
		case !slices.Contains([]string{"low", "medium", "high", "critical"}, a.Criticality):
			return a, fmt.Errorf("criticality %q is not low, medium, high or critical", a.Criticality)
		case seen[a.HostName]:
			return a, fmt.Errorf("%q is listed twice", a.HostName)
		}
		seen[a.HostName] = true
		return a, nil
	})
}

func readIndicators(r io.Reader) ([]postgres.Indicator, error) {
	seen := map[netip.Prefix]bool{}
	return readCSV(r, []string{"indicator"}, func(value map[string]string) (postgres.Indicator, error) {
		network, err := parseNetwork(value["indicator"])
		if err != nil {
			return postgres.Indicator{}, err
		}
		if seen[network] {
			return postgres.Indicator{}, fmt.Errorf("%s is listed twice", network)
		}
		seen[network] = true
		return postgres.Indicator{Network: network, Description: value["description"]}, nil
	})
}

func parseNetwork(s string) (netip.Prefix, error) {
	if ip, err := netip.ParseAddr(s); err == nil && ip.Zone() == "" {
		ip = ip.Unmap()
		return netip.PrefixFrom(ip, ip.BitLen()), nil
	}
	network, err := netip.ParsePrefix(s)
	switch {
	case err != nil:
		return netip.Prefix{}, fmt.Errorf("indicator %q is not an IP address or network, the only kinds that are supported", s)
	case network != network.Masked():
		return netip.Prefix{}, fmt.Errorf("network %q has bits set after its prefix, did you mean %s?", s, network.Masked())
	case network.Addr().Is4() && network.Bits() < minNetworkBits4, network.Addr().Is6() && network.Bits() < minNetworkBits6:
		return netip.Prefix{}, fmt.Errorf("network %q is too large: at most /%d for IPv4 and /%d for IPv6", s, minNetworkBits4, minNetworkBits6)
	}
	return network, nil
}

// readCSV reads a file whose first line names its columns: the required ones and,
// if wanted, description. Any problem is an error with its line number, and then
// nothing is imported.
func readCSV[T any](r io.Reader, required []string, convert func(map[string]string) (T, error)) ([]T, error) {
	buffered := bufio.NewReader(r)
	if mark, _ := buffered.Peek(3); string(mark) == "\ufeff" { // Excel writes one
		_, _ = buffered.Discard(3)
	}
	in := csv.NewReader(buffered)
	in.Comment, in.TrimLeadingSpace = '#', true
	header, err := in.Read()
	if errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("the file is empty; its first line must be %s", strings.Join(append(required, "description"), ","))
	}
	if err != nil {
		return nil, err
	}
	for i, name := range header {
		if name != "description" && !slices.Contains(required, name) || slices.Contains(header[:i], name) {
			return nil, fmt.Errorf("unknown or repeated column %q; the columns are %s and, if wanted, description", name, strings.Join(required, ", "))
		}
	}
	for _, name := range required {
		if !slices.Contains(header, name) {
			return nil, fmt.Errorf("column %s is missing in the first line", name)
		}
	}
	var all []T
	for {
		row, err := in.Read()
		if errors.Is(err, io.EOF) {
			return all, nil
		}
		if err != nil {
			return nil, err // it has the line number
		}
		line, _ := in.FieldPos(0)
		value := map[string]string{}
		for i, name := range header {
			value[name] = strings.TrimSpace(row[i])
			if !utf8.ValidString(value[name]) || strings.ContainsFunc(value[name], unicode.IsControl) {
				return nil, fmt.Errorf("line %d: %s has invalid UTF-8 or control characters", line, name)
			}
		}
		if len(value["description"]) > maxDescription {
			return nil, fmt.Errorf("line %d: description is longer than %d bytes", line, maxDescription)
		}
		x, err := convert(value)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		if len(all) == maxImportRows {
			return nil, fmt.Errorf("line %d: the file has more than %d entries", line, maxImportRows)
		}
		all = append(all, x)
	}
}
