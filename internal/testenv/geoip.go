package testenv

import (
	"errors"
	"net/netip"
	"os"
	"testing"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
	"go4.org/netipx"
)

// WriteCountries writes a MaxMind DB file with the layout of GeoLite2 Country.
func WriteCountries(t testing.TB, path string, countries map[string]string) {
	t.Helper()
	records := map[string]mmdbtype.Map{}
	for network, code := range countries {
		records[network] = mmdbtype.Map{"country": mmdbtype.Map{"iso_code": mmdbtype.String(code)}}
	}
	writeMMDB(t, path, "GeoLite2-Country", records)
}

// WriteASNs writes a MaxMind DB file with the layout of GeoLite2 ASN.
func WriteASNs(t testing.TB, path string, numbers map[string]uint32) {
	t.Helper()
	records := map[string]mmdbtype.Map{}
	for network, n := range numbers {
		records[network] = mmdbtype.Map{"autonomous_system_number": mmdbtype.Uint32(n)}
	}
	writeMMDB(t, path, "GeoLite2-ASN", records)
}

func writeMMDB(t testing.TB, path, kind string, records map[string]mmdbtype.Map) {
	t.Helper()
	tree, err := mmdbwriter.New(mmdbwriter.Options{
		DatabaseType: kind, Description: map[string]string{"en": "test data"},
		IncludeReservedNetworks: true, // the documentation networks
	})
	if err != nil {
		t.Fatal(err)
	}
	for network, record := range records {
		if err := tree.Insert(netipx.PrefixIPNet(netip.MustParsePrefix(network)), record); err != nil {
			t.Fatal(err)
		}
	}
	// Replaced in one step, as geoipupdate does it.
	f, err := os.Create(path + ".new") //nolint:gosec // the test chooses the path
	if err != nil {
		t.Fatal(err)
	}
	_, err = tree.WriteTo(f)
	if err := errors.Join(err, f.Close()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
}
