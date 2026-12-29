package enrich

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"

	"sentrix/internal/schema"
)

// geoIP reads a MaxMind DB file and calls set for every event with a source
// address that the file knows.
func geoIP(path string, set func(*schema.Event, maxminddb.Result) (found bool, err error)) func(context.Context) (lookup, error) {
	var loadedTime time.Time
	var loadedSize int64
	return func(context.Context) (lookup, error) {
		f, err := os.Open(path) //nolint:gosec // the operator chooses the path
		if err != nil {
			return nil, err
		}
		defer f.Close() //nolint:errcheck // read-only file
		info, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if info.ModTime().Equal(loadedTime) && info.Size() == loadedSize {
			return nil, nil
		}
		// maxminddb.Open would map the file into memory. If it was then cut short
		// in place, the next lookup would end the whole process.
		data, err := io.ReadAll(f)
		if err != nil {
			return nil, err
		}
		db, err := maxminddb.OpenBytes(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if err := db.Verify(); err != nil {
			return nil, fmt.Errorf("%s is damaged: %w", path, err)
		}
		if !useful(db, set) {
			return nil, fmt.Errorf("%s has another kind of data (%s)", path, db.Metadata.DatabaseType)
		}
		loadedTime, loadedSize = info.ModTime(), info.Size()
		return func(ev *schema.Event) error {
			if ev.SourceIP == nil {
				return nil
			}
			ip := ev.SourceIP.Unmap()
			if db.Metadata.IPVersion == 4 && ip.Is6() {
				return nil
			}
			_, err := set(ev, db.Lookup(ip))
			return err
		}, nil
	}
}

// useful reports whether one of the first records has what set looks for. If the
// country and ASN files are swapped, that is an error and not just empty fields.
func useful(db *maxminddb.Reader, set func(*schema.Event, maxminddb.Result) (bool, error)) bool {
	n := 0
	for result := range db.Networks() {
		if found, err := set(&schema.Event{}, result); found && err == nil {
			return true
		}
		if n++; n == 100_000 {
			break
		}
	}
	return false
}

var errValue = errors.New("the GeoIP file has an impossible value")

func setCountry(ev *schema.Event, r maxminddb.Result) (bool, error) {
	var code string
	if err := r.DecodePath(&code, "country", "iso_code"); err != nil {
		return false, err
	}
	if len(code) > 8 {
		return false, errValue
	}
	ev.SourceGeoCountry = code
	return code != "", nil
}

func setASN(ev *schema.Event, r maxminddb.Result) (bool, error) {
	var number uint32
	if err := r.DecodePath(&number, "autonomous_system_number"); err != nil || number == 0 {
		return false, err
	}
	ev.SourceASN = &number
	return true, nil
}
