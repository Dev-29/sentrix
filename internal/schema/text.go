package schema

import (
	"net/netip"
	"reflect"
	"strconv"
	"time"
)

// Texts returns the values of an event as text, in the order of Fields and in the
// form that a filter takes. A missing value is empty, and so are the attributes.
func (e Event) Texts() []string {
	v := reflect.ValueOf(e)
	texts := make([]string, v.NumField())
	for i := range texts {
		switch x := v.Field(i).Interface().(type) {
		case string:
			texts[i] = x
		case time.Time:
			texts[i] = x.UTC().Format("2006-01-02T15:04:05.000Z")
		case bool:
			texts[i] = strconv.FormatBool(x)
		case uint32:
			texts[i] = strconv.FormatUint(uint64(x), 10)
		case *uint32:
			if x != nil {
				texts[i] = strconv.FormatUint(uint64(*x), 10)
			}
		case *uint16:
			if x != nil {
				texts[i] = strconv.FormatUint(uint64(*x), 10)
			}
		case *netip.Addr:
			if x != nil {
				texts[i] = x.Unmap().String()
			}
		}
	}
	return texts
}
