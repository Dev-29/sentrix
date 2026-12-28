package parsers

import (
	"errors"

	"sentrix/internal/envelope"
	"sentrix/internal/schema"
)

// A parser is a pure function. It fills in only what the log line says; the
// processor adds the rest. Error texts must not quote the line.
type parser func(envelope.Envelope) (schema.Event, error)

var bySourceType = map[string]parser{
	"linux.auth": linuxAuth,
}

var (
	errNoParser = errors.New("no parser for this source type")
	errFormat   = errors.New("line doesn't match a known format")
)

// Known reports whether there is a parser for sourceType.
func Known(sourceType string) bool {
	_, ok := bySourceType[sourceType]
	return ok
}

// Parse runs the parser for the envelope's source type.
func Parse(e envelope.Envelope) (schema.Event, error) {
	parse, ok := bySourceType[e.SourceType]
	if !ok {
		return schema.Event{}, errNoParser
	}
	return parse(e)
}
