// Package detect loads detection rules and runs them against stored events.
//
// Every rule becomes the same thing: events that count, events that can complete
// a match, and a window. ClickHouse finds the events, evaluate finds the matches.
package detect
