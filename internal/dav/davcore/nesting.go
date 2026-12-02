package davcore

import (
	"bytes"
	"fmt"
)

// MaxNesting bounds how deep iCalendar components may nest (VCALENDAR >
// VEVENT > VALARM is 3; VTIMEZONE > STANDARD is 3). go-ical decodes nested
// components recursively, so data of nothing but BEGIN lines costs memory
// far beyond its own size (a 2 MiB object about 150 MB): CheckNesting runs
// before every decode.
const MaxNesting = 8

// CheckNesting refuses iCalendar data whose BEGIN/END depth exceeds
// MaxNesting. It reads property names as go-ical does: case-insensitive, up
// to ';' or ':', on unfolded lines (a line starting with a space or tab
// continues the previous one).
func CheckNesting(data []byte) error {
	const maxName = 16 // longer names are no BEGIN or END
	depth := 0
	var name []byte
	done := true // the current line's name is complete (or none started)
	finish := func() error {
		switch string(bytes.ToUpper(name)) {
		case "BEGIN":
			if depth++; depth > MaxNesting {
				return fmt.Errorf("%w: components nested deeper than %d", ErrInvalidData, MaxNesting)
			}
		case "END":
			if depth > 0 {
				depth--
			}
		}
		return nil
	}
	take := func(s []byte) {
		for _, c := range s {
			if c == ';' || c == ':' || len(name) > maxName {
				done = true
				return
			}
			name = append(name, c)
		}
	}
	started := false
	for len(data) > 0 {
		line := data
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			data = nil
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		if started && len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
			if !done {
				take(line[1:])
			}
			continue
		}
		if started {
			if err := finish(); err != nil {
				return err
			}
		}
		started, done, name = true, false, name[:0]
		take(line)
	}
	if started {
		return finish()
	}
	return nil
}
