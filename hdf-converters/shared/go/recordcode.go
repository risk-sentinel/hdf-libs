package shared

import (
	"bytes"
	"encoding/json"
	"strings"
)

// goEncoderEscapes are the escapes Go's encoding/json adds and JSON.stringify does not.
var goEncoderEscapes = map[string]rune{
	"003c": '<', "003e": '>', "0026": '&', "2028": ' ', "2029": ' ',
}

// IndentRecordJSON indents a source record for requirement.code. json.Indent keeps
// the source's escapes, so those a Go encoder adds are undone: a record reads the
// same as the TypeScript twin's JSON.stringify(record, null, 2), whichever tool
// wrote it. Any other escape stays as the source wrote it.
func IndentRecordJSON(raw []byte) (string, error) {
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		return "", err
	}
	b := buf.Bytes()
	var out strings.Builder
	out.Grow(len(b))
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' {
			out.WriteByte(b[i])
			continue
		}
		if b[i+1] == 'u' {
			if r, ok := goEncoderEscapes[strings.ToLower(string(b[i+2:i+6]))]; ok {
				out.WriteRune(r)
				i += 5
				continue
			}
		}
		out.Write(b[i : i+2])
		i++
	}
	return out.String(), nil
}
