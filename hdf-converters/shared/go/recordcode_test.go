package shared

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIndentRecordJSON_WritesWhatJSONStringifyWrites(t *testing.T) {
	cases := map[string]struct{ raw, want string }{
		"Go's HTML escapes are undone": {
			`{"purl":"pkg:deb/debian/apt@3.0.4?arch=amd64\u0026distro=debian-13.8","by":"a \u003cb\u003e"}`,
			"{\n  \"purl\": \"pkg:deb/debian/apt@3.0.4?arch=amd64&distro=debian-13.8\",\n  \"by\": \"a <b>\"\n}",
		},
		"upper-case hex is undone too":       {`["\u003C\u003E"]`, "[\n  \"<>\"\n]"},
		"Go's line-separator escapes":        {`["\u2028\u2029"]`, "[\n  \"\u2028\u2029\"\n]"},
		"a literal character stays":          {`["a & b"]`, "[\n  \"a & b\"\n]"},
		"an escaped backslash is not undone": {`["\\u0026"]`, "[\n  \"\\\\u0026\"\n]"},
		"other escapes stay as written":      {`["\n\"\u00e9"]`, "[\n  \"\\n\\\"\\u00e9\"\n]"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := IndentRecordJSON([]byte(c.raw))
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestIndentRecordJSON_RejectsInvalidJSON(t *testing.T) {
	_, err := IndentRecordJSON([]byte(`{"a":`))
	assert.Error(t, err)
}
