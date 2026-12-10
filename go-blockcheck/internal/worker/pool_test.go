package worker

import (
	"reflect"
	"testing"
)

func TestRotateDomains(t *testing.T) {
	domains := []string{"A", "B", "C"}

	cases := []struct {
		base    int
		repeats int
		want    []string
	}{
		{0, 1, []string{"A"}},
		{0, 3, []string{"A", "B", "C"}},
		{1, 3, []string{"B", "C", "A"}},
		{2, 2, []string{"C", "A"}},
		{0, 5, []string{"A", "B", "C", "A", "B"}},
	}
	for _, c := range cases {
		if got := rotateDomains(domains, c.base, c.repeats); !reflect.DeepEqual(got, c.want) {
			t.Errorf("rotateDomains(base=%d, repeats=%d) = %v, want %v", c.base, c.repeats, got, c.want)
		}
	}

	if got := rotateDomains(nil, 0, 3); got != nil {
		t.Errorf("rotateDomains(nil) = %v, want nil", got)
	}
}
