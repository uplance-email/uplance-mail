package paired

import "testing"

func TestParse(t *testing.T) {
	p, err := Parse(" Uplance.Cloud:uplance.email , a.test:b.test")
	if err != nil {
		t.Fatal(err)
	}
	if p.Partner("uplance.cloud") != "uplance.email" || p.Partner("UPLANCE.EMAIL") != "uplance.cloud" || p.Partner("x.test") != "" {
		t.Fatalf("partners: %+v", p)
	}
	if !p.Newer("uplance.email") || p.Newer("uplance.cloud") || p.Len() != 4 {
		t.Fatalf("newer/len: %+v", p)
	}
	if l := p.List(); len(l) != 2 || l[0] != [2]string{"a.test", "b.test"} || l[1] != [2]string{"uplance.cloud", "uplance.email"} {
		t.Fatalf("list: %v", l)
	}
	if p, err := Parse(""); err != nil || p.Len() != 0 || p.Partner("a") != "" {
		t.Fatalf("empty: %v %+v", err, p)
	}
	for _, bad := range []string{"uplance.cloud", "a.test:a.test", "a.test:b.test,b.test:c.test", "a.test:", ":b.test"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	var zero Pairs
	if zero.Partner("a.test") != "" || zero.Len() != 0 || zero.List() != nil {
		t.Fatal("zero value")
	}
}
