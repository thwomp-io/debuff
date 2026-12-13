package server

import (
	"slices"
	"strings"
)

// CVEApp is one app carrying a CVE.
type CVEApp struct {
	Card
	Label, Href string
}

// CVEGroup is one CVE and every app here that carries it. The same bug in four apps is one thing to read about
// and four things to update, so this is the page's other way round: the CVE is the unit and an app is a detail.
type CVEGroup struct {
	Row
	Apps []CVEApp
}

// byCVE groups rows by CVE, most urgent first, and each group's apps by name. The first row seen for a CVE
// supplies its facts: every app's row describes the same advisory.
func byCVE(rows []Row, apps map[string]AppFacts, href func(app string) string) []CVEGroup {
	var out []CVEGroup
	index := map[string]int{}
	for _, r := range rows {
		i, ok := index[r.CVE]
		if !ok {
			i = len(out)
			index[r.CVE] = i
			out = append(out, CVEGroup{Row: r})
		}
		out[i].Apps = append(out[i].Apps, CVEApp{Card: Card{App: r.App, Facts: apps[r.App]}, Label: r.Label, Href: href(r.App)})
	}
	for i := range out {
		slices.SortFunc(out[i].Apps, func(a, b CVEApp) int { return strings.Compare(strings.ToLower(a.Name()), strings.ToLower(b.Name())) })
	}
	slices.SortStableFunc(out, func(a, b CVEGroup) int {
		if n := compareRows(a.Row, b.Row); n != 0 {
			return n
		}
		return len(b.Apps) - len(a.Apps)
	})
	return out
}
