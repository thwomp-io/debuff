package scan

import (
	"context"
	"time"

	"github.com/thwomp-io/debuff/internal/collect"
	"github.com/thwomp-io/debuff/internal/snapshot"
)

// readMachine gathers the machine's settings, listeners and launchd jobs. A part that can't be read is named
// in gaps and left empty; the rest still stands.
func readMachine(ctx context.Context, home string, now time.Time) (*snapshot.Machine, []string) {
	m := &snapshot.Machine{}
	var gaps []string
	for _, c := range collect.Posture(ctx, now) {
		m.Checks = append(m.Checks, snapshot.Check{Name: c.Name, State: c.State, Value: c.Value, Detail: c.Detail})
	}
	listeners, err := collect.Listeners(ctx)
	if err != nil {
		gaps = append(gaps, "what is listening wasn't read: "+err.Error())
	}
	for _, l := range listeners {
		m.Listeners = append(m.Listeners, snapshot.Listener{Command: l.Command, Path: l.Path, Address: l.Address, Port: l.Port, Open: l.Open})
	}
	jobs, err := collect.Jobs(ctx, home)
	if err != nil {
		gaps = append(gaps, "launchd jobs weren't read: "+err.Error())
	}
	for _, j := range jobs {
		m.Jobs = append(m.Jobs, snapshot.Job{
			Label: j.Label, Kind: j.Kind, Program: j.Program, Known: j.Known, Loaded: j.Loaded, Running: j.Running,
			Failed: j.Failed(), LastExit: j.LastExit,
		})
	}
	return m, gaps
}
