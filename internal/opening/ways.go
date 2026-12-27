package opening

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// target is where a way leads, within the application or in another one. login is true for links that ask for one.
type target struct {
	application, domain string
	port                int
	login               bool
}

// approvedWays are the approved ways to each target.
type approvedWays map[target]*ways

// ways are the approved entries for one target. Each is for some names, which are services of the target or the domains
// that a link is for, and says which programs may use the way.
type ways struct {
	entries []entry
	// in says for each name which of entries have it.
	in map[string][]int
	// number is the place of a program in the sets.
	number map[string]int
	// groups are by which of entries they are for, and of has that of each name.
	groups, of map[string]*group
}

type entry struct {
	computes []string // none stand for everything in the domain
	set      programs
}

// programs are a set of programs, with a bit for each number.
type programs []uint64

func (p programs) add(n int)      { p[n/64] |= 1 << (n % 64) }
func (p programs) has(n int) bool { return n >= 0 && p[n/64]&(1<<(n%64)) != 0 }

// group is for all names that are in the same entries, so that nobody has to compare long lists for each name.
type group struct {
	in  []int
	all bool // everything in the domain may use the way
	set programs
}

func (w approvedWays) add(at target, names, computes []string) {
	to := w[at]
	if to == nil {
		to = &ways{in: map[string][]int{}, number: map[string]int{}, groups: map[string]*group{}, of: map[string]*group{}}
		w[at] = to
	}
	n := len(to.entries)
	to.entries = append(to.entries, entry{computes: computes})
	for _, name := range names {
		if in := to.in[name]; len(in) == 0 || in[len(in)-1] != n {
			to.in[name] = append(in, n)
		}
	}
	for _, compute := range computes {
		if _, there := to.number[compute]; !there {
			to.number[compute] = len(to.number)
		}
	}
}

// group returns who was approved for name, or nil if nobody was. It comes after the last add.
func (w *ways) group(name string) *group {
	if w == nil || len(w.in[name]) == 0 {
		return nil
	}
	if w.of[name] == nil {
		w.of[name] = w.groupOf(w.in[name])
	}
	return w.of[name]
}

func (w *ways) groupOf(in []int) *group {
	var key strings.Builder
	for _, n := range in {
		key.WriteString(strconv.Itoa(n) + " ")
	}
	g := w.groups[key.String()]
	if g != nil {
		return g
	}
	g = &group{in: in, all: slices.ContainsFunc(in, func(n int) bool { return len(w.entries[n].computes) == 0 })}
	w.groups[key.String()] = g
	if g.all {
		return g
	}
	g.set = make(programs, len(w.number)/64+1)
	for _, n := range in {
		e := &w.entries[n]
		if e.set == nil {
			e.set = make(programs, len(g.set))
			for _, compute := range e.computes {
				e.set.add(w.number[compute])
			}
		}
		for i := range e.set {
			g.set[i] |= e.set[i]
		}
	}
	return g
}

// users finds out who of the programs of one wanted entry counts for each of its names.
type users struct {
	c        *comparison
	wanted   []string // none stand for everything in the domain
	approved *ways
	numbers  []int // of wanted in approved
	set      programs
	unknown  bool // some of wanted aren't in approved at all, so set isn't whole
	known    map[*group]*who
	places   map[string]int
}

// who of a wanted entry counts for the names of a group.
type who struct {
	counts, missing []string
	ok              bool // somebody counts
	place           int  // which of the entries that come out of the wanted one is for counts
	unnamed         bool // some are missing, and there is no room for their names

	// These are for the text about missing, see addUsers.
	names  []string
	list   *string
	others bool
}

func (c *comparison) usersOf(wanted []string, approved *ways) *users {
	return &users{c: c, wanted: wanted, approved: approved, known: map[*group]*who{}, places: map[string]int{}}
}

func (u *users) of(name string) *who {
	g := u.approved.group(name)
	if of := u.known[g]; of != nil {
		return of
	}
	of := u.find(g)
	u.known[g] = of
	if u.c.stops() || of.unnamed || !of.ok {
		return of
	}
	// Two groups can have the same programs.
	key := "all"
	if len(of.missing) > 0 {
		var text strings.Builder
		for _, name := range of.counts {
			text.WriteString(strconv.Quote(name))
		}
		key = text.String()
	}
	place, there := u.places[key]
	if !there {
		place = len(u.places)
		u.places[key] = place
	}
	of.place = place
	return of
}

func (u *users) find(g *group) *who {
	switch {
	case g != nil && g.all:
		return &who{counts: u.wanted, ok: true}
	case len(u.wanted) == 0:
		of := &who{missing: []string{""}, ok: g != nil}
		if g != nil && u.c.scope != onlyMissing {
			for _, n := range g.in {
				for _, name := range u.approved.entries[n].computes {
					if !u.c.takes(name) {
						return of
					}
					of.counts = append(of.counts, name)
				}
			}
		}
		return of
	case g == nil:
		return &who{missing: u.wanted}
	}
	if u.c.scope == onlyMissing && u.c.room < 0 {
		// Looking for each program would take the square of the time.
		return &who{ok: true, unnamed: u.misses(g)}
	}
	if u.numbers == nil {
		u.numbers = make([]int, len(u.wanted))
		for i, name := range u.wanted {
			n, there := u.approved.number[name]
			if !there {
				n = -1
			}
			u.numbers[i] = n
		}
	}
	found := 0
	for _, n := range u.numbers {
		if g.set.has(n) {
			found++
		}
	}
	switch found {
	case len(u.wanted):
		return &who{counts: u.wanted, ok: true}
	case 0:
		return &who{missing: u.wanted}
	}
	of := &who{ok: true}
	for i, name := range u.wanted {
		to, needed := &of.missing, u.c.scope != onlyCounts
		if g.set.has(u.numbers[i]) {
			to, needed = &of.counts, u.c.scope != onlyMissing
		}
		if !needed && len(*to) > 0 { // One of them says that there are some.
			continue
		}
		if !u.c.takes(name) {
			if u.c.scope != onlyMissing {
				break
			}
			if len(of.missing) == 0 { // An earlier way of this domain took the room, so that one names it.
				return &who{ok: true, unnamed: true}
			}
			others := 0
			for _, n := range u.numbers[i:] {
				if !g.set.has(n) {
					others++
				}
			}
			of.missing = append(of.missing, fmt.Sprintf("%d more programs", others))
			return of
		}
		*to = append(*to, name)
	}
	return of
}

// misses says whether some of the programs that are wanted aren't in a group.
func (u *users) misses(g *group) bool {
	if u.set == nil {
		u.set = make(programs, len(g.set))
		for _, name := range u.wanted {
			n, there := u.approved.number[name]
			if !there {
				u.unknown = true
				break
			}
			u.set.add(n)
		}
	}
	if u.unknown {
		return true
	}
	for i := range u.set {
		if u.set[i]&^g.set[i] != 0 {
			return true
		}
	}
	return false
}
