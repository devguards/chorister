package opening

import (
	"strings"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/redact"
)

// frame is what stands around the names in the text of an opening. With it, the same way is found in the text of a
// request that names others for it: those who wait now needn't be those who waited then.
type frame struct {
	domain, before, after string
	names                 []string
	// who is names in one text. shared and rest come after before. Many frames can have the same long lists, so who and
	// shared are in memory once.
	who, shared *string
	rest        string
	// rule says that the names are how it was before, such as a stricter compliance, and not who gets something.
	rule bool
	// others tells whether somebody else still has the way of "everything".
	others bool
}

const namesBetween = ", "

// frameKey tells which frames have the same text.
type frameKey struct {
	domain, before, rest, after string
	shared, who                 *string
}

// start is what comes before the names.
func (f frame) start() string {
	if f.shared == nil {
		return f.before + f.rest
	}
	return f.before + *f.shared + f.rest
}

func (f frame) len() int {
	n := len(f.before) + len(f.rest) + len(*f.who) + len(f.after)
	if f.shared != nil {
		n += len(*f.shared)
	}
	return n
}

func (f frame) opening() choristerv1alpha1.Opening {
	return choristerv1alpha1.Opening{Domain: f.domain, Text: f.start() + *f.who + f.after}
}

// firstPart cuts off what helps those who have to approve a way. It depends on what else is declared.
func firstPart(text string) string {
	first, _, _ := strings.Cut(text, ". ")
	return first
}

// closedIn returns which names of o the frame is about, and those that o has besides.
func (f frame) closedIn(o choristerv1alpha1.Opening) (closed, open []string, found bool) {
	names, found := strings.CutPrefix(firstPart(o.Text), firstPart(f.start()))
	if !found {
		return nil, nil, false
	}
	if names, found = strings.CutSuffix(names, firstPart(f.after)); !found {
		return nil, nil, false
	}
	gone := setOf(f.names)
	for name := range strings.SplitSeq(names, namesBetween) {
		if f.rule || gone[name] {
			closed = append(closed, name)
		} else {
			open = append(open, name)
		}
	}
	if len(closed) > 0 && f.others {
		open = append(open, closed...)
	}
	return closed, open, len(closed) > 0
}

// ClosedSince returns in words what of the things that req opened isn't in force any more. all is true if nothing of
// it is. counts is what is in force of the application now, see Counts.
func ClosedSince(req *choristerv1alpha1.ChoOpeningRequestSpec, counts Content) (closed []string, all bool, err error) {
	wanted, err := Parse(req.Wanted)
	if err != nil {
		return nil, false, err
	}
	if counts, err = Parse(redact.Text(counts.Text())); err != nil { // as wanted is
		return nil, false, err
	}
	frames := map[string][]frame{}
	for _, f := range compare(req.Application, wanted, counts, everything).frames {
		frames[f.domain] = append(frames[f.domain], f)
	}
	all = true
	for _, o := range req.Opens {
		holds := true
		for _, f := range frames[o.Domain] {
			names, open, found := f.closedIn(o)
			if !found {
				continue
			}
			text := firstPart(o.Text)
			if !f.rule {
				text = firstPart(f.start()) + strings.Join(names, namesBetween) + firstPart(f.after)
			}
			closed = append(closed, text)
			holds = len(open) > 0
			break
		}
		all = all && !holds
	}
	return closed, all && len(closed) > 0, nil
}
