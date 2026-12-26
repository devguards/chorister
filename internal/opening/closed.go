package opening

import (
	"slices"
	"strings"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/redact"
)

// frame is what stands around the names in the text of an opening. With it, the same way is found in the text of a
// request that names others for it: those who wait now needn't be those who waited then.
type frame struct {
	domain, before, after string
	names                 []string
	// rule says that the names are how it was before, such as a stricter compliance, and not who gets something.
	rule bool
	// others tells whether somebody else still has the way of "everything".
	others bool
}

const namesBetween = ", "

// firstPart cuts off what helps those who have to approve a way. It depends on what else is declared.
func firstPart(text string) string {
	first, _, _ := strings.Cut(text, ". ")
	return first
}

// closedIn returns which names of o the frame is about, and those that o has besides.
func (f frame) closedIn(o choristerv1alpha1.Opening) (closed, open []string, found bool) {
	names, found := strings.CutPrefix(firstPart(o.Text), firstPart(f.before))
	if !found || f.domain != o.Domain {
		return nil, nil, false
	}
	if names, found = strings.CutSuffix(names, firstPart(f.after)); !found {
		return nil, nil, false
	}
	for name := range strings.SplitSeq(names, namesBetween) {
		if f.rule || slices.Contains(f.names, name) {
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
	c := compare(req.Application, wanted, counts)
	all = true
	for _, o := range req.Opens {
		holds := true
		for _, f := range c.frames {
			names, open, found := f.closedIn(o)
			if !found {
				continue
			}
			text := firstPart(o.Text)
			if !f.rule {
				text = firstPart(f.before) + strings.Join(names, namesBetween) + firstPart(f.after)
			}
			closed = append(closed, text)
			holds = len(open) > 0
			break
		}
		all = all && !holds
	}
	return closed, all && len(closed) > 0, nil
}
