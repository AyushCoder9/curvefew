package report

import (
	"fmt"
	"strings"

	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/rules"
	"github.com/AyushCoder9/curvefew/internal/ssh"
	"github.com/AyushCoder9/curvefew/internal/verdict"
)

// Clean makes text from outside safe to put in a comment, a terminal or an agent's context. Names come
// from labels people or strangers control, so they are cut short and stripped to plain characters.
func Clean(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', strings.ContainsRune(" .-_/+():", r):
			b.WriteRune(r)
		default:
			b.WriteByte('?')
		}
		if b.Len() >= 60 {
			break
		}
	}
	// GitHub turns bare web addresses into links, so break those too.
	return strings.TrimSpace(strings.NewReplacer("://", ":??", "www.", "www?").Replace(b.String()))
}

func short(o rules.Outcome) string {
	if !o.OK {
		return "refused"
	}
	if o.Kex != "" {
		x := "SSH, " + ssh.Short(o.Kex)
		if ssh.PostQuantum(o.Kex) {
			x += " (post-quantum)"
		}
		return x
	}
	x := exchange(o)
	if names.PostQuantum(o.Group) {
		x += " (post-quantum)"
	}
	return names.VersionName(o.Version) + ", " + x
}

func label(k verdict.Kind) string {
	switch k {
	case verdict.LockedOut:
		return "Locked out"
	case verdict.Weaker:
		return "Weaker"
	case verdict.ExtraTrip:
		return "Extra round trip"
	case verdict.StillOut:
		return "Could not connect before either"
	}
	return "Fine"
}

const shownRows = 12

// Markdown writes the comment for a pull request.
func Markdown(rs []Report) string {
	var b strings.Builder
	blocked := false
	for _, r := range rs {
		blocked = blocked || r.Blocked
	}
	if blocked {
		b.WriteString("## Curvefew: this change needs a look\n")
	} else {
		b.WriteString("## Curvefew: safe to merge\n")
	}
	for _, r := range rs {
		fmt.Fprintf(&b, "\n**%s** on %s. %s\n", Clean(r.Site), Clean(r.Server), r.Headline)
		for _, n := range r.Notes {
			fmt.Fprintf(&b, "\n> Line %d: %s\n", n.Line, n.Text)
		}
		var rows []Row
		for _, x := range r.Rows {
			if x.Kind != verdict.Fine && x.Kind != verdict.StillOut {
				rows = append(rows, x)
			}
		}
		if len(rows) == 0 {
			continue
		}
		b.WriteString("\n| Program | Verdict | Today | After this change | Smallest fix |\n|---|---|---|---|---|\n")
		for i, x := range rows {
			if i == shownRows {
				fmt.Fprintf(&b, "\nand %d more.\n", len(rows)-i)
				break
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", Clean(x.Name), label(x.Kind), short(x.Before), short(x.After), fixText(x))
		}
	}
	return b.String()
}

func fixText(x Row) string {
	if x.Kind == verdict.ExtraTrip {
		return "None needed"
	}
	if len(x.Fix) == 0 {
		return "Undo the change"
	}
	var parts []string
	for _, f := range x.Fix {
		parts = append(parts, f.String())
	}
	s := strings.Join(parts, " and ")
	return strings.ToUpper(s[:1]) + s[1:]
}
